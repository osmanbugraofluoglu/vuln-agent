#!/usr/bin/env python3
"""
agent/discovery.py'yi (modelin statik analizden bağımsız, ham kodda açık araması) ölçer.

  run     : her dosyayı discover_vulnerabilities()'e verir, ham cevapları + süreyi kaydeder.
  compare : kaydedilmiş cevapları // VULN / // SAFE etiketleriyle karşılaştırır (model çağrılmaz).

Kullanım (proje kökünden):
    python analysis/discovery_test.py run out.json DOSYA [DOSYA ...]
    python analysis/discovery_test.py compare out.json [--static functions.json ...]

Modele giden kod: dosyanın kendisi, yorumlar boşlukla değiştirilmiş (patterns.strip_comments;
satır sonları korunur, satır numaraları değişmez). Böylece // VULN / // SAFE etiketleri ve
örneklerin üstündeki açıklayıcı yorumlar cevabı söylemez. Satır numarası verilmez (agent/
run_discovery_demo.py ile aynı kullanım): model satırı kendisi sayar.

Eşleştirme: modelin her bulgusu için "kastedilen satır" = kod_kaniti metninin kaynakta geçtiği
satır (birebir, yoksa benzerlik >= FUZZY; aynı kod birden çok yerdeyse kullanılmamış ilk aday);
kod_kaniti bulunamazsa modelin satir değeri. Böylece satır numarası yanlış ama açık doğruysa
ikisi ayrı ölçülür:
  - doğru tespit: kastedilen satır bir VULN etiketi (aynı VULN'e birden çok bulgu = tekrar)
  - yakın       : etiketsiz satır, en yakın etiket (en fazla NEAR satır) bulunmamış bir VULN
                  (ör. path traversal'da new File(...) satırı, etiket FileReader satırında)
  - yanlış alarm: SAFE satırı, en yakın etiketi SAFE olan etiketsiz satır, ya da etiketten uzak satır
--static: statik analizin functions.json'ları; "statik bulmadı ama discovery buldu" listesi için.
"""
import argparse
import difflib
import json
import re
import statistics
import sys
import time
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from evaluate import LABEL_RE  # noqa: E402
from context import language_of  # noqa: E402
from patterns import strip_comments  # noqa: E402

NEAR = 2


def norm(s):
    return re.sub(r"\s+", " ", s or "").strip()


def run(out, files):
    from agent.discovery import discover_vulnerabilities
    from agent.config import MODEL_NAME
    results = []
    for f in files:
        p = Path(f)
        code = strip_comments(p.read_text(encoding="utf-8"))
        lang = language_of(p)
        print(f"[{len(results) + 1}/{len(files)}] {p.as_posix()} ({lang}, {len(code.splitlines())} satır)",
              flush=True)
        start = time.perf_counter()
        rec = {"file": p.as_posix(), "language": lang, "model": MODEL_NAME}
        try:
            rec["response"] = discover_vulnerabilities(code, lang)
        except Exception as e:  # zaman aşımı, bozuk JSON ...
            rec["error"] = f"{type(e).__name__}: {e}"
            print("   HATA:", rec["error"], flush=True)
        rec["duration_seconds"] = round(time.perf_counter() - start, 2)
        results.append(rec)
        Path(out).write_text(json.dumps(results, indent=2, ensure_ascii=False),
                             encoding="utf-8", newline="\n")  # her dosyadan sonra kaydet
    print(f"kaydedildi: {out}")


def labels_of(file):
    out = {}
    for no, text in enumerate(Path(file).read_text(encoding="utf-8").splitlines(), 1):
        m = LABEL_RE.search(text)
        if m:
            out[no] = (m.group(1), m.group(2))
    return out


FUZZY = 0.85  # kanıt kaynaktaki satırla birebir değilse (model bir karakteri farklı yazdıysa)


def evidence_lines(lines, evidence):
    """kod_kaniti'nin kaynakta geçtiği satırlar. Önce birebir (boşluklar normalleştirilmiş),
    yoksa benzerlik >= FUZZY olan satırlar. Kanıt çok satırlıysa en uzun eşleşen parça."""
    ev = norm(evidence)
    parts = sorted({norm(x) for x in re.split(r"[\n;{}]", evidence or "") if len(norm(x)) >= 6} |
                   ({ev} if len(ev) >= 6 else set()), key=len, reverse=True)
    for part in parts:
        hits = [i for i, l in enumerate(lines, 1) if part in norm(l)]
        if hits:
            return hits
    best, hits = 0.0, []
    for part in parts:
        for i, l in enumerate(lines, 1):
            r = difflib.SequenceMatcher(None, part, norm(l)).ratio()
            if r > best + 1e-9:
                best, hits = r, [i]
            elif abs(r - best) <= 1e-9:
                hits.append(i)
    return hits if best >= FUZZY else []


def assign_lines(lines, bulgular):
    """Her bulgunun kastedilen satırı. Model satır numaralarını güvenilir vermediği için
    kanıt metni kullanılır; aynı kod birden çok yerde geçiyorsa (açık ve güvenli ikizi)
    henüz kullanılmamış ilk aday seçilir (modelin bulguları kaynak sırasıyla verdiği varsayılır)."""
    used, cursor, out = set(), 0, []
    for b in bulgular:
        hits = evidence_lines(lines, b.get("kod_kaniti"))
        if not hits:
            s = b.get("satir")
            out.append((s if isinstance(s, int) else None, False))
            continue
        free = [h for h in hits if h not in used]
        pick = next((h for h in free if h >= cursor), free[0] if free else hits[0])
        used.add(pick)
        cursor = pick
        out.append((pick, True))
    return out


def compare(path, static_files):
    results = json.loads(Path(path).read_text(encoding="utf-8"))
    static = set()
    for sf in static_files or []:
        for g in json.loads(Path(sf).read_text(encoding="utf-8")):
            for f in g["findings"]:
                static.add((g["file"], f["line"]))

    tot = Counter()
    durations = []
    missed_by_static_found = []
    print("=" * 78)
    for r in results:
        file = r["file"]
        labels = labels_of(file)
        lines = Path(file).read_text(encoding="utf-8").splitlines()
        vuln = {l: c for l, (k, c) in labels.items() if k == "VULN"}
        safe = {l for l, (k, _) in labels.items() if k == "SAFE"}
        durations.append((r["duration_seconds"], file, r["language"]))
        print(f"{file} ({r['language']}): {len(vuln)} VULN, {len(safe)} SAFE etiketi, "
              f"süre {r['duration_seconds']:.1f} s")
        if "error" in r:
            print(f"   HATA: {r['error']}")
            tot["hata"] += 1
            tot["vuln"] += len(vuln)
            tot["missed"] += len(vuln)
            continue
        found, rows = {}, []
        bulgular = r["response"].get("bulgular", [])
        for b, (line, by_ev) in zip(bulgular, assign_lines(lines, bulgular)):
            rows.append((b, line, by_ev))
        # Önce kesin eşleşmeler, sonra yakın eşleşmeler (bir VULN bir kez sayılır)
        verdicts = []
        for b, line, by_ev in rows:
            if line in vuln:
                verdicts.append("tp" if line not in found else "tekrar")
                found.setdefault(line, b)
            elif line in safe:
                verdicts.append("fp_safe")
            else:
                verdicts.append(None)
        for i, (b, line, by_ev) in enumerate(rows):
            if verdicts[i] is not None:
                continue
            # Etiketsiz satır: en yakın etikete bak (NEAR satır içinde). Bulunmamış VULN -> yakın,
            # SAFE -> SAFE'te yanlış alarm (ör. güvenli ikizin new File(...) satırı)
            near = sorted((abs(l - line), 0 if (k == "VULN" and l not in found) else 1, l, k)
                          for l, (k, _) in labels.items()
                          if line is not None and abs(l - line) <= NEAR)
            near = [x for x in near if not (x[3] == "VULN" and x[2] in found)]
            if near and near[0][3] == "VULN":
                verdicts[i] = "yakin"
                found[near[0][2]] = b
            elif near and near[0][3] == "SAFE":
                verdicts[i] = "fp_safe"
            else:
                verdicts[i] = "fp"
        for (b, line, by_ev), v in zip(rows, verdicts):
            lab = labels.get(line, ("-", None))
            target = line if v != "yakin" else next(k for k, x in found.items() if x is b)
            lcwe = vuln.get(target)
            cwe_ok = (b.get("cwe") == lcwe) if (v in ("tp", "yakin") and lcwe) else None
            line_ok = b.get("satir") == line
            tot[v] += 1
            tot["line_ok"] += line_ok
            tot["n"] += 1
            if cwe_ok is not None:
                tot["cwe_n"] += 1
                tot["cwe_ok"] += cwe_ok
            note = {"tp": "DOĞRU", "tekrar": "tekrar", "yakin": f"YAKIN (VULN {target})",
                    "fp_safe": "YANLIŞ ALARM (SAFE)", "fp": "YANLIŞ ALARM"}[v]
            stat = ""
            if v in ("tp", "yakin"):
                in_static = (file, target) in static
                stat = " statik: buldu" if in_static else " statik: BULMADI"
                if not in_static:
                    missed_by_static_found.append((file, target, lcwe, b.get("cwe")))
            print(f"   satir={b.get('satir')!s:>4} kastedilen={line!s:>4}{'' if by_ev else '?'} "
                  f"etiket={lab[0]:4} {lcwe or '':7} model={b.get('cwe') or '-':8} "
                  f"{'satır doğru' if line_ok else 'satır YANLIŞ':12} -> {note}{stat}"
                  f"{'' if cwe_ok is None else (' CWE doğru' if cwe_ok else ' CWE farklı')}"
                  f"  [{b.get('guven')}]")
            if v.startswith("fp"):
                print(f"         kanıt: {norm(b.get('kod_kaniti'))[:90]} | {b.get('acik_turu')}")
        missed = [l for l in vuln if l not in found]
        for l in missed:
            print(f"   KAÇIRILAN: satır {l} {vuln[l] or ''}: {norm(lines[l - 1].split('//')[0])[:70]}")
        tot["vuln"] += len(vuln)
        tot["missed"] += len(missed)
        tot["safe"] += len(safe)
        tot["safe_flagged"] += len({line for (b, line, _), v in zip(rows, verdicts) if v == "fp_safe"})

    print("=" * 78)
    found_n = tot["tp"] + tot["yakin"]
    fp_n = tot["fp"] + tot["fp_safe"]
    print(f"Gerçek açık bulundu : {found_n}/{tot['vuln']} (tam satır {tot['tp']}, yakın {tot['yakin']}); "
          f"kaçırılan {tot['missed']}")
    print(f"Yanlış alarm        : {fp_n} (SAFE satırında / yanında {tot['fp_safe']}, etiketten uzak "
          f"{tot['fp']}); SAFE etiketi sayısı {tot['safe']}")
    if found_n + fp_n:
        print(f"Kesinlik            : {found_n}/{found_n + fp_n} (tekrar eden bulgu: {tot['tekrar']})")
    print(f"Satır numarası doğru: {tot['line_ok']}/{tot['n']} bulgu")
    print(f"CWE doğru           : {tot['cwe_ok']}/{tot['cwe_n']} (etikette CWE olan doğru tespitler)")
    ds = [d for d, _, _ in durations]
    mx = max(durations)
    print(f"Süre                : dosya başına ortalama {statistics.mean(ds):.1f} s, en uzun {mx[0]:.1f} s "
          f"({Path(mx[1]).name}), toplam {sum(ds):.0f} s; hata {tot['hata']}")
    if static_files:
        print(f"Statik analizin bulmadığı ama discovery'nin bulduğu: {len(missed_by_static_found)}")
        for f, l, lc, mc in missed_by_static_found:
            print(f"   {f}:{l} etiket {lc} / model {mc}")


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="cmd", required=True)
    r = sub.add_parser("run")
    r.add_argument("out")
    r.add_argument("files", nargs="+")
    c = sub.add_parser("compare")
    c.add_argument("results")
    c.add_argument("--static", action="append")
    a = ap.parse_args()
    if a.cmd == "run":
        run(a.out, a.files)
    else:
        compare(a.results, a.static)


if __name__ == "__main__":
    main()
