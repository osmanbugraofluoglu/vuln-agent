#!/usr/bin/env python3
"""
Modelin kararlarını (agent/run.py çıktısı) kaynak koddaki // VULN / // SAFE etiketleriyle
karşılaştırır. Modeli çağırmaz; kaydedilmiş sonuçları ölçer.

Kullanım (proje kökünden; etiketler bulguların dosyalarından okunur):
    python analysis/compare_model.py functions.json model_results.json
Örnek (7 Kasım ölçümü):
    python analysis/compare_model.py docs/model_test/ex_functions.json docs/model_test/ex_model_results.json

Çıktı:
  - Bulgu ve satır bazında: gerçek açıklara (VULN) model kaçına "açık" / "açık değil" dedi
    (açık kaybı riski); yanlış alarmlardan (SAFE veya etiketsiz satır) kaçını eledi.
    Satır bazında, aynı satırdaki bulgulardan biri "açık" dendiyse satır korunmuş sayılır.
  - CWE: model "açık" dediği VULN bulgularında etiketteki CWE ile aynı mı (etikette CWE
    yoksa statik analizin CWE'siyle karşılaştırılır).
  - Fonksiyon başına süre (run.py'nin duration_seconds alanı).
  - Ayrıntı: her bulgu için etiket, statik CWE, model kararı / CWE / güven, input_reaches.
"""
import json
import statistics
import sys
from collections import Counter, defaultdict
from pathlib import Path

from evaluate import LABEL_RE  # etiket biçimi tek yerde

if len(sys.argv) != 3:
    sys.exit(__doc__)
groups = json.loads(Path(sys.argv[1]).read_text(encoding="utf-8"))
results = json.loads(Path(sys.argv[2]).read_text(encoding="utf-8"))

labels = {}
def label(file, line):
    if file not in labels:
        labels[file] = {}
        for no, text in enumerate(Path(file).read_text(encoding="utf-8").splitlines(), 1):
            m = LABEL_RE.search(text)
            if m:
                labels[file][no] = (m.group(1), m.group(2))
    return labels[file].get(line, (None, None))

res_by = defaultdict(list)
for r in results:
    res_by[(r.get("file"), r.get("function"))].append(r)

rows, errors, durations = [], [], []
for g in groups:
    rs = res_by.get((g["file"], g["function"]))
    r = rs.pop(0) if rs else None
    # model_hatasi / not_analyzed: run.py statik bulguları aynen yazar ama model kararı yok
    if r is None or "bulgular" not in r or r.get("status") in ("model_hatasi", "not_analyzed"):
        errors.append((g["file"], g["function"], (r or {}).get("error") or (r or {}).get("reason") or "sonuç yok"))
        for f in g["findings"]:
            lab, lcwe = label(g["file"], f["line"])
            rows.append(dict(file=g["file"], func=g["function"], lang=g.get("language"), line=f["line"],
                             type=f["type"], scwe=f["cwe"], label=lab, lcwe=lcwe, dec="hata", mcwe=None,
                             guven=None, reaches=f.get("input_reaches"), aciklama="", own=None,
                             override=False, message=f.get("message", "")))
        continue
    durations.append((r.get("duration_seconds"), g["function"], g.get("language")))
    by_no = {b["no"]: b for b in r["bulgular"]}
    for i, f in enumerate(g["findings"], 1):
        b = by_no.get(i, {})
        lab, lcwe = label(g["file"], f["line"])
        dec = {True: "acik", False: "acik_degil", None: "belirsiz"}[b.get("gercek_acik")]
        rows.append(dict(file=g["file"], func=g["function"], lang=g.get("language"), line=f["line"],
                         type=f["type"], scwe=f["cwe"], label=lab, lcwe=lcwe, dec=dec,
                         mcwe=b.get("acik_turu"), guven=b.get("guven"), reaches=f.get("input_reaches"),
                         aciklama=b.get("aciklama", ""), own=b.get("bagimsiz_cwe"),
                         override="dogrulayici_notu" in b, message=f.get("message", "")))

def table(title, subset):
    c = Counter(r["dec"] for r in subset)
    print(f"{title}: {len(subset)}  ->  açık: {c['acik']}, açık değil: {c['acik_degil']}, "
          f"belirsiz: {c['belirsiz']}, hata: {c['hata']}")

print("=" * 78)
print("BULGU BAZINDA")
vuln = [r for r in rows if r["label"] == "VULN"]
fa = [r for r in rows if r["label"] != "VULN"]  # SAFE veya etiketsiz = statik analizin yanlış alarmı
table("  Gerçek açık (VULN) bulguları   ", vuln)
table("  Yanlış alarm (SAFE/etiketsiz)  ", fa)

print("SATIR BAZINDA (aynı satırda birden çok bulgu olabilir; biri 'açık' ise satır korunmuş sayılır)")
lines = defaultdict(list)
for r in rows:
    lines[(r["file"], r["line"], r["label"])].append(r["dec"])
def line_dec(decs):
    for d in ("acik", "belirsiz", "acik_degil", "hata"):
        if d in decs:
            return d
vl = Counter(line_dec(d) for (f, l, lab), d in lines.items() if lab == "VULN")
fl = Counter(line_dec(d) for (f, l, lab), d in lines.items() if lab != "VULN")
print(f"  VULN satırı: {sum(vl.values())} -> açık: {vl['acik']}, açık değil (KAYIP RİSKİ): {vl['acik_degil']}, belirsiz: {vl['belirsiz']}, hata: {vl['hata']}")
print(f"  Yanlış alarm satırı: {sum(fl.values())} -> elendi (açık değil): {fl['acik_degil']}, hâlâ açık: {fl['acik']}, belirsiz: {fl['belirsiz']}, hata: {fl['hata']}")

print("CWE (model 'açık' dediği VULN bulgularında)")
cw = Counter()
for r in vuln:
    if r["dec"] != "acik":
        continue
    expected = r["lcwe"] or r["scwe"]
    src = "etiket" if r["lcwe"] else "statik (etikette CWE yok)"
    cw[("aynı" if r["mcwe"] == expected else "farklı", src)] += 1
for (k, src), n in sorted(cw.items()):
    print(f"  {k:6} ({src}): {n}")
st = Counter("aynı" if (r["lcwe"] and r["scwe"] == r["lcwe"]) else ("etikette yok" if not r["lcwe"] else "farklı") for r in vuln)
print(f"  (karşılaştırma için statik analizin CWE'si etiketle: {dict(st)})")
true_rows = [r for r in rows if r["dec"] == "acik"]
copied = sum(1 for r in true_rows if r["mcwe"] == r["scwe"])
print(f"  CWE kopya: model 'açık' dediği {len(true_rows)} bulgunun {copied}'inde acik_turu = statik CWE")
own_rows = [r for r in vuln if r["own"]]
if own_rows:
    own_static = sum(1 for r in own_rows if r["own"] == r["scwe"])
    own_ok = sum(1 for r in own_rows if r["lcwe"] and r["own"] == r["lcwe"])
    own_lab = sum(1 for r in own_rows if r["lcwe"])
    print(f"  bagimsiz_cwe (VULN bulgularında, {len(own_rows)} adet): statik CWE ile aynı {own_static}; "
          f"etiketteki CWE ile aynı {own_ok}/{own_lab}")
copy_msg = sum(1 for r in rows if r["aciklama"].strip() and r["aciklama"].strip() == r["message"].strip())
print(f"  açıklama = statik mesajın birebir kopyası: {copy_msg}/{len(rows)}")
overrides = [r for r in rows if r["override"]]
if overrides:
    print(f"DOĞRULAYICI: {len(overrides)} karar false -> belirsiz yapıldı "
          f"(VULN: {sum(1 for r in overrides if r['label'] == 'VULN')}, "
          f"yanlış alarm: {sum(1 for r in overrides if r['label'] != 'VULN')})")

print("SÜRE (fonksiyon başına)")
ds = [d for d, _, _ in durations if isinstance(d, (int, float))]
if ds:
    mx = max(durations, key=lambda x: x[0] or 0)
    print(f"  {len(ds)} fonksiyon, ortalama {statistics.mean(ds):.1f} s, medyan {statistics.median(ds):.1f} s, "
          f"en uzun {mx[0]:.1f} s ({mx[1]}), toplam {sum(ds):.0f} s")
    for lang in sorted({l for _, _, l in durations}):
        dl = [d for d, _, l in durations if l == lang]
        print(f"    {lang}: {len(dl)} fonksiyon, ortalama {statistics.mean(dl):.1f} s")
if errors:
    print(f"HATA / ANALİZ EDİLEMEYEN: {len(errors)}")
    for e in errors:
        print(f"  {e[1]}: {e[2]}")

print("=" * 78)
print("AYRINTI")
for r in rows:
    mark = ""
    if r["label"] == "VULN" and r["dec"] == "acik_degil":
        mark = "  <-- AÇIK KAYBI"
    elif r["label"] != "VULN" and r["dec"] == "acik":
        mark = "  <-- elenmedi"
    print(f"  {Path(r['file']).name}:{r['line']:<4} {r['func'][:28]:28} {r['type'][:22]:22} "
          f"etiket={r['label'] or '-'}/{r['lcwe'] or '-':7} statik={r['scwe'] or '-':8} "
          f"model={r['dec']}/{r['mcwe'] or '-'}/{r['guven'] or '-'}"
          f"{'' if not r['own'] else ' kendi=' + r['own']}{' [doğrulayıcı]' if r['override'] else ''}"
          f" reaches={r['reaches']}{mark}")
