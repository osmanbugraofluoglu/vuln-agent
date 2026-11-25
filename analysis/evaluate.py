#!/usr/bin/env python3
"""
Etiketli test dosyalarına göre aracın başarısını ölçer.

Kaynak koddaki satır sonu yorumları etiket olarak kullanılır:
    // VULN          -> gerçek açık (araç bulmalı)
    // VULN CWE-129  -> gerçek açık + beklenen CWE (isteğe bağlı)
    // SAFE          -> güvenli (araç bulmamalı)
Etiketsiz bir satırda bulgu çıkarsa o da yanlış alarm sayılır.

--type ile tek bir kural ölçülürken, CWE'si o kuralın CWE'sine uymayan VULN etiketleri
sayılmaz (ör. "// VULN CWE-120" satırı indexNoBoundCheck için "kaçırılan" sayılmaz).
CWE yazılmamış VULN etiketleri her türde sayılır.

Etiketler --src ile verilen klasördeki (scan.py'ye verilen hedef) TÜM C dosyalarından
okunur; hiç bulgu çıkmayan dosyadaki VULN etiketleri de "kaçırılan" sayılır.
--src verilmezse bulgu olan dosyaların klasörleri taranır (uyarı basılır); hedef tek bir
dosyaysa veya hiçbir dosyada bulgu yoksa sonuç yanlış olabilir, --src verin.

Kullanım:
    python3 analysis/evaluate.py findings.json --src examples/ --type indexNoBoundCheck
"""

import argparse
import json
import os
import re
import sys
from collections import defaultdict
from pathlib import Path

import patterns
from context import C_EXTENSIONS, CSHARP_EXTENSIONS, JAVA_EXTENSIONS, language_of

# C ve Java ikisi de "//" yorumu kullanır: etiket biçimi aynı
LABEL_RE = re.compile(r"//\s*(VULN|SAFE)\b(?:\s+(CWE-\d+))?")
SOURCE_EXTENSIONS = C_EXTENSIONS | JAVA_EXTENSIONS | CSHARP_EXTENSIONS


def source_files(paths) -> list:
    """Verilen dosya/klasörlerdeki C ve Java dosyaları (scan.py ile aynı uzantılar, alt
    klasörler dahil)."""
    files = []
    for p in map(Path, paths):
        if p.is_file():
            files.append(p)
        elif p.is_dir():
            files.extend(sorted(f for f in p.rglob("*") if f.suffix in SOURCE_EXTENSIONS))
    return files


def norm(path) -> str:
    """Aynı dosyanın farklı yazımlarını (./examples/x.c, examples//x.c) tek anahtara indirir.
    Windows'ta da "/" kullanılır (examples\\x.c -> examples/x.c)."""
    return os.path.normpath(str(path)).replace(os.sep, "/")


def load_findings(path: Path) -> list:
    """findings.json'ı olduğu gibi, functions.json'ı ise bulgu listesine açarak okur."""
    data = json.loads(path.read_text(encoding="utf-8"))
    if data and "findings" in data[0]:  # functions.json: fonksiyon -> findings[]
        return [dict(f, file=g["file"]) for g in data for f in g["findings"]]
    return data


def main():
    parser = argparse.ArgumentParser(description="Bulguları etiketlere göre değerlendirir.")
    parser.add_argument("findings",
                        help="findings.json veya functions.json (modele giden bulguları ölçmek için)")
    parser.add_argument("--src", action="append", metavar="YOL",
                        help="Taranan klasör/dosya (scan.py'ye verilen hedef); etiketler buradaki "
                             "tüm C ve Java dosyalarından okunur. Birden fazla verilebilir")
    parser.add_argument("--type", help="Sadece bu bulgu türünü değerlendir")
    parser.add_argument("--lang", choices=("c", "java", "csharp"),
                        help="Sadece bu dildeki dosyaları değerlendir (uzantıya göre)")
    parser.add_argument("--labeled-only", action="store_true",
                        help="Sadece içinde etiket olan dosyaları değerlendir")
    args = parser.parse_args()

    all_findings = [dict(f, file=norm(f["file"])) for f in load_findings(Path(args.findings))]
    if args.src:
        missing = [s for s in args.src if not Path(s).exists()]
        if missing:
            sys.exit(f"--src bulunamadı: {', '.join(missing)}")
        src_paths = args.src
    else:
        src_paths = sorted({norm(Path(f["file"]).parent) for f in all_findings})
        print("UYARI: --src verilmedi; etiketler bulgu olan dosyaların klasörlerinden okunuyor: "
              f"{', '.join(src_paths) or '(yok)'}. Taranan hedef farklıysa --src verin.",
              file=sys.stderr)
    if args.lang:
        all_findings = [f for f in all_findings if language_of(f["file"]) == args.lang]
    findings = all_findings
    type_cwes = None  # --type verilmişse bu türün ürettiği CWE'ler
    if args.type:
        findings = [f for f in findings if f["type"] == args.type]
        type_cwes = {f.get("cwe") for f in findings} | {patterns.CWE_MAP.get(args.type)}
        type_cwes.discard(None)

    hits = defaultdict(set)  # dosya -> bulgu olan satırlar
    for f in findings:
        hits[f["file"]].add(f["line"])

    labels = {}  # (dosya, satır) -> VULN/SAFE
    # Taranan klasördeki tüm dosyalar + bulgu olan dosyalar (bulgusuz dosyalar da dahil)
    label_files = {norm(f) for f in source_files(src_paths)} | {f["file"] for f in all_findings}
    if args.lang:
        label_files = {f for f in label_files if language_of(f) == args.lang}
    for file in sorted(label_files):
        for no, line in enumerate(Path(file).read_text(encoding="utf-8", errors="replace").splitlines(), 1):
            m = LABEL_RE.search(line)
            if m:
                labels[(file, no)] = (m.group(1), m.group(2))

    labeled_files = {f for f, _ in labels}
    tp, fp, fn, tn = [], [], [], []
    skipped = 0
    for (file, no), (label, cwe) in sorted(labels.items()):
        found = no in hits.get(file, set())
        if label == "VULN" and type_cwes is not None and cwe and cwe not in type_cwes:
            skipped += 1  # başka türde bir açık; bu kuralın işi değil
            continue
        if label == "VULN":
            (tp if found else fn).append((file, no))
        else:
            (fp if found else tn).append((file, no))
    for file, lines in hits.items():
        if args.labeled_only and file not in labeled_files:
            continue
        for no in lines:
            if (file, no) not in labels:
                fp.append((file, no))  # etiketsiz satırda bulgu = yanlış alarm

    def show(title, items):
        print(f"{title}: {len(items)}")
        for file, no in sorted(items):
            print(f"    {file}:{no}")

    print(f"Değerlendirilen tür: {args.type or 'hepsi'}")
    print(f"Etiket okunan dosya: {len(label_files)} (etiketli: {len(labeled_files)})\n")
    show("Doğru tespit (gerçek açık, bulundu)   ", tp)
    show("Kaçırılan    (gerçek açık, bulunamadı)", fn)
    show("Yanlış alarm (güvenli, ama işaretlendi)", fp)
    print(f"Doğru sessiz (güvenli, işaretlenmedi)  : {len(tn)}")
    if skipped:
        print(f"Sayılmayan (başka CWE'li VULN etiketi) : {skipped}")
    if tp or fp:
        print(f"\nKesinlik (bulguların ne kadarı gerçek): {len(tp)}/{len(tp) + len(fp)}")
    if tp or fn:
        print(f"Yakalama (açıkların ne kadarı bulundu): {len(tp)}/{len(tp) + len(fn)}")


if __name__ == "__main__":
    main()
