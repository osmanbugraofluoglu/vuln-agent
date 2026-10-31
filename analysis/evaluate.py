#!/usr/bin/env python3
"""
Etiketli test dosyalarına göre aracın başarısını ölçer.

Kaynak koddaki satır sonu yorumları etiket olarak kullanılır:
    // VULN  -> gerçek açık (araç bulmalı)
    // SAFE  -> güvenli (araç bulmamalı)
Etiketsiz bir satırda bulgu çıkarsa o da yanlış alarm sayılır.

Kullanım:
    python3 analysis/evaluate.py findings.json --type indexNoBoundCheck
"""

import argparse
import json
import re
from collections import defaultdict
from pathlib import Path

LABEL_RE = re.compile(r"//\s*(VULN|SAFE)\b")


def main():
    parser = argparse.ArgumentParser(description="Bulguları etiketlere göre değerlendirir.")
    parser.add_argument("findings", help="findings.json dosyası")
    parser.add_argument("--type", help="Sadece bu bulgu türünü değerlendir")
    parser.add_argument("--labeled-only", action="store_true",
                        help="Sadece içinde etiket olan dosyaları değerlendir")
    args = parser.parse_args()

    findings = json.loads(Path(args.findings).read_text())
    if args.type:
        findings = [f for f in findings if f["type"] == args.type]

    hits = defaultdict(set)  # dosya -> bulgu olan satırlar
    for f in findings:
        hits[f["file"]].add(f["line"])

    labels = {}  # (dosya, satır) -> VULN/SAFE
    for file in {f["file"] for f in json.loads(Path(args.findings).read_text())} | set(hits):
        for no, line in enumerate(Path(file).read_text(errors="replace").splitlines(), 1):
            m = LABEL_RE.search(line)
            if m:
                labels[(file, no)] = m.group(1)

    labeled_files = {f for f, _ in labels}
    tp, fp, fn, tn = [], [], [], []
    for (file, no), label in sorted(labels.items()):
        found = no in hits.get(file, set())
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

    print(f"Değerlendirilen tür: {args.type or 'hepsi'}\n")
    show("Doğru tespit (gerçek açık, bulundu)   ", tp)
    show("Kaçırılan    (gerçek açık, bulunamadı)", fn)
    show("Yanlış alarm (güvenli, ama işaretlendi)", fp)
    print(f"Doğru sessiz (güvenli, işaretlenmedi)  : {len(tn)}")
    if tp or fp:
        print(f"\nKesinlik (bulguların ne kadarı gerçek): {len(tp)}/{len(tp) + len(fp)}")
    if tp or fn:
        print(f"Yakalama (açıkların ne kadarı bulundu): {len(tp)}/{len(tp) + len(fn)}")


if __name__ == "__main__":
    main()
