"""Teslim paketi rag.zip: depoda izlenen BÜTÜN dosyalar (git archive HEAD) + kökte HOW_TO_IMPLEMENT_RAG.md.

    python scripts/build_rag_zip.py            # -> rag.zip (proje kökünde; depoya girmez)
    python scripts/build_rag_zip.py -o x.zip

Elle dosya listesi tutulmaz: paket her zaman HEAD'in kendisidir, eski sürüm dosyası kalamaz. Commit
edilmemiş değişiklikler pakete girmez (uyarı verilir). Kök belge docs/HOW_TO_IMPLEMENT_RAG.md'den,
o yoksa docs/RAG_OFFLINE.md'den alınır.
"""

import argparse
import subprocess
import sys
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
GUIDES = ("docs/HOW_TO_IMPLEMENT_RAG.md", "docs/RAG_OFFLINE.md")
ROOT_NAME = "HOW_TO_IMPLEMENT_RAG.md"


def git(*args):
    return subprocess.run(["git", *args], cwd=ROOT, check=True, capture_output=True).stdout


def main():
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("-o", "--output", default=str(ROOT / "rag.zip"))
    out = Path(ap.parse_args().output).resolve()

    if git("status", "--porcelain", "--untracked-files=no").strip():
        print("UYARI: commit edilmemiş değişiklikler var; pakete sadece HEAD girer.", file=sys.stderr)
    tracked = set(git("ls-files", "-z").decode("utf-8").split("\0")) - {""}
    guide = next((g for g in GUIDES if g in tracked), None)
    if guide is None:
        sys.exit(f"Kök belge bulunamadı: {' / '.join(GUIDES)} depoda olmalı.")
    if ROOT_NAME in tracked:
        sys.exit(f"Depo kökünde zaten {ROOT_NAME} var; çakışır.")

    tmp = out.with_suffix(".tmp.zip")
    git("archive", "--format=zip", "-o", str(tmp), "HEAD")
    with zipfile.ZipFile(tmp, "a", zipfile.ZIP_DEFLATED) as z:
        z.writestr(zipfile.ZipInfo(ROOT_NAME, date_time=z.getinfo(guide).date_time),
                   z.read(guide), compress_type=zipfile.ZIP_DEFLATED)
        count = len(z.namelist())
    tmp.replace(out)
    head = git("rev-parse", "--short", "HEAD").decode().strip()
    print(f"OK: {out.name} ({out.stat().st_size / 2 ** 20:.1f} MB, {count} kayıt, HEAD {head}, "
          f"kök belge: {guide})")


if __name__ == "__main__":
    main()
