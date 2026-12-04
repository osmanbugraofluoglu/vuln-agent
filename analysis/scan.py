#!/usr/bin/env python3
"""
Statik analiz aracı: bir kod klasörünü tarar ve bulguları ortak JSON formatında
(findings.json) yazar. Dil dosya uzantısından seçilir:
  .c/.h/...  -> cppcheck + patterns.py kuralları
  .java      -> java_rules.py (tree-sitter-java, kaynak -> hedef kuralları)
  .cs        -> csharp_rules.py (tree-sitter-c-sharp, kaynak -> hedef kuralları)
  .java, .cs -> code_patterns.py (kalıp kuralları: gömülü şifre, zayıf algoritma ...)
Her bulguda "language" alanı: "c" / "java" / "csharp".

Kullanım:
    python3 analysis/scan.py <kod_klasoru> [-o findings.json]
"""

import argparse
import json
import re
import shutil
import subprocess
import sys
import xml.etree.ElementTree as ET
from pathlib import Path

import context
import const_flow
import csharp_flow
import code_patterns
import csharp_rules
import java_flow
import java_rules
import patterns


def languages_in(target: Path) -> set:
    """Hedefteki diller, dosya uzantısına göre: {"c", "java", "csharp"}."""
    files = [target] if target.is_file() else target.rglob("*")
    langs = set()
    for p in files:
        if p.suffix in context.C_EXTENSIONS:
            langs.add("c")
        elif p.suffix in context.JAVA_EXTENSIONS:
            langs.add("java")
        elif p.suffix in context.CSHARP_EXTENSIONS:
            langs.add("csharp")
    return langs


# Proje içindeki cppcheck (Windows: setup_offline.ps1 MSI'ı buraya açar). Önce bunlar,
# yoksa PATH aranır; böylece Windows'ta sistem PATH'ine dokunmak gerekmez.
VENDOR_CPPCHECK = Path(__file__).resolve().parent.parent / "vendor" / "tools" / "cppcheck"
CPPCHECK_CANDIDATES = [
    VENDOR_CPPCHECK / "PFiles" / "Cppcheck" / "cppcheck.exe",  # msiexec /a düzeni
    VENDOR_CPPCHECK / "cppcheck.exe",
    VENDOR_CPPCHECK / "cppcheck",                              # Linux'ta elle konursa
]


def find_cppcheck():
    """cppcheck'in yolunu döndürür: önce vendor/tools/cppcheck, sonra PATH. Yoksa None."""
    for p in CPPCHECK_CANDIDATES:
        if p.is_file():
            return str(p)
    return shutil.which("cppcheck")


def run_cppcheck(cppcheck: str, target: Path) -> str:
    """cppcheck'i çalıştırır ve XML çıktısını (stderr) döndürür."""
    cmd = [
        cppcheck,
        "--enable=warning,style,performance,portability",
        "--inconclusive",          # emin olmadığı şüpheleri de raporla
        "--xml", "--xml-version=2",
        "--quiet",
        str(target),
    ]
    result = subprocess.run(cmd, capture_output=True, text=True)
    # cppcheck XML sonucunu stderr'e yazar
    return result.stderr


def find_function(file_path: str, line: int, cache: dict):
    """Verilen satırı içeren C fonksiyonunun adını basit bir yöntemle bulur.

    Satırdan geriye doğru gidip, satır başında başlayan bir fonksiyon
    tanımı arar (ör. 'void copy_input(char *s)'). Bulamazsa None döner.
    """
    if file_path not in cache:
        try:
            cache[file_path] = Path(file_path).read_text(encoding="utf-8", errors="replace").splitlines()
        except OSError:
            cache[file_path] = []
    lines = cache[file_path]

    pattern = re.compile(r"^[A-Za-z_][\w\s\*]*?\b([A-Za-z_]\w*)\s*\([^;]*$")
    keywords = {"if", "for", "while", "switch", "return", "else", "do", "sizeof"}
    for i in range(min(line, len(lines)) - 1, -1, -1):
        m = pattern.match(lines[i])
        if m and m.group(1) not in keywords:
            return m.group(1)
    return None


# Güvenlikle ilgisiz sayılan cppcheck bulguları: findings.json'da kalır ama
# security_relevant=false olur ve functions.json'a (modele) gönderilmez.
NON_SECURITY_SEVERITIES = {"style", "performance", "portability"}
NON_SECURITY_CWES = {"CWE-398", "CWE-563", "CWE-783"}  # kod kalitesi / okunabilirlik


def is_security_relevant(severity, cwe) -> bool:
    return severity not in NON_SECURITY_SEVERITIES and cwe not in NON_SECURITY_CWES


def parse_results(xml_text: str) -> list:
    """cppcheck XML çıktısını ortak bulgu formatına çevirir."""
    findings = []
    if not xml_text.strip():
        return findings

    root = ET.fromstring(xml_text)
    cache = {}
    for error in root.iter("error"):
        err_id = error.get("id")
        # Tarama hakkındaki bilgi mesajları gerçek bulgu değildir, atla
        if err_id in ("missingInclude", "missingIncludeSystem", "checkersReport",
                      "toomanyconfigs", "unmatchedSuppression"):
            continue

        location = error.find("location")  # ilk konum = asıl hata yeri
        if location is None:
            continue
        file_path = location.get("file").replace("\\", "/")  # Windows'ta da "/" ile
        line = int(location.get("line", 0))
        # cppcheck CWE'yi sayı olarak verir (cwe="788"); yoksa veya "0" ise boş (null)
        cwe = error.get("cwe")
        cwe = f"CWE-{cwe}" if cwe and cwe != "0" else None

        findings.append({
            "file": file_path,
            "language": "c",
            "line": line,
            "function": find_function(file_path, line, cache),
            "type": err_id,
            "tool": "cppcheck",
            "message": error.get("msg"),
            "cwe": cwe,
            "security_relevant": is_security_relevant(error.get("severity"), cwe),
        })

    findings.sort(key=lambda f: (f["file"], f["line"]))
    return findings


def main():
    parser = argparse.ArgumentParser(description="cppcheck ile statik analiz yapar.")
    parser.add_argument("target", help="Taranacak kod klasörü veya dosyası")
    parser.add_argument("-o", "--output", default="findings.json",
                        help="Çıktı JSON dosyası (varsayılan: findings.json)")
    parser.add_argument("--no-patterns", action="store_true",
                        help="Kendi kurallarımızı (C desenleri + Java kuralları) kapat (sadece cppcheck)")
    parser.add_argument("--functions-output", default="functions.json",
                        help="Fonksiyon bazında gruplanmış çıktı (varsayılan: functions.json)")
    parser.add_argument("--no-context", action="store_true",
                        help="Bağlam ekleme (code_context, callers, input_sources) yapma")
    args = parser.parse_args()

    windows = sys.platform == "win32"
    target = Path(args.target)
    if not target.exists():
        sys.exit(f"HATA: '{target}' bulunamadı.")
    langs = languages_in(target)

    # cppcheck sadece C dosyası varsa gerekir (Java taraması tree-sitter ile)
    cppcheck = find_cppcheck() if "c" in langs else None
    if "c" in langs and cppcheck is None:
        sys.exit("HATA: cppcheck bulunamadı (vendor/tools/cppcheck ve PATH arandı). Kurmak için: "
                 + ("powershell -ExecutionPolicy Bypass -File .\\setup_offline.ps1" if windows
                    else "./setup_offline.sh"))

    if not args.no_context and not context.available():
        if windows:
            sys.exit("HATA: tree-sitter bulunamadı. Önce setup_offline.ps1 çalıştırın ve aracı "
                     ".venv\\Scripts\\python.exe ile başlatın (ya da --no-context kullanın).")
        sys.exit("HATA: tree-sitter bulunamadı. Önce ./setup_offline.sh çalıştırın ve aracı "
                 ".venv/bin/python ile başlatın (ya da --no-context kullanın).")

    if "java" in langs and not java_flow.available():
        print("UYARI: tree-sitter-java bulunamadı; .java dosyaları taranmıyor "
              "(kurulum betiğini çalıştırın).", file=sys.stderr)
    if "csharp" in langs and not csharp_flow.available():
        print("UYARI: tree-sitter-c-sharp bulunamadı; .cs dosyaları taranmıyor "
              "(kurulum betiğini çalıştırın).", file=sys.stderr)

    # 1) cppcheck taraması (C)
    findings = parse_results(run_cppcheck(cppcheck, target)) if cppcheck else []
    n_cppcheck = len(findings)

    # 2) Riskli fonksiyon taraması (cppcheck'in kaçırdığı girdi kaynaklı açıklar için)
    if not args.no_patterns:
        cache = {}
        for hit in patterns.scan(target):
            findings.append({
                "file": hit["file"],
                "language": "c",
                "line": hit["line"],
                "function": hit.get("function") or find_function(hit["file"], hit["line"], cache),
                "type": hit["type"],
                "tool": "pattern",
                "message": hit["message"],
                "cwe": patterns.CWE_MAP.get(hit["type"]),
                "security_relevant": True,  # kurallarımız sadece güvenlik riski arar
            })
        # Java kuralları (tree-sitter ile kaynak -> hedef; java_rules.py)
        for hit in java_rules.scan(target):
            findings.append({
                "file": hit["file"],
                "language": "java",
                "line": hit["line"],
                "function": hit["function"],
                "type": hit["type"],
                "tool": "pattern",
                "message": hit["message"],
                "cwe": patterns.CWE_MAP.get(hit["type"]),
                "security_relevant": True,
            })
        # C# kuralları (tree-sitter-c-sharp ile kaynak -> hedef; csharp_rules.py)
        for hit in csharp_rules.scan(target):
            findings.append({
                "file": hit["file"],
                "language": "csharp",
                "line": hit["line"],
                "function": hit["function"],
                "type": hit["type"],
                "tool": "pattern",
                "message": hit["message"],
                "cwe": patterns.CWE_MAP.get(hit["type"]),
                "security_relevant": True,
            })
        # Kural taramasının ağaçları artık gerekmiyor (düğüm tabloları ağaçları bellekte tutar)
        for table in (const_flow.DEAD, const_flow.RESOLVED, java_flow.RET_CALLS, csharp_flow.RET_CALLS,
                      csharp_flow._TYPED, java_flow._DB_VARS, java_flow._LOADED):
            table.clear()
        # Java / C# kalıp kuralları (veri akışı gerekmez: gömülü şifre, zayıf algoritma ...)
        for hit in code_patterns.scan(target):
            findings.append({
                "file": hit["file"],
                "language": hit["language"],
                "line": hit["line"],
                "function": hit["function"],
                "type": hit["type"],
                "tool": "pattern",
                "message": hit["message"],
                "cwe": patterns.CWE_MAP.get(hit["type"]),
                "security_relevant": True,
            })

    findings.sort(key=lambda f: (f["file"], f["line"]))

    # 3) Model için bağlam: fonksiyon kodu, çağıranlar, girdi kaynakları
    groups = None if args.no_context else context.enrich(findings, target)

    # utf-8 + LF: Türkçe Windows'ta (cp1254, \r\n) da Linux'la birebir aynı çıktı
    Path(args.output).write_text(json.dumps(findings, indent=2, ensure_ascii=False),
                                 encoding="utf-8", newline="\n")
    print(f"{len(findings)} bulgu '{args.output}' dosyasına yazıldı "
          f"(cppcheck: {n_cppcheck}, pattern: {len(findings) - n_cppcheck}).")
    if groups is not None:
        Path(args.functions_output).write_text(json.dumps(groups, indent=2, ensure_ascii=False),
                                               encoding="utf-8", newline="\n")
        to_model = sum(len(g["findings"]) for g in groups)
        print(f"{len(groups)} fonksiyon '{args.functions_output}' dosyasına yazıldı "
              f"(modele giden bulgu: {to_model}; güvenlikle ilgisiz, gönderilmeyen: "
              f"{len(findings) - to_model}).")

    # CWE'si eksik kalan bulguları raporla (RAG'da doğrudan eşleme yapılamayacaklar)
    missing = [f for f in findings if not f.get("cwe")]
    print(f"CWE: {len(findings) - len(missing)}/{len(findings)} bulguda var.", end="")
    if missing:
        types = sorted({f"{f['tool']}:{f['type']}" for f in missing})
        print(f" Eksik ({len(missing)}): {', '.join(types)}")
    else:
        print(" Eksik yok.")


if __name__ == "__main__":
    main()
