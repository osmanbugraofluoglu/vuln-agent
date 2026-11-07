"""
evaluate.py testleri.

Çalıştırma (proje kökünden):
    python3 -m unittest discover -s tests -v

Asıl kontrol edilen hata: hiç bulgu çıkmayan bir dosyadaki "// VULN" etiketi önceden hiç
okunmuyordu, bu yüzden "kaçırılan" görünmüyor ve yakalama oranı iyimser çıkıyordu.
"""

import json
import os
import re
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

EVALUATE = Path(__file__).resolve().parent.parent / "analysis" / "evaluate.py"

# a.c'de bir bulgu var (satır 3, VULN); b.c'de hiç bulgu yok ama iki VULN ve bir SAFE var.
A_C = """int a(int i) {
    int t[4] = {0};
    return t[i]; // VULN CWE-129
}
"""
B_C = """#include <string.h>
void b(char *s) {
    char buf[8];
    strcpy(buf, s); // VULN CWE-120
}
int c(int i) {
    int t[4] = {0};
    if (i < 0 || i >= 4) return 0;
    return t[i]; // SAFE
}
int d(int i) { int t[2] = {0}; return t[i]; } // VULN
"""
FINDING = {"file": "src/a.c", "line": 3, "function": "a", "type": "indexNoBoundCheck",
           "tool": "pattern", "message": "test", "cwe": "CWE-129", "security_relevant": True}


def counts(output: str) -> dict:
    """evaluate.py çıktısından sayıları ve listelenen satırları çıkarır."""
    result, current = {}, None
    for line in output.splitlines():
        m = re.match(r"^(Doğru tespit|Kaçırılan|Yanlış alarm|Doğru sessiz)\s.*:\s*(\d+)$", line)
        if m:
            current = m.group(1)
            result[current] = {"n": int(m.group(2)), "items": []}
        elif line.startswith("    ") and current:
            result[current]["items"].append(line.strip())
        else:
            current = None
    return result


class EvaluateTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        (self.root / "src").mkdir()
        (self.root / "src" / "a.c").write_text(A_C, encoding="utf-8")
        (self.root / "src" / "b.c").write_text(B_C, encoding="utf-8")

    def tearDown(self):
        self.tmp.cleanup()

    def run_eval(self, data, *extra):
        (self.root / "out.json").write_text(json.dumps(data), encoding="utf-8")
        # Çıktı Türkçe karakter içerir; Windows'ta (cp1254) da aynı okunsun diye UTF-8 sabit
        env = dict(os.environ, PYTHONIOENCODING="utf-8")
        proc = subprocess.run([sys.executable, str(EVALUATE), "out.json", *extra],
                              cwd=self.root, capture_output=True, text=True,
                              encoding="utf-8", env=env)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        return counts(proc.stdout), proc.stderr

    def check_no_finding_file_counted(self, c):
        self.assertEqual(c["Doğru tespit"]["items"], ["src/a.c:3"])
        # Bulgusuz b.c'deki iki VULN "kaçırılan" görünmeli
        self.assertEqual(c["Kaçırılan"]["items"], ["src/b.c:4", "src/b.c:11"])
        self.assertEqual(c["Doğru sessiz"]["n"], 1)   # b.c:9 SAFE
        self.assertEqual(c["Yanlış alarm"]["n"], 0)

    def test_findings_json_with_src(self):
        c, _ = self.run_eval([FINDING], "--src", "src/")
        self.check_no_finding_file_counted(c)

    def test_functions_json_with_src(self):
        fn = [{"file": "src/a.c", "function": "a", "findings": [
            {k: FINDING[k] for k in ("line", "type", "tool", "message", "cwe")}]}]
        c, _ = self.run_eval(fn, "--src", "src")
        self.check_no_finding_file_counted(c)

    def test_without_src_uses_finding_dirs(self):
        c, err = self.run_eval([FINDING])
        self.check_no_finding_file_counted(c)
        self.assertIn("--src verilmedi", err)

    def test_no_findings_at_all(self):
        # Hiç bulgu yok: tüm VULN'lar kaçırılan, yakalama 0/3
        c, _ = self.run_eval([], "--src", "src")
        self.assertEqual(c["Kaçırılan"]["n"], 3)
        self.assertEqual(c["Doğru tespit"]["n"], 0)

    def test_src_single_file_and_path_spelling(self):
        # --src tek dosya: b.c sayılmamalı; "./src/a.c" yazımı "src/a.c" ile aynı dosya
        c, _ = self.run_eval([dict(FINDING, file="./src/a.c")], "--src", "src/a.c")
        self.assertEqual(c["Doğru tespit"]["items"], ["src/a.c:3"])
        self.assertEqual(c["Kaçırılan"]["n"], 0)
        self.assertEqual(c["Yanlış alarm"]["n"], 0)

    def test_type_filter_skips_other_cwe(self):
        # --type indexNoBoundCheck: b.c:4 (CWE-120) sayılmaz, b.c:11 (CWE'siz) kaçırılan
        c, _ = self.run_eval([FINDING], "--src", "src", "--type", "indexNoBoundCheck")
        self.assertEqual(c["Kaçırılan"]["items"], ["src/b.c:11"])


if __name__ == "__main__":
    unittest.main()
