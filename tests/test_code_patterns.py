"""
analysis/code_patterns.py (kalıp tabanlı Java / C# kuralları) testleri.
Örnek dosyalar examples/java ve examples/csharp'ta; her VULN CWE-xxx etiketli satırda o CWE'nin
bulgusu, SAFE ve etiketsiz satırlarda bulgu olmamalı.
"""

import re
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "analysis"))

import code_patterns  # noqa: E402
import java_flow  # noqa: E402
import patterns  # noqa: E402

LABEL = re.compile(r"//\s*VULN\s+(CWE-\d+)")


def labeled(files, cwes):
    out = set()
    for f in files:
        for no, line in enumerate(f.read_text(encoding="utf-8").splitlines(), 1):
            m = LABEL.search(line)
            if m and m.group(1) in cwes:
                out.add((f.as_posix(), no, m.group(1)))
    return out


class ExamplesTest(unittest.TestCase):
    def check(self, files):
        if not java_flow.available():
            self.skipTest("tree-sitter dil paketi yok")
        types = {t for t, _ in code_patterns.RULES}
        cwes = {patterns.CWE_MAP[t] for t in types}
        found = set()
        for f in files:
            for h in code_patterns.scan(f):
                found.add((Path(h["file"]).relative_to(ROOT).as_posix()
                           if Path(h["file"]).is_absolute() else h["file"], h["line"],
                           patterns.CWE_MAP[h["type"]]))
        expected = {(Path(f).relative_to(ROOT).as_posix(), n, c)
                    for f, n, c in labeled(files, cwes)}
        self.assertEqual(found, expected)
        self.assertTrue(expected)

    def test_java(self):
        self.check(sorted((ROOT / "examples" / "java").glob("*.java")))

    def test_csharp(self):
        self.check(sorted((ROOT / "examples" / "csharp").glob("*.cs")))


class SecretNameTest(unittest.TestCase):
    def test_names(self):
        for n in ("DB_PASSWORD", "apiKey", "ApiKey", "authToken", "clientSecret", "pwd",
                  "SIGNING_KEY", "privateKey"):
            self.assertTrue(code_patterns.is_secret_name(n), n)
        for n in ("API_KEY_HEADER", "passwordField", "tokenType", "PASSWORD_PARAM", "keyboard",
                  "username", "PasswordFieldName", "monkey", "bypassCount"):
            self.assertFalse(code_patterns.is_secret_name(n), n)

    def test_values(self):
        self.assertTrue(code_patterns.is_secret_value("hunter2", "password"))
        for v in ("", "   ", "${DB_PASS}", "{{secret}}", "%DB_PASS%", "password"):
            self.assertFalse(code_patterns.is_secret_value(v, "password"), v)
        self.assertTrue(code_patterns.conn_password("Server=x;Password=abc;"))
        self.assertTrue(code_patterns.conn_password("jdbc:x://h/db?user=a&password=b"))
        for v in ("Server=x;Integrated Security=true;", "a?password=", "Password={0};"):
            self.assertFalse(code_patterns.conn_password(v), v)


if __name__ == "__main__":
    unittest.main()
