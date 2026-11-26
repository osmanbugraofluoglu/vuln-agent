"""
Yeni kaynak -> hedef türlerinin (taint_engine) examples/ örnekleriyle testi: her VULN CWE-xxx
etiketli satırda o CWE'nin bulgusu, SAFE ve etiketsiz satırlarda bulgu olmamalı.
Eski türler (CWE-89 / 78 / 22 / 79) test_injection_rules.py ve test_csharp.py'de.
"""

import re
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "analysis"))

import csharp_flow  # noqa: E402
import csharp_rules  # noqa: E402
import java_flow  # noqa: E402
import java_rules  # noqa: E402
import patterns  # noqa: E402

TYPES = ["deserialization", "xxe", "ssrf", "openRedirect", "ldapInjection", "xpathInjection",
         "logInjection"]
LABEL = re.compile(r"//\s*VULN\s+(CWE-\d+)")


def check(test, module, flow, folder, suffix):
    if not flow.available():
        test.skipTest("tree-sitter dil paketi yok")
    cwes = {patterns.CWE_MAP[t] for t in TYPES}
    files = sorted((ROOT / "examples" / folder).glob("*" + suffix))
    expected = set()
    for f in files:
        for no, line in enumerate(f.read_text(encoding="utf-8").splitlines(), 1):
            m = LABEL.search(line)
            if m and m.group(1) in cwes:
                expected.add((f.name, no, m.group(1)))
    found = {(Path(h["file"]).name, h["line"], patterns.CWE_MAP[h["type"]])
             for h in module.scan(ROOT / "examples" / folder) if h["type"] in TYPES}
    test.assertEqual(found, expected)
    test.assertEqual({c for _, _, c in expected}, cwes)  # her türün örneği var


class TaintExamplesTest(unittest.TestCase):
    def test_java(self):
        check(self, java_rules, java_flow, "java", ".java")

    def test_csharp(self):
        check(self, csharp_rules, csharp_flow, "csharp", ".cs")



class FixedTargetTest(unittest.TestCase):
    def test_prefixes(self):
        import taint_engine
        for p in ("/orders/", "redirect:/orders/", "https://docs.example/", "http://h:8080?x="):
            self.assertTrue(taint_engine.fixed_target(p), p)
        for p in (None, "", "/", "//", "/\evil", "redirect:", "https://", "https://evil",
                  "redirect:" + "//x"):
            self.assertFalse(taint_engine.fixed_target(p), p)


if __name__ == "__main__":
    unittest.main()
