"""
Ölçek koruması: aynı adlı metotları olan 500 sentetik C# dosyası (perf_synthetic.py) makul sürede ve
bellekte taranmalı; dosya sayısı sonucu değiştirmemeli (her dosyada 2 bulgu).
"""

import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path[:0] = [str(ROOT / "analysis"), str(ROOT / "tests")]

import csharp_flow  # noqa: E402
import perf_synthetic  # noqa: E402


class PerfTest(unittest.TestCase):
    def test_500_files(self):
        if not csharp_flow.available():
            self.skipTest("tree-sitter dil paketi yok")
        took, mem, out = perf_synthetic.run(500, timeout=300)
        self.assertLess(took, 180)
        if mem is not None:
            self.assertLess(mem, 1024)
        self.assertIn("pattern: 1000", out)


if __name__ == "__main__":
    unittest.main()
