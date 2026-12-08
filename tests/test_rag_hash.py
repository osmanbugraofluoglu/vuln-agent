"""
CWE kaynağı özeti satır sonundan bağımsız olmalı (model / Ollama gerekmez).

Windows'ta git autocrlf ile çıkan kopya CRLF, GitHub ZIP'i / WSL / rag.zip LF olur; ikisinde de
data/cwe/embeddings_index.json'daki cwe_sha256 ile eşleşmezse arama "Indeks uyumsuz" verir.
"""

import json
import tempfile
import unittest
from pathlib import Path

from agent.rag import DATA_FILE
from agent.rag_semantic import INDEX_FILE, cwe_sha256, source_hash


def index_sha():
    """Indeksin sadece başındaki cwe_sha256 alanını okur (11 MB'ı ayrıştırmadan)."""
    head = INDEX_FILE.read_bytes()[:400].decode("utf-8")
    key = '"cwe_sha256":"'
    start = head.index(key) + len(key)
    return head[start:start + 64]


class CweHashTest(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        text = DATA_FILE.read_bytes().replace(b"\r\n", b"\n")
        self.assertIn(b"\n", text)
        self.lf = Path(tmp.name) / "lf.json"
        self.crlf = Path(tmp.name) / "crlf.json"
        self.lf.write_bytes(text)
        self.crlf.write_bytes(text.replace(b"\n", b"\r\n"))

    def test_crlf_and_lf_copies_hash_the_same(self):
        self.assertNotEqual(self.lf.read_bytes(), self.crlf.read_bytes())
        self.assertEqual(cwe_sha256(self.lf), cwe_sha256(self.crlf))
        self.assertEqual(cwe_sha256(self.lf), source_hash())

    def test_index_matches_both_copies(self):
        expected = index_sha()
        self.assertEqual(cwe_sha256(self.lf), expected)
        self.assertEqual(cwe_sha256(self.crlf), expected)
        self.assertEqual(source_hash(), expected)
        # alan okuması gerçekten JSON'daki değer mi (ayrıştırma ile bir kez)
        self.assertEqual(json.loads(INDEX_FILE.read_text(encoding="utf-8"))["cwe_sha256"], expected)


if __name__ == "__main__":
    unittest.main()
