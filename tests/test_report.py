"""
agent/report.py testleri (model çağrılmaz).
Kontrol: her statik bulgu rapora girer (model "açık değil" dese, hata verse, hiç çalışmasa
bile); öncelik kuralı (statik bulgu her zaman yüksek, model kararı düşürmez); HTML tek dosya ve kaynak koddan gelen metin kaçışlanır.
"""

import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent

FINDINGS = [
    {"file": "src/a.c", "language": "c", "line": 5, "function": "f", "type": "unsafeStringCopy",
     "tool": "pattern", "message": "strcpy()", "cwe": "CWE-120", "security_relevant": True,
     "code_context": "   4 | void f(char *s) {\n   5 |     strcpy(b, s); /* <script>alert(1)</script> */\n   6 | }"},
    {"file": "src/a.c", "language": "c", "line": 9, "function": "g", "type": "formatString",
     "tool": "pattern", "message": "printf(x)", "cwe": "CWE-134", "security_relevant": True,
     "code_context": "   9 |     printf(x);"},
    {"file": "src/a.c", "language": "c", "line": 12, "function": "h", "type": "indexNoBoundCheck",
     "tool": "pattern", "message": "idx", "cwe": "CWE-129", "security_relevant": True,
     "code_context": "  12 |     return t[i];"},
    {"file": "src/a.c", "language": "c", "line": 20, "function": "k", "type": "constVariable",
     "tool": "cppcheck", "message": "style", "cwe": "CWE-398", "security_relevant": False,
     "code_context": None},
]


def group(f, start, reaches):
    return {"file": f["file"], "language": "c", "function": f["function"], "start_line": start,
            "end_line": start + 2, "code_context": f["code_context"], "callers": [],
            "input_sources": [], "call_chain": [],
            "findings": [{k: f[k] for k in ("line", "type", "tool", "message", "cwe")} |
                         {"input_reaches": reaches,
                          "input_flow": [{"file": "src/a.c", "line": 1, "function": "main",
                                          "code": "fgets(s, 9, stdin);", "step": "fgets → s"}]
                          if reaches else []}]}


GROUPS = [group(FINDINGS[0], 4, True), group(FINDINGS[1], 8, None), group(FINDINGS[2], 11, False)]

MODEL = [
    {"file": "src/a.c", "function": "f", "start_line": 4, "bulgular": [
        {"no": 1, "satir": 5, "gercek_acik": False, "acik_turu": None, "aciklama": "güvenli",
         "kod_kaniti": "strcpy(b, s);", "guven": "orta", "rapor_durumu": "dusuk_oncelik"}]},
    {"file": "src/a.c", "function": "g", "start_line": 8, "status": "model_hatasi",
     "reason": "Model doğrulaması 2 denemede de başarısız oldu", "errors": ["ValueError: x", "ValueError: x"],
     "bulgular": [{"no": 1, "satir": 9, "gercek_acik": None, "acik_turu": None,
                   "aciklama": "Model doğrulaması 2 denemede de başarısız oldu",
                   "rapor_durumu": "model_hatasi"}]},
    # h: model sonucu yok (ör. yarıda kesilmiş sonuç dosyası)
]


class ReportTest(unittest.TestCase):
    def run_report(self, with_model):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        d = Path(tmp.name)
        (d / "src").mkdir()
        (d / "src" / "a.c").write_text("int main(){}\n", encoding="utf-8")
        (d / "f.json").write_text(json.dumps(FINDINGS), encoding="utf-8")
        (d / "g.json").write_text(json.dumps(GROUPS), encoding="utf-8")
        (d / "m.json").write_text(json.dumps(MODEL), encoding="utf-8")
        cmd = [sys.executable, "-m", "agent.report", "--target", str(d / "src"),
               "--findings", str(d / "f.json"), "--functions", str(d / "g.json"),
               "--out-json", str(d / "r.json"), "--out-html", str(d / "r.html")]
        cmd += (["--model-state", "calisti", "--model-results", str(d / "m.json")] if with_model
                else ["--model-state", "atlandi", "--model-reason=no_model_flag", "--model-detail="])
        p = subprocess.run(cmd, cwd=ROOT, capture_output=True, text=True, encoding="utf-8")
        self.assertEqual(p.returncode, 0, p.stderr)
        return (json.loads((d / "r.json").read_text(encoding="utf-8")),
                (d / "r.html").read_text(encoding="utf-8"))

    def test_with_model_nothing_dropped_and_priorities(self):
        rep, htm = self.run_report(True)
        self.assertEqual(len(rep["bulgular"]), len(FINDINGS))
        pr = {r["function"]: (r["oncelik"], r["model"]["durum"]) for r in rep["bulgular"]}
        self.assertEqual(pr["f"], ("yuksek", "dusuk_oncelik"))  # model "açık değil": öncelik düşmez
        self.assertEqual(pr["g"], ("yuksek", "model_hatasi"))   # model hatası, input_reaches null
        self.assertEqual(pr["h"], ("yuksek", "not_analyzed"))   # sonuç yok, input_reaches false
        self.assertEqual(pr["k"], ("bilgi", "guvenlik_disi"))   # güvenlikle ilgisiz
        self.assertEqual(rep["ozet"]["oncelige_gore"]["dusuk"], 0)
        self.assertIn("fgets → s", htm)                          # girdinin yolu gösteriliyor

    def test_model_disagreement_is_only_a_note(self):
        rep, htm = self.run_report(True)
        by = {r["function"]: r for r in rep["bulgular"]}
        note = "Model bu bulguyu açık olarak değerlendirmedi"
        self.assertEqual(by["f"]["oncelik"], "yuksek")
        self.assertEqual(by["f"]["model"]["not"], note)          # "açık değil" -> sadece not
        self.assertNotIn("not", by["g"]["model"])                # karar yok -> not yok
        self.assertEqual(htm.count(note), 2)                     # bulgu notu + öncelik açıklaması

    def test_without_model_uses_data_flow(self):
        rep, htm = self.run_report(False)
        self.assertEqual(len(rep["bulgular"]), len(FINDINGS))
        pr = {r["function"]: r["oncelik"] for r in rep["bulgular"]}
        self.assertEqual(pr, {"f": "yuksek", "g": "yuksek", "h": "yuksek", "k": "bilgi"})
        self.assertEqual(rep["model"]["durum"], "atlandi")
        self.assertIn("YAPILMADI", htm)
        self.assertIn("-NoModel", rep["model"]["not"])

    def test_html_self_contained_and_escaped(self):
        _, htm = self.run_report(True)
        self.assertNotIn("<script", htm.lower())                 # koddaki <script> kaçışlandı
        self.assertIn("&lt;script&gt;", htm)
        for bad in ("src=\"http", "href=\"http", "@import", "url("):
            self.assertNotIn(bad, htm)


if __name__ == "__main__":
    unittest.main()
