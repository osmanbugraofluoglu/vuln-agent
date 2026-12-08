"""
agent/report.py testleri (model çağrılmaz).
Kontrol: her statik bulgu rapora girer (model "açık değil" dese, hata verse, hiç çalışmasa
bile); öncelik kuralı (statik bulgu her zaman yüksek, model kararı düşürmez); HTML tek dosya ve kaynak koddan gelen metin kaçışlanır.
RAG: Ollama gerekmez (erişilemeyen adres ya da sahte search_many); RAG'li ve RAG'siz raporda
bulguların kendisi aynı kalır, sadece rag_refs eklenir.
"""

import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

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
    def run_report(self, with_model, rag=False, env=None, in_process_search=None):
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
        if not rag:
            cmd += ["--no-rag"]  # diğer testler Ollama'ya bağlı olmasın
        if in_process_search is not None:  # sahte RAG: aynı süreçte main()
            from agent import report
            with mock.patch.object(report, "search_many", in_process_search),                     mock.patch.object(sys, "argv", cmd[2:]), mock.patch("builtins.print"):
                report.main()
        else:
            p = subprocess.run(cmd, cwd=ROOT, capture_output=True, text=True, encoding="utf-8",
                               env={**os.environ, "PYTHONIOENCODING": "utf-8", **(env or {})})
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


    @staticmethod
    def without_rag(rep):
        return [{k: v for k, v in r.items() if k != "rag_refs"} for r in rep["bulgular"]]

    def test_rag_unavailable_report_still_built(self):
        # Ollama'ya ulaşılamıyor (kapalı port): rapor üretilir, RAG durumu yazılır, bulgular aynı
        base, _ = self.run_report(True)
        rep, htm = self.run_report(True, rag=True,
                                   env={"VULN_AGENT_OLLAMA_URL": "http://127.0.0.1:9"})
        self.assertEqual(rep["rag"]["durum"], "kullanilamadi")
        self.assertTrue(rep["rag"]["hata"])
        self.assertTrue(all(r["rag_refs"] == [] for r in rep["bulgular"]))
        self.assertEqual(self.without_rag(rep), self.without_rag(base))
        self.assertIn("RAG kullanılmadı", htm)
        self.assertNotIn("İlgili CWE (RAG)", htm)
        self.assertEqual(base["rag"]["durum"], "kapali")

    def test_rag_refs_added_to_security_findings(self):
        queries = []

        def fake_search_many(qs, top_k=3):
            queries.extend(qs)
            return [[{"id": "CWE-120", "name": "<b>Buffer</b>", "section": "definition",
                      "text": "x", "source": "https://cwe.mitre.org/data/definitions/120.html",
                      "score": 0.7},
                     {"id": "CWE-787", "name": "Out-of-bounds Write", "section": "details",
                      "text": "y", "source": "", "score": 0.5}][:top_k] for _ in qs]

        base, _ = self.run_report(True)
        rep, htm = self.run_report(True, rag=True, in_process_search=fake_search_many)
        by = {r["function"]: r for r in rep["bulgular"]}
        self.assertEqual(rep["rag"]["durum"], "calisti")
        self.assertEqual(rep["rag"]["bulgu"], 3)                   # f, g, h (k güvenlik dışı)
        self.assertEqual(len(queries), 3)
        self.assertEqual([x["cwe"] for x in by["f"]["rag_refs"]], ["CWE-120", "CWE-787"])
        self.assertTrue(by["f"]["rag_refs"][0]["bulgunun_cwesi"])  # f'nin kendi CWE'si 120
        self.assertFalse(any(x["bulgunun_cwesi"] for x in by["g"]["rag_refs"]))
        self.assertEqual(by["k"]["rag_refs"], [])
        self.assertIn("strcpy(b, s);", queries[[r["function"] for r in rep["bulgular"]
                                                if r["security_relevant"]].index("f")])
        self.assertEqual(self.without_rag(rep), self.without_rag(base))  # statik bulgular aynı
        self.assertEqual(htm.count("<dt>İlgili CWE (RAG)</dt>"), 3)
        self.assertIn("RAG kullanıldı", htm)
        self.assertIn("&lt;b&gt;Buffer&lt;/b&gt;", htm)           # CWE adı da kaçışlanır
        self.assertNotIn("<b>Buffer</b>", htm)


if __name__ == "__main__":
    unittest.main()
