"""
agent/discovery.py testleri (model çağrılmaz; sahte cevaplar).
Kontrol: satır kod_kaniti'nden düzeltilir; "güvenli" denen / uydurma / sadece program içi
çağrı satırı bulguları düşer; statik bulguyla birleştirme tekrar eklemez ve statik bulgu
hiçbir durumda düşmez; hata veren fonksiyon taramayı durdurmaz; her fonksiyon taranır.
"""

import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from agent import discovery as d  # noqa: E402

UNIT = {
    "file": "src/T.java", "language": "java", "function": "T.run", "start_line": 10,
    "end_line": 14,
    "code_context": "\n".join([
        "  10 |     void run(String name, Connection c) throws Exception {",
        "  11 |         String q = \"SELECT * FROM u WHERE n = '\" + name + \"'\";",
        "  12 |         c.createStatement().executeQuery(q);",
        "  13 |         helper(name);",
        "  14 |     }"]),
    "callers": [], "input_sources": [], "call_chain": [],
    "program_functions": ["run", "helper", "main"],
}


def b(**kw):
    base = {"satir": 12, "kod_kaniti": "c.createStatement().executeQuery(q);", "cwe": "CWE-89",
            "aciklama": "User input concatenated into SQL query.", "gercek_acik": True}
    base.update(kw)
    return base


class PostprocessTest(unittest.TestCase):
    def test_line_fixed_from_evidence(self):
        kept, _ = d.postprocess(UNIT, {"bulgular": [b(satir=3)]})  # model satırı yanlış saydı
        self.assertEqual(kept[0]["satir"], 12)
        self.assertTrue(kept[0]["satir_duzeltildi"])
        self.assertEqual(kept[0]["model_satiri"], 3)

    def test_correct_line_kept(self):
        kept, _ = d.postprocess(UNIT, {"bulgular": [b()]})
        self.assertEqual((kept[0]["satir"], kept[0]["satir_duzeltildi"]), (12, False))

    def test_drops(self):
        ans = {"bulgular": [
            b(gercek_acik=False),
            b(aciklama="The query uses a constant string, so it is safe."),
            b(aciklama="Parameterized query prevents SQL injection."),
            b(satir=99, kod_kaniti="system(cmd);"),               # fonksiyonda yok: uydurma
            b(satir=13, kod_kaniti="helper(name);", cwe="CWE-78"),  # sadece program içi çağrı
        ]}
        kept, dropped = d.postprocess(UNIT, ans)
        self.assertEqual(kept, [])
        self.assertEqual(len(dropped), 5)

    def test_missing_check_is_not_safe(self):
        # "doğrulama yok" diyen açıklama "güvenli" sayılmaz
        kept, _ = d.postprocess(UNIT, {"bulgular": [b(aciklama="No validation; input is not safe.")]})
        self.assertEqual(len(kept), 1)

    def test_cwe_normalized_and_duplicates(self):
        kept, dropped = d.postprocess(UNIT, {"bulgular": [b(cwe="CWE-89: SQL Injection"), b()]})
        self.assertEqual([k["cwe"] for k in kept], ["CWE-89"])
        self.assertEqual(len(dropped), 1)

    def test_bad_answer_shapes(self):
        self.assertEqual(d.postprocess(UNIT, {"bulgular": ["x", None]}), ([], []))
        self.assertEqual(d.postprocess(UNIT, []), ([], []))


STATIC = [
    {"file": "src/T.java", "line": 12, "function": "T.run", "type": "sqlInjection",
     "tool": "pattern", "cwe": "CWE-89", "security_relevant": True},
    {"file": "src/T.java", "line": 30, "function": "T.other", "type": "constVariable",
     "tool": "cppcheck", "cwe": "CWE-398", "security_relevant": False},
]


def disc_finding(line, cwe, function="T.run"):
    u = dict(UNIT, function=function)
    return d.to_findings(u, [b(satir=line, cwe=cwe, model_satiri=line, satir_duzeltildi=False)])[0]


class MergeTest(unittest.TestCase):
    def test_same_line_marks_static(self):
        merged, added = d.merge(STATIC, [disc_finding(12, "CWE-89")])
        self.assertEqual(added, 0)
        self.assertEqual(len(merged), len(STATIC))
        self.assertEqual(merged[0]["model_de_buldu"][0]["cwe"], "CWE-89")

    def test_near_same_cwe_same_function_marks_static(self):
        merged, added = d.merge(STATIC, [disc_finding(11, "CWE-89")])  # sorgunun kurulduğu satır
        self.assertEqual(added, 0)
        self.assertIn("model_de_buldu", merged[0])

    def test_new_finding_added_static_kept(self):
        merged, added = d.merge(STATIC, [disc_finding(11, "CWE-78"), disc_finding(30, "CWE-22",
                                                                                  "T.other")])
        self.assertEqual(added, 2)  # farklı CWE / sadece güvenlik dışı statik bulgu var
        self.assertEqual(len(merged), 4)
        self.assertEqual([m["tool"] for m in merged[2:]], [d.TOOL, d.TOOL])
        self.assertNotIn("model_de_buldu", STATIC[0])  # girdi değişmedi


class RunUnitsTest(unittest.TestCase):
    def test_error_does_not_stop(self):
        def fake(u):
            if u["function"] == "bad":
                raise TimeoutError("timed out")
            return {"bulgular": [b()]}
        units = [dict(UNIT, function="bad"), dict(UNIT), dict(UNIT, function="later")]
        recs = d.run_units(units, discover=fake, log=lambda s: None, limit=2)
        self.assertIn("error", recs[0])
        self.assertEqual(len(recs[1]["findings"]), 1)
        self.assertTrue(recs[2]["not_analyzed"])


class UnitsTest(unittest.TestCase):
    def test_all_functions_line_numbered_without_comments(self):
        units = d.load_units(ROOT / "tests" / "independent")
        names = {u["function"] for u in units}
        # statik bulgusu olmayan fonksiyonlar da var (güvenli ikizler)
        self.assertTrue({"get_safe_price", "TestHard.executeSafeCommand", "TestHard.main"} <= names)
        u = next(u for u in units if u["function"] == "TestHard.executeUserCommand")
        self.assertIn('   7 |         Runtime.getRuntime().exec("ping -c 1 " + input);', u["code_context"])
        for u in units:
            self.assertNotIn("VULN", u["code_context"])
            self.assertNotIn("SAFE", u["code_context"])
        u = next(u for u in units if u["function"] == "TestHard.readFileVulnerable")
        self.assertIn("filename", u["call_chain"][0]["tainted_params"])
        self.assertIn("parameters_carrying_external_input", json.dumps(d.input_context(u)))


class ReportWithDiscoveryTest(unittest.TestCase):
    def test_report(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        t = Path(tmp.name)
        (t / "src").mkdir()
        (t / "src" / "T.java").write_text("class T {}\n", encoding="utf-8")
        static = [dict(STATIC[0], language="java", message="sql", code_context=UNIT["code_context"])]
        recs = [{"file": "src/T.java", "function": "T.run", "start_line": 10, "response": {},
                 "findings": [disc_finding(12, "CWE-89"), disc_finding(11, "CWE-78")]}]
        (t / "f.json").write_text(json.dumps(static), encoding="utf-8")
        (t / "g.json").write_text("[]", encoding="utf-8")
        (t / "d.json").write_text(json.dumps({"fonksiyonlar": recs}), encoding="utf-8")
        p = subprocess.run([sys.executable, "-m", "agent.report", "--target", str(t / "src"),
                            "--findings", str(t / "f.json"), "--functions", str(t / "g.json"),
                            "--model-state", "atlandi", "--model-reason=no_model_flag",
                            "--discovery", str(t / "d.json"), "--discovery-state", "calisti",
                            "--out-json", str(t / "r.json"), "--out-html", str(t / "r.html")],
                           cwd=ROOT, capture_output=True, text=True, encoding="utf-8")
        self.assertEqual(p.returncode, 0, p.stderr)
        rep = json.loads((t / "r.json").read_text(encoding="utf-8"))
        htm = (t / "r.html").read_text(encoding="utf-8")
        by = {(r["line"], r["kaynak"]): r for r in rep["bulgular"]}
        self.assertEqual(set(by), {(12, "statik+model"), (11, "model")})
        self.assertEqual(by[(11, "model")]["oncelik"], "orta")
        self.assertIn("Sadece model buldu, statik kural yok", htm)
        self.assertIn("Tüm bulgular", htm)
        self.assertRegex(rep["olusturma_metin"], r"^\d\d\.\d\d\.\d{4} \d\d:\d\d$")
        self.assertIn(rep["olusturma_metin"], htm)


if __name__ == "__main__":
    unittest.main()
