"""
Java SQL injection kuralı (analysis/java_rules.py) ve Java bağlamı (call_chain, input_reaches)
testleri. Çalıştırma (proje kökünden):
    python -m unittest discover -s tests -v
tree-sitter-java kurulu değilse testler atlanır.
"""

import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "analysis"))

import java_flow  # noqa: E402

SERVICE = """public class Service {
    private java.sql.Connection conn;
    public void a(String name) throws Exception {
        conn.createStatement().executeQuery("SELECT * FROM t WHERE n = '" + name + "'"); // VULN CWE-89
    }
    public void b(String name) throws Exception {
        java.sql.PreparedStatement ps = conn.prepareStatement("SELECT * FROM t WHERE n = ?"); // SAFE
        ps.setString(1, name);
    }
    public void c(String id) throws Exception {
        conn.createStatement().executeQuery("SELECT * FROM t WHERE id = " + Integer.parseInt(id)); // SAFE
    }
    public void run(String sql) throws Exception {
        conn.createStatement().execute(sql); // VULN CWE-89
    }
    public void runFixed(String sql) throws Exception {
        conn.createStatement().execute(sql); // SAFE
    }
}
"""
APP = """public class App {
    public static void main(String[] args) throws Exception {
        Service s = new Service();
        s.run("DELETE FROM t WHERE n = '" + args[0] + "'");
        s.runFixed("DELETE FROM t");
    }
}
"""


@unittest.skipUnless(java_flow.available(), "tree-sitter-java kurulu değil")
class JavaSqlTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        cls.src = Path(cls.tmp.name) / "src"
        cls.src.mkdir()
        (cls.src / "Service.java").write_text(SERVICE, encoding="utf-8")
        (cls.src / "App.java").write_text(APP, encoding="utf-8")
        env = dict(os.environ, PYTHONIOENCODING="utf-8")
        out = Path(cls.tmp.name)
        proc = subprocess.run([sys.executable, str(ROOT / "analysis" / "scan.py"), str(cls.src),
                               "-o", str(out / "f.json"), "--functions-output", str(out / "g.json")],
                              capture_output=True, text=True, encoding="utf-8", env=env)
        assert proc.returncode == 0, proc.stderr
        cls.findings = json.loads((out / "f.json").read_text(encoding="utf-8"))
        cls.groups = json.loads((out / "g.json").read_text(encoding="utf-8"))
        cls.eval_out = subprocess.run(
            [sys.executable, str(ROOT / "analysis" / "evaluate.py"), str(out / "g.json"),
             "--src", str(cls.src), "--lang", "java"],
            capture_output=True, text=True, encoding="utf-8", env=env).stdout

    @classmethod
    def tearDownClass(cls):
        cls.tmp.cleanup()

    def lines(self, name):
        return sorted(f["line"] for f in self.findings if f["file"].endswith(name))

    def test_concat_found_safe_variants_silent(self):
        # a: birleştirme (4) ve run: çağıran birleştirilmiş metin veriyor (14).
        # b (PreparedStatement), c (parseInt), runFixed (sadece sabitle çağrılıyor) sessiz.
        self.assertEqual(self.lines("Service.java"), [4, 14])
        self.assertEqual(self.lines("App.java"), [])

    def test_format_fields(self):
        for f in self.findings:
            self.assertEqual(f["language"], "java")
            self.assertEqual((f["type"], f["tool"], f["cwe"]), ("sqlInjection", "pattern", "CWE-89"))
            self.assertTrue(f["function"].startswith("Service."))
        self.assertTrue(all(g["language"] == "java" for g in self.groups))

    def test_call_chain_and_input_reaches(self):
        run = next(g for g in self.groups if g["function"] == "Service.run")
        self.assertEqual(run["call_chain"][0]["path"], ["App.main", "Service.run"])
        f = run["findings"][0]
        self.assertTrue(f["input_reaches"])
        self.assertEqual(f["input_flow"][0]["function"], "App.main")
        # Etiketler modele gitmemeli
        self.assertNotIn("VULN", run["code_context"])
        # a(): çağıran yok -> zincir yok -> bilinmiyor
        a = next(g for g in self.groups if g["function"] == "Service.a")
        self.assertEqual(a["call_chain"], [])
        self.assertIsNone(a["findings"][0]["input_reaches"])

    def test_evaluate_reads_java_labels(self):
        self.assertIn("Kesinlik (bulguların ne kadarı gerçek): 2/2", self.eval_out)
        self.assertIn("Yakalama (açıkların ne kadarı bulundu): 2/2", self.eval_out)
        self.assertIn("Doğru sessiz (güvenli, işaretlenmedi)  : 3", self.eval_out)


if __name__ == "__main__":
    unittest.main()
