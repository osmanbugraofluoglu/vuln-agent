"""
C# desteği testleri (analysis/csharp_flow.py, analysis/csharp_rules.py).
"""

import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "analysis"))
sys.path.insert(0, str(ROOT))

import context  # noqa: E402
import csharp_flow  # noqa: E402

CTRL = """using Microsoft.AspNetCore.Mvc;

[ApiController]
public class UserController : ControllerBase
{
    private readonly UserRepo _repo;

    [HttpGet("a")]
    public IActionResult ByName([FromQuery] string name)
    {
        return Ok(_repo.Find(name));
    }

    [HttpGet("b")]
    public IActionResult Direct()
    {
        string q = Request.Query["q"];
        return Ok(_repo.Run("SELECT * FROM t WHERE a = '" + q + "'"));
    }

    [HttpGet("c")]
    public IActionResult ById(string id)
    {
        if (!int.TryParse(id, out int n)) return BadRequest();
        return Ok(_repo.FindById(n));
    }
}
"""

REPO = """using Microsoft.Data.SqlClient;

public class UserRepo
{
    public object Find(string name)
    {
        using var cmd = new SqlCommand($"SELECT * FROM users WHERE name = '{name}'", conn); // VULN CWE-89
        return cmd.ExecuteReader();
    }

    public object Run(string sql)
    {
        using var cmd = conn.CreateCommand();
        cmd.CommandText = sql; // VULN CWE-89
        return cmd.ExecuteReader();
    }

    public object FindById(int id)
    {
        var sql = "SELECT * FROM users WHERE id = " + id; // SAFE
        using var cmd = new SqlCommand(sql, conn); // SAFE
        return cmd.ExecuteReader();
    }

    public object FindSafe(string name)
    {
        using var cmd = new SqlCommand("SELECT * FROM users WHERE name = @n", conn); // SAFE
        cmd.Parameters.AddWithValue("@n", name);
        return cmd.ExecuteReader();
    }

    public object Built(string name)
    {
        var sb = new System.Text.StringBuilder("SELECT * FROM users WHERE name = '");
        sb.Append(name).Append("'");
        return db.Users.FromSqlRaw(sb.ToString()); // VULN CWE-89
    }

    public object Formatted(string name)
    {
        string sql = string.Format("SELECT * FROM users WHERE name = '{0}'", name);
        return db.Database.ExecuteSqlRaw(sql); // VULN CWE-89
    }

    public object Converted(string id)
    {
        string sql = "SELECT * FROM users WHERE id = " + int.Parse(id);
        using var cmd = new SqlCommand(sql, conn); // SAFE
        return cmd.ExecuteScalar();
    }

    public object Sorted(string col)
    {
        string c = Allowed.Contains(col) ? col : "name";
        using var cmd = new SqlCommand("SELECT * FROM users ORDER BY " + c, conn); // SAFE
        return cmd.ExecuteReader();
    }

    public object ByFilter(string filter)
    {
        using var cmd = conn.CreateCommand();
        cmd.CommandText = "SELECT * FROM users WHERE " + filter; // SAFE
        return cmd.ExecuteReader();
    }

    public object ByFilterUnsafe(string filter)
    {
        using var cmd = conn.CreateCommand();
        cmd.CommandText = "SELECT * FROM users WHERE " + filter; // VULN CWE-89
        return cmd.ExecuteReader();
    }

    public object UseFilters(string role)
    {
        string f = Filters.TryGetValue(role, out var v) ? v : "role = 'user'";
        ByFilterUnsafe(Normalize(role));
        return ByFilter(f);
    }
}
"""


def make_dir(test):
    tmp = tempfile.TemporaryDirectory()
    test.addCleanup(tmp.cleanup)
    t = Path(tmp.name)
    (t / "UserController.cs").write_text(CTRL, encoding="utf-8")
    (t / "UserRepo.cs").write_text(REPO, encoding="utf-8")
    return t


@unittest.skipUnless(csharp_flow.available(), "tree-sitter-c-sharp yok")
class CSharpFlowTest(unittest.TestCase):
    def test_methods_sources_and_chain(self):
        t = make_dir(self)
        ix = context.CodeIndex(t)
        names = {f["name"] for f in ix.functions}
        self.assertTrue({"UserController.ByName", "UserRepo.Run", "UserRepo.Find"} <= names)
        srcs = {(i["function"], i["source"]) for i in ix.inputs}
        self.assertIn(("UserController.ByName", "[FromQuery]"), srcs)
        self.assertIn(("UserController.Direct", "Request"), srcs)
        self.assertIn(("UserController.ById", "controller parametresi"), srcs)
        units = {u["function"]: u for u in context.function_units(t)}
        self.assertEqual(units["UserRepo.Find"]["language"], "csharp")
        ch = units["UserRepo.Find"]["call_chain"][0]
        self.assertEqual(ch["path"], ["UserController.ByName", "UserRepo.Find"])
        self.assertEqual(ch["tainted_params"], ["name"])
        # int.TryParse(id, out int n): n sayı, FindById'ye kirli değer gitmez
        self.assertEqual(units["UserRepo.FindById"]["call_chain"][0]["tainted_params"], [])

    def test_input_reaches_on_sql_line(self):
        t = make_dir(self)
        findings = [{"file": (t / "UserRepo.cs").as_posix(), "line": 14, "type": "sqlInjection",
                     "tool": "pattern", "message": "x", "cwe": "CWE-89", "language": "csharp"}]
        groups = context.enrich(findings, t)
        f = groups[0]["findings"][0]
        self.assertIs(f["input_reaches"], True)
        self.assertEqual(f["input_flow"][0]["code"], 'string q = Request.Query["q"];')


@unittest.skipUnless(csharp_flow.available(), "tree-sitter-c-sharp yok")
class CSharpSqlRuleTest(unittest.TestCase):
    """Etiketli satırlarla birebir: her VULN bulunur, hiçbir SAFE / etiketsiz satırda bulgu yok."""

    def test_labels(self):
        import csharp_rules
        from evaluate import LABEL_RE
        t = make_dir(self)
        found = {(Path(f["file"]).name, f["line"]) for f in csharp_rules.scan(t)}
        vuln = set()
        for name in ("UserController.cs", "UserRepo.cs"):
            for no, line in enumerate((t / name).read_text(encoding="utf-8").splitlines(), 1):
                m = LABEL_RE.search(line)
                if m and m.group(1) == "VULN":
                    vuln.add((name, no))
        self.assertEqual(found, vuln)
        self.assertEqual(len(vuln), 5)


if __name__ == "__main__":
    unittest.main()
