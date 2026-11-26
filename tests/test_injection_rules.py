"""
Java ve C# kaynak -> hedef kuralları (taint_engine.py): komut enjeksiyonu (CWE-78),
path traversal (CWE-22), XSS (CWE-79); Java SQL injection temizleyicileri. Her örnek dosyada beklenen bulgular // VULN <tür>
etiketiyle işaretli; testler etiketli satırlarla birebir karşılaştırır (SAFE ve etiketsiz
satırlarda bulgu olmamalı).
"""

import re
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "analysis"))

import csharp_flow  # noqa: E402
import csharp_rules  # noqa: E402
import java_flow  # noqa: E402
import java_rules  # noqa: E402

LABEL = re.compile(r"//\s*VULN\s+(\w+)")

JAVA_CMD = """import java.io.*;
import java.util.*;

public class Cmd {
    public void shell(String host) throws IOException {
        Runtime.getRuntime().exec(new String[] {"sh", "-c", "ping " + host}); // VULN commandInjection
    }
    public void single(String host) throws IOException {
        Runtime.getRuntime().exec("ping -c 1 " + host); // VULN commandInjection
    }
    public void builder(String host) throws IOException {
        StringBuilder sb = new StringBuilder("nslookup ");
        sb.append(host);
        new ProcessBuilder("bash", "-c", sb.toString()).start(); // VULN commandInjection
    }
    public void argv(String host) throws IOException {
        new ProcessBuilder("ping", "-c", "1", host).start(); // SAFE: kabuk yok, ayrı argüman
    }
    public void guarded(String host) throws IOException {
        if (host == null || !host.matches("[a-z0-9.]+")) {
            throw new IllegalArgumentException();
        }
        Runtime.getRuntime().exec("ping -c 1 " + host); // SAFE: regex korumasından sonra
    }
    public void ternary(String host) throws IOException {
        String h = ALLOWED.contains(host) ? host : "localhost";
        Runtime.getRuntime().exec(new String[] {"sh", "-c", "ping " + h}); // SAFE
    }
    public void equalsList(String mode) throws IOException {
        String m = "a";
        if (mode.equals("fast") || mode.equals("slow")) {
            m = mode;
        }
        Runtime.getRuntime().exec("tool --mode " + m); // SAFE
    }
    public void run(String command) throws IOException {
        new ProcessBuilder("sh", "-c", command).start(); // VULN commandInjection
    }
    public void constant() throws IOException {
        run("ls -l /tmp"); // sabit: run'daki bulguyu tek başına doğurmaz
    }
    public void entry(javax.servlet.http.HttpServletRequest req) throws IOException {
        run(req.getParameter("cmd"));
    }
    private static final Set<String> ALLOWED = Set.of("a");
}
"""

CS_CMD = """using System.Diagnostics;
using System.Text.RegularExpressions;

public class Cmd
{
    public void Shell(string host)
    {
        var psi = new ProcessStartInfo("/bin/sh");
        psi.Arguments = $"-c \\"ping {host}\\""; // VULN commandInjection
        Process.Start(psi);
    }
    public void Ctor(string host)
    {
        var psi = new ProcessStartInfo("cmd.exe", "/c ping " + host); // VULN commandInjection
        Process.Start(psi);
    }
    public void Init(string host)
    {
        var psi = new ProcessStartInfo { FileName = "/bin/bash", Arguments = "-c \\"" + host + "\\"" };
        Process.Start(psi); // VULN commandInjection
    }
    public void Direct(string args)
    {
        Process.Start("cmd.exe", "/c " + args); // VULN commandInjection
    }
    public void ArgList(string host)
    {
        var psi = new ProcessStartInfo("ping");
        psi.ArgumentList.Add(host); // SAFE
        Process.Start(psi);
    }
    public void NotShell(string host)
    {
        Process.Start("ping", "-n 1 " + host); // SAFE: kabuk değil (argüman enjeksiyonu ayrı CWE)
    }
    public void Guarded(string host)
    {
        if (!Regex.IsMatch(host, "^[a-z0-9.]+$"))
            return;
        Process.Start("cmd.exe", "/c ping " + host); // SAFE
    }
    public void Ternary(string host)
    {
        string h = Regex.IsMatch(host, "^[a-z]+$") ? host : "x";
        Process.Start("cmd.exe", "/c ping " + h); // SAFE
    }
}
"""


JAVA_PATH = """import java.io.*;
import java.nio.file.*;

public class Store {
    private static final String BASE = "/srv/files/";
    public String concat(String name) throws IOException {
        return Files.readString(Paths.get(BASE + name)); // VULN pathTraversal
    }
    public String parts(String name) throws IOException {
        Path p = Paths.get("/srv/files", name);
        return Files.readString(p); // VULN pathTraversal
    }
    public void stream(String name) throws IOException {
        File f = new File(BASE, name);
        new FileInputStream(f).close(); // VULN pathTraversal
    }
    public String resolved(String name) throws IOException {
        Path base = Paths.get(BASE).toRealPath();
        Path t = base.resolve(name).normalize();
        if (!t.startsWith(base)) {
            throw new SecurityException("escape");
        }
        return Files.readString(t.toRealPath()); // SAFE
    }
    public String notNormalized(String name) throws IOException {
        Path base = Paths.get(BASE);
        Path t = base.resolve(name);
        if (!t.startsWith(base)) {
            throw new SecurityException("escape");
        }
        return Files.readString(t); // VULN pathTraversal (normalize edilmeden startsWith yetmez)
    }
    public String leaf(String name) throws IOException {
        String n = Paths.get(name).getFileName().toString();
        return Files.readString(Paths.get(BASE + n)); // SAFE
    }
    public String read(String path) throws IOException {
        return Files.readString(Paths.get(path)); // VULN pathTraversal
    }
    public String entry(javax.servlet.http.HttpServletRequest req) throws IOException {
        return read(req.getParameter("f"));
    }
}
"""

CS_PATH = """using System;
using System.IO;

public class Store
{
    private const string Base = "/srv/files/";
    public string Combine(string name)
    {
        return File.ReadAllText(Path.Combine(Base, name)); // VULN pathTraversal
    }
    public byte[] Concat(string name)
    {
        string p = Base + name;
        return File.ReadAllBytes(p); // VULN pathTraversal
    }
    public void Stream(string name)
    {
        using var fs = new FileStream(Path.Combine(Base, name), FileMode.Open); // VULN pathTraversal
    }
    public string Resolved(string name)
    {
        string full = Path.GetFullPath(Path.Combine(Base, name));
        if (!full.StartsWith(Base, StringComparison.Ordinal))
            throw new UnauthorizedAccessException();
        return File.ReadAllText(full); // SAFE
    }
    public string Leaf(string name)
    {
        return File.ReadAllText(Path.Combine(Base, Path.GetFileName(name))); // SAFE
    }
    public string Listed(string name)
    {
        string f = (name == "a.txt" || name == "b.txt") ? name : "a.txt";
        return File.ReadAllText(Base + f); // SAFE
    }
}
"""


JAVA_XSS = """import java.io.*;
import javax.servlet.http.*;
import org.springframework.web.bind.annotation.*;
import org.springframework.web.util.HtmlUtils;

@RestController
public class Web {
    public void servlet(HttpServletRequest req, HttpServletResponse resp) throws IOException {
        String q = req.getParameter("q");
        resp.getWriter().println("<p>" + q + "</p>"); // VULN xss
    }
    public void writer(PrintWriter out, String name) {
        out.print("<h1>" + name + "</h1>"); // VULN xss
    }
    public void escaped(PrintWriter out, String name) {
        out.print("<h1>" + HtmlUtils.htmlEscape(name) + "</h1>"); // SAFE
    }
    public void console(String name) {
        System.out.println("<h1>" + name + "</h1>"); // SAFE: konsol, HTTP yanıtı değil
    }
    @GetMapping("/a")
    public String page(@RequestParam String name) {
        return "<html><body>" + name + "</body></html>"; // VULN xss
    }
    @GetMapping(value = "/b", produces = "text/html")
    public String plain(@RequestParam String name) {
        return name; // VULN xss
    }
    @GetMapping("/c")
    public String json(@RequestParam String name) {
        return "{\\"name\\": 1}"; // SAFE: girdi yok
    }
    @GetMapping("/d")
    public String text(@RequestParam String name) {
        return "Hello " + name; // SAFE: HTML üretmiyor, text/html değil
    }
    public String helper(String name) {
        return "<b>" + name + "</b>"; // SAFE: handler değil (HTTP yanıtına gitmiyor)
    }
}
"""

CS_XSS = """using System.Net;
using System.Text.Encodings.Web;
using Microsoft.AspNetCore.Mvc;

public class Web : ControllerBase
{
    public IActionResult A([FromQuery] string m)
    {
        return Content("<div>" + m + "</div>", "text/html"); // VULN xss
    }
    public IActionResult B([FromQuery] string m)
    {
        return Content("<div>" + WebUtility.HtmlEncode(m) + "</div>", "text/html"); // SAFE
    }
    public IActionResult C([FromQuery] string m)
    {
        return Content("Hello " + m); // SAFE: text/plain
    }
    public IActionResult D(string m)
    {
        return new ContentResult { Content = $"<b>{m}</b>", ContentType = "text/html" }; // VULN xss
    }
    public IActionResult E(string m)
    {
        string s = HtmlEncoder.Default.Encode(m);
        return new ContentResult { Content = $"<b>{s}</b>", ContentType = "text/html" }; // SAFE
    }
    public async System.Threading.Tasks.Task F()
    {
        string n = Request.Query["n"].ToString();
        await Response.WriteAsync("<h1>" + n + "</h1>"); // VULN xss
    }
}
"""


JAVA_SQL = """import java.sql.*;
import java.util.*;

public class Repo {
    private static final Set<String> SORTABLE = Set.of("name", "id");
    private static final Map<String, String> FILTERS = Map.of("admin", "role = 'admin'");
    private static Map<String, String> mutable = new HashMap<>();
    private Statement st;

    public void allowList(String column) throws SQLException {
        String col = SORTABLE.contains(column) ? column : "name";
        st.executeQuery("SELECT * FROM t ORDER BY " + col); // SAFE: izin listesi
    }
    public void notAllowList(String column) throws SQLException {
        String col = column.isEmpty() ? "name" : column;
        st.executeQuery("SELECT * FROM t ORDER BY " + col); // VULN sqlInjection
    }
    public void otherVarChecked(String column, String other) throws SQLException {
        String col = SORTABLE.contains(other) ? column : "name";
        st.executeQuery("SELECT * FROM t ORDER BY " + col); // VULN sqlInjection
    }
    void fixedOnly(String filter) throws SQLException {
        st.executeQuery("SELECT * FROM t WHERE " + filter); // SAFE: her çağıran sabit veriyor
    }
    void mixed(String filter) throws SQLException {
        st.executeQuery("SELECT * FROM t WHERE " + filter); // VULN sqlInjection
    }
    void lookedUp(String filter) throws SQLException {
        st.executeQuery("SELECT * FROM t WHERE " + filter); // SAFE: sabit tablodan seçiliyor
    }
    void mutableLookup(String filter) throws SQLException {
        st.executeQuery("SELECT * FROM t WHERE " + filter); // VULN sqlInjection
    }
    void noCaller(String filter) throws SQLException {
        st.executeQuery("SELECT * FROM t WHERE " + filter); // VULN sqlInjection
    }
    public void callers(String role) throws SQLException {
        fixedOnly("role = 'user'");
        fixedOnly(FILTERS.get("admin"));
        mixed("role = 'user'");
        mixed(clean(role));
        lookedUp(FILTERS.getOrDefault(clean(role), "role = 'user'"));
        mutableLookup(mutable.getOrDefault(role, "role = 'user'"));
    }
    private String clean(String raw) {
        return raw.trim();
    }
}
"""


def run_scan(test, module, flow, name, src):
    if not flow.available():
        test.skipTest("tree-sitter dil paketi yok")
    tmp = tempfile.TemporaryDirectory()
    test.addCleanup(tmp.cleanup)
    p = Path(tmp.name) / name
    p.write_text(src, encoding="utf-8")
    found = {(f["line"], f["type"]) for f in module.scan(Path(tmp.name))}
    expected = set()
    for no, line in enumerate(src.splitlines(), 1):
        m = LABEL.search(line)
        if m:
            expected.add((no, m.group(1)))
    return found, expected


class CommandInjectionTest(unittest.TestCase):
    def test_java(self):
        found, expected = run_scan(self, java_rules, java_flow, "Cmd.java", JAVA_CMD)
        self.assertEqual({f for f in found if f[1] == "commandInjection"}, expected)
        self.assertEqual(len(expected), 4)

    def test_csharp(self):
        found, expected = run_scan(self, csharp_rules, csharp_flow, "Cmd.cs", CS_CMD)
        self.assertEqual({f for f in found if f[1] == "commandInjection"}, expected)
        self.assertEqual(len(expected), 4)


class PathTraversalTest(unittest.TestCase):
    def test_java(self):
        found, expected = run_scan(self, java_rules, java_flow, "Store.java", JAVA_PATH)
        self.assertEqual({f for f in found if f[1] == "pathTraversal"}, expected)
        self.assertEqual(len(expected), 5)

    def test_csharp(self):
        found, expected = run_scan(self, csharp_rules, csharp_flow, "Store.cs", CS_PATH)
        self.assertEqual({f for f in found if f[1] == "pathTraversal"}, expected)
        self.assertEqual(len(expected), 3)

    def test_own_normalize_method_does_not_carry(self):
        # Programın kendi normalize(x) metodu (nesnesiz çağrı) yol metodu sayılmaz
        import java_flow as jf
        tree = jf.parser().parse(b"class A { void f(String x) { String y = normalize(x); } }")
        decl = next(n for n in jf._walk(tree.root_node) if n.type == "variable_declarator")
        # x doğrudan taşınmaz; sonuç sadece metodun dönüş değeri işareti (taint_engine çözer)
        got = jf.mentions(decl.child_by_field_name("value"))
        self.assertNotIn("x", got)
        self.assertTrue(all(m.startswith("<ret:") for m in got))


class SqlInjectionSanitizerTest(unittest.TestCase):
    """C#'tan Java SQL injection'a açılan temizleyiciler: Liste.contains(v) ? v : "sabit",
    her çağıranın temiz / sabit tablodan seçilmiş değer vermesi."""

    def test_java(self):
        found, expected = run_scan(self, java_rules, java_flow, "Repo.java", JAVA_SQL)
        self.assertEqual({f for f in found if f[1] == "sqlInjection"}, expected)
        self.assertEqual(len(expected), 5)


class XssTest(unittest.TestCase):
    def test_java(self):
        found, expected = run_scan(self, java_rules, java_flow, "Web.java", JAVA_XSS)
        self.assertEqual({f for f in found if f[1] == "xss"}, expected)
        self.assertEqual(len(expected), 4)

    def test_csharp(self):
        found, expected = run_scan(self, csharp_rules, csharp_flow, "Web.cs", CS_XSS)
        self.assertEqual({f for f in found if f[1] == "xss"}, expected)
        self.assertEqual(len(expected), 3)


if __name__ == "__main__":
    unittest.main()
