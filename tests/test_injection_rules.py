"""
Java ve C# kaynak -> hedef kuralları (taint_engine.py): komut enjeksiyonu (CWE-78),
path traversal (CWE-22), XSS (CWE-79). Her örnek dosyada beklenen bulgular // VULN <tür>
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


if __name__ == "__main__":
    unittest.main()
