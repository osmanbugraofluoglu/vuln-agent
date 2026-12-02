"""
const_flow (ölü dal, sabite atama, sabit indeks, switch) yakalamayı düşürmemeli: aşağıdaki her
gövdede kirli değer hedefe GERÇEKTEN ulaşabiliyor; bulgu çıkmalı.
"""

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

JAVA_SINK = 'conn.createStatement().execute("SELECT " + x);'
JAVA = {
    "while_assign": 'String x = "a"; while ((x = r.getParameter("q")) != null) { SINK }',
    "cond_assign": 'String x = "a"; if (f && (x = r.getParameter("q")) != null) { } SINK',
    "break_in_if": 'String x = "a"; while (f) { if (g) { x = p; break; } x = "b"; } SINK',
    "do_while": 'String x = "a"; do { x = p; } while (f); SINK',
    "catch": 'String x = "a"; try { x = p; go(); x = "b"; } catch (Exception e) { SINK }',
    "finally": 'String x = "a"; try { x = p; go(); x = "b"; } finally { SINK }',
    "labeled": 'String x = p; out: for (int i = 0; i < 3; i++) { if (f) break out; x = "a"; } SINK',
    "for_update": 'String x = "a"; for (int i = 0; i < 3; i++, x = p) { SINK }',
    "foreach": 'String x = "a"; for (String y : p.split(",")) { x = y; } SINK',
    "append": 'String x = "a"; x += p; SINK',
    "append_const": 'String x = p; x += "a"; SINK',
    "ternary_write": 'String x = "a"; int k = f ? (x = p).length() : 0; SINK',
    "lambda_list": 'java.util.List<String> l = new java.util.ArrayList<>(); l.add("a"); '
                   'Runnable q = () -> l.set(0, p); q.run(); String x = l.get(0); SINK',
    "list_loop": 'java.util.List<String> l = new java.util.ArrayList<>(); l.add("a"); '
                 'for (int i = 0; i < 2; i++) { l.set(0, p); } String x = l.get(0); SINK',
    "array_loop": 'String[] l = {"a"}; for (int i = 0; i < 2; i++) { l[0] = p; } '
                  'String x = l[0]; SINK',
    "array_escape": 'String[] l = {"a", p}; java.util.Collections.reverse(java.util.Arrays.asList(l)); '
                    'String x = l[0]; SINK',
    "remove_object": 'java.util.List<String> l = new java.util.ArrayList<>(); l.add("a"); l.add(p); '
                     'l.remove("a"); String x = l.get(0); SINK',
    "switch_in_loop": 'String x = "a"; for (;;) { SINK switch (p.length()) { case 1: x = p; continue; '
                      'default: x = "b"; break; } }',
    "switch_if_break": 'String x = p; switch (n) { case 1: if (f) break; x = "a"; break; '
                       'default: x = "b"; } SINK',
    "param_cond": 'String x = n > 3 ? "a" : p; SINK',
    "shadow_field": 'int lim = r.getContentLength(); String x = lim > 3 ? "a" : p; SINK',
    "string_identity": 'String s = "a"; String x = s == "a" ? "c" : p; SINK',
    "overflow": 'int k = 2147483647; String x = k + 1 > 0 ? "c" : p; SINK',
    "incremented": 'int k = 1; k++; String x = k == 1 ? "c" : p; SINK',
    "anonymous": 'final String[] h = {"a"}; new Thread() { public void run() { h[0] = p; } }.run(); '
                 'String x = h[0]; SINK',
    "map_same_key": 'java.util.Map<String, Object> l = new java.util.HashMap<>(); l.put("a", "c"); '
                    'l.put("a", p); String x = p; x = (String) l.get("a"); SINK',
    "map_unknown_key": 'java.util.Map<String, Object> l = new java.util.HashMap<>(); l.put("a", "c"); '
                       'l.put(r.getMethod(), p); String x = p; x = (String) l.get("a"); SINK',
    "map_alias": 'java.util.Map<String, Object> l = new java.util.HashMap<>(); l.put("a", "c"); '
                 'java.util.Map<String, Object> k = l; k.put("a", p); String x = p; x = (String)'
                 ' l.get("a"); SINK',
    "map_passed": 'java.util.Map<String, Object> l = new java.util.HashMap<>(); l.put("a", "c"); '
                  'fill(l); String x = p; x = (String) l.get("a") + p; SINK',
    "map_entry": 'java.util.Map<String, Object> l = new java.util.HashMap<>(); l.put("a", "c"); '
                 'for (java.util.Map.Entry<String, Object> e : l.entrySet()) { e.setValue(p); } '
                 'String x = p; x = (String) l.get("a"); SINK',
    "map_read_unknown": 'java.util.Map<String, Object> l = new java.util.HashMap<>(); l.put("a", "c"); '
                        'l.put("b", p); String x = p; x = (String) l.get(r.getMethod()); SINK',
    "map_last_dirty": 'java.util.Map<String, Object> l = new java.util.HashMap<>(); l.put("a", "c"); '
                      'l.put("b", p); String x = (String) l.get("a"); x = (String) l.get("b"); SINK',
    "map_conditional": 'java.util.Map<String, Object> l = new java.util.HashMap<>(); l.put("a", "c"); '
                       'l.put("b", p); String x = (String) l.get("b"); if (f) { x = (String) '
                       'l.get("a"); } SINK',
    "map_put_all": 'java.util.Map<String, Object> l = new java.util.HashMap<>(); l.put("a", "c"); '
                   'l.putAll(r.getParameterMap()); String x = p; x = (String) l.get("a"); SINK',
    "map_default": 'java.util.Map<String, Object> l = new java.util.HashMap<>(); l.put("a", "c"); '
                   'String x = p; x = (String) l.getOrDefault("z", p); SINK',
}

CS_SINK = 'using var cmd = new SqlCommand("SELECT " + x);'
CSHARP = {
    "ref": 'var x = "a"; Fill(ref x, p); x += p; SINK',
    "out": 'var x = "a"; d.TryGetValue(p, out x); x += p; SINK',
    "local_function": 'var x = "a"; void Set() { x = p; } Set(); SINK',
    "lambda": 'var x = "a"; Action s = () => { x = p; }; s(); SINK',
    "goto_case": 'string x = "a"; var k = 1; switch (k) { case 1: goto case 2; case 2: x = p; break; '
                 'default: x = "b"; break; } SINK',
    "goto": 'var x = p; if (n > 1) goto end; x = "a"; end: SINK',
    "foreach": 'var x = "a"; foreach (var y in p.Split(\',\')) { x = y; } SINK',
    "list_sort": 'var l = new List<string>(); l.Add("a"); l.Add(p); l.Sort(); var x = l[0]; SINK',
    "list_if": 'var l = new List<string>(); if (n > 1) { l.Add("a"); } l.Add(p); l.Add("b"); '
               'var x = l[1]; SINK',
    "pattern": 'var x = n switch { > 3 => "a", _ => p }; SINK',
    "coalesce_assign": 'string x = null; x ??= p; SINK',
    "map_same_key": 'var l = new Dictionary<string, object>(); l["a"] = "c"; l["a"] = p; var x = p;'
                    ' x = (string) l["a"]; SINK',
    "map_ref": 'var l = new Dictionary<string, object>(); l["a"] = "c"; var x = p; Fill(ref '
               'l); x = (string) l["a"] + p; SINK',
    "map_init_dirty": 'var l = new Dictionary<string, object> { ["a"] = p }; var x = p; x = (string) '
                      'l["a"]; SINK',
    "map_last_dirty": 'var l = new Dictionary<string, object>(); l["a"] = "c"; l.Add("b", p); var x ='
                      ' (string) l["a"]; x = (string) l["b"]; SINK',
}


class RecallTest(unittest.TestCase):
    def check(self, module, flow, name, src):
        if not flow.available():
            self.skipTest("tree-sitter dil paketi yok")
        with tempfile.TemporaryDirectory() as d:
            (Path(d) / name).write_text(src, encoding="utf-8")
            return [h["type"] for h in module.scan(Path(d))]

    def test_java(self):
        for case, body in JAVA.items():
            with self.subTest(case):
                src = ("class T { private static final int lim = 10; java.sql.Connection conn; "
                       "void m(HttpServletRequest r, boolean f, boolean g, int n) throws Exception {\n"
                       'final String p = r.getParameter("p");\n'
                       + body.replace("SINK", "\n" + JAVA_SINK + "\n") + " } }")
                self.assertIn("sqlInjection", self.check(java_rules, java_flow, "T.java", src))

    def test_csharp(self):
        for case, body in CSHARP.items():
            with self.subTest(case):
                src = ("class T : ControllerBase { [HttpGet] public void M([FromQuery] string p, int n) {\n"
                       + body.replace("SINK", "\n" + CS_SINK + "\n") + " } }")
                self.assertIn("sqlInjection", self.check(csharp_rules, csharp_flow, "T.cs", src))


if __name__ == "__main__":
    unittest.main()
