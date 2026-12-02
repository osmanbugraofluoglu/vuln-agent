"""
call_targets: çağrı doğru metoda bağlanmalı. Her durumda True (bulgu çıkmalı) ya da False; aynı adlı
"tuzak" metotlar başka sınıflarda durur.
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

# Tuzaklar: aynı adlı ama ilgisiz metotlar (biri kirliyi, biri sabiti döndürür)
JAVA_DECOY = {"D1.java": "class D1 { String h(String s) { return s; } }",
              "D2.java": 'class D2 { String h(String s) { return "k"; } }'}
# ad -> (bulgu beklenir mi, çağıran gövdesi, sınıfın diğer üyeleri, başka dosya,
#        extends, metodun tür değişkeni, ek parametre)
JAVA = {
    "own": (False, "h(p)", 'String h(String s) { return "k"; }', ""),
    "own_dirty": (True, "h(p)", "String h(String s) { return s; }", ""),
    "library_type": (False, "sc.h(p)", "java.util.Scanner sc;", ""),
    "library_static": (False, "Objects.h(p)", "", ""),
    "unknown_type": (True, "q().first().h(p)", "", ""),
    "recursive": (False, "h(p)", 'String h(String s) { return s.isEmpty() ? "k" : h("k"); }', ""),
    "inherited": (True, "b.h(p)", "Sub b;", "class Base { String h(String s) { return s; } } "
                  "class Sub extends Base { }"),
    "inherited_safe": (False, "b.h(p)", "Sub b;",
                       'class Base { String h(String s) { return "k"; } } '
                       "class Sub extends Base { }"),
    "override": (True, "b.h(p)", "Base b;", 'class Base { String h(String s) { return "k"; } } '
                 "class Sub extends Base { String h(String s) { return s; } }"),
    "new_exact": (False, "new Base().h(p)", "", 'class Base { String h(String s) { return "k"; } } '
                  "class Sub extends Base { String h(String s) { return s; } }"),
    "anonymous": (True, "new Base() { String h(String s) { return s; } }.h(p)", "",
                  'class Base { String h(String s) { return "k"; } }'),
    "template": (True, "new Sub().run(p)", "", "abstract class Base { abstract String h(String s); "
                 "String run(String s) { return h(s); } } "
                 "class Sub extends Base { String h(String s) { return s; } }"),
    "super": (False, "super.h(p)", "String h(String s) { return s; }", "", "extends SafeBase"),
    "static": (True, "Util.h(p)", "", "class Util { static String h(String s) { return s; } }"),
    "static_safe": (False, "Util.h(p)", "",
                    'class Util { static String h(String s) { return "k"; } }'),
    "chain": (True, "make().h(p)", "D1 make() { return new D1(); }", ""),
    "chain_safe": (False, "make().h(p)", "D2 make() { return new D2(); }", ""),
    "generic": (True, "t.h(p)", "", "", "", "<X extends D1>", "X t"),
    "field_chain": (False, "a.d.h(p)", "A a;", "class A { D2 d; }"),
    "this_field": (False, "this.d.h(p)", "D2 d;", ""),
    "param_shadows_field": (True, "d.h(p)", "D2 d;", "", "", "", "D1 d"),
}
CS_DECOY = {"D1.cs": "namespace N; class D1 { public string H(string s) { return s; } }",
            "D2.cs": 'namespace N; class D2 { public string H(string s) { return "k"; } }'}
CSHARP = {
    "own": (False, "H(p)", 'string H(string s) => "k";', ""),
    "own_dirty": (True, "H(p)", "string H(string s) => s;", ""),
    "library_type": (False, "sc.H(p)", "System.Random sc;", ""),
    "base": (False, "base.H(p)", "string H(string s) => s;", "", "B"),
    "partial": (True, "H(p)", "", "partial class T { string H(string s) => s; }"),
    "partial_safe": (False, "H(p)", "", 'partial class T { string H(string s) => "k"; }'),
    "inferred_field": (False, "d.H(p)", "D2 d = new();", ""),
    "property": (False, "D.H(p)", "D2 D { get; }", ""),
    "other_namespace": (False, "d.H(p)", "U d;", 'class U { public string H(string s) => "k"; }'),
    "await": (False, "(await Make()).H(p)", "async Task<D2> Make() { return new D2(); }", ""),
    "await_dirty": (True, "(await Make()).H(p)", "async Task<D1> Make() { return new D1(); }", ""),
    "optional": (True, "H(p)", "string H(string s, int n = 1) => s;", ""),
    "interface": (True, "i.H(p)", "I i;", "interface I { string H(string s); } "
                  "class Impl : I { public string H(string s) => s; }"),
}
# Gerçek dosyalar arası akışlar: tek dosyada çağıran görünmez
CROSS_FILE = {("UserRepository.java", 27),       # kirli değer UserController'dan geliyor
              ("BenchRepository.cs", 159),       # bütün çağıranları temiz değer veriyor
              ("BenchRepository.java", 122)}


class CallTargetTest(unittest.TestCase):
    def scan(self, module, files):
        with tempfile.TemporaryDirectory() as d:
            for name, src in files.items():
                (Path(d) / name).write_text(src, encoding="utf-8")
            return {h["type"] for h in module.scan(Path(d))}

    def test_java(self):
        if not java_flow.available():
            self.skipTest("tree-sitter dil paketi yok")
        for case, (vuln, expr, members, other, *rest) in JAVA.items():
            ext, gen, param = (rest + ["", "", ""])[:3]
            with self.subTest(case):
                src = (f"class T {ext} {{ {members} {gen} void m(HttpServletRequest r"
                       f"{', ' + param if param else ''}) throws Exception {{\n"
                       f'String p = r.getParameter("p");\nString x = {expr};\n'
                       "Runtime.getRuntime().exec(x); } }")
                found = self.scan(java_rules, {
                    **JAVA_DECOY, "T.java": src, "O.java": other,
                    "SafeBase.java": 'class SafeBase { String h(String s) { return "k"; } }'})
                self.assertEqual(vuln, "commandInjection" in found)

    def test_csharp(self):
        if not csharp_flow.available():
            self.skipTest("tree-sitter dil paketi yok")
        for case, (vuln, expr, members, other, *rest) in CSHARP.items():
            base = " : " + rest[0] if rest else ""
            with self.subTest(case):
                src = (f"namespace N; partial class T{base} {{ {members} "
                       "public async Task M([FromQuery] string p) {\n"
                       f'var x = {expr};\nProcess.Start("/bin/sh", "-c " + x); }} }}')
                found = self.scan(csharp_rules, {
                    **CS_DECOY, "T.cs": src, "O.cs": "namespace N; " + other,
                    "U.cs": "namespace Q; class U { public string H(string s) => s; }",
                    "B.cs": 'namespace N; class B { public string H(string s) => "k"; }'})
                self.assertEqual(vuln, "commandInjection" in found)

    def test_whole_equals_single(self):
        """Dosyaları tek tek ve birlikte taramak aynı sonucu vermeli (CROSS_FILE hariç)."""
        for module, flow_, suffix in ((java_rules, java_flow, ".java"),
                                      (csharp_rules, csharp_flow, ".cs")):
            if not flow_.available():
                self.skipTest("tree-sitter dil paketi yok")
            for d in ("examples", "tests/independent"):
                whole = {(h["file"], h["line"], h["type"]) for h in module.scan(ROOT / d)}
                single = {(h["file"], h["line"], h["type"])
                          for f in (ROOT / d).rglob("*" + suffix) for h in module.scan(f)}
                diff = {(Path(f).name, line) for f, line, _ in whole ^ single}
                self.assertLessEqual(diff, CROSS_FILE, d)


if __name__ == "__main__":
    unittest.main()
