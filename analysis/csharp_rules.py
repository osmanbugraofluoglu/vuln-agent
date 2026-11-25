"""
C# kuralları (tree-sitter-c-sharp ile; regex değil). Şimdilik: SQL injection (CWE-89).
java_rules.py'nin C# uyarlaması; aynı köken (raw / built) ve çağrılar arası özet mantığı.

Kural = kaynak -> metin oluşturma -> hedef:
  - Kaynak: metot parametreleri (sayı / bool türünde olmayanlar), Request.Query / Form /
    Headers / Cookies ..., [FromQuery] vb. ve controller action parametreleri, Main args,
    Console.ReadLine (csharp_flow.py).
  - Metin oluşturma: +, +=, $"...{x}...", string.Format / Concat / Join,
    StringBuilder.Append / AppendFormat / AppendLine / Insert.
  - Hedef (SQL metninin verildiği yer; csharp_flow.SQL_*):
      new SqlCommand(sql, ...) (ve Sqlite/Npgsql/MySql/Oracle/OleDb/Odbc Command, *DataAdapter),
      cmd.CommandText = sql,
      FromSqlRaw / ExecuteSqlRaw(Async) / SqlQueryRaw / FromSql / ExecuteSqlCommand(sql, ...).
    ExecuteReader / ExecuteNonQuery / ExecuteScalar SQL metni almaz, sadece komutu çalıştırır:
    bulgu, metnin komuta verildiği satırda çıkar (etiket kuralı: SQL API satırı).

Bulgu:
  1. Hedefe giden metin bu metotta kirli bir değerle birleştirilmişse, ya da dışarıdan gelen
     değer (Request.Query ...) birleştirilmeden doğrudan SQL olarak veriliyorsa.
  2. Hedefe sadece bir parametre geliyorsa (genel çalıştırıcı: ExecuteRaw(string sql)) karar
     çağıranlara bırakılır: bir çağıran (en fazla MAX_ROUNDS seviye yukarıda) o parametreye
     birleştirilmiş kirli metin ya da dışarıdan gelen değer veriyorsa bulgu hedef satırında.
Güvenli sayılanlar: sabit SQL metni + SqlParameter / Parameters.Add(WithValue) (metin kirli
değil), sabitlerin birleştirilmesi, sayıya çevrilmiş (int.Parse, Convert.ToInt32,
int.TryParse(x, out y)) veya sayı türündeki değerler.
Sınırlar (Java ile aynı): akış sırasına ve if / allow-list kontrollerine bakılmaz; çağrılar
metot adı + argüman sayısıyla eşlenir (nesnenin türü bilinmez); alanlar ve başka metotların
dönüş değerleri izlenmez; Replace("'", "") gibi yetersiz temizleme kirli sayılır (doğru).
"""

from pathlib import Path

import csharp_flow
from csharp_flow import (call_args, call_line, call_name, is_build, is_sanitizer_call,
                         is_source_call, mentions, PASSTHROUGH)

MAX_ROUNDS = 4
FIX = "Parametreli sorgu (@ad + SqlParameter / Parameters.Add) kullanılmalı"


class _MethodTaint:
    """java_rules._MethodTaint ile aynı: raw = kirli kökenler, built = metin oluşturmadan
    geçmiş kirli kökenler. Köken: ("p", i) i. parametre, ("s", ad) kaynak."""

    def __init__(self, func, fl):
        self.func, self.fl = func, fl
        self.raw, self.built = {}, {}
        for i, p in enumerate(fl.params):
            if p and p not in fl.numeric:
                self.raw.setdefault(p, set()).add(("p", i))
        for ev in fl.events:
            if ev["kind"] == "source":
                self.raw.setdefault(ev["lhs"], set()).add(("s", ev["src"]))
        changed = True
        while changed:
            changed = False
            for ev in fl.events:
                if ev["kind"] == "source" or ev["lhs"] in fl.numeric:
                    continue
                r, b = self._of(ev["rhs"], ev["build"])
                for d, add in ((self.raw, r), (self.built, b)):
                    cur = d.setdefault(ev["lhs"], set())
                    if not add <= cur:
                        cur |= add
                        changed = True

    def _of(self, names, build):
        r, b = set(), set()
        for m in names:
            if m.startswith("<src:"):
                r.add(("s", m[5:-1]))
            elif m not in self.fl.numeric:
                r |= self.raw.get(m, set())
                b |= self.built.get(m, set())
        if build:
            b |= r
        return r, b

    def value(self, expr):
        return self._of(mentions(expr), is_build(expr))

    def describe(self, origins):
        names = []
        for kind, x in sorted(origins, key=str):
            if kind == "p":
                p = self.fl.params[x]
                names.append(f"{p} ({self.fl.param_sources[p]})" if p in self.fl.param_sources
                             else p)
            elif x == "Request":
                names.append("Request")
            elif x not in self.fl.param_sources.values():
                names.append(x)
        return ", ".join(dict.fromkeys(n for n in names if n))


def has_unknown_call(expr):
    """İfadede sonucu izlenmeyen bir çağrı var mı (Normalize(x), BuildFilter(x) ...)?
    Kaynak, sayıya çeviren ve değeri taşıyan (Trim, Format ...) çağrılar bilinir."""
    stack = [expr] if expr is not None else []
    while stack:
        n = stack.pop()
        if n.type == "invocation_expression" and not (
                is_source_call(n) or is_sanitizer_call(n) or call_name(n) in PASSTHROUGH):
            return True
        stack.extend(n.named_children)
    return False


def _files(target: Path):
    if target.is_file():
        return [target] if target.suffix in csharp_flow.CSHARP_EXTENSIONS else []
    return sorted(p for p in target.rglob("*") if p.suffix in csharp_flow.CSHARP_EXTENSIONS)


def scan(target: Path) -> list:
    """Hedefteki .cs dosyalarında SQL injection arar. Dönen: scan.py'nin pattern bulgularıyla
    aynı yapıda kayıtlar (+ function)."""
    if not csharp_flow.available():
        return []
    methods = []
    for path in _files(target):
        try:
            _, _, _, funcs = csharp_flow.parse_methods(path)
        except OSError:
            continue
        methods += [_MethodTaint(func, fl) for func, fl in funcs]

    by_call = {}
    for m in methods:
        by_call.setdefault((m.fl.call, len(m.fl.params)), []).append(m)

    findings = {}
    summary = {}  # id(metot) -> {param sırası: {(dosya, satır, hedef, metot)}}

    def report(m, line, msg):
        key = (m.fl.file, line)
        if key not in findings:
            findings[key] = {"file": m.fl.file, "line": line, "function": m.fl.name,
                             "type": "sqlInjection", "message": msg}

    calls = []  # (çağıran, çağrı düğümü, çağrılan)
    for c in methods:
        for inv in c.fl.invocations():
            for target_m in by_call.get((call_name(inv), len(call_args(inv))), []):
                calls.append((c, inv, target_m))

    def clean_everywhere(m, params):
        """m'nin bu parametrelerine HER çağrı yerinde açıkça temiz değer mi veriliyor (sabit,
        kirli olmayan yerel değişken, sayıya çevrilmiş değer)? Çağıran yoksa ya da bir yerde
        bilinmeyen bir çağrının sonucu (Normalize(x) gibi) veriliyorsa False."""
        sites = [(c, inv) for c, inv, callee in calls if callee is m]
        if not sites:
            return False
        for c, inv in sites:
            args = call_args(inv)
            for i in params:
                a = args[i] if i < len(args) else None
                raw, _ = c.value(a)
                if a is None or raw or has_unknown_call(a):
                    return False
        return True

    # 1) Metot içi: hedefe birleştirilmiş kirli metin veya doğrudan dışarıdan gelen değer
    for m in methods:
        for line, sink, expr in m.fl.sql_sinks():
            raw, built = m.value(expr)
            src = {o for o in raw if o[0] == "s"}
            if built:
                params = {i for k, i in built if k == "p"}
                if len(params) == len(built) and clean_everywhere(m, params):
                    continue  # parametre birleştiriliyor ama her çağıran sabit / temiz veriyor
                report(m, line, f"SQL metni dışarıdan gelebilen değerle ({m.describe(built)}) "
                                f"birleştirilip {sink} hedefine veriliyor; SQL injection olabilir. {FIX}.")
            elif src:
                report(m, line, f"Dışarıdan gelen değer ({m.describe(src)}) doğrudan {sink} "
                                f"hedefine SQL metni olarak veriliyor; SQL injection olabilir. {FIX}.")
            else:
                for kind, i in raw:
                    if kind == "p":
                        summary.setdefault(id(m), {}).setdefault(i, set()).add(
                            (m.fl.file, line, sink, m))

    # 2) Metotlar arası: parametresi SQL metni olarak giden metodu birleştirilmiş metinle
    # ya da dışarıdan gelen değerle çağıranlar (java_rules.py ile aynı)
    for _ in range(MAX_ROUNDS):
        changed = False
        for c, inv, callee in calls:
            sinks_by_param = summary.get(id(callee), {})
            args = call_args(inv)
            for i, sinks in list(sinks_by_param.items()):
                if i >= len(args) or args[i] is None:
                    continue
                raw, built = c.value(args[i])
                src = {o for o in raw if o[0] == "s"}
                if built or src:
                    what = "birleştirilmiş SQL metni" if built else "dışarıdan gelen değer"
                    for file, line, sink, m in sorted(sinks, key=lambda s: (s[0], s[1])):
                        report(m, line,
                               f"{sink} hedefine verilen '{callee.fl.params[i]}' parametresine "
                               f"{c.fl.name}() içinde (satır {call_line(inv)}) {what} "
                               f"({c.describe(built or src)}) geliyor; SQL injection olabilir. {FIX}.")
                for kind, j in raw:
                    if kind == "p":
                        cur = summary.setdefault(id(c), {}).setdefault(j, set())
                        if not sinks <= cur:
                            cur |= sinks
                            changed = True
        if not changed:
            break

    return [findings[k] for k in sorted(findings)]
