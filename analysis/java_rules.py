"""
Java kuralları (tree-sitter ile; regex değil). Şimdilik: SQL injection (CWE-89).

Kural = kaynak -> metin oluşturma -> hedef:
  - Kaynak: metot parametreleri (sayı/boolean türünde olmayanlar), main(String[] args),
    request.getParameter ve benzerleri, @RequestParam vb. (java_flow.py).
  - Metin oluşturma: +, +=, String.format / concat / join, StringBuilder.append / insert.
  - Hedef: Statement.executeQuery / execute / executeUpdate / executeLargeUpdate / addBatch,
    Connection.prepareStatement / prepareCall (ilk argüman = SQL metni; java_flow.SQL_SINKS).

Bulgu (satır = SQL API'sinin çağrıldığı satır, etiket kuralı):
  1. Hedefe giden metin bu metotta kirli bir değerle birleştirilmişse, ya da dışarıdan gelen
     değer (getParameter ...) birleştirilmeden doğrudan SQL olarak veriliyorsa.
  2. Hedefe sadece bir parametre geliyorsa (genel çalıştırıcı: run(String sql)) karar
     çağıranlara bırakılır: bir çağıran (en fazla MAX_ROUNDS seviye yukarıda) o parametreye
     birleştirilmiş kirli metin veriyorsa bulgu yine hedef satırında çıkar.
Güvenli sayılanlar: PreparedStatement + ? + setString (sabit SQL metni), sabitlerin
birleştirilmesi, sayıya çevrilmiş (Integer.parseInt) veya sayı türündeki değerler.
Sınırlar: akış sırasına ve if kontrollerine bakılmaz; çağrılar metot adı + argüman sayısıyla
eşlenir (nesnenin türü bilinmez); alanlar (field) ve başka metotların dönüş değerleri izlenmez.
"""

from pathlib import Path

import java_flow
from java_flow import call_args, call_line, call_name, is_build, mentions

MAX_ROUNDS = 4  # parametre özetlerinin yukarı taşınacağı en fazla çağrı seviyesi
FIX = "PreparedStatement ve ? parametreleri (setString vb.) kullanılmalı"


class _MethodTaint:
    """Bir metotta her değişkenin kökenleri: raw = kirli kökenler, built = bir metin
    oluşturma işleminden geçmiş kirli kökenler. Köken: ("p", i) i. parametre, ("s", ad) kaynak."""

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
                if ev["kind"] == "source":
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
            else:
                r |= self.raw.get(m, set())
                b |= self.built.get(m, set())
        if build:
            b |= r
        return r, b

    def value(self, expr):
        """Bir ifadenin (raw, built) kökenleri."""
        return self._of(mentions(expr), is_build(expr))

    def describe(self, origins):
        names = []
        marked = set(self.fl.param_sources.values())  # @RequestParam: parametre adı yeterli
        for kind, x in sorted(origins, key=str):
            if kind == "p":
                p = self.fl.params[x]
                names.append(f"{p} ({self.fl.param_sources[p]})" if p in self.fl.param_sources
                             else p)
            elif x not in marked:
                names.append(x)
        return ", ".join(dict.fromkeys(n for n in names if n))


def _files(target: Path):
    if target.is_file():
        return [target] if target.suffix in java_flow.JAVA_EXTENSIONS else []
    return sorted(p for p in target.rglob("*") if p.suffix in java_flow.JAVA_EXTENSIONS)


def scan(target: Path) -> list:
    """Hedefteki .java dosyalarında SQL injection arar. Dönen: scan.py'nin pattern
    bulgularıyla aynı yapıda kayıtlar (+ function)."""
    if not java_flow.available():
        return []
    methods = []  # _MethodTaint
    for path in _files(target):
        try:
            _, _, _, funcs = java_flow.parse_methods(path)
        except OSError:
            continue
        methods += [_MethodTaint(func, fl) for func, fl in funcs]

    by_call = {}
    for m in methods:
        by_call.setdefault((m.fl.call, len(m.fl.params)), []).append(m)

    findings = {}   # (dosya, satır) -> kayıt
    summary = {}    # id(metot) -> {param sırası: {(dosya, satır, sink metot adı, metot)}}

    def report(m, line, sink, msg):
        key = (m.fl.file, line)
        if key not in findings:
            findings[key] = {"file": m.fl.file, "line": line, "function": m.fl.name,
                             "type": "sqlInjection", "message": msg}

    # 1) Metot içi: hedefe birleştirilmiş kirli metin veya doğrudan dışarıdan gelen değer
    for m in methods:
        for inv in m.fl.invocations():
            if call_name(inv) not in java_flow.SQL_SINKS or not call_args(inv):
                continue
            sink, line = call_name(inv), call_line(inv)
            raw, built = m.value(call_args(inv)[0])
            src = {o for o in raw if o[0] == "s"}
            if built:
                report(m, line, sink,
                       f"SQL metni dışarıdan gelebilen değerle ({m.describe(built)}) birleştirilip "
                       f"{sink}() çağrısına veriliyor; SQL injection olabilir. {FIX}.")
            elif src:
                report(m, line, sink,
                       f"Dışarıdan gelen değer ({m.describe(src)}) doğrudan {sink}() çağrısına SQL metni "
                       f"olarak veriliyor; SQL injection olabilir. {FIX}.")
            else:
                for kind, i in raw:
                    if kind == "p":
                        summary.setdefault(id(m), {}).setdefault(i, set()).add(
                            (m.fl.file, line, sink, m))

    # 2) Metotlar arası: parametresi SQL'e giden metodu birleştirilmiş metinle çağıranlar
    calls = []  # (çağıran, çağrı düğümü, çağrılan)
    for c in methods:
        for inv in c.fl.invocations():
            for target_m in by_call.get((call_name(inv), len(call_args(inv))), []):
                calls.append((c, inv, target_m))

    for _ in range(MAX_ROUNDS):
        changed = False
        for c, inv, callee in calls:
            sinks_by_param = summary.get(id(callee), {})
            args = call_args(inv)
            for i, sinks in list(sinks_by_param.items()):
                raw, built = c.value(args[i])
                src = {o for o in raw if o[0] == "s"}
                if built or src:
                    what = "birleştirilmiş SQL metni" if built else "dışarıdan gelen değer"
                    for file, line, sink, m in sorted(sinks, key=lambda s: (s[0], s[1])):
                        report(m, line, sink,
                               f"{sink}() çağrısına verilen '{callee.fl.params[i]}' parametresine "
                               f"{c.fl.name}() içinde (satır {call_line(inv)}) {what} "
                               f"({c.describe(built or src)}) geliyor; SQL injection olabilir. "
                               f"{FIX}.")
                for kind, j in raw:
                    if kind == "p":
                        cur = summary.setdefault(id(c), {}).setdefault(j, set())
                        if not sinks <= cur:
                            cur |= sinks
                            changed = True
        if not changed:
            break

    return [findings[k] for k in sorted(findings)]
