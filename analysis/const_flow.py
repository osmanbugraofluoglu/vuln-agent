"""
Java / C# için sabit değer çözümlemesi (yanlış alarm azaltma; taint akışından önce çalışır).

ConstEnv: metotta tek kez tanımlanan ve hiç değiştirilmeyen yerel değişkenler ile sınıfın sabit
alanları (final / const / static readonly) üzerinden ifadeleri derleme zamanında hesaplar.
Sadece tam sayı, karakter, metin ve mantıksal değerler; emin olunamayan her şey None (bilinmiyor)
döner ve akış eskisi gibi kalır.

Ölü dallar: koşulu hesaplanabilen if / ?: ifadelerinin çalışmayan dalı DEAD'e yazılır; akış
modülleri bu düğümleri (ve altlarını) hiç gezmez.

Sabite yeniden atama (ConstStates): bir satırda değeri kesin sabit olan değişken o satırda kirli
sayılmaz (taint_engine.MethodTaint._clean).
"""

DEAD = {}   # düğüm id -> düğüm (düğüm saklandığı için ağaç yaşar, id yeniden kullanılmaz)

INT_LITERALS = {"decimal_integer_literal", "integer_literal"}
STRING_LITERALS = {"string_literal"}
TERNARIES = {"ternary_expression", "conditional_expression"}
UNARIES = {"unary_expression", "prefix_unary_expression"}
UPDATES = {"update_expression", "postfix_unary_expression", "prefix_unary_expression"}
CONST_TYPES = {"int", "long", "short", "byte", "char", "boolean", "bool", "String", "string",
               "var", "java.lang.String"}
CLASS_DECLS = {"class_declaration", "record_declaration", "enum_declaration",
               "interface_declaration", "struct_declaration"}
COMMENTS = {"line_comment", "block_comment", "comment"}
INT_MAX = 2 ** 31


class Char(str):
    """Karakter sabiti (metinden ayırt etmek için)."""


def text(node):
    return node.text.decode(errors="replace") if node is not None else ""


def walk(node):
    stack = [node] if node is not None else []
    while stack:
        n = stack.pop()
        yield n
        stack.extend(reversed(n.children))


def live_walk(node):
    """walk, ama ölü dallara girmez."""
    stack = [node] if node is not None else []
    while stack:
        n = stack.pop()
        if n.id in DEAD:
            continue
        yield n
        stack.extend(reversed(n.children))


def strip(node):
    while node is not None and node.type == "parenthesized_expression":
        node = node.named_children[0] if node.named_children else None
    return node


def declared_value(d):
    """variable_declarator'ın ilk değeri (Java: value alanı; C#: "=" işaretinden sonrası)."""
    v = d.child_by_field_name("value")
    if v is not None:
        return v
    kids = d.children
    eq = next((i for i, c in enumerate(kids) if c.type == "="), None)
    return next((c for c in kids[eq + 1:] if c.is_named), None) if eq is not None else None


def declared_type(d):
    p = d.parent
    return text(p.child_by_field_name("type")) if p is not None else ""


def written_name(left):
    """x = .. / x++ hedefinin adı (sadece yalın ad; alan / eleman değil)."""
    left = strip(left)
    return text(left) if left is not None and left.type == "identifier" else None


def call_parts(n):
    """(nesne, metot adı, argümanlar) - Java ve C# çağrısı."""
    if n.type == "method_invocation":
        lst = n.child_by_field_name("arguments")
        args = [a for a in lst.named_children if a.type not in COMMENTS] if lst is not None else []
        return n.child_by_field_name("object"), text(n.child_by_field_name("name")), args
    fn = n.child_by_field_name("function")
    lst = n.child_by_field_name("arguments")
    args = [a.named_children[-1] for a in (lst.named_children if lst is not None else [])
            if a.type == "argument" and a.named_children]
    if fn is not None and fn.type == "member_access_expression":
        return fn.child_by_field_name("expression"), text(fn.child_by_field_name("name")), args
    return None, text(fn), args


def writes(root):
    """Metotta yazılan yalın adlar [(ad, düğüm)]: atama, ++ / --, out / ref, for-each, catch."""
    out = []
    for n in walk(root):
        t = n.type
        if t == "assignment_expression":
            name = written_name(n.child_by_field_name("left"))
            if name:
                out.append((name, n))
            elif n.child_by_field_name("left") is not None and \
                    n.child_by_field_name("left").type == "tuple_expression":
                out += [(text(x), n) for x in walk(n.child_by_field_name("left"))
                        if x.type == "identifier"]
        elif t in UPDATES:
            if any(c.type in ("++", "--") for c in n.children) and n.named_children:
                name = written_name(n.named_children[0])
                if name:
                    out.append((name, n))
        elif t == "argument" and any(c.type in ("out", "ref") or text(c) in ("out", "ref")
                                     for c in n.children):
            out += [(text(x), n) for x in walk(n) if x.type == "identifier"]
        elif t == "enhanced_for_statement":
            out.append((text(n.child_by_field_name("name")), n))
        elif t == "foreach_statement":
            out.append((text(n.child_by_field_name("left")), n))
        elif t in ("formal_parameter", "parameter", "catch_formal_parameter", "catch_declaration",
                   "resource", "spread_parameter"):
            out.append((text(n.child_by_field_name("name")), n))
        elif t in ("lambda_expression", "inferred_parameters"):
            p = n.child_by_field_name("parameters") if t == "lambda_expression" else n
            out += [(text(x), n) for x in walk(p) if x.type == "identifier"] if p is not None else []
        elif t in ("declaration_pattern", "declaration_expression", "type_pattern"):
            out.append((text(n.child_by_field_name("name")), n))
    return out


class ConstEnv:
    def __init__(self, method):
        self.defs, seen = {}, {}
        for n in walk(method):
            if n.type == "variable_declarator":
                seen.setdefault(text(n.child_by_field_name("name")), []).append(n)
        changed = {name for name, _ in writes(method)}
        for name, ds in seen.items():
            if len(ds) == 1 and name not in changed and declared_type(ds[0]) in CONST_TYPES:
                v = declared_value(ds[0])
                if v is not None:
                    self.defs[name] = v
        local = set(seen) | changed
        cls = method.parent
        while cls is not None and cls.type not in CLASS_DECLS:
            cls = cls.parent
        body = cls.child_by_field_name("body") if cls is not None else None
        for f in (body.named_children if body is not None else []):
            if f.type != "field_declaration":
                continue
            mods = {w for c in f.children if c.type in ("modifiers", "modifier")
                    for w in text(c).split()}
            if not (mods & {"final", "const"} or {"static", "readonly"} <= mods):
                continue
            for d in walk(f):
                if d.type == "variable_declarator" and declared_type(d) in CONST_TYPES:
                    name = text(d.child_by_field_name("name"))
                    v = declared_value(d)
                    if name not in local and v is not None:
                        self.defs[name] = v
        self._busy = set()
        self.method, self._cover = method, None

    @property
    def cover(self):
        """{satır: o satırda değeri kesin sabit olan adlar} (ConstStates; ilk istekte hesaplanır)."""
        if self._cover is None:
            self._cover = ConstStates(self.method, self.method.child_by_field_name("body"), self).cover
        return self._cover

    def value(self, node):
        """İfadenin sabit değeri (int, bool, str, Char) ya da None."""
        node = strip(node)
        if node is None:
            return None
        t = node.type
        if t in INT_LITERALS:
            s = text(node).replace("_", "").rstrip("lLuU")
            return int(s) if s.isdigit() and not (len(s) > 1 and s[0] == "0") else None
        if t in STRING_LITERALS:
            s = text(node)
            return s[1:-1] if s.startswith('"') and not s.startswith('"""') and "\\" not in s else None
        if t == "character_literal":
            s = text(node)[1:-1]
            return Char(s) if len(s) == 1 else None
        if t in ("true", "false"):
            return t == "true"
        if t == "boolean_literal":
            return text(node) == "true"
        if t == "identifier":
            name = text(node)
            if name not in self.defs or name in self._busy:
                return None
            self._busy.add(name)
            try:
                return self.value(self.defs[name])
            finally:
                self._busy.discard(name)
        if t in UNARIES and node.named_children:
            v, op = self.value(node.named_children[-1]), node.children[0].type
            if op == "!" and isinstance(v, bool):
                return not v
            if op == "-" and type(v) is int:
                return -v
            return None
        if t == "binary_expression":
            return self._binary(node)
        if t in TERNARIES:
            c = self.value(node.child_by_field_name("condition"))
            if isinstance(c, bool):
                return self.value(node.child_by_field_name("consequence" if c else "alternative"))
            return None
        if t in ("method_invocation", "invocation_expression"):
            obj, name, args = call_parts(node)
            s = self.value(obj) if obj is not None else None
            if type(s) is not str:
                return None
            if name == "length" and not args:
                return len(s)
            if name == "isEmpty" and not args:
                return not s
            if name == "charAt" and len(args) == 1:
                i = self.value(args[0])
                return Char(s[i]) if type(i) is int and 0 <= i < len(s) else None
            if name in ("equals", "Equals") and len(args) == 1:
                o = self.value(args[0])
                return s == o if type(o) is str else None
            return None
        if t == "element_access_expression":
            s = self.value(node.child_by_field_name("expression"))
            sub = node.child_by_field_name("subscript")
            idx = [x for x in walk(sub) if x.type == "argument"] if sub is not None else []
            i = self.value(idx[0].named_children[-1]) if len(idx) == 1 and idx[0].named_children else None
            return Char(s[i]) if type(s) is str and type(i) is int and 0 <= i < len(s) else None
        if t == "member_access_expression" and text(node.child_by_field_name("name")) == "Length":
            s = self.value(node.child_by_field_name("expression"))
            return len(s) if type(s) is str else None
        return None

    def _binary(self, node):
        op = text(node.child_by_field_name("operator")) or \
            (node.children[1].type if len(node.children) > 2 else "")
        a = self.value(node.child_by_field_name("left"))
        b = self.value(node.child_by_field_name("right"))
        if op in ("&&", "||"):
            stop = op == "||"
            if a is stop or b is stop:
                return stop
            return (not stop) if isinstance(a, bool) and isinstance(b, bool) else None
        if a is None or b is None or type(a) is not type(b):
            return None
        if op in ("==", "!="):
            if type(a) is str and node.parent is not None and self._java(node):
                return None   # Java'da == metinde kimlik karşılaştırması
            return (a == b) if op == "==" else (a != b)
        if type(a) is not int:
            return None
        if op in ("<", ">", "<=", ">="):
            return {"<": a < b, ">": a > b, "<=": a <= b, ">=": a >= b}[op]
        if op in ("/", "%"):
            if b == 0:
                return None
            q = abs(a) // abs(b) * (1 if (a < 0) == (b < 0) else -1)
            r = q if op == "/" else a - q * b
        elif op in ("+", "-", "*"):
            r = a + b if op == "+" else a - b if op == "-" else a * b
        else:
            return None
        return r if -INT_MAX <= r < INT_MAX else None

    @staticmethod
    def _java(node):
        while node.parent is not None:
            node = node.parent
        return node.type == "program"


def kill(node):
    if node is not None:
        DEAD[node.id] = node


def mark_dead(method, env):
    """Koşulu sabit olan if / ?: ifadelerinin çalışmayan dallarını DEAD'e yazar."""
    for n in walk(method):
        if n.type == "if_statement" or n.type in TERNARIES:
            c = env.value(n.child_by_field_name("condition"))
            if isinstance(c, bool):
                kill(n.child_by_field_name("alternative" if c else "consequence"))


# ---------------------------------------------------------------- sabite yeniden atama

LOOPS = {"while_statement", "do_statement", "for_statement", "enhanced_for_statement",
         "foreach_statement"}
EXITS = {"return_statement", "throw_statement", "break_statement", "continue_statement"}
NESTED = {"lambda_expression", "anonymous_method_expression", "local_function_statement",
          "class_body", "class_declaration", "method_declaration"}
SIMPLE = {"expression_statement", "local_variable_declaration", "local_declaration_statement",
          "assert_statement", "empty_statement", "yield_statement"} | EXITS
TRIES = {"try_statement", "try_with_resources_statement"}
WRAPPERS = {"synchronized_statement", "lock_statement", "using_statement", "checked_statement"}


class ConstStates:
    """Hangi satırda hangi yerel değişkenin değeri KESİN sabit (metin / sayı / null): ona ulaşan
    bütün atamalar sabit. cover: {satır: o satırdaki her kullanımda sabit olan adlar}.

    Durum = kesin sabit adlar kümesi; None = buraya ulaşılmaz. Dallar kesişimle birleşir; döngü,
    try, switch ve tanınmayan yapılarda içeride sabit olmayan atama alan adlar düşer. Etiketli
    döngü / goto olan metotta hiç sonuç üretilmez."""

    def __init__(self, method, body, env):
        self.env, self.cover = env, {}
        self.names = {text(n.child_by_field_name("name")) for n in walk(body)
                      if n.type == "variable_declarator"}
        plist = method.child_by_field_name("parameters")
        for p in (plist.named_children if plist is not None else []):
            self.names.add(text(p.child_by_field_name("name")))
        # iç metot / lambda içinde geçen adlar: ne zaman çalışacağı bilinmez
        for n in walk(body):
            if n.type in NESTED:
                self.names -= {text(x) for x in walk(n) if x.type == "identifier"}
        if any(n.type in ("labeled_statement", "goto_statement") for n in walk(body)):
            return
        if body is not None and body.type == "block":
            self._run(body, frozenset())

    # ---- yardımcılar

    def _note(self, node, state):
        if node is None or state is None:
            return
        for ln in range(node.start_point.row + 1, node.end_point.row + 2):
            cur = self.cover.get(ln)
            self.cover[ln] = state if cur is None else cur & state

    def _assigned(self, node):
        """node içinde sabit OLMAYAN bir yazma alan adlar."""
        out = set()
        for name, n in writes(node):
            if n.type != "assignment_expression" or not self._literal(
                    n.child_by_field_name("right"), frozenset()):
                out.add(name)
        for n in walk(node):
            if n.type == "variable_declarator" and declared_value(n) is not None and \
                    not self._literal(declared_value(n), frozenset()):
                out.add(text(n.child_by_field_name("name")))
        return out

    def _literal(self, node, state):
        """Değer kesin sabit mi: sabit metin / sayı / null, sabitlerin birleşimi, kesin sabit ad."""
        node = strip(node)
        if node is None:
            return False
        t = node.type
        if t in ("null_literal", "string_literal", "verbatim_string_literal", "text_block",
                 "character_literal", "true", "false", "boolean_literal") or t in INT_LITERALS:
            return True
        if t == "identifier":
            return text(node) in state or self.env.value(node) is not None
        if t == "binary_expression":
            return self._literal(node.child_by_field_name("left"), state) and \
                self._literal(node.child_by_field_name("right"), state)
        if t in TERNARIES:
            return all(x is not None and (x.id in DEAD or self._literal(x, state)) for x in (
                node.child_by_field_name("consequence"), node.child_by_field_name("alternative")))
        return self.env.value(node) is not None

    def _effects(self, node, state):
        """Basit bir ifadenin / bildirimin yazmalarından sonraki durum (satırdaki sırayla)."""
        s = set(state)
        for n in walk(node):
            if n.type == "variable_declarator":
                name, v = text(n.child_by_field_name("name")), declared_value(n)
                if name in self.names:
                    # ilk değersiz bildirim: kullanılmadan önce atanmak zorunda
                    s.add(name) if v is None or self._literal(v, state) else s.discard(name)
        ws = writes(node)
        multi = {n for n, _ in ws if sum(1 for m, _ in ws if m == n) > 1}
        for name, n in ws:
            right = n.child_by_field_name("right") if n.type == "assignment_expression" else None
            op = text(n.child_by_field_name("operator")) if right is not None else ""
            ok = right is not None and name in self.names and name not in multi and (
                self._literal(right, state) and (op == "=" or name in state)) and \
                n.parent is not None and n.parent.type == "expression_statement"
            s.add(name) if ok else s.discard(name)
        return frozenset(s)

    @staticmethod
    def _join(a, b):
        return b if a is None else a if b is None else a & b

    # ---- yürüyüş

    def _run(self, n, state):
        if n is None or state is None or n.id in DEAD or n.type in COMMENTS:
            return state
        t = n.type
        if t == "block":
            for c in n.named_children:
                state = self._run(c, state)
                if state is None:
                    break
            return state
        if t in SIMPLE:
            inner = next((c for c in n.named_children if c.type in (
                "switch_expression", "switch_statement")), None)
            if inner is not None and t == "expression_statement":
                return self._run(inner, state)
            self._note(n, state)
            state = self._effects(n, state)
            return None if t in EXITS else state
        if t == "if_statement":
            cond = n.child_by_field_name("condition")
            cons, alt = n.child_by_field_name("consequence"), n.child_by_field_name("alternative")
            self._note(cond, state)
            state = self._effects(cond, state)
            if cons is not None and cons.id in DEAD:
                return self._run(alt, state) if alt is not None else state
            a = self._run(cons, state)
            if alt is not None and alt.id in DEAD:
                return a
            if alt is None and self.env.value(cond) is True:
                return a
            return self._join(a, self._run(alt, state) if alt is not None else state)
        # Buradan sonrası tutucu: içeride sabit olmayan yazma alan adlar baştan düşer
        low = frozenset(state - self._assigned(n))
        if t in LOOPS or t in TRIES or t in WRAPPERS or t in (
                "catch_clause", "finally_clause", "else_clause", "switch_expression",
                "switch_statement", "switch_block", "switch_body", "switch_block_statement_group",
                "switch_section", "switch_rule"):
            if t in ("switch_expression", "switch_statement"):
                out = self._switch(n, state, low)
                if out is not False:
                    return out
            for c in n.named_children:
                if c.type in COMMENTS:
                    continue
                if c.type == "block" or c.type in SIMPLE or c.type in LOOPS or c.type in TRIES \
                        or c.type in WRAPPERS or c.type.endswith(("_statement", "_clause", "_group",
                                                                  "_section", "_rule", "_block",
                                                                  "_body")):
                    # her parça kendi içinde yürür; yarıda kesilme / tekrar olabileceğinden
                    # içeride sabitlenen adlar dışarı taşınmaz
                    self._run(c, low)
                else:
                    self._note(c, low)
            return low
        self._note(n, low)
        return low

    def _switch(self, n, state, low):
        """Bütün grupları break / return ile biten ve default'u olan switch: grupların kesişimi.
        Emin olunamazsa False (tutucu yol)."""
        body = n.child_by_field_name("body")
        groups = [g for g in (body.named_children if body is not None else [])
                  if g.type in ("switch_block_statement_group", "switch_section")]
        if not groups or len(groups) != len([g for g in body.named_children if g.type not in COMMENTS]):
            return False
        out, has_default, prev = None, False, None
        head = n.child_by_field_name("condition") or n.child_by_field_name("value")
        self._note(head, state)
        state = self._effects(head, state)
        for g in groups:
            kids = [c for c in g.named_children if c.type not in COMMENTS]
            stmts = [c for c in kids if c.type in SIMPLE or c.type.endswith("_statement")
                     or c.type in ("block", "switch_expression")]
            has_default |= any(c.type == "default" or text(c) == "default" for c in g.children)
            # iç içe break (if içinde vb.) grubun ortasından çıkar: tutucu yola dön
            for s in stmts:
                if s.type != "break_statement" and any(
                        x.type == "break_statement" for x in walk(s)):
                    return False
            cur = self._join(state, prev)
            end = None
            for s in stmts:
                if s.type == "break_statement":
                    out = self._join(out, cur)
                    cur = None
                    break
                cur = self._run(s, cur)
                if cur is None:
                    break
            prev = cur
        out = self._join(out, prev)
        return out if has_default else self._join(out, state)


def analyze(method):
    env = ConstEnv(method)
    mark_dead(method, env)
    return env
