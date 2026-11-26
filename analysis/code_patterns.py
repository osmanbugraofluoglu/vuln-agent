"""
Kalıp tabanlı Java / C# kuralları (veri akışı gerekmez; tree-sitter AST'i üzerinde, regex
sadece metin sabitlerinin İÇİNE bakmak için). Kaynak -> hedef kuralları taint_engine.py'de.

| Tür | Bulgu (satır) |
|---|---|
| hardcodedSecret CWE-798 | adı şifre / anahtar / token olan değişken, alan, özellik ya da atamaya boş olmayan sabit metin; bağlantı metninde Password= / pwd=; getConnection(url, kullanıcı, "şifre"), new NetworkCredential(k, "şifre"), new PasswordAuthentication(k, "şifre"..); şifre adlı değerin sabit metinle karşılaştırılması (sabit metnin satırı) |

Ad kuralı (name_tokens): ad camelCase / _ ile parçalanır; parçalardan biri SECRET_WORDS'te ya da
art arda iki parça SECRET_PAIRS'te ise ad şifre adıdır. Son parça NOT_SECRET_LAST'taysa
(header, param, name, url ...) değer bir şifre değil, şifrenin ADI / yeridir: bulgu yok.
Değer: boş, yer tutucu (${..}, {{..}}, %..%) ya da adın kendisi ("password") ise bulgu yok.
"""

import re
from pathlib import Path

import csharp_flow
import java_flow

# ---------------------------------------------------------------- ortak: adlar ve değerler

SECRET_WORDS = {"password", "passwd", "pwd", "pass", "passphrase", "secret", "token",
                "apikey", "credential", "credentials"}
SECRET_PAIRS = {("api", "key"), ("private", "key"), ("access", "key"), ("secret", "key"),
                ("signing", "key"), ("encryption", "key"), ("client", "secret")}
NOT_SECRET_LAST = {"header", "param", "parameter", "name", "field", "label", "type", "url",
                   "uri", "path", "endpoint", "prefix", "suffix", "regex", "pattern", "length",
                   "len", "size", "expiry", "expires", "expiration", "ttl", "timeout", "file",
                   "env", "property", "prop", "column", "query", "message", "msg", "policy",
                   "validator", "encoder", "attempts", "count", "min", "max", "format",
                   "template", "placeholder", "hint", "route", "claim", "id", "key", "var",
                   "variable", "setting", "config", "location", "dir", "directory", "mode"}
CONN_RE = re.compile(r"(?i)(?:^|[;?&\s])(?:password|pwd)\s*=\s*([^;&\s\"'{}$%]+)")
PLACEHOLDER_RE = re.compile(r"^\s*(\$\{|#\{|\{\{|%[A-Za-z_]+%|<[^>]*>\s*$)")
_CAMEL = re.compile(r"[A-Z]+(?=[A-Z][a-z])|[A-Z]?[a-z]+|[A-Z]+|\d+")


def name_tokens(name):
    """"dbPassword" -> ["db", "password"], "API_KEY" -> ["api", "key"]."""
    return [t.lower() for part in re.split(r"[_\W]+", name or "") for t in _CAMEL.findall(part)]


def is_secret_name(name):
    toks = name_tokens(name)
    if not toks or toks[-1] in NOT_SECRET_LAST and (len(toks) < 2 or
                                                    (toks[-2], toks[-1]) not in SECRET_PAIRS):
        return False
    return any(t in SECRET_WORDS for t in toks) or any(p in SECRET_PAIRS for p in zip(toks, toks[1:]))


def is_secret_value(value, name=""):
    if value is None or not value.strip() or PLACEHOLDER_RE.match(value):
        return False
    return value.strip().lower().replace("_", "") not in {"".join(name_tokens(name))} | set(name_tokens(name))


def conn_password(value):
    """Bağlantı metninde (Password=..; / ?password=..) boş olmayan sabit şifre var mı."""
    return value is not None and CONN_RE.search(value) is not None


def _walk(node):
    stack = [node]
    while stack:
        n = stack.pop()
        yield n
        stack.extend(reversed(n.children))


def _text(node):
    return node.text.decode(errors="replace") if node is not None else ""


def _line(node):
    return node.start_point.row + 1


def _strip(node):
    while node is not None and node.type == "parenthesized_expression":
        node = node.named_children[0] if node.named_children else None
    return node


# ---------------------------------------------------------------- dil uyarlayıcıları

class Java:
    lang = "java"
    extensions = java_flow.JAVA_EXTENSIONS
    available = staticmethod(java_flow.available)
    parser = staticmethod(java_flow.parser)
    INVOCATION = "method_invocation"
    CREATION = "object_creation_expression"

    @staticmethod
    def literal(node):
        node = _strip(node)
        if node is None or node.type != "string_literal":
            return None
        return _text(node)[1:-1]

    @staticmethod
    def call_name(inv):
        return _text(inv.child_by_field_name("name"))

    @staticmethod
    def call_object(inv):
        return inv.child_by_field_name("object")

    @staticmethod
    def call_args(inv):
        return java_flow.call_args(inv)

    @staticmethod
    def creation_type(n):
        return _text(n.child_by_field_name("type")).split("<")[0].split(".")[-1]

    @staticmethod
    def expr_name(node):
        """Değerin adı: x -> x, this.x -> x, getPassword() -> getPassword."""
        node = _strip(node)
        if node is None:
            return None
        if node.type == "identifier":
            return _text(node)
        if node.type == "field_access":
            return _text(node.child_by_field_name("field"))
        if node.type == "method_invocation" and not java_flow.call_args(node):
            return _text(node.child_by_field_name("name"))
        return None

    @staticmethod
    def declarations(root):
        """(ad, değer düğümü) çiftleri: değişken / alan bildirimleri ve atamalar."""
        for n in _walk(root):
            if n.type == "variable_declarator":
                yield _text(n.child_by_field_name("name")), n.child_by_field_name("value")
            elif n.type == "assignment_expression" and _text(n.child_by_field_name("operator")) == "=":
                yield Java.expr_name(n.child_by_field_name("left")), n.child_by_field_name("right")

    @staticmethod
    def comparisons(root):
        """(sol, sağ) eşitlik karşılaştırmaları: a.equals(b), a.equalsIgnoreCase(b), a == b."""
        for n in _walk(root):
            if n.type == "method_invocation" and Java.call_name(n) in ("equals", "equalsIgnoreCase"):
                args = java_flow.call_args(n)
                if len(args) == 1 and n.child_by_field_name("object") is not None:
                    yield n.child_by_field_name("object"), args[0]

    @staticmethod
    def string_literals(root):
        return (n for n in _walk(root) if n.type in ("string_literal", "text_block"))

    # sabit şifre alan çağrılar: (nesne sonu, metot) / tür -> şifre argümanının sırası
    PASSWORD_CALLS = {("DriverManager", "getConnection"): 2}
    PASSWORD_CREATIONS = {"PasswordAuthentication": 1}


class CSharp:
    lang = "csharp"
    extensions = csharp_flow.CSHARP_EXTENSIONS
    available = staticmethod(csharp_flow.available)
    parser = staticmethod(csharp_flow.parser)
    INVOCATION = "invocation_expression"
    CREATION = "object_creation_expression"

    @staticmethod
    def literal(node):
        node = _strip(node)
        if node is None or node.type not in ("string_literal", "verbatim_string_literal"):
            return None
        t = _text(node)
        return t[2:-1] if t.startswith("@") else t[1:-1]

    @staticmethod
    def call_name(inv):
        return csharp_flow.call_name(inv)

    @staticmethod
    def call_object(inv):
        return csharp_flow.call_object(inv)

    @staticmethod
    def call_args(inv):
        return [a for a in csharp_flow.call_args(inv) if a is not None]

    @staticmethod
    def creation_type(n):
        return csharp_flow._unwrap_type_name(n.child_by_field_name("type")) or ""

    @staticmethod
    def expr_name(node):
        node = _strip(node)
        if node is None:
            return None
        if node.type == "identifier":
            return _text(node)
        if node.type == "member_access_expression":
            return _text(node.child_by_field_name("name"))
        return None

    @staticmethod
    def declarations(root):
        for n in _walk(root):
            if n.type == "variable_declarator":
                kids = n.children
                eq = next((i for i, c in enumerate(kids) if c.type == "="), None)
                val = next((c for c in kids[eq + 1:] if c.is_named), None) if eq is not None else None
                yield _text(n.child_by_field_name("name")), val
            elif n.type == "property_declaration":
                yield _text(n.child_by_field_name("name")), n.child_by_field_name("value")
            elif n.type == "assignment_expression" and _text(n.child_by_field_name("operator")) == "=":
                yield CSharp.expr_name(n.child_by_field_name("left")), n.child_by_field_name("right")

    @staticmethod
    def comparisons(root):
        for n in _walk(root):
            if n.type == "binary_expression" and _text(n.child_by_field_name("operator")) in ("==", "!="):
                yield n.child_by_field_name("left"), n.child_by_field_name("right")
            elif n.type == "invocation_expression" and CSharp.call_name(n) == "Equals":
                args = CSharp.call_args(n)
                obj = CSharp.call_object(n)
                if len(args) == 1 and obj is not None:
                    yield obj, args[0]
                elif len(args) >= 2:                      # string.Equals(a, b)
                    yield args[0], args[1]

    @staticmethod
    def string_literals(root):
        return (n for n in _walk(root) if n.type in ("string_literal", "verbatim_string_literal"))

    PASSWORD_CALLS = {}
    PASSWORD_CREATIONS = {"NetworkCredential": 1}


# ---------------------------------------------------------------- CWE-798

SECRET_FIX = ("Şifre / anahtar koddan çıkarılmalı; ortam değişkeni, gizli anahtar kasası "
              "(vault / secret manager) ya da yapılandırma dosyası (kaynak kontrolü dışında) "
              "kullanılmalı")


def _secret_literal(L, node):
    """Düğüm (ya da "..".toCharArray()) boş olmayan bir sabit metinse metni."""
    node = _strip(node)
    if node is not None and node.type == L.INVOCATION and L.call_name(node) == "toCharArray":
        node = L.call_object(node)
    return L.literal(node)


def hardcoded_secrets(L, root):
    out = []
    for name, val in L.declarations(root):
        lit = L.literal(val)
        if name and is_secret_name(name) and is_secret_value(lit, name):
            out.append((_line(val), f"'{name}' adlı değere kodda sabit bir şifre / anahtar "
                                    f"yazılmış"))
    for a, b in L.comparisons(root):
        for x, y in ((a, b), (b, a)):
            name, lit = L.expr_name(x), L.literal(y)
            if name and is_secret_name(name) and is_secret_value(lit, name):
                out.append((_line(y), f"'{name}' kodda sabit bir metinle karşılaştırılıyor "
                                      f"(gömülü şifre / arka kapı)"))
    for n in _walk(root):
        if n.type == L.INVOCATION:
            obj = L.call_object(n)
            key = (_text(obj).split(".")[-1] if obj is not None else "", L.call_name(n))
            i = L.PASSWORD_CALLS.get(key)
            args = L.call_args(n)
            if i is not None and i < len(args) and is_secret_value(_secret_literal(L, args[i])):
                out.append((_line(args[i]), f"{key[0]}.{key[1]}() çağrısına şifre sabit metin "
                                            f"olarak veriliyor"))
        elif n.type == L.CREATION:
            typ = L.creation_type(n)
            i = L.PASSWORD_CREATIONS.get(typ)
            args = L.call_args(n)
            if i is not None and i < len(args) and is_secret_value(_secret_literal(L, args[i])):
                out.append((_line(args[i]), f"new {typ}() şifresi sabit metin olarak veriliyor"))
    for n in L.string_literals(root):
        if conn_password(L.literal(n) if n.type != "text_block" else _text(n)):
            out.append((_line(n), "Bağlantı metninde sabit şifre (Password= / pwd=) var"))
    return [(line, f"{msg}; kodu / derlenmiş dosyayı gören herkes bu değere erişir. {SECRET_FIX}.")
            for line, msg in out]


# ---------------------------------------------------------------- tarama

RULES = [("hardcodedSecret", hardcoded_secrets)]


def _files(target: Path, exts):
    if target.is_file():
        return [target] if target.suffix in exts else []
    return sorted(p for p in target.rglob("*") if p.suffix in exts)


def scan(target: Path) -> list:
    """Hedefteki .java ve .cs dosyalarında kalıp kurallarını çalıştırır. Dönen: scan.py'nin
    pattern bulgularıyla aynı yapıda kayıtlar (+ language, function=None: context.py doldurur)."""
    out = []
    for L in (Java, CSharp):
        if not L.available():
            continue
        for path in _files(Path(target), L.extensions):
            try:
                tree = L.parser().parse(path.read_bytes())
            except OSError:
                continue
            seen = set()
            for type_, rule in RULES:
                for line, msg in rule(L, tree.root_node):
                    if (line, type_) in seen:
                        continue
                    seen.add((line, type_))
                    out.append({"file": path.as_posix(), "line": line, "function": None,
                                "type": type_, "message": msg, "language": L.lang})
    return out
