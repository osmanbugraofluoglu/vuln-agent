"""
C# kuralları (tree-sitter-c-sharp ile; regex değil): kaynak -> akış / birleştirme -> hedef.
Motor: taint_engine.py (Java ile ortak). Burada her açık türü için hedef ve temizleyici tablosu.

Kaynaklar (csharp_flow.py): metot parametreleri (sayı / bool olmayanlar), Request.Query /
Form / Headers / Cookies ..., [FromQuery] vb. ve controller action parametreleri, Main args,
Console.ReadLine. Akış: atama, +, +=, $"..{x}..", string.Format / Concat / Join,
StringBuilder.Append..., değeri taşıyan çağrılar (Trim, Replace, ToString ...).

| Tür | Hedef (satır = kirli verinin verildiği API) | Temizleyici |
|---|---|---|
| sqlInjection CWE-89 | new SqlCommand(sql, ..) ve diğer *Command / *DataAdapter, cmd.CommandText = sql, FromSqlRaw / ExecuteSqlRaw / SqlQueryRaw | sabit metin + SqlParameter / Parameters.Add; int.Parse, Convert.ToInt32, int.TryParse(x, out y); izin listesi Liste.Contains(v) ? v : "sabit" |
| commandInjection CWE-78 | Process.Start(dosya, argümanlar), new ProcessStartInfo(dosya, argümanlar), psi.FileName / psi.Arguments = .., Process.Start(psi) (psi nesne başlatıcısıyla kurulduysa) | program sabit ve kabuk değilse Arguments / ArgumentList (argüman enjeksiyonu, ayrı CWE); regex / izin listesi doğrulaması |

ExecuteReader / NonQuery / Scalar SQL metni almaz: SQL bulgusu metnin verildiği satırda.
Parametresi hedefe oluşturularak giden metodun HER çağıranı açıkça temiz değer veriyorsa
bulgu çıkmaz (taint_engine, Lang.clean_callers).
"""

import re
from pathlib import Path

import call_targets
import const_flow
import csharp_flow
import taint_engine
from csharp_flow import (PASSTHROUGH, _text, _unwrap_type_name, _walk, base_name, call_args,
                         call_line, call_name, call_object, is_build, is_sanitizer_call,
                         is_source_call, mentions)
from taint_engine import Rule, is_shell

# ---------------------------------------------------------------- AST yardımcıları


def _line(node):
    return node.start_point.row + 1


def _strip(node):
    while node is not None and node.type == "parenthesized_expression":
        node = node.named_children[0] if node.named_children else None
    return node


def literal(node):
    """Sabit metin ise içeriği, değilse None (normal ve @"..." metinler)."""
    node = _strip(node)
    if node is None or node.type not in ("string_literal", "verbatim_string_literal"):
        return None
    t = _text(node)
    return t[2:-1] if t.startswith("@") else t[1:-1]


def _nodes(fl, *types):
    """Metodun (ölü olmayan) bu türden düğümleri; metot başına bir kez gezilir."""
    cache = fl.__dict__.setdefault("_node_cache", {})
    if types not in cache:
        cache[types] = [n for n in const_flow.live_walk(fl.body) if n.type in types]
    return cache[types]


def has_unknown_call(expr, clean_calls=()):
    """İfadede sonucu izlenmeyen bir çağrı var mı (Normalize(x), BuildFilter(x) ...)?
    Kaynak, sayıya çeviren, değeri taşıyan (Trim, Format ...) ve kuralın bilinen temizleyici
    çağrıları (HtmlEncode, GetFileName ...) bilinir."""
    stack = [expr] if expr is not None else []
    while stack:
        n = stack.pop()
        if n.type == "invocation_expression" and not (
                is_source_call(n) or is_sanitizer_call(n) or call_name(n) in PASSTHROUGH
                or call_name(n) in clean_calls):
            return True
        stack.extend(n.named_children)
    return False


def _class_of(node):
    n = node.parent
    while n is not None and n.type not in csharp_flow.TYPE_DECLS:
        n = n.parent
    return n


def typed_vars(fl):
    """Yeni kurallar için: parametre, yerel değişken ve sınıf alanı türleri ve (varsa) ilk
    değerini veren nesne oluşturma. {ad: (tür, new T(..) düğümü ya da None)}; var x = new T()
    -> T."""
    out = {}
    decls = []
    cls = _class_of(fl.node)
    body = cls.child_by_field_name("body") if cls is not None else None
    for f in const_flow.members(body):
        if f.type == "field_declaration":
            decls += [c for c in f.named_children if c.type == "variable_declaration"]
    decls += _nodes(fl, "variable_declaration")
    for vd in decls:
        typ = _unwrap_type_name(vd.child_by_field_name("type"))
        for d in vd.named_children:
            if d.type != "variable_declarator" or d.child_by_field_name("name") is None:
                continue
            init = next((c for c in d.named_children if c.type == "object_creation_expression"), None)
            t = _unwrap_type_name(init.child_by_field_name("type")) if (
                typ in (None, "var") and init is not None) else typ
            out[_text(d.child_by_field_name("name"))] = (t, init)
    plist = fl.node.child_by_field_name("parameters")
    for p in (plist.named_children if plist is not None else []):
        if p.type == "parameter" and p.child_by_field_name("name") is not None:
            out[_text(p.child_by_field_name("name"))] = (
                _unwrap_type_name(p.child_by_field_name("type")), None)
    return out


def receiver(obj, types):
    """Çağrının nesnesi: (tür, new T(..) düğümü). new T(..).M() ya da değişken / alan."""
    o = _strip(obj)
    if o is None:
        return None, None
    if o.type == "object_creation_expression":
        return _unwrap_type_name(o.child_by_field_name("type")), o
    return types.get(base_name(o) or "", (None, None))


# ---------------------------------------------------------------- doğrulama (temizleyici)

def _op(node):
    return _text(node.child_by_field_name("operator")) if node is not None else ""


def _not_operand(node):
    node = _strip(node)
    if node is not None and node.type == "prefix_unary_expression" and node.children and \
            _text(node.children[0]) == "!":
        return node.named_children[0] if node.named_children else None
    return None


def validates(node, rule):
    """Koşul DOĞRU ise değeri sabit bir kümeden / desene uyan değişkenler."""
    node = _strip(node)
    if node is None:
        return set()
    if node.type == "binary_expression":
        left, right = node.child_by_field_name("left"), node.child_by_field_name("right")
        op = _op(node)
        if op == "&&":
            return validates(left, rule) | validates(right, rule)
        if op == "||":
            return validates(left, rule) & validates(right, rule)
        if op == "==":
            if literal(right) is not None and base_name(left):
                return {base_name(left)}
            if literal(left) is not None and base_name(right):
                return {base_name(right)}
        return set()
    if node.type == "member_access_expression" and \
            _text(node.child_by_field_name("name")) == "Success":   # Regex.Match(x, re).Success
        node = _strip(node.child_by_field_name("expression"))
        if node is not None and node.type == "invocation_expression" and \
                call_name(node) == "Match" and call_args(node):
            return {base_name(call_args(node)[0])} - {None}
        return set()
    if node.type != "invocation_expression":
        return set()
    name, obj, args = call_name(node), call_object(node), call_args(node)
    if name == "IsMatch" and args:                     # Regex.IsMatch(x, re) / desen.IsMatch(x)
        return {base_name(args[0])} - {None}
    if name in ("Contains", "ContainsKey") and args:   # izinli.Contains(x)
        return {base_name(args[0])} - {None}
    if name in rule.validators and args:               # türe özel doğrulayıcı(x)
        return {base_name(args[0])} - {None}
    if name == "Equals" and args and obj is not None:
        if literal(obj) is not None:
            return {base_name(args[0])} - {None}
        if literal(args[0]) is not None:
            return {base_name(obj)} - {None}
    if rule.path_guard and name == "StartsWith" and obj is not None:
        return {("path", base_name(obj))} - {("path", None)}
    return set()


def guard_failed(node, rule):
    """Koşul YANLIŞ ise doğrulanmış olan değişkenler (if (koşul) { throw / return } sonrası)."""
    node = _strip(node)
    inner = _not_operand(node)
    if inner is not None:
        return validates(inner, rule)
    if node is not None and node.type == "binary_expression":
        op = _op(node)
        if op == "||":
            return guard_failed(node.child_by_field_name("left"), rule) | \
                guard_failed(node.child_by_field_name("right"), rule)
        if op == "!=":
            left, right = node.child_by_field_name("left"), node.child_by_field_name("right")
            if literal(right) is not None and base_name(left):
                return {base_name(left)}
            if literal(left) is not None and base_name(right):
                return {base_name(right)}
    return set()


def _exits(stmt):
    if stmt is None:
        return False
    if stmt.type in ("throw_statement", "return_statement"):
        return True
    if stmt.type == "block":
        kids = [c for c in stmt.named_children if c.type != "comment"]
        return bool(kids) and kids[-1].type in ("throw_statement", "return_statement")
    return False


def _normalized(fl, var):
    for d in _nodes(fl, "variable_declarator", "assignment_expression"):
        target = d.child_by_field_name("name") or d.child_by_field_name("left")
        if _text(target) == var and any(n in _text(d) for n in taint_engine.NORMALIZERS):
            return True
    return False


def _resolve(fl, names):
    out = set()
    for v in names:
        if isinstance(v, tuple):
            if _normalized(fl, v[1]):
                out.add(v[1])
        elif v:
            out.add(v)
    return out


def validations(fl, rule):
    sanitized, regions = set(), []
    for n in _nodes(fl, "if_statement"):
        cond, cons = n.child_by_field_name("condition"), n.child_by_field_name("consequence")
        if _exits(cons):
            sanitized |= _resolve(fl, guard_failed(cond, rule))
        if cons is not None:
            for v in _resolve(fl, validates(cond, rule)):
                regions.append((_line(cons), cons.end_point.row + 1, v))
    for n in _nodes(fl, "conditional_expression"):
        cons = n.child_by_field_name("consequence")
        for v in _resolve(fl, validates(n.child_by_field_name("condition"), rule)):
            if cons is not None and set(mentions(cons)) <= {v}:
                regions.append((_line(cons), cons.end_point.row + 1, v))
    if rule.newline_clean:
        sanitized |= newline_vars(fl)
    if rule.relative_guard:
        regions += taint_engine.cut_writes(taint_engine.relative_regions(
            _nodes(fl, "if_statement", "conditional_expression"), _exits, mentions), fl.body)
    return sanitized, regions


LANG = taint_engine.Lang(mentions, is_build, call_name, call_args, call_line,
                         validations=validations, has_unknown_call=has_unknown_call,
                         clean_callers=True, numeric_guard=True,
                         returns=csharp_flow.method_returns, ret_call=csharp_flow.ret_call,
                         numeric_return=csharp_flow.numeric_return)

# ---------------------------------------------------------------- hedef tabloları

SQL_FIX = "Parametreli sorgu (@ad + SqlParameter / Parameters.Add) kullanılmalı"


# Dapper (IDbConnection uzantıları): ilk argüman SQL
DAPPER_METHODS = {m + s for m in ("Query", "QueryFirst", "QueryFirstOrDefault", "QuerySingle",
                                  "QuerySingleOrDefault", "QueryMultiple", "Execute",
                                  "ExecuteScalar", "ExecuteReader")
                  for s in ("", "Async")}


def sql_sinks(fl):
    out = [(line, f"{sink} hedefine", expr) for line, sink, expr in fl.sql_sinks()]
    types = typed_vars(fl)
    for inv in fl.invocations():
        obj, args = call_object(inv), call_args(inv)
        if call_name(inv) in DAPPER_METHODS and obj is not None and args and args[0] is not None:
            typ, _ = receiver(obj, types)
            if (typ or "").endswith("Connection"):
                out.append((call_line(inv), f"Dapper {call_name(inv)} hedefine", args[0]))
    return out


def _initializer(creation):
    """new T { A = x, B = y } -> {"A": x, "B": y}."""
    init = next((c for c in creation.named_children if c.type == "initializer_expression"), None)
    out = {}
    for a in (init.named_children if init is not None else []):
        if a.type == "assignment_expression":
            out[_text(a.child_by_field_name("left"))] = a.child_by_field_name("right")
    return out


def _psi_parts(file_expr, args_expr):
    """ProcessStartInfo'nun tehlikeli parçaları: dosya adı sabit değilse o; argümanlar, dosya
    bir kabuksa ya da bilinmiyorsa (sabit, kabuk olmayan programın argümanları ayrı CWE)."""
    parts = []
    if file_expr is not None and literal(file_expr) is None:
        parts.append(file_expr)
    if args_expr is not None and (file_expr is None or literal(file_expr) is None
                                  or is_shell(literal(file_expr))):
        parts.append(args_expr)
    return parts


def _psi_creations(fl):
    """Bu metotta ProcessStartInfo'su kurulan değişkenler: {değişken: (dosya, argümanlar,
    başlatıcı mı)}."""
    out = {}
    for d in _nodes(fl, "variable_declarator"):
        nm = d.child_by_field_name("name")
        val = next((c for c in d.named_children if c.type == "object_creation_expression"), None)
        if nm is None or val is None or \
                _unwrap_type_name(val.child_by_field_name("type")) != "ProcessStartInfo":
            continue
        args, init = call_args(val), _initializer(val)
        out[_text(nm)] = (args[0] if args else init.get("FileName"),
                          args[1] if len(args) > 1 else init.get("Arguments"), bool(init))
    return out


def command_sinks(fl):
    out = []
    psis = _psi_creations(fl)
    for n in _nodes(fl, "object_creation_expression"):
        if _unwrap_type_name(n.child_by_field_name("type")) == "ProcessStartInfo":
            args = call_args(n)
            if args:
                out += [(_line(n), "new ProcessStartInfo hedefine", p)
                        for p in _psi_parts(args[0], args[1] if len(args) > 1 else None)]
    for n in _nodes(fl, "assignment_expression"):
        left = n.child_by_field_name("left")
        if left is None or left.type != "member_access_expression" or \
                (n.parent is not None and n.parent.type == "initializer_expression"):
            continue
        prop = _text(left.child_by_field_name("name"))
        right = n.child_by_field_name("right")
        if prop == "FileName":
            out += [(_line(n), "ProcessStartInfo.FileName hedefine", p)
                    for p in _psi_parts(right, None)]
        elif prop == "Arguments":
            owner = psis.get(base_name(left.child_by_field_name("expression")) or "")
            file_expr = owner[0] if owner else None
            if file_expr is None or literal(file_expr) is None or is_shell(literal(file_expr)):
                out.append((_line(n), "ProcessStartInfo.Arguments hedefine", right))
    for inv in fl.invocations():
        obj = call_object(inv)
        if call_name(inv) != "Start" or obj is None or _text(obj).split(".")[-1] != "Process":
            continue
        args = call_args(inv)
        if len(args) >= 2:
            out += [(call_line(inv), "Process.Start hedefine", p) for p in _psi_parts(args[0], args[1])]
        elif len(args) == 1 and args[0] is not None:
            a = _strip(args[0])
            if a.type == "object_creation_expression":     # Process.Start(new ProcessStartInfo {..})
                init = _initializer(a)
                parts = _psi_parts(init.get("FileName"), init.get("Arguments")) if init else []
            elif a.type == "identifier" and a.text.decode() in psis:
                f, ar, from_init = psis[a.text.decode()]
                parts = _psi_parts(f, ar) if from_init else []  # kurucu argümanları orada raporlanır
            elif a.type == "identifier":
                parts = []                                     # dışarıda kurulmuş psi: bilinmiyor
            else:
                parts = [a]                                    # Process.Start(dosya)
            out += [(call_line(inv), "Process.Start hedefine", p) for p in parts]
    return out


# File.<işlem>(yol, ...) / Directory.<işlem>(yol): yolu ilk argümanda (Copy / Move: ilk iki)
FILE_OPS = {"ReadAllText", "ReadAllBytes", "ReadAllLines", "ReadLines", "OpenRead", "OpenText",
            "Open", "OpenWrite", "Create", "CreateText", "WriteAllText", "WriteAllBytes",
            "WriteAllLines", "AppendAllText", "AppendAllLines", "AppendText", "Delete", "Copy",
            "Move", "Replace", "ReadAllTextAsync", "ReadAllBytesAsync", "ReadAllLinesAsync",
            "WriteAllTextAsync", "WriteAllBytesAsync"}
DIRECTORY_OPS = {"GetFiles", "EnumerateFiles", "GetDirectories", "EnumerateDirectories",
                 "Delete", "CreateDirectory"}
# new T(yol, ...): dosyayı açan sınıflar (Path.Combine / FileInfo hedef değil, yolu taşır)
FILE_STREAMS = {"FileStream", "StreamReader", "StreamWriter"}
# Controller yanıtı olarak dosya gönderen çağrılar: PhysicalFile(yol, ...)
FILE_RESULTS = {"PhysicalFile"}


def path_sinks(fl):
    out = []
    for inv in fl.invocations():
        obj, args, name = call_object(inv), call_args(inv), call_name(inv)
        if not args or args[0] is None:
            continue
        owner = _text(obj).split(".")[-1] if obj is not None else ""
        if (owner == "File" and name in FILE_OPS) or (owner == "Directory" and name in DIRECTORY_OPS):
            n = 2 if name in ("Copy", "Move", "Replace") else 1
            out += [(call_line(inv), f"{owner}.{name} hedefine", a) for a in args[:n] if a is not None]
        elif obj is None and name in FILE_RESULTS:
            out.append((call_line(inv), f"{name} hedefine", args[0]))
    types = typed_vars(fl)
    for n in _nodes(fl, "object_creation_expression"):
        typ = _unwrap_type_name(n.child_by_field_name("type"))
        args = call_args(n)
        if typ in FILE_STREAMS and args and args[0] is not None and not _is_stream(args[0], types):
            out.append((_line(n), f"new {typ} hedefine", args[0]))
    return out


# Dosyayı açmayan ama yolu kullanan çağrılar ve dosya nesneleri (Rule.objects: asıl hedefe gitmese de)
FILE_CHECKS = {"Exists", "GetAttributes", "SetAttributes", "GetCreationTime", "GetLastWriteTime",
               "GetLastAccessTime", "SetLastWriteTime", "SetCreationTime", "ReadLinesAsync",
               "AppendAllTextAsync", "AppendAllLinesAsync", "OpenHandle", "Encrypt", "Decrypt"}
FILE_OBJECTS = {"FileInfo", "DirectoryInfo"}


def path_objects(fl):
    """new FileInfo / DirectoryInfo(..) ve File.Exists gibi denetim çağrıları."""
    out = []
    for inv in fl.invocations():
        obj, args = call_object(inv), call_args(inv)
        owner = _text(obj).split(".")[-1] if obj is not None else ""
        if owner in ("File", "Directory") and args and args[0] is not None and                 call_name(inv) in FILE_CHECKS:
            names = {m for m in mentions(args[0]) if not m.startswith("<")}
            out.append((call_line(inv), f"{owner}.{call_name(inv)} hedefine", args[0], inv, names))
    for n in _nodes(fl, "object_creation_expression", "implicit_object_creation_expression"):
        lst = n.child_by_field_name("arguments") or next(
            (c for c in n.named_children if c.type == "argument_list"), None)
        args = csharp_flow._arg_exprs(lst)
        typ = _unwrap_type_name(n.child_by_field_name("type")) if \
            n.type == "object_creation_expression" else const_flow.declared_type(n.parent) \
            if n.parent.type == "variable_declarator" else None
        if typ not in FILE_OBJECTS or not args or args[0] is None:
            continue
        seeds, p = set(), n.parent
        while p is not None and not p.type.endswith(("_statement", "block", "_clause")):
            if p.type == "variable_declarator":
                seeds.add(_text(p.child_by_field_name("name")))
            elif p.type == "assignment_expression":
                seeds.add(base_name(p.child_by_field_name("left")))
            p = p.parent
        seeds -= {None}
        refs = [n] if n.parent.type == "member_access_expression" else [
            x for x in _nodes(fl, "identifier") if _text(x) in seeds and
            x.parent.type not in ("variable_declarator", "assignment_expression")]
        if refs and all(x.parent.type == "member_access_expression" and
                        _text(x.parent.child_by_field_name("name")) == "Name" for x in refs):
            continue   # sadece dosya adı alınıyor
        out.append((_line(n), f"new {typ} hedefine", args[0], n, seeds))
    return out


def _is_stream(expr, types):
    """new StreamReader(akış): argüman yol değil, akış (Request.Body, x.InputStream, Stream
    türünde değişken, new MemoryStream(..))."""
    e = _strip(expr)
    if e is None:
        return False
    if e.type == "member_access_expression":
        return _text(e.child_by_field_name("name")) in ("Body", "InputStream", "BaseStream")
    if e.type == "object_creation_expression":
        return (_unwrap_type_name(e.child_by_field_name("type")) or "").endswith("Stream")
    if e.type == "identifier":
        return (types.get(_text(e), (None, None))[0] or "").endswith("Stream")
    return False


# HTML'i kodlamadan yazan / işaretleyen çağrılar: (nesne, metot) -> ilk argüman
RAW_HTML_CALLS = {("Html", "Raw"), ("Response", "Write"), ("Response", "WriteAsync")}
RAW_HTML_TYPES = {"HtmlString", "MarkupString"}  # new HtmlString(x)
RESPONSE_TYPES = {"HttpResponse", "HttpResponseBase", "HttpResponseWrapper"}
HTML_ENCODERS = {"Encode", "HtmlEncode", "HtmlAttributeEncode", "JavaScriptStringEncode",
                 "UrlEncode"}


def is_response(obj):
    """Response ya da HttpResponse(Base) türünde değişken / alan."""
    if obj is None:
        return False
    name = _text(obj).split(".")[-1]
    return name == "Response" or (
        (obj.type == "identifier" or _text(obj) == "this." + name) and
        csharp_flow.declared_name_type(obj, name) in RESPONSE_TYPES)


def _is_html_type(node):
    t = literal(node)
    return t is not None and "html" in t.lower()


def xss_sinks(fl):
    out = []
    for inv in fl.invocations():
        obj, args, name = call_object(inv), call_args(inv), call_name(inv)
        if not args or args[0] is None:
            continue
        owner = _text(obj).split(".")[-1] if obj is not None else ""
        if (owner, name) in RAW_HTML_CALLS:
            out.append((call_line(inv), f"{owner}.{name} hedefine", args[0]))
        elif ("Response", name) in RAW_HTML_CALLS and is_response(obj):
            out.append((call_line(inv), f"Response.{name} hedefine", args[0]))
        elif name == "Content" and (obj is None or owner in ("this", "base")) and \
                any(_is_html_type(a) for a in args[1:]):
            out.append((call_line(inv), 'Content(..., "text/html") hedefine', args[0]))
    for n in _nodes(fl, "object_creation_expression"):
        typ = _unwrap_type_name(n.child_by_field_name("type"))
        args = call_args(n)
        if typ in RAW_HTML_TYPES and args and args[0] is not None:
            out.append((_line(n), f"new {typ} hedefine", args[0]))
        elif typ == "ContentResult":
            init = _initializer(n)
            if init.get("Content") is not None and _is_html_type(init.get("ContentType")):
                out.append((_line(n), "ContentResult.Content (text/html) hedefine", init["Content"]))
    return out


# Seri durumdan çıkarma: her zaman tehlikeli biçimlendiriciler ve tür çözücüyle kurulmuş
# JavaScriptSerializer (new JavaScriptSerializer(new SimpleTypeResolver()))
DESERIALIZER_TYPES = {"BinaryFormatter", "SoapFormatter", "NetDataContractSerializer",
                      "LosFormatter", "ObjectStateFormatter"}
RESOLVER_SERIALIZERS = {"JavaScriptSerializer"}
DESERIALIZE_METHODS = {"Deserialize", "UnsafeDeserialize", "ReadObject", "DeserializeObject"}


def deserialization_sinks(fl):
    types = typed_vars(fl)
    out = []
    for inv in fl.invocations():
        obj, args = call_object(inv), call_args(inv)
        if call_name(inv) not in DESERIALIZE_METHODS or obj is None or not args or args[0] is None:
            continue
        typ, creation = receiver(obj, types)
        if typ in DESERIALIZER_TYPES or (typ in RESOLVER_SERIALIZERS and creation is not None
                                         and call_args(creation)):
            out.append((call_line(inv), f"{typ}.{call_name(inv)} hedefine", args[0]))
    return out


# XXE
XML_DOCUMENT_TYPES = {"XmlDocument", "XmlDataDocument"}
XML_LOAD_METHODS = {"Load", "LoadXml"}


def _declared_name(creation):
    """var x = new T(..) -> x (değilse None)."""
    p = creation.parent
    while p is not None and p.type in ("parenthesized_expression", "equals_value_clause"):
        p = p.parent
    if p is not None and p.type == "variable_declarator" and p.child_by_field_name("name") is not None:
        return _text(p.child_by_field_name("name"))
    return None


def _props(fl, var, creation):
    """Nesneye başlatıcıyla ({ A = x }) ve var.A = x atamasıyla verilen özellikler: {A: metin}."""
    out = {k: _text(v) for k, v in (_initializer(creation).items() if creation is not None else [])}
    if var:
        for n in _nodes(fl, "assignment_expression"):
            left = n.child_by_field_name("left")
            if left is not None and left.type == "member_access_expression" and \
                    _text(left.child_by_field_name("expression")) == var:
                out[_text(left.child_by_field_name("name"))] = _text(n.child_by_field_name("right"))
    return {k: v.replace(" ", "") for k, v in out.items()}


def xxe_sinks(fl):
    """XmlDocument.Load / LoadXml (XmlResolver = null yapılmamışsa), XmlReader.Create(girdi,
    ayarlar) (ayarlarda DtdProcessing.Parse ve XmlResolver null değilse), new XmlTextReader(girdi)
    (DtdProcessing Prohibit / Ignore ya da XmlResolver = null yapılmamışsa)."""
    types = typed_vars(fl)
    out = []
    for inv in fl.invocations():
        obj, args, name = call_object(inv), call_args(inv), call_name(inv)
        if obj is None or not args or args[0] is None:
            continue
        if name in XML_LOAD_METHODS:
            typ, creation = receiver(obj, types)
            var = base_name(_strip(obj)) if _strip(obj).type != "object_creation_expression" else None
            if typ in XML_DOCUMENT_TYPES and _props(fl, var, creation).get("XmlResolver") != "null":
                out.append((call_line(inv), f"{typ}.{name} hedefine", args[0]))
        elif name == "Create" and _text(obj).split(".")[-1] == "XmlReader" and len(args) >= 2:
            s = _strip(args[1])
            if s is None:
                continue
            if s.type == "object_creation_expression":
                props = _props(fl, None, s)
            else:
                props = _props(fl, base_name(s), types.get(base_name(s) or "", (None, None))[1])
            if props.get("DtdProcessing", "").endswith("DtdProcessing.Parse") and \
                    props.get("XmlResolver") != "null":
                out.append((call_line(inv), "XmlReader.Create (DtdProcessing.Parse) hedefine",
                            args[0]))
    for n in _nodes(fl, "object_creation_expression"):
        args = call_args(n)
        if _unwrap_type_name(n.child_by_field_name("type")) != "XmlTextReader" or not args or \
                args[0] is None:
            continue
        props = _props(fl, _declared_name(n), n)
        if not (props.get("DtdProcessing", "").endswith(("DtdProcessing.Prohibit", "DtdProcessing.Ignore"))
                or props.get("XmlResolver") == "null"):
            out.append((_line(n), "new XmlTextReader hedefine", args[0]))
    return out


# SSRF
HTTP_CLIENT_METHODS = {"GetAsync", "GetStringAsync", "GetByteArrayAsync", "GetStreamAsync",
                       "PostAsync", "PutAsync", "PatchAsync", "DeleteAsync", "GetFromJsonAsync",
                       "PostAsJsonAsync", "PutAsJsonAsync"}
WEB_CLIENT_METHODS = {"DownloadString", "DownloadData", "DownloadFile", "OpenRead", "UploadString",
                      "UploadData", "UploadValues", "DownloadStringTaskAsync",
                      "DownloadDataTaskAsync", "DownloadFileTaskAsync", "OpenReadTaskAsync",
                      "UploadStringTaskAsync"}
WEB_REQUEST_CREATE = {("WebRequest", "Create"), ("WebRequest", "CreateHttp"),
                      ("HttpWebRequest", "Create"), ("HttpWebRequest", "CreateHttp")}


def ssrf_sinks(fl):
    types = typed_vars(fl)
    out = []
    for inv in fl.invocations():
        obj, args, name = call_object(inv), call_args(inv), call_name(inv)
        if obj is None or not args or args[0] is None:
            continue
        typ, _ = receiver(obj, types)
        if name in HTTP_CLIENT_METHODS and (typ == "HttpClient" or _text(obj).endswith("CreateClient()")):
            out.append((call_line(inv), f"HttpClient.{name} hedefine", args[0]))
        elif name in WEB_CLIENT_METHODS and typ == "WebClient":
            out.append((call_line(inv), f"WebClient.{name} hedefine", args[0]))
        elif (_text(obj).split(".")[-1], name) in WEB_REQUEST_CREATE:
            out.append((call_line(inv), f"{_text(obj).split('.')[-1]}.{name} hedefine", args[0]))
    for n in _nodes(fl, "object_creation_expression"):
        args = call_args(n)
        if _unwrap_type_name(n.child_by_field_name("type")) == "HttpRequestMessage" and \
                len(args) >= 2 and args[1] is not None:
            out.append((_line(n), "new HttpRequestMessage hedefine", args[1]))
    return out


# Açık yönlendirme
REDIRECT_METHODS = {"Redirect", "RedirectPermanent", "RedirectPreserveMethod",
                    "RedirectPermanentPreserveMethod"}       # controller (this / base / nesnesiz)
REDIRECT_RESULTS = {"RedirectResult"}


def leading_literal(expr):
    """"a" + x -> "a"; $"a{x}" -> "a" (en soldaki parça sabit metinse)."""
    e = _strip(expr)
    while e is not None and e.type == "binary_expression" and _op(e) == "+":
        e = _strip(e.child_by_field_name("left"))
    if e is not None and e.type == "interpolated_string_expression":
        first = next((c for c in e.named_children), None)
        return _text(first) if first is not None and first.type == "string_content" else None
    return literal(e)


def redirect_sinks(fl):
    """Redirect(x) / RedirectPermanent(x) (controller), Response.Redirect(x),
    new RedirectResult(x). LocalRedirect hedef değil. Adres sabit bir yerel yolla / sabit hostla
    başlıyorsa hedef değil (taint_engine.fixed_target)."""
    out = []
    for inv in fl.invocations():
        obj, args, name = call_object(inv), call_args(inv), call_name(inv)
        if not args or args[0] is None:
            continue
        owner = _text(obj).split(".")[-1] if obj is not None else ""
        if name in REDIRECT_METHODS and (obj is None or owner in ("this", "base")):
            out.append((call_line(inv), f"{name} hedefine", args[0]))
        elif name == "Redirect" and is_response(obj):
            out.append((call_line(inv), "Response.Redirect hedefine", args[0]))
    for n in _nodes(fl, "object_creation_expression"):
        args = call_args(n)
        if _unwrap_type_name(n.child_by_field_name("type")) in REDIRECT_RESULTS and args and \
                args[0] is not None:
            out.append((_line(n), "new RedirectResult hedefine", args[0]))
    return [(line, target, e) for line, target, e in out
            if not taint_engine.fixed_target(leading_literal(e))]


# LDAP
def ldap_sinks(fl):
    """searcher.Filter = x (DirectorySearcher), new DirectorySearcher(kök, filtre, ..) /
    new DirectorySearcher(filtre), new DirectorySearcher { Filter = x }, new SearchRequest(dn,
    filtre, ..)."""
    types = typed_vars(fl)
    out = []
    for n in _nodes(fl, "assignment_expression"):
        left = n.child_by_field_name("left")
        if left is None or left.type != "member_access_expression" or \
                _text(left.child_by_field_name("name")) != "Filter" or \
                (n.parent is not None and n.parent.type == "initializer_expression"):
            continue
        typ, _ = receiver(left.child_by_field_name("expression"), types)
        if typ == "DirectorySearcher":
            out.append((_line(n), "DirectorySearcher.Filter hedefine", n.child_by_field_name("right")))
    for n in _nodes(fl, "object_creation_expression"):
        typ = _unwrap_type_name(n.child_by_field_name("type"))
        args = [a for a in call_args(n) if a is not None]
        if typ == "DirectorySearcher":
            init = _initializer(n)
            if init.get("Filter") is not None:
                out.append((_line(n), "DirectorySearcher.Filter hedefine", init["Filter"]))
            if len(args) >= 2:
                out.append((_line(n), "new DirectorySearcher hedefine", args[1]))
            elif len(args) == 1 and receiver(args[0], types)[0] != "DirectoryEntry" and \
                    not (_strip(args[0]).type == "object_creation_expression" and
                         _unwrap_type_name(_strip(args[0]).child_by_field_name("type")) == "DirectoryEntry"):
                out.append((_line(n), "new DirectorySearcher hedefine", args[0]))
        elif typ == "SearchRequest" and len(args) >= 2:
            out.append((_line(n), "new SearchRequest hedefine", args[1]))
    return out


# XPath
XPATH_NODE_METHODS = {"SelectNodes", "SelectSingleNode", "XPathSelectElement",
                      "XPathSelectElements", "XPathEvaluate"}       # XmlNode / XNode: ilk argüman
XPATH_NAVIGATOR_METHODS = {"Select", "SelectSingleNode", "Evaluate", "Compile", "Matches"}


def xpath_sinks(fl):
    types = typed_vars(fl)
    out = []
    for inv in fl.invocations():
        obj, args, name = call_object(inv), call_args(inv), call_name(inv)
        if obj is None or not args or args[0] is None:
            continue
        typ, _ = receiver(obj, types)
        if name in XPATH_NODE_METHODS:
            out.append((call_line(inv), f"{name} hedefine", args[0]))
        elif name in XPATH_NAVIGATOR_METHODS and typ == "XPathNavigator":
            out.append((call_line(inv), f"XPathNavigator.{name} hedefine", args[0]))
        elif name == "Compile" and _text(obj).split(".")[-1] == "XPathExpression":
            out.append((call_line(inv), "XPathExpression.Compile hedefine", args[0]))
    return out


# Günlük enjeksiyonu
LOGGER_TYPES = {"ILogger", "ILog", "Logger", "ILoggerFactory"}
LOGGER_NAME = re.compile(r"(?i)^_?(log|logger|audit|auditlog|auditlogger)$")
LOG_METHODS = {"LogTrace", "LogDebug", "LogInformation", "LogWarning", "LogError", "LogCritical",
               "Log", "Trace", "Debug", "Info", "Warn", "Error", "Fatal", "Information",
               "Warning", "Verbose", "TraceFormat", "DebugFormat", "InfoFormat", "WarnFormat",
               "ErrorFormat", "FatalFormat", "Write"}
LOGGER_FACTORIES = {"GetLogger", "GetCurrentClassLogger", "CreateLogger", "ForContext"}


def is_logger(obj, types):
    """Günlük nesnesi: türü, adı (log / logger ..), Sınıf.Logger ya da GetLogger(..) zinciri."""
    o = _strip(obj)
    if o.type == "invocation_expression":
        return call_name(o) in LOGGER_FACTORIES
    if o.type == "member_access_expression" and _text(o.child_by_field_name("expression")) != "this":
        return LOGGER_NAME.match(_text(o.child_by_field_name("name"))) is not None
    if receiver(obj, types)[0] in LOGGER_TYPES:
        return True
    return o.type == "identifier" and LOGGER_NAME.match(_text(o)) is not None


def _is_level(arg):
    """LogLevel.Warn / LogEventLevel.Error: seviye, mesaj değil."""
    parts = _text(arg).split(".")
    return len(parts) > 1 and parts[-2] in ("LogLevel", "LogEventLevel", "Level")


def newline_cleaned(node):
    """x.Replace("\n", ..) / Replace("\r", ..) / ReplaceLineEndings(..)."""
    node = _strip(node)
    if node is None or node.type != "invocation_expression":
        return False
    if call_name(node) == "ReplaceLineEndings":
        return True
    args = [a for a in call_args(node) if a is not None]
    return call_name(node) == "Replace" and bool(args) and \
        _strip(args[0]).type in ("string_literal", "character_literal") and \
        taint_engine.NEWLINE_ESCAPE.search(_text(args[0])) is not None


def newline_vars(fl):
    defs = {}
    for d in _nodes(fl, "variable_declarator"):
        kids = d.children
        eq = next((i for i, c in enumerate(kids) if c.type == "="), None)
        val = next((c for c in kids[eq + 1:] if c.is_named), None) if eq is not None else None
        defs.setdefault(_text(d.child_by_field_name("name")), []).append(val)
    for a in _nodes(fl, "assignment_expression"):
        defs.setdefault(base_name(a.child_by_field_name("left")) or "", []).append(
            a.child_by_field_name("right"))
    return {v for v, vals in defs.items() if v and vals and all(newline_cleaned(x) for x in vals)}


def log_sinks(fl):
    """_logger.LogInformation / LogWarning .. (Microsoft.Extensions.Logging), log4net / NLog
    Info / Warn .., Serilog Log.Information ..: bütün argümanlar (şablon argümanları da
    satır sonuyla yazılır). Kirli kısmı satır sonlarını temizleyen çağrının içinde kalan
    argüman hedef değil."""
    types = typed_vars(fl)
    out = []
    for inv in fl.invocations():
        obj = call_object(inv)
        if call_name(inv) not in LOG_METHODS or obj is None:
            continue
        o = _strip(obj)
        args = call_args(inv)
        if not is_logger(obj, types) or call_name(inv) == "Write" and not (
                args and args[0] is not None and _is_level(args[0])):   # Log.Write(seviye, mesaj)
            continue
        for a in args:
            if a is not None and not _is_level(a) and taint_engine.outside(mentions, a, newline_cleaned, mentions,
                                                      lambda n: n.named_children):
                out.append((call_line(inv), f"{_text(o)}.{call_name(inv)} günlük kaydına", a))
    return out


# Güven sınırı: oturuma yazma
SESSION_TYPES = {"ISession", "HttpSessionState", "HttpSessionStateBase"}
SESSION_METHODS = {"SetString", "SetInt32", "Set", "Add"}


def _is_session(obj, types):
    o = _strip(obj)
    return o is not None and (
        _text(o).replace("?", "").split(".")[-1] == "Session" or receiver(o, types)[0] in SESSION_TYPES)


def session_sinks(fl):
    """Session.SetString / SetInt32 / Set / Add(ad, değer) ve Session[ad] = değer."""
    types = typed_vars(fl)
    out = []
    for inv in fl.invocations():
        args = [a for a in call_args(inv) if a is not None]
        if call_name(inv) in SESSION_METHODS and len(args) == 2 and _is_session(call_object(inv), types):
            out += [(call_line(inv), f"Session.{call_name(inv)} hedefine", a) for a in args]
    for n in _nodes(fl, "assignment_expression"):
        left = n.child_by_field_name("left")
        if left is None or left.type != "element_access_expression" or \
                not _is_session(left.child_by_field_name("expression"), types):
            continue
        sub = left.child_by_field_name("subscript")
        parts = [a.named_children[-1] for a in (sub.named_children if sub is not None else [])
                 if a.type == "argument" and a.named_children]
        out += [(_line(n), "Session[..] hedefine", e)
                for e in parts + [n.child_by_field_name("right")]]
    return out


RULES = [
    Rule("sqlInjection", sql_sinks, noun="SQL metni", noun_lower="SQL metni",
         noun_as="SQL metni", vname="SQL injection", fix=SQL_FIX),
    Rule("commandInjection", command_sinks, noun="Komut metni", noun_lower="komut metni",
         noun_as="komut", vname="komut enjeksiyonu", validate=True,
         fix="Kabuk (cmd /c, sh -c) kullanılmamalı; program sabit, girdi ArgumentList ile ayrı "
             "argüman olarak verilmeli ve izin listesi / regex ile doğrulanmalı"),
    Rule("pathTraversal", path_sinks, noun="Dosya yolu", noun_lower="dosya yolu",
         noun_as="dosya yolu", vname="path traversal", validate=True, path_guard=True,
         objects=path_objects,
         clean_calls={"GetFileName"},
         fix="Path.GetFullPath ile normalize edilip temel klasörle StartsWith kontrolü yapılmalı "
             "ya da sadece dosya adı (Path.GetFileName) / izin listesi kullanılmalı"),
    Rule("xss", xss_sinks, noun="HTML çıktısı", noun_lower="HTML çıktısı", noun_as="HTML",
         vname="XSS", validate=True, clean_calls=HTML_ENCODERS,
         fix="Çıktı HtmlEncoder.Default.Encode / WebUtility.HtmlEncode ile kodlanmalı"),
    Rule("deserialization", deserialization_sinks, noun="Seri hale getirilmiş veri",
         noun_lower="seri hale getirilmiş veri", noun_as="seri hale getirilmiş nesne",
         vname="güvensiz seri durumdan çıkarma (uzaktan kod çalıştırma)", validate=True,
         fix="BinaryFormatter / NetDataContractSerializer / SoapFormatter / LosFormatter ve tür "
             "çözücülü JavaScriptSerializer kullanılmamalı; System.Text.Json ya da "
             "DataContractSerializer ile sabit DTO türüne çevrilmeli"),
    Rule("xxe", xxe_sinks, noun="XML belgesi", noun_lower="XML belgesi", noun_as="XML",
         vname="XML dış varlık (XXE: dosya okuma / SSRF)", validate=True,
         fix="XmlDocument'te XmlResolver = null, XmlReaderSettings'te DtdProcessing = "
             "DtdProcessing.Prohibit kullanılmalı"),
    Rule("ssrf", ssrf_sinks, noun="İstek adresi", noun_lower="istek adresi", noun_as="adres",
         vname="sunucu taraflı istek sahteciliği (SSRF)", validate=True, host_check=True,
         fix="Adresin hostu izin listesiyle karşılaştırılmalı (izinli.Contains(uri.Host)); iç ağ / "
             "bulut meta veri adreslerine (169.254.169.254, localhost) gidilmemeli"),
    Rule("openRedirect", redirect_sinks, noun="Yönlendirme adresi",
         noun_lower="yönlendirme adresi", noun_as="yönlendirme adresi",
         vname="açık yönlendirme (oltalama)", validate=True, host_check=True,
         relative_guard=True,
         validators={"IsLocalUrl"},
         fix="LocalRedirect kullanılmalı ya da hedef Url.IsLocalUrl / izin listesi / host "
             "kontrolüyle doğrulanmalı"),
    Rule("ldapInjection", ldap_sinks, noun="LDAP filtresi", noun_lower="LDAP filtresi",
         noun_as="LDAP filtresi", vname="LDAP enjeksiyonu", validate=True,
         fix="Değer LDAP filtresi için kodlanmalı (\\, *, (, ), NUL kaçışlanmalı; ör. "
             "Microsoft.Security.Application.Encoder.LdapFilterEncode) ya da regex / izin listesiyle "
             "doğrulanmalı"),
    Rule("xpathInjection", xpath_sinks, noun="XPath ifadesi", noun_lower="XPath ifadesi",
         noun_as="XPath ifadesi", vname="XPath enjeksiyonu", validate=True,
         fix="Değer ifadeye eklenmemeli: XsltArgumentList / değişkenli XPathExpression "
             "(SetContext + XsltContext) kullanılmalı ya da değer regex / izin listesiyle "
             "doğrulanmalı"),
    Rule("logInjection", log_sinks, noun="Günlük mesajı", noun_lower="günlük mesajı",
         noun_as="günlük mesajı", vname="günlük enjeksiyonu (sahte kayıt satırı)",
         validate=True, newline_clean=True,
         fix='Değerdeki CR / LF silinmeli ya da değiştirilmeli (Replace("\\r", "").Replace("\\n", "")) '
             "veya değer kodlanmalı"),
    Rule("trustBoundary", session_sinks, noun="Oturum verisi", noun_lower="oturum verisi",
         noun_as="oturum verisi", vname="güven sınırı ihlali (denetlenmemiş girdi oturumda "
         "güvenilir veri sayılır)", validate=True, source_only=True,
         fix="Değer oturuma yazılmadan önce izin listesi / regex ile doğrulanmalı ya da sayıya "
             "çevrilmeli; oturum anahtarı sabit olmalı"),
]


def _files(target: Path):
    if target.is_file():
        return [target] if target.suffix in csharp_flow.CSHARP_EXTENSIONS else []
    return sorted(p for p in target.rglob("*") if p.suffix in csharp_flow.CSHARP_EXTENSIONS)


def scan(target: Path) -> list:
    """Hedefteki .cs dosyalarında tüm kuralları çalıştırır. Dönen: scan.py'nin pattern
    bulgularıyla aynı yapıda kayıtlar (+ function)."""
    if not csharp_flow.available():
        return []
    funcs, files = [], []
    for path in _files(target):
        try:
            file, _, tree, fs = csharp_flow.parse_methods(path)
        except OSError:
            continue
        funcs += fs
        files.append((file, tree.root_node))
    program = call_targets.Program(files, java=False)
    out = []
    for rule in RULES:
        out += taint_engine.scan_rule(funcs, LANG, rule, program)
    return out
