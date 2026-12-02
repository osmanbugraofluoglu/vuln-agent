"""
Java kuralları (tree-sitter ile; regex değil): kaynak -> akış / birleştirme -> hedef.
Motor: taint_engine.py (açık türünden bağımsız). Burada her açık türü için hedef ve
temizleyici tablosu var.

Kaynaklar (java_flow.py): metot parametreleri (sayı / boolean türünde olmayanlar),
main(String[] args), request.getParameter ve benzerleri, @RequestParam vb.
Akış: atama, +, +=, String.format / concat / join, StringBuilder.append / insert, değeri
taşıyan çağrılar (trim, toString, Paths.get, resolve, new File(...) ...).

| Tür | Hedef (satır = kirli verinin verildiği API çağrısı) | Temizleyici |
|---|---|---|
| sqlInjection CWE-89 | Statement.executeQuery / execute / executeUpdate / addBatch, Connection.prepareStatement / prepareCall (ilk argüman) | sabit SQL + ? + setString; Integer.parseInt; sayı türleri; izin listesi Liste.contains(v) ? v : "sabit" |
| commandInjection CWE-78 | Runtime.exec(String / String[]), new ProcessBuilder(...), pb.command(...) | kabuksuz argüman dizisi (program sabit, girdi ayrı eleman); regex / izin listesi doğrulaması |

Her türde: parametresi hedefe birleştirilerek giden metodun HER çağıranı temiz değer veriyorsa
(sabit, sayıya çevrilmiş, static final Map.of(..) tablosundan get / getOrDefault(k, "sabit"))
bulgu çıkmaz (taint_engine, Lang.clean_callers; C# ile aynı).

Sınırlar: akış sırasına bakılmaz (doğrulama korumaları hariç); çağrılar metot adı + argüman
sayısıyla eşlenir (nesnenin türü bilinmez); alanlar ve başka metotların dönüş değerleri
izlenmez; replace(";", "") gibi yetersiz temizleme kirli sayılır (doğru).
"""

import re
from pathlib import Path

import call_targets
import const_flow
import java_flow
import taint_engine
from java_flow import _walk, base_name, call_args, call_line, call_name, is_build, mentions
from taint_engine import Rule, is_shell

# ---------------------------------------------------------------- AST yardımcıları


def _line(node):
    return node.start_point.row + 1


def _strip(node):
    while node is not None and node.type == "parenthesized_expression":
        node = node.named_children[0] if node.named_children else None
    return node


def literal(node):
    """Sabit metin ise içeriği, değilse None."""
    node = _strip(node)
    if node is None or node.type != "string_literal":
        return None
    return node.text.decode()[1:-1]


def _obj(inv):
    return inv.child_by_field_name("object")


def _text(node):
    return node.text.decode() if node is not None else ""


def _body(fl):
    return fl.node.child_by_field_name("body")


def _nodes(fl, *types):
    """Metodun (ölü olmayan) bu türden düğümleri; metot başına bir kez gezilir."""
    cache = fl.__dict__.setdefault("_node_cache", {})
    if types not in cache:
        cache[types] = [n for n in const_flow.live_walk(_body(fl)) if n.type in types]
    return cache[types]


def var_types(fl):
    """Parametre ve yerel değişkenlerin bildirilen türü (sadece ad): {değişken: tür}."""
    out = {}
    plist = fl.node.child_by_field_name("parameters")
    for p in (plist.named_children if plist else []):
        t, n = p.child_by_field_name("type"), p.child_by_field_name("name")
        if t is not None and n is not None:
            out[_text(n)] = _text(t).split("<")[0].split(".")[-1]
    for d in _nodes(fl, "local_variable_declaration"):
        t = _text(d.child_by_field_name("type")).split("<")[0].split(".")[-1]
        for v in d.named_children:
            if v.type == "variable_declarator" and v.child_by_field_name("name") is not None:
                out[_text(v.child_by_field_name("name"))] = t
    return out


def _type_name(node):
    return _text(node).split("<")[0].split(".")[-1]


def _class_of(node):
    n = node.parent
    while n is not None and n.type not in java_flow.TYPE_DECLS:
        n = n.parent
    return n


def typed_vars(fl):
    """Yeni kurallar için: parametre, yerel değişken, try (..) kaynağı ve sınıf alanı türleri.
    {ad: tür}. (var_types'tan geniş; eski kuralların sonucu değişmesin diye ayrı.)"""
    out = {}
    cls = _class_of(fl.node)
    body = cls.child_by_field_name("body") if cls is not None else None
    for f in (body.named_children if body is not None else []):
        if f.type == "field_declaration":
            t = _type_name(f.child_by_field_name("type"))
            for d in f.named_children:
                if d.type == "variable_declarator":
                    out[_text(d.child_by_field_name("name"))] = t
    for r in _nodes(fl, "resource"):
        if r.child_by_field_name("name") is not None:
            out[_text(r.child_by_field_name("name"))] = _type_name(r.child_by_field_name("type"))
    out.update(var_types(fl))
    return out


def receiver_type(obj, types):
    """Çağrının nesnesinin türü: new T(..) -> T, değişken / alan -> bildirilen tür."""
    o = _strip(obj)
    if o is None:
        return None
    if o.type == "object_creation_expression":
        return _type_name(o.child_by_field_name("type"))
    return types.get(base_name(o) or "")


# ---------------------------------------------------------------- doğrulama (temizleyici)

def _not_operand(node):
    """!x -> x (değilse None)."""
    node = _strip(node)
    if node is not None and node.type == "unary_expression" and node.children and \
            node.children[0].type == "!":
        return node.child_by_field_name("operand")
    return None


def _op(node):
    return node.children[1].type if node is not None and len(node.children) > 2 else ""


HOST_GETTERS = {"getHost", "getAuthority"}


def _bn(node, rule):
    """base_name; host kontrolü olan türlerde u.getHost() -> u."""
    n = _strip(node)
    if rule.host_check and n is not None and n.type == "method_invocation" and \
            call_name(n) in HOST_GETTERS and _obj(n) is not None:
        node = _obj(n)
    return base_name(node)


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
            if literal(right) is not None and _bn(left, rule):
                return {_bn(left, rule)}
            if literal(left) is not None and _bn(right, rule):
                return {_bn(right, rule)}
        return set()
    if node.type != "method_invocation":
        return set()
    name, obj, args = call_name(node), _obj(node), call_args(node)
    if name == "matches" and obj is not None:
        if _text(obj) == "Pattern" and len(args) == 2:      # Pattern.matches(re, x)
            return {_bn(args[1], rule)} - {None}
        o = _strip(obj)
        if o.type == "method_invocation" and call_name(o) == "matcher" and len(call_args(o)) == 1:
            return {_bn(call_args(o)[0], rule)} - {None}     # DESEN.matcher(x).matches()
        return {_bn(obj, rule)} - {None}                     # x.matches(re)
    if name in ("contains", "containsKey") and args:       # izinli.contains(x)
        return {_bn(args[0], rule)} - {None}
    if name in rule.validators and args:                   # türe özel doğrulayıcı(x)
        return {_bn(args[0], rule)} - {None}
    if name in ("equals", "equalsIgnoreCase") and args and obj is not None:
        if literal(obj) is not None:                         # "a".equals(x)
            return {_bn(args[0], rule)} - {None}
        if literal(args[0]) is not None:                     # x.equals("a")
            return {_bn(obj, rule)} - {None}
    if rule.path_guard and name == "startsWith" and obj is not None:
        return {("path", _bn(obj, rule))} - {("path", None)}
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
            if literal(right) is not None and _bn(left, rule):
                return {_bn(left, rule)}
            if literal(left) is not None and _bn(right, rule):
                return {_bn(right, rule)}
    return set()


def _exits(stmt):
    if stmt is None:
        return False
    if stmt.type in ("throw_statement", "return_statement"):
        return True
    if stmt.type == "block":
        kids = [c for c in stmt.named_children if c.type not in ("line_comment", "block_comment")]
        return bool(kids) and kids[-1].type in ("throw_statement", "return_statement")
    return False


def _normalized(fl, var):
    """var bu metotta normalize edilmiş bir yol mu (normalize / toRealPath / getCanonicalPath)?"""
    for d in _nodes(fl, "variable_declarator", "assignment_expression"):
        target = d.child_by_field_name("name") or d.child_by_field_name("left")
        if _text(target) == var and any(n in _text(d) for n in taint_engine.NORMALIZERS):
            return True
    return False


def _resolve(fl, names):
    out = set()
    for v in names:
        if isinstance(v, tuple):          # ("path", t): startsWith yalnız normalize edilmiş yolda
            if _normalized(fl, v[1]):
                out.add(v[1])
        elif v:
            out.add(v)
    return out


def validations(fl, rule):
    """(metot boyunca doğrulanmış değişkenler, [(başlangıç, bitiş, değişken)] bölgeleri)."""
    sanitized, regions = set(), []
    for n in _nodes(fl, "if_statement"):
        cond, cons = n.child_by_field_name("condition"), n.child_by_field_name("consequence")
        if _exits(cons):
            sanitized |= _resolve(fl, guard_failed(cond, rule))
        if cons is not None:
            for v in _resolve(fl, validates(cond, rule)):
                regions.append((_line(cons), cons.end_point.row + 1, v))
    for n in _nodes(fl, "ternary_expression"):
        cons = n.child_by_field_name("consequence")
        for v in _resolve(fl, validates(n.child_by_field_name("condition"), rule)):
            if cons is not None and set(mentions(cons)) <= {v}:
                regions.append((_line(cons), cons.end_point.row + 1, v))
    if rule.newline_clean:
        sanitized |= newline_vars(fl)
    if rule.relative_guard:
        regions += taint_engine.cut_writes(taint_engine.relative_regions(
            _nodes(fl, "if_statement", "ternary_expression"), _exits, mentions), _body(fl))
    return sanitized, regions


# ---------------------------------------------------------------- çağıranlar (clean_callers)

LOOKUP_METHODS = {"get", "getOrDefault"}


def _const_field(cls, name):
    """Sınıfta 'static final' olarak tanımlı alanın ilk değeri (yoksa None)."""
    body = cls.child_by_field_name("body") if cls is not None else None
    for f in (body.named_children if body is not None else []):
        if f.type != "field_declaration":
            continue
        mods = next((c for c in f.named_children if c.type == "modifiers"), None)
        words = _text(mods).split()
        if "static" not in words or "final" not in words:
            continue
        for d in f.named_children:
            if d.type == "variable_declarator" and _text(d.child_by_field_name("name")) == name:
                return d.child_by_field_name("value")
    return None


def _all_literals(args):
    return all(literal(a) is not None or _strip(a).type in java_flow.LITERALS for a in args)


def _constant_map(value):
    """Map.of("k", "v", ..) / Map.ofEntries(Map.entry("k", "v"), ..): bütün değerleri sabit mi."""
    if value is None or value.type != "method_invocation" or _text(_obj(value)) != "Map":
        return False
    args = call_args(value)
    if call_name(value) == "of":
        return _all_literals(args)
    if call_name(value) == "ofEntries":
        return all(a.type == "method_invocation" and call_name(a) == "entry" and
                   _all_literals(call_args(a)) for a in args)
    return False


def constant_lookup(inv):
    """SABIT_TABLO.get(k) / getOrDefault(k, "sabit"): sonuç tablonun sabit değerlerinden biri
    (anahtar ne olursa olsun). Tablo sınıfın static final Map.of(..) alanı olmalı."""
    if call_name(inv) not in LOOKUP_METHODS:
        return False
    obj = _strip(_obj(inv))
    if obj is None or obj.type not in ("identifier", "field_access"):
        return False
    name = _text(obj.child_by_field_name("field")) if obj.type == "field_access" else _text(obj)
    if not _constant_map(_const_field(_class_of(inv), name)):
        return False
    args = call_args(inv)
    return call_name(inv) == "get" or (len(args) == 2 and _all_literals(args[1:]))


def has_unknown_call(expr, clean_calls=()):
    """İfadede sonucu izlenmeyen bir çağrı var mı (normalize(x), buildFilter(x) ...)?
    Kaynak, sayıya çeviren, değeri taşıyan (trim, format ...), sabit tablodan seçen ve kuralın
    bilinen temizleyici çağrıları bilinir (csharp_rules.has_unknown_call ile aynı mantık)."""
    stack = [expr] if expr is not None else []
    while stack:
        n = stack.pop()
        if n.type == "method_invocation":
            if constant_lookup(n):
                continue  # sonuç sabit; anahtardaki çağrılar önemsiz
            name = call_name(n)
            if not (java_flow.is_source_call(n) or java_flow.is_sanitizer_call(n)
                    or name in java_flow.PASSTHROUGH or name in clean_calls
                    or (name in java_flow.PATH_METHODS and _obj(n) is not None)
                    or java_flow._qualified(n) in java_flow.QUALIFIED_PASSTHROUGH):
                return True
        stack.extend(n.named_children)
    return False


LANG = taint_engine.Lang(mentions, is_build, call_name, call_args, call_line,
                         validations=validations, has_unknown_call=has_unknown_call,
                         clean_callers=True, returns=java_flow.method_returns,
                         ret_call=java_flow.ret_call,
                         numeric_return=java_flow.numeric_return)

# ---------------------------------------------------------------- hedef tabloları

SQL_FIX = "PreparedStatement ve ? parametreleri (setString vb.) kullanılmalı"


# Spring JdbcTemplate: ilk argüman SQL (execute zaten SQL_SINKS'te)
JDBC_TEMPLATE_TYPES = {"JdbcTemplate", "NamedParameterJdbcTemplate", "JdbcOperations",
                       "NamedParameterJdbcOperations"}
JDBC_TEMPLATE_METHODS = {"query", "queryForObject", "queryForList", "queryForMap",
                         "queryForRowSet", "queryForLong", "queryForInt", "queryForStream",
                         "update", "batchUpdate"}


def _jdbc_template(obj, fl):
    """Nesne bir JdbcTemplate mi: türü (alan / değişken) ya da adı (..JDBCtemplate, jdbcTemplate)."""
    if obj is None:
        return False
    return receiver_type(obj, typed_vars(fl)) in JDBC_TEMPLATE_TYPES or \
        "jdbctemplate" in _text(obj).split(".")[-1].lower()


def sql_sinks(fl):
    out = []
    for inv in fl.invocations():
        args = call_args(inv)
        if not args:
            continue
        if call_name(inv) in java_flow.SQL_SINKS:
            out.append((call_line(inv), f"{call_name(inv)}() çağrısına", args[0]))
        elif call_name(inv) in JDBC_TEMPLATE_METHODS and _jdbc_template(_obj(inv), fl):
            out.append((call_line(inv), f"JdbcTemplate.{call_name(inv)}() çağrısına", args[0]))
    return out


def _elements(node):
    """new String[] {"sh", "-c", x} -> elemanlar; değilse None."""
    node = _strip(node)
    if node is not None and node.type == "array_creation_expression":
        init = node.child_by_field_name("value") or next(
            (c for c in node.named_children if c.type == "array_initializer"), None)
        if init is not None:
            return list(init.named_children)
    return None


def command_parts(elements):
    """Komut listesinin (argv) tehlikeli parçaları:
    ["sh", "-c", X, ...] -> X ve sonrası (kabukta çalışan metin);
    [X] tek değişken (liste / dizi) -> X; aksi halde program adı sabit değilse o.
    Program sabit ve kabuk değilse diğer elemanlar ayrı argümandır: komut enjeksiyonu değil."""
    if not elements:
        return []
    first = literal(elements[0])
    if len(elements) >= 2 and is_shell(first) and literal(elements[1]) in taint_engine.SHELL_FLAGS:
        return elements[2:]
    if first is None:
        return [elements[0]]
    return []


def command_sinks(fl):
    out = []
    types = var_types(fl)
    for inv in fl.invocations():
        name, obj, args = call_name(inv), _obj(inv), call_args(inv)
        if not args:
            continue
        if name == "exec" and obj is not None and (
                "getRuntime()" in _text(obj) or types.get(base_name(obj) or "") == "Runtime"):
            els = _elements(args[0])
            parts = command_parts(els) if els is not None else [args[0]]  # exec(String): tümü
            if len(args) >= 2:   # exec(komut, ortam[, klasör]): ortam değişkenleri de hedef
                env = _elements(args[1])
                parts += env if env is not None else [args[1]]
            out += [(call_line(inv), "Runtime.exec() çağrısına", p) for p in parts]
        elif name == "command" and obj is not None and (
                types.get(base_name(obj) or "") == "ProcessBuilder" or
                "ProcessBuilder" in _text(obj)):
            els = _elements(args[0]) if len(args) == 1 else None
            parts = command_parts(els if els is not None else args)
            out += [(call_line(inv), "ProcessBuilder.command() çağrısına", p) for p in parts]
    for n in _nodes(fl, "object_creation_expression"):
        if java_flow.simple_type(n.child_by_field_name("type")) == "ProcessBuilder":
            args = call_args(n)
            els = _elements(args[0]) if len(args) == 1 else None
            parts = command_parts(els if els is not None else args)
            out += [(_line(n), "new ProcessBuilder() çağrısına", p) for p in parts]
    return out


# Files.<işlem>(yol, ...): yolu ilk argümanda (copy / move: ilk iki argüman) alan dosya işlemleri
FILES_OPS = {"readString", "readAllBytes", "readAllLines", "lines", "newInputStream",
             "newOutputStream", "newBufferedReader", "newBufferedWriter", "newByteChannel",
             "write", "writeString", "delete", "deleteIfExists", "createFile",
             "createDirectory", "createDirectories", "list", "walk", "copy", "move"}
# new T(yol, ...): dosyayı açan sınıflar (new File / Paths.get hedef değil, yolu taşır)
FILE_STREAMS = {"FileInputStream", "FileOutputStream", "FileReader", "FileWriter",
                "RandomAccessFile"}


def path_sinks(fl):
    out = []
    for inv in fl.invocations():
        obj, args = _obj(inv), call_args(inv)
        if obj is not None and _text(obj).split(".")[-1] == "Files" and \
                call_name(inv) in FILES_OPS and args:
            n = 2 if call_name(inv) in ("copy", "move") else 1
            out += [(call_line(inv), f"Files.{call_name(inv)}() çağrısına", a) for a in args[:n]]
    for n in _nodes(fl, "object_creation_expression"):
        typ = _text(n.child_by_field_name("type")).split(".")[-1]
        args = call_args(n)
        if typ in FILE_STREAMS and args:
            out.append((_line(n), f"new {typ}() çağrısına", args[0]))
    return out


# Dosya nesnesi oluşturan çağrılar (asıl hedefe gitmese de bulgu: Rule.objects)
PATH_FACTORIES = {("Paths", "get"), ("Path", "of")}
LEAF_METHODS = {"getFileName", "getName"}   # sadece son parça: temizleyici


def _seeds(node):
    """Oluşturulan nesnenin yazıldığı adlar: T x = new File(..) / x = new File(..)."""
    out = set()
    n = node.parent
    while n is not None and not n.type.endswith(("_statement", "_body", "block", "_declaration")):
        if n.type in ("variable_declarator", "resource"):
            out.add(_text(n.child_by_field_name("name")))
        elif n.type == "assignment_expression":
            out.add(base_name(n.child_by_field_name("left")))
        n = n.parent
    return out - {None}


def _leaf_only(fl, node, seeds):
    """Nesneden sadece dosya adı (getFileName / getName) alınıyor ya da startsWith denetiminin
    içinde."""
    n = node
    while n.parent is not None and n.parent.type in ("parenthesized_expression", "method_invocation",
                                                    "argument_list", "unary_expression"):
        p = n.parent
        if p.type == "method_invocation" and call_name(p) in LEAF_METHODS | {"startsWith"}:
            return True
        n = p
    if len(seeds) != 1 or node.parent.type != "variable_declarator":
        return False
    decl = node.parent.child_by_field_name("name")
    uses = [x for x in _nodes(fl, "identifier") if _text(x) in seeds and x.id != decl.id]
    return bool(uses) and all(
        u.parent.type == "method_invocation" and call_name(u.parent) in LEAF_METHODS and
        _obj(u.parent) is not None and _obj(u.parent).id == u.id for u in uses)


def path_objects(fl):
    """new File(..), Paths.get(..), Path.of(..): yolu kirli dosya nesnesi."""
    found = []
    for n in _nodes(fl, "object_creation_expression", "method_invocation"):
        if n.type == "method_invocation":
            owner = _text(_obj(n)).split(".")[-1] if _obj(n) is not None else ""
            if (owner, call_name(n)) not in PATH_FACTORIES:
                continue
            target = f"{owner}.{call_name(n)}() çağrısına"
        elif _type_name(n.child_by_field_name("type")) == "File":
            target = "new File() çağrısına"
        else:
            continue
        if any(f.start_byte <= n.start_byte and n.end_byte <= f.end_byte for _, _, f in found) or \
                not call_args(n):
            continue   # iç içe oluşturma: dıştaki yeter
        found.append((call_line(n) if n.type == "method_invocation" else _line(n), target, n))
    out = []
    for line, target, n in found:
        seeds = _seeds(n)
        if not _leaf_only(fl, n, seeds):
            out.append((line, target, n, n, seeds))
    return out


# HTML yanıtına yazan nesneler: response.getWriter() ya da bu türden değişkenler
WRITER_TYPES = {"PrintWriter", "JspWriter", "Writer", "ServletOutputStream"}
WRITE_METHODS = {"print", "println", "write", "append", "printf", "format"}
# Spring: bu açıklamalarla işaretli metot bir HTTP isteğini karşılar
MAPPINGS = {"GetMapping", "PostMapping", "PutMapping", "DeleteMapping", "PatchMapping",
            "RequestMapping"}
HTML_TAG = re.compile(r"<\s*/?\s*[A-Za-z!][^<>]*>")


def _annotations(decl):
    """Bir metot / sınıf bildiriminin açıklamaları: {ad: metin}."""
    mods = next((c for c in decl.named_children if c.type == "modifiers"), None)
    out = {}
    for a in (mods.named_children if mods else []):
        if a.type in ("annotation", "marker_annotation"):
            out[_text(a.child_by_field_name("name")).split(".")[-1]] = _text(a)
    return out




def _returns_html_body(fl):
    """Metot bir Spring handler'ı mı ve String dönüş değeri HTTP yanıt gövdesi mi?
    (@RestController sınıfı ya da @ResponseBody; @XxxMapping). Dönen: produces text/html mi."""
    ann = _annotations(fl.node)
    mapping = next((v for k, v in ann.items() if k in MAPPINGS), None)
    cls = _class_of(fl.node)
    body_ann = "ResponseBody" in ann or (cls is not None and (
        "RestController" in _annotations(cls) or "ResponseBody" in _annotations(cls)))
    if mapping is None or not body_ann or _text(fl.node.child_by_field_name("type")) != "String":
        return None
    return "text/html" in mapping or "TEXT_HTML" in mapping


def _has_html_literal(expr):
    return any(n.type == "string_literal" and HTML_TAG.search(_text(n)) for n in _walk(expr))


def xss_sinks(fl):
    out = []
    types = var_types(fl)
    for inv in fl.invocations():
        obj, args = _obj(inv), call_args(inv)
        if call_name(inv) not in WRITE_METHODS or obj is None or not args:
            continue
        o = _strip(obj)
        writer = (o.type == "method_invocation" and call_name(o) in ("getWriter", "getOutputStream")) \
            or types.get(base_name(o) or "") in WRITER_TYPES
        if writer and not _text(o).startswith("System."):
            parts = args if call_name(inv) in ("printf", "format") else args[:1]
            out += [(call_line(inv), f"{_text(o).split('(')[0]}.{call_name(inv)}() çağrısına", a)
                    for a in parts]
    html = _returns_html_body(fl)
    if html is not None:
        for r in _nodes(fl, "return_statement"):
            expr = r.named_children[0] if r.named_children else None
            if expr is not None and (html or _has_html_literal(expr)):
                out.append((_line(r), "HTTP yanıtına (handler dönüş değeri)", expr))
    return out


# Seri durumdan çıkarma: nesnesi bu türden olan readObject / readUnshared
DESERIALIZERS = {"ObjectInputStream", "XMLDecoder"}
DESERIALIZE_METHODS = {"readObject", "readUnshared"}


def deserialization_sinks(fl):
    """Hedef ifadesi akışın kendisi (in.readObject() -> in). Akışa sınıf filtresi kurulmuşsa
    (in.setObjectInputFilter(..)) hedef değil."""
    types = typed_vars(fl)
    filtered = {base_name(_obj(inv)) for inv in fl.invocations()
                if call_name(inv) == "setObjectInputFilter" and _obj(inv) is not None}
    out = []
    for inv in fl.invocations():
        obj = _obj(inv)
        if call_name(inv) not in DESERIALIZE_METHODS or obj is None:
            continue
        typ = receiver_type(obj, types)
        if typ in DESERIALIZERS and (base_name(_strip(obj)) or "") not in filtered:
            out.append((call_line(inv), f"{typ}.{call_name(inv)}() çağrısına", obj))
    return out


# XXE: bu metotta oluşturulan fabrikadan gelen ayrıştırıcılar
XML_FACTORIES = {("DocumentBuilderFactory", "newInstance"),
                 ("DocumentBuilderFactory", "newDefaultInstance"),
                 ("SAXParserFactory", "newInstance"), ("SAXParserFactory", "newDefaultInstance"),
                 ("XMLInputFactory", "newInstance"), ("XMLInputFactory", "newFactory"),
                 ("XMLInputFactory", "newDefaultFactory"), ("XMLReaderFactory", "createXMLReader")}
XML_PARSER_TYPES = {"DocumentBuilder", "SAXParser", "XMLReader"}
XML_PARSER_CHAINS = ("newDocumentBuilder()", "newSAXParser()", "getXMLReader()",
                     "createXMLReader(")
XML_STREAM_METHODS = {"createXMLStreamReader", "createXMLEventReader"}


def xml_secured(fl):
    """Metotta DTD / dış varlıklar kapatılıyor mu: disallow-doctype-decl = true,
    external-general-entities = false, FEATURE_SECURE_PROCESSING = true, ACCESS_EXTERNAL_DTD = "",
    SUPPORT_DTD / IS_SUPPORTING_EXTERNAL_ENTITIES = false."""
    for inv in fl.invocations():
        name, args = call_name(inv), call_args(inv)
        if len(args) < 2:
            continue
        key, val = _text(args[0]), _text(args[1]).replace(" ", "")
        on, off = val in ("true", "Boolean.TRUE"), val in ("false", "Boolean.FALSE")
        if name == "setFeature" and (("disallow-doctype-decl" in key and on) or
                                     ("external-general-entities" in key and off) or
                                     ("FEATURE_SECURE_PROCESSING" in key and on) or
                                     ("secure-processing" in key and on)):
            return True
        if name in ("setAttribute", "setProperty") and (
                (("ACCESS_EXTERNAL_DTD" in key or "accessExternalDTD" in key) and literal(args[1]) == "")
                or (any(k in key for k in ("SUPPORT_DTD", "supportDTD", "IS_SUPPORTING_EXTERNAL_ENTITIES",
                                           "isSupportingExternalEntities")) and off)):
            return True
    return False


def xxe_sinks(fl):
    """Ayrıştırıcının fabrikası bu metotta oluşturuluyor ve DTD / dış varlıklar kapatılmıyorsa
    parse(girdi) / createXMLStreamReader(girdi). Fabrika başka yerde kurulmuşsa (ayarları
    bilinmiyor) hedef değil."""
    invs = fl.invocations()
    if not any((_text(_obj(i)).split(".")[-1], call_name(i)) in XML_FACTORIES for i in invs) or \
            xml_secured(fl):
        return []
    types = typed_vars(fl)
    out = []
    for inv in invs:
        obj, args, name = _obj(inv), call_args(inv), call_name(inv)
        if obj is None or not args:
            continue
        typ = receiver_type(obj, types)
        if name == "parse" and (typ in XML_PARSER_TYPES or
                                any(c in _text(obj) for c in XML_PARSER_CHAINS)):
            out.append((call_line(inv), f"{typ or 'XML ayrıştırıcı'}.parse() çağrısına", args[0]))
        elif name in XML_STREAM_METHODS and (typ == "XMLInputFactory" or
                                             "XMLInputFactory" in _text(obj)):
            out += [(call_line(inv), f"XMLInputFactory.{name}() çağrısına", a) for a in args]
    return out


# SSRF: adresin istek API'sine verildiği yer
URL_OPEN_METHODS = {"openConnection", "openStream"}
REST_TEMPLATE_METHODS = {"getForObject", "getForEntity", "postForObject", "postForEntity",
                         "postForLocation", "exchange", "execute", "put", "delete",
                         "patchForObject", "headForHeaders", "optionsForAllow"}


def ssrf_sinks(fl):
    types = typed_vars(fl)
    out = []
    for inv in fl.invocations():
        obj, args, name = _obj(inv), call_args(inv), call_name(inv)
        if obj is None:
            continue
        typ = receiver_type(obj, types)
        if name in URL_OPEN_METHODS and (typ == "URL" or _text(obj).endswith("toURL()")):
            out.append((call_line(inv), f"URL.{name}() çağrısına", obj))
        elif not args:
            continue
        elif name == "newBuilder" and _text(obj) == "HttpRequest":
            out.append((call_line(inv), "HttpRequest.newBuilder() çağrısına", args[0]))
        elif name == "uri" and "newBuilder(" in _text(obj):
            out.append((call_line(inv), "HttpRequest.Builder.uri() çağrısına", args[0]))
        elif name in REST_TEMPLATE_METHODS and typ == "RestTemplate":
            out.append((call_line(inv), f"RestTemplate.{name}() çağrısına", args[0]))
        elif name == "connect" and _text(obj) == "Jsoup":
            out.append((call_line(inv), "Jsoup.connect() çağrısına", args[0]))
    return out


# Açık yönlendirme
REDIRECT_VIEWS = {"RedirectView"}


def leading_literal(expr):
    """"a" + x + .. -> "a" (en soldaki parça sabit metinse)."""
    e = _strip(expr)
    while e is not None and e.type == "binary_expression" and _op(e) == "+":
        e = _strip(e.child_by_field_name("left"))
    return literal(e)


def redirect_sinks(fl):
    """sendRedirect(x), new RedirectView(x), Spring handler'ında return "redirect:" + x.
    Adres sabit bir yerel yolla / sabit hostla başlıyorsa hedef değil (taint_engine.fixed_target)."""
    types = typed_vars(fl)
    out = []
    for inv in fl.invocations():
        obj, args = _obj(inv), call_args(inv)
        if call_name(inv) == "sendRedirect" and obj is not None and args and (
                receiver_type(obj, types) in ("HttpServletResponse", "ServletResponse",
                                              "HttpServletResponseWrapper")
                or base_name(obj) in ("response", "resp", "res")):
            out.append((call_line(inv), "HttpServletResponse.sendRedirect() çağrısına", args[0]))
    for n in _nodes(fl, "object_creation_expression"):
        args = call_args(n)
        if _type_name(n.child_by_field_name("type")) in REDIRECT_VIEWS and args:
            out.append((_line(n), "new RedirectView() çağrısına", args[0]))
    if any(k in MAPPINGS for k in _annotations(fl.node)):
        for r in _nodes(fl, "return_statement"):
            expr = r.named_children[0] if r.named_children else None
            lead = leading_literal(expr) if expr is not None else None
            if lead is not None and lead.startswith("redirect:"):
                out.append((_line(r), 'Spring "redirect:" dönüşüne', expr))
    return [(line, target, e) for line, target, e in out
            if not taint_engine.fixed_target(leading_literal(e))]


# LDAP: search(taban, filtre, ..) -> filtre
LDAP_CONTEXTS = {"DirContext", "InitialDirContext", "LdapContext", "InitialLdapContext",
                 "LdapTemplate", "LdapOperations"}
LDAP_SEARCH_METHODS = {"search", "searchForObject", "searchForContext"}


def ldap_sinks(fl):
    types = typed_vars(fl)
    out = []
    for inv in fl.invocations():
        obj, args = _obj(inv), call_args(inv)
        if call_name(inv) in LDAP_SEARCH_METHODS and obj is not None and len(args) >= 2:
            typ = receiver_type(obj, types)
            if typ in LDAP_CONTEXTS:
                out.append((call_line(inv), f"{typ}.{call_name(inv)}() filtresine", args[1]))
    return out


# XPath: XPath.evaluate(ifade, ..) / compile(ifade) (XPathExpression.evaluate(belge) değil)
XPATH_METHODS = {"evaluate", "compile", "evaluateExpression"}


def xpath_sinks(fl):
    types = typed_vars(fl)
    out = []
    for inv in fl.invocations():
        obj, args = _obj(inv), call_args(inv)
        if call_name(inv) in XPATH_METHODS and obj is not None and args and (
                receiver_type(obj, types) == "XPath" or _text(obj).endswith("newXPath()")):
            out.append((call_line(inv), f"XPath.{call_name(inv)}() çağrısına", args[0]))
    return out


# Günlük enjeksiyonu
LOGGER_TYPES = {"Logger", "Log", "XLogger", "ExtendedLogger"}
LOGGER_NAME = re.compile(r"(?i)^_?(log|logger|audit|auditlog|auditlogger)$")
LOG_METHODS = {"trace", "debug", "info", "warn", "error", "fatal", "log", "severe",
               "warning", "fine", "finer", "finest", "config"}


def is_logger(obj, types):
    """Günlük nesnesi: türü, adı (log / logger ..), Sınıf.LOGGER ya da getLogger(..) zinciri."""
    o = _strip(obj)
    if o.type == "method_invocation":
        if call_name(o).startswith("at") and not call_args(o) and _obj(o) is not None:
            return is_logger(_obj(o), types)      # logger.atInfo().log(..)
        return call_name(o) in ("getLogger", "getLog")
    if o.type == "field_access" and _text(o.child_by_field_name("object")) != "this":
        return LOGGER_NAME.match(_text(o.child_by_field_name("field"))) is not None
    if receiver_type(obj, types) in LOGGER_TYPES:
        return True
    return o.type == "identifier" and LOGGER_NAME.match(_text(o)) is not None


def newline_cleaned(node):
    """x.replace("\n", ..) / replaceAll("[\r\n]", ..): satır sonlarını silen / değiştiren çağrı."""
    node = _strip(node)
    if node is None or node.type != "method_invocation" or \
            call_name(node) not in ("replace", "replaceAll"):
        return False
    args = call_args(node)
    return bool(args) and args[0].type in ("string_literal", "character_literal") and \
        taint_engine.NEWLINE_ESCAPE.search(_text(args[0])) is not None


def newline_vars(fl):
    """Bütün tanımları satır sonlarını temizleyen çağrı olan değişkenler."""
    defs = {}
    for d in _nodes(fl, "variable_declarator"):
        defs.setdefault(_text(d.child_by_field_name("name")), []).append(d.child_by_field_name("value"))
    for a in _nodes(fl, "assignment_expression"):
        defs.setdefault(base_name(a.child_by_field_name("left")) or "", []).append(
            a.child_by_field_name("right"))
    return {v for v, vals in defs.items() if v and vals and all(newline_cleaned(x) for x in vals)}


def log_sinks(fl):
    """logger.info / warn / error ... (SLF4J, Log4j, commons-logging, java.util.logging):
    bütün argümanlar ({} yer tutuculu argümanlar da satır sonuyla günlüğe yazılır). Kirli
    kısmı satır sonlarını temizleyen bir çağrının içinde kalan argüman hedef değil."""
    types = typed_vars(fl)
    out = []
    for inv in fl.invocations():
        obj = _obj(inv)
        if call_name(inv) not in LOG_METHODS or obj is None:
            continue
        o = _strip(obj)
        if not is_logger(obj, types):
            continue
        for a in call_args(inv):
            if taint_engine.outside(mentions, a, newline_cleaned, mentions,
                                    lambda n: n.named_children):
                out.append((call_line(inv), f"{_text(o)}.{call_name(inv)}() günlük kaydına", a))
    return out


# Güven sınırı: oturuma yazma
SESSION_TYPES = {"HttpSession"}
SESSION_METHODS = {"setAttribute", "putValue"}


def session_sinks(fl):
    """session.setAttribute(ad, değer) / putValue(ad, değer): nesne HttpSession ya da getSession()."""
    types = typed_vars(fl)
    out = []
    for inv in fl.invocations():
        o, args = _strip(_obj(inv)), call_args(inv)
        if call_name(inv) not in SESSION_METHODS or o is None or len(args) != 2:
            continue
        if receiver_type(o, types) in SESSION_TYPES or \
                (o.type == "method_invocation" and call_name(o) == "getSession"):
            out += [(call_line(inv), f"HttpSession.{call_name(inv)}() çağrısına", a) for a in args]
    return out


RULES = [
    Rule("sqlInjection", sql_sinks, noun="SQL metni", noun_lower="SQL metni",
         noun_as="SQL metni", vname="SQL injection", fix=SQL_FIX),
    Rule("commandInjection", command_sinks, noun="Komut metni", noun_lower="komut metni",
         noun_as="komut", vname="komut enjeksiyonu", validate=True,
         fix="Kabuk (sh -c) kullanılmamalı; program sabit, girdi ayrı argüman dizisi elemanı "
             "olarak verilmeli ve izin listesi / regex ile doğrulanmalı"),
    Rule("pathTraversal", path_sinks, noun="Dosya yolu", noun_lower="dosya yolu",
         noun_as="dosya yolu", vname="path traversal", validate=True, path_guard=True,
         objects=path_objects,
         fix="Yol normalize edilip (normalize / toRealPath / getCanonicalPath) temel klasörle "
             "startsWith kontrolü yapılmalı ya da sadece dosya adı (getFileName) / izin listesi "
             "kullanılmalı"),
    Rule("xss", xss_sinks, noun="HTML çıktısı", noun_lower="HTML çıktısı", noun_as="HTML",
         vname="XSS", validate=True,
         fix="Çıktı HtmlUtils.htmlEscape / Encode.forHtml / StringEscapeUtils.escapeHtml4 ile "
             "kodlanmalı"),
    Rule("deserialization", deserialization_sinks, noun="Seri hale getirilmiş veri",
         noun_lower="seri hale getirilmiş veri", noun_as="seri hale getirilmiş nesne",
         vname="güvensiz seri durumdan çıkarma (uzaktan kod çalıştırma)", validate=True,
         fix="Dışarıdan gelen veri Java seri biçiminden çıkarılmamalı (JSON + sabit DTO türü "
             "kullanılmalı); gerekiyorsa setObjectInputFilter ile izin verilen sınıflar "
             "sınırlanmalı"),
    Rule("xxe", xxe_sinks, noun="XML belgesi", noun_lower="XML belgesi", noun_as="XML",
         vname="XML dış varlık (XXE: dosya okuma / SSRF)", validate=True,
         fix='Ayrıştırıcıda DTD kapatılmalı: setFeature("http://apache.org/xml/features/'
             'disallow-doctype-decl", true) ya da XMLConstants.ACCESS_EXTERNAL_DTD = ""; '
             "StAX'ta SUPPORT_DTD = false"),
    Rule("ssrf", ssrf_sinks, noun="İstek adresi", noun_lower="istek adresi", noun_as="adres",
         vname="sunucu taraflı istek sahteciliği (SSRF)", validate=True, host_check=True,
         fix="Adresin hostu izin listesiyle karşılaştırılmalı (izinli.contains(url.getHost())); "
             "iç ağ / bulut meta veri adreslerine (169.254.169.254, localhost) gidilmemeli"),
    Rule("openRedirect", redirect_sinks, noun="Yönlendirme adresi",
         noun_lower="yönlendirme adresi", noun_as="yönlendirme adresi",
         vname="açık yönlendirme (oltalama)", validate=True, host_check=True,
         relative_guard=True,
         fix="Sadece yerel yollara (/ ile başlayan, // ile değil) ya da izin listesindeki "
             "adreslere yönlendirilmeli; hedef izin listesi / host kontrolüyle doğrulanmalı"),
    Rule("ldapInjection", ldap_sinks, noun="LDAP filtresi", noun_lower="LDAP filtresi",
         noun_as="LDAP filtresi", vname="LDAP enjeksiyonu", validate=True,
         fix="Değer LdapEncoder.filterEncode / Encode.forLdap ile kodlanmalı ya da {0} yer "
             "tutuculu filtre ve ayrı argüman kullanılmalı"),
    Rule("xpathInjection", xpath_sinks, noun="XPath ifadesi", noun_lower="XPath ifadesi",
         noun_as="XPath ifadesi", vname="XPath enjeksiyonu", validate=True,
         fix="Değer ifadeye eklenmemeli: sabit ifade + $değişken ve "
             "setXPathVariableResolver kullanılmalı ya da değer regex / izin listesiyle "
             "doğrulanmalı"),
    Rule("logInjection", log_sinks, noun="Günlük mesajı", noun_lower="günlük mesajı",
         noun_as="günlük mesajı", vname="günlük enjeksiyonu (sahte kayıt satırı)",
         validate=True, newline_clean=True,
         fix='Değerdeki CR / LF silinmeli ya da değiştirilmeli (replaceAll("[\\r\\n]", "_")) '
             "veya değer kodlanmalı (Encode.forJava)"),
    Rule("trustBoundary", session_sinks, noun="Oturum verisi", noun_lower="oturum verisi",
         noun_as="oturum verisi", vname="güven sınırı ihlali (denetlenmemiş girdi oturumda "
         "güvenilir veri sayılır)", validate=True, source_only=True,
         fix="Değer oturuma yazılmadan önce izin listesi / regex ile doğrulanmalı ya da sayıya "
             "çevrilmeli; oturum anahtarı sabit olmalı"),
]


def _files(target: Path):
    if target.is_file():
        return [target] if target.suffix in java_flow.JAVA_EXTENSIONS else []
    return sorted(p for p in target.rglob("*") if p.suffix in java_flow.JAVA_EXTENSIONS)


def scan(target: Path) -> list:
    """Hedefteki .java dosyalarında tüm kuralları çalıştırır. Dönen: scan.py'nin pattern
    bulgularıyla aynı yapıda kayıtlar (+ function)."""
    if not java_flow.available():
        return []
    funcs, files = [], []
    for path in _files(target):
        try:
            file, _, tree, fs = java_flow.parse_methods(path)
        except OSError:
            continue
        funcs += fs
        files.append((file, tree.root_node))
    program = call_targets.Program(files, java=True)
    out = []
    for rule in RULES:
        out += taint_engine.scan_rule(funcs, LANG, rule, program)
    return out
