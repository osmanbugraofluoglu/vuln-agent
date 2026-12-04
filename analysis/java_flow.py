"""
Java desteği (tree-sitter-java): metot dizini, çağrılar, girdi kaynakları ve veri akışı.

context.py'nin C için yaptığını Java için yapar; çıktı yapıları aynıdır, böylece
call_chain / input_reaches / input_flow motoru (context.py + flow.py) değişmeden çalışır:
  - Metot adları sınıfla birlikte tutulur: "UserRepository.findByName". Bağlamda (context.py)
    çağrılar metot adıyla eşlenir; taint_engine hedefi call_targets ile çözer. Aşırı yükleme
    (overload) aynı adla eşleşir (bilinen sınır).
  - JavaFunctionFlow, flow.FunctionFlow ile aynı arayüzü sağlar (params, events, closure,
    sink_vars, call_args_to_params, code).

Girdi kaynakları (input_sources / call_chain'in durduğu yerler):
  - main(String[] args) içindeki args
  - request.getParameter / getHeader / getCookies / getQueryString ... (SOURCE_METHODS)
  - System.getenv / System.getProperty, readLine(), nextLine()
  - Spring / JAX-RS ile işaretli parametreler (@RequestParam, @PathVariable ...)

Akış: atama, tanım (T x = ...), +, +=, String.format/concat/join, StringBuilder.append/insert,
toString/trim/... (değeri taşıyan çağrılar), for (T x : liste). Sayıya çeviren çağrılar
(Integer.parseInt ...) ve sayı/boolean türündeki değişkenler kirli sayılmaz.
Sınırlar (C ile aynı): akış sırasına bakılmaz; diğer çağrıların sonucu kirli sayılmaz;
alanlar (field) sadece this.x biçiminde, değişken gibi takip edilir.
"""

import const_flow
import flow
import taint_engine

try:
    import tree_sitter_java
    from tree_sitter import Language, Parser
except ImportError:  # scan.py anlaşılır bir uyarı verir
    tree_sitter_java = None

JAVA_EXTENSIONS = {".java"}

# Dönüş değeri dışarıdan gelen metotlar (adla eşlenir)
SOURCE_METHODS = {
    "getParameter", "getParameterValues", "getParameterMap", "getParameterNames",
    "getHeader", "getHeaders", "getCookies", "getQueryString", "getPathInfo",
    "getRequestURI", "getRequestURL", "getInputStream", "getReader", "getHeaderNames",
    "getPart", "getParts",
    "readLine", "nextLine",
}
# Sadece System.xxx olarak çağrıldığında kaynak
SYSTEM_SOURCES = {"getenv", "getProperty"}
# Bu açıklamalarla (annotation) işaretli parametreler dışarıdan gelir
SOURCE_ANNOTATIONS = {
    "RequestParam", "PathVariable", "RequestBody", "RequestHeader", "CookieValue",
    "ModelAttribute", "MatrixVariable",
    "QueryParam", "PathParam", "FormParam", "HeaderParam", "CookieParam",
}
# Sonucu, nesnenin ve argümanların değerini taşıyan metotlar
PASSTHROUGH = {
    "toString", "trim", "strip", "stripLeading", "stripTrailing", "toLowerCase",
    "toUpperCase", "substring", "replace", "replaceAll", "replaceFirst", "concat",
    "intern", "repeat", "formatted", "format", "join", "valueOf", "append", "insert",
    "getBytes", "decode", "toURL", "toURI",  # metin <-> bayt / Base64 / URL çözme
    "split", "toCharArray", "reverse", "subSequence",
    # Base64 (commons-codec statik çağrıları; java.util.Base64 için bkz. BASE64_METHODS)
    "encodeBase64", "encodeBase64String", "encodeBase64URLSafe", "encodeBase64URLSafeString",
    "encodeBase64Chunked", "decodeBase64",
}
# Base64 kodlayıcının metotları: sadece nesne zinciri Base64 / Encoder ise değeri taşır
# (URLEncoder.encode tırnakları kaçışladığı için burada değil)
BASE64_METHODS = {"encode", "encodeToString"}
# Yol (Path / File) metotları: sadece bir nesne üzerinde çağrıldığında (p.normalize()) değeri
# taşırlar, temizlemezler. Nesnesiz çağrı (normalize(x)) programın kendi metodudur: taşımaz.
# getFileName burada yok: sadece son parçayı bırakır (temizleyici).
PATH_METHODS = {"resolve", "resolveSibling", "normalize", "toAbsolutePath", "toRealPath",
                "toPath", "toFile", "getAbsolutePath", "getAbsoluteFile", "getCanonicalPath",
                "getCanonicalFile", "getPath"}
# Sadece bu sınıfla (statik) çağrıldığında değeri taşıyanlar: Paths.get(..), Path.of(..)
QUALIFIED_PASSTHROUGH = {("Paths", "get"), ("Path", "of"), ("URI", "create")}
# Yol birleştiren çağrılar (birden çok parça ya da resolve): "oluşturma" sayılır
PATH_JOIN = {"resolve", "resolveSibling"}
# Argümanlarının değerini taşıyan nesne oluşturmalar
CARRYING_TYPES = {"String", "StringBuilder", "StringBuffer", "File", "URI",
                  # adres, akış ve XML kaynağı sarmalayıcıları (SSRF, seri durumdan çıkarma, XXE)
                  "URL", "ObjectInputStream", "XMLDecoder", "ByteArrayInputStream",
                  "BufferedInputStream", "InputStreamReader", "StringReader", "InputSource",
                  "StreamSource"}
# Koleksiyona değer ekleyen çağrılar: liste.add(x) -> liste kirli; map.put("k", x) -> map#k kirli
COLLECTION_ADDERS = {"add", "addAll", "offer", "offerFirst", "offerLast", "push", "addFirst",
                     "addLast", "addElement", "insertElementAt", "set", "put", "putIfAbsent",
                     "putAll"}
# Koleksiyondan / sarmalayıcıdan değer okuyan çağrılar: sonuç NESNENİN değerini taşır (anahtar /
# indeks argümanınınkini değil): map.get(k), list.get(i), it.next(), e.nextElement(),
# cookie.getValue(), opt.orElse(d) ...
OBJECT_PASSTHROUGH = {"get", "getOrDefault", "remove", "poll", "pollFirst", "pollLast", "peek",
                      "peekFirst", "peekLast", "pop", "element", "iterator", "listIterator",
                      "next", "previous", "nextElement", "nextToken", "elementAt", "firstElement",
                      "lastElement", "getFirst", "getLast", "values", "keySet", "entrySet",
                      "getValue", "getKey", "toArray", "stream", "findFirst", "findAny",
                      "orElse", "orElseGet", "subList", "descendingIterator", "asIterator",
                      "asList", "copyOf", "of", "lines", "collect", "toList", "readLine"}
KEYED_READS = {"get", "getOrDefault", "remove"}  # map.get("k") -> sadece map#k
# Argüman taşımayan (değeri metin / yol olarak tutmayan) türler: new T(kirli) temiz
NON_CARRYING_TYPES = {"Object", "Character", "BigInteger", "BigDecimal", "AtomicInteger",
                      "AtomicLong", "Date", "Timestamp", "Random", "SecureRandom", "Thread",
                      "Semaphore", "CountDownLatch", "SearchControls", "Locale", "Scanner"}
# Metin oluşturan (birleştiren) metotlar: SQL injection'da "sorgu birleştirildi" demek
BUILD_METHODS = {"concat", "format", "formatted", "join", "append", "insert"}
# Nesneyi yerinde değiştiren oluşturucular: sb.append(x) -> sb kirlenir
MUTATING_BUILDERS = {"append", "insert"}
# Sayıya / boolean'a çeviren çağrılar: sonuç enjeksiyon taşıyamaz
SANITIZERS = {"parseInt", "parseLong", "parseShort", "parseByte", "parseDouble",
              "parseFloat", "parseBoolean"}
NUMERIC_BOXES = {"Integer", "Long", "Short", "Byte", "Double", "Float", "Boolean"}
NUMERIC_NODE_TYPES = {"integral_type", "floating_point_type", "boolean_type"}
LITERALS = {"string_literal", "text_block", "character_literal", "decimal_integer_literal",
            "hex_integer_literal", "octal_integer_literal", "binary_integer_literal",
            "decimal_floating_point_literal", "hex_floating_point_literal", "true", "false",
            "null_literal", "class_literal", "this", "super", "lambda_expression",
            "method_reference", "type_identifier"}
TYPE_DECLS = {"class_declaration", "interface_declaration", "enum_declaration",
              "record_declaration"}

# SQL injection hedefleri: ilk argüman SQL metni (Statement / Connection / Spring JdbcTemplate.execute)
SQL_SINKS = {"executeQuery", "execute", "executeUpdate", "executeLargeUpdate", "addBatch",
             "prepareStatement", "prepareCall"}


def available() -> bool:
    return tree_sitter_java is not None


_parser = None


def parser():
    global _parser
    if _parser is None:
        _parser = Parser(Language(tree_sitter_java.language()))
    return _parser


def _walk(node):
    stack = [node]
    while stack:
        n = stack.pop()
        yield n
        stack.extend(reversed(n.children))


def _line(node):
    return node.start_point.row + 1


def call_name(inv):
    n = inv.child_by_field_name("name")
    return n.text.decode() if n is not None else ""


def call_line(inv):
    """Çağrının satırı = metot adının satırı (zincirli çağrı birden çok satıra yayılabilir)."""
    n = inv.child_by_field_name("name")
    return _line(n if n is not None else inv)


def call_args(inv):
    lst = inv.child_by_field_name("arguments")
    return [a for a in lst.named_children if a.type not in ("line_comment", "block_comment")] \
        if lst else []


def _object_text(inv):
    o = inv.child_by_field_name("object")
    return o.text.decode() if o is not None else ""


def _key_literal(node):
    """map.put / get anahtarı sabit metin ya da sayıysa metni (değilse None)."""
    while node is not None and node.type == "parenthesized_expression":
        node = node.named_children[0] if node.named_children else None
    if node is not None and node.type in ("string_literal", "decimal_integer_literal",
                                          "character_literal"):
        return node.text.decode().strip('"\'')
    return None


def simple_type(node):
    """java.util.List<String> -> List."""
    return node.text.decode().split("<")[0].split(".")[-1].strip() if node is not None else ""


def _qualified(inv):
    """(sınıfın son adı, metot): java.nio.file.Paths.get -> ("Paths", "get")."""
    return _object_text(inv).split(".")[-1], call_name(inv)


def carries(type_node):
    """new T(args): nesne argümanlarının değerini taşır mı? Kirli değerle oluşturulan nesne
    kirlidir (File, StringBuilder, URI, akışlar, programın kendi sınıfları ...); sayı /
    tarih / üreteç gibi değeri metin olarak taşımayan türler hariç."""
    t = simple_type(type_node)
    return t in CARRYING_TYPES or (t not in NON_CARRYING_TYPES and t not in NUMERIC_BOXES)


# Veritabanından okunan metin kaynaktır (ikinci dereceden enjeksiyon)
DB_READERS = {"ResultSet", "SqlRowSet", "CachedRowSet"}
DB_READS = {"getString", "getNString", "getObject", "getCharacterStream", "getClob"}
_DB_VARS = {}   # sınıf düğümü id -> (düğüm, türü ResultSet olan adlar)


def is_db_read(inv):
    """rs.getString(..): rs'nin türü ResultSet (var ise executeQuery())."""
    if call_name(inv) not in DB_READS:
        return False
    obj = inv.child_by_field_name("object")
    if obj is None or obj.type != "identifier":
        return False
    m = inv.parent
    while m is not None and m.type not in ("method_declaration", "constructor_declaration"):
        m = m.parent
    if m is None:
        return False
    if m.id not in _DB_VARS:
        names = {k for k, t in declared_types(m).items() if t in DB_READERS}
        for n in _walk(m):
            if n.type == "variable_declarator" and n.parent.type == "local_variable_declaration" and \
                    n.parent.child_by_field_name("type").text == b"var" and \
                    n.child_by_field_name("value") is not None and \
                    b"executeQuery" in n.child_by_field_name("value").text:
                names.add(n.child_by_field_name("name").text.decode())
        _DB_VARS[m.id] = (m, names)
    return obj.text.decode() in _DB_VARS[m.id][1]


def is_source_call(inv):
    name = call_name(inv)
    return name in SOURCE_METHODS or (name in SYSTEM_SOURCES and _object_text(inv) == "System") \
        or (name == "getProperty" and _loaded_properties(inv))


_LOADED = {}   # metot düğümü id -> (düğüm, aynı metotta load(..) edilen Properties adları)


def _loaded_properties(inv):
    """props.getProperty(..): props Properties türünde ve aynı metotta props.load(..) ile dosyadan /
    akıştan doldurulmuş (ayar dosyası dış girdidir)."""
    obj = inv.child_by_field_name("object")
    if obj is None or obj.type != "identifier":
        return False
    m = inv.parent
    while m is not None and m.type not in ("method_declaration", "constructor_declaration"):
        m = m.parent
    if m is None:
        return False
    if m.id not in _LOADED:
        props = {k for k, t in declared_types(m).items() if t == "Properties"}
        loaded = {n.child_by_field_name("object").text.decode() for n in _walk(m)
                  if n.type == "method_invocation" and call_name(n) in ("load", "loadFromXML")
                  and n.child_by_field_name("object") is not None
                  and n.child_by_field_name("object").type == "identifier"}
        _LOADED[m.id] = (m, props & loaded)
    return obj.text.decode() in _LOADED[m.id][1]


def is_sanitizer_call(inv):
    name = call_name(inv)
    return name in SANITIZERS or (name == "valueOf" and _object_text(inv) in NUMERIC_BOXES)


def is_numeric_type(t):
    if t is None:
        return False
    if t.type == "array_type":  # byte[] / char[] veridir (metin, akış içeriği), sayı değil
        el = t.child_by_field_name("element")
        return el is not None and el.text.decode() not in ("byte", "char") and is_numeric_type(el)
    if t.type in NUMERIC_NODE_TYPES:
        return True
    return t.type == "type_identifier" and t.text.decode() in NUMERIC_BOXES


def base_name(node):
    """Bir ifadenin "ana" değişkeni: args[0] -> args, this.x -> x, sb.append(a) -> sb."""
    while node is not None:
        t = node.type
        if t == "identifier":
            return node.text.decode()
        if t == "field_access":
            obj = node.child_by_field_name("object")
            if obj is not None and obj.type == "this":
                f = node.child_by_field_name("field")
                return f.text.decode() if f is not None else None
            node = obj
        elif t == "array_access":
            node = node.child_by_field_name("array")
        elif t == "parenthesized_expression":
            node = node.named_children[0] if node.named_children else None
        elif t == "cast_expression":
            node = node.child_by_field_name("value")
        elif t == "method_invocation" and call_name(node) in MUTATING_BUILDERS:
            node = node.child_by_field_name("object")
        else:
            return None
    return None


# İzin listesi kontrolleri: Liste.contains(v) ? v : "sabit" (csharp_flow.allow_listed ile aynı)
ALLOW_LIST_CHECKS = {"contains", "containsKey"}


def allow_listed(condition, value):
    """İzin listesi kalıbı: Liste.contains(v) ? v : "sabit". Koşul bir contains / containsKey
    çağrısıysa ve dönen değerin değişkenleri o çağrının argümanında geçiyorsa değer, listede
    olduğu doğrulanmış (sabit kümeden) bir değerdir: kirli sayılmaz."""
    while condition is not None and condition.type == "parenthesized_expression":
        condition = condition.named_children[0] if condition.named_children else None
    if condition is None or condition.type != "method_invocation" or \
            call_name(condition) not in ALLOW_LIST_CHECKS:
        return False
    checked = {m for a in call_args(condition) for m in mentions(a)}
    vals = mentions(value)
    return bool(vals) and set(vals) <= checked


# '<ret:id>' -> çağrı düğümü (taint_engine metotlar arası dönüş değeri için)
RET_CALLS = {}


def ret_call(token):
    return RET_CALLS.get(int(token.split(":")[1][:-1]))


def method_returns(fl):
    """Metodun return ifadeleri [(satır, ifade)] (iç lambda / sınıflar hariç)."""
    body = fl.node.child_by_field_name("body")
    out, stack = [], [body] if body is not None else []
    while stack:
        n = stack.pop()
        if n.id in const_flow.DEAD:
            continue
        if n.id != body.id and n.type in ("lambda_expression", "class_body", "method_declaration"):
            continue
        if n.type == "return_statement" and n.named_children:
            out.append((_line(n), n.named_children[0]))
        stack.extend(n.children)
    return out


def numeric_return(fl):
    t = fl.node.child_by_field_name("type")
    return t is not None and (t.type == "void_type" or is_numeric_type(t))


def mentions(node):
    """İfadede geçen ve değerini taşıyabilecek değişken adları. Kaynak çağrıları
    (request.getParameter ...) '<src:getParameter>' olarak döner (flow.py ile aynı biçim)."""
    out = []

    def visit(n):
        t = n.type
        if n.id in const_flow.DEAD:
            return  # çalışmayan dal
        if n.id in const_flow.RESOLVED:  # liste.get(sabit): sadece o eleman
            slot = const_flow.RESOLVED[n.id][1]
            if slot:
                out.append(slot)
            return
        if t == "identifier":
            out.append(n.text.decode())
        elif t in LITERALS:
            return
        elif t == "method_invocation":
            if is_source_call(n) or is_db_read(n):
                out.append(f"<src:{call_name(n)}>")
            elif is_sanitizer_call(n):
                return
            elif _qualified(n) in QUALIFIED_PASSTHROUGH:
                for a in call_args(n):
                    visit(a)
            elif call_name(n) in PATH_METHODS and n.child_by_field_name("object") is not None:
                visit(n.child_by_field_name("object"))
                for a in call_args(n):
                    visit(a)
            elif call_name(n) in OBJECT_PASSTHROUGH and n.child_by_field_name("object") is not None:
                obj, args = n.child_by_field_name("object"), call_args(n)
                if call_name(n) in ("get", "getValue") and args:   # sarmalayıcıdan okuma olabilir
                    RET_CALLS[n.id] = n
                    out.append(f"<wrap:{n.id}>")
                base = base_name(obj)
                key = _key_literal(args[0]) if args and call_name(n) in KEYED_READS else None
                if base and key is not None:
                    out.extend([base, f"{base}#{key}"])   # map.get("k"): bütün map + map#k
                else:
                    visit(obj)
                    if base:
                        out.append(f"{base}#*")           # her anahtardaki değer
                if call_name(n) in ("getOrDefault", "orElse", "orElseGet"):
                    for a in args[1:] if call_name(n) == "getOrDefault" else args:
                        visit(a)
                if call_name(n) in ("asList", "copyOf", "of") and _object_text(n).split(".")[-1] in (
                        "Arrays", "List", "Set", "Collections"):
                    for a in args:
                        visit(a)
            elif call_name(n) in PASSTHROUGH or (
                    call_name(n) in BASE64_METHODS and
                    any(w in _object_text(n) for w in ("Base64", "getEncoder", "getUrlEncoder",
                                                       "getMimeEncoder"))):
                obj = n.child_by_field_name("object")
                if obj is not None:
                    visit(obj)
                for a in call_args(n):
                    visit(a)
            else:
                # diğer çağrılar: sonucu, programdaki aynı adlı metodun dönüş değerine göre
                # taint_engine çözer (kütüphane çağrısı / bilinmeyen metot: temiz)
                RET_CALLS[n.id] = n
                enc = call_name(n) in taint_engine.ENCODERS and n.child_by_field_name("object") is not None
                out.append(f"<enc:{n.id}>" if enc else f"<ret:{n.id}>")
        elif t == "object_creation_expression":
            typ = n.child_by_field_name("type")
            if typ is not None and carries(typ):
                for a in call_args(n):
                    visit(a)
        elif t == "field_access":
            name = base_name(n)
            if name:
                out.append(name)
        elif t == "array_access":
            visit(n.child_by_field_name("array"))
        elif t == "cast_expression":
            if not is_numeric_type(n.child_by_field_name("type")):
                visit(n.child_by_field_name("value"))
        elif t == "binary_expression":
            op = n.children[1].type if len(n.children) > 1 else ""
            if op == "+":  # karşılaştırma / mantık işlemlerinin sonucu boolean
                visit(n.child_by_field_name("left"))
                visit(n.child_by_field_name("right"))
        elif t in ("instanceof_expression", "unary_expression"):
            return
        elif t == "ternary_expression" and allow_listed(n.child_by_field_name("condition"),
                                                        n.child_by_field_name("consequence")):
            visit(n.child_by_field_name("alternative"))
        else:
            for c in n.named_children:
                visit(c)

    if node is not None:
        visit(node)
    return out


def is_build(node):
    """İfade bir metin oluşturma işlemi mi: a + b, String.format, concat, append, join ..."""
    if node is None or node.id in const_flow.DEAD:
        return False
    t = node.type
    if t == "binary_expression":
        return len(node.children) > 1 and node.children[1].type == "+"
    if t == "parenthesized_expression":
        return any(is_build(c) for c in node.named_children)
    if t == "ternary_expression":
        return is_build(node.child_by_field_name("consequence")) or \
            is_build(node.child_by_field_name("alternative"))
    if t == "cast_expression":
        return is_build(node.child_by_field_name("value"))
    if t == "method_invocation":
        if call_name(node) in BUILD_METHODS:
            return True
        if (call_name(node) in PATH_JOIN and node.child_by_field_name("object") is not None) or \
                (_qualified(node) in QUALIFIED_PASSTHROUGH and len(call_args(node)) > 1):
            return True  # base.resolve(x), Paths.get(base, x): yol parçaları birleştiriliyor
        if _qualified(node) in QUALIFIED_PASSTHROUGH:
            return any(is_build(a) for a in call_args(node))
        if call_name(node) in PATH_METHODS and node.child_by_field_name("object") is not None:
            return is_build(node.child_by_field_name("object")) or \
                any(is_build(a) for a in call_args(node))
        if call_name(node) in PASSTHROUGH:  # (a + b).trim(), sb.append(x).toString()
            return is_build(node.child_by_field_name("object")) or \
                any(is_build(a) for a in call_args(node))
    if t == "object_creation_expression":
        typ = node.child_by_field_name("type")
        if typ is not None and simple_type(typ) == "File" and len(call_args(node)) > 1:
            return True  # new File(base, x)
        return any(is_build(a) for a in call_args(node))
    return False


def _param_nodes(method):
    plist = method.child_by_field_name("parameters")
    out = []
    for p in (plist.named_children if plist else []):
        if p.type == "formal_parameter":
            out.append((p, p.child_by_field_name("type"), p.child_by_field_name("name")))
        elif p.type == "spread_parameter":  # String... args
            typ = next((c for c in p.named_children if c.type != "modifiers"), None)
            decl = next((c for c in p.named_children if c.type == "variable_declarator"), None)
            out.append((p, typ, decl.child_by_field_name("name") if decl else None))
    return out


def _annotations(param):
    mods = next((c for c in param.named_children if c.type == "modifiers"), None)
    names = []
    for a in (mods.named_children if mods else []):
        if a.type in ("annotation", "marker_annotation"):
            n = a.child_by_field_name("name")
            if n is not None:
                names.append(n.text.decode().split(".")[-1])
    return names


def _is_main(method, params):
    name = method.child_by_field_name("name")
    if name is None or name.text.decode() != "main" or len(params) != 1:
        return False
    typ = params[0][1]
    return typ is not None and typ.text.decode().replace(" ", "") in ("String[]", "String")


def enclosing_class(node):
    n = node.parent
    while n is not None:
        if n.type in TYPE_DECLS:
            name = n.child_by_field_name("name")
            return name.text.decode() if name is not None else None
        n = n.parent
    return None


def methods(tree):
    """Ağaçtaki metot ve kurucu (constructor) tanımları."""
    for n in _walk(tree.root_node):
        if n.type in ("method_declaration", "constructor_declaration") and \
                n.child_by_field_name("body") is not None:
            yield n


class JavaFunctionFlow(flow.FunctionFlow):
    """Bir Java metodunun içindeki akış olayları; flow.FunctionFlow ile aynı arayüz."""

    def __init__(self, file, name, node, lines):
        self.file, self.name, self.node, self.lines = file, name, node, lines
        self.call = name.split(".")[-1]
        self._invocations = None
        params = _param_nodes(node)
        self.params = [n.text.decode() if n is not None else None for _, _, n in params]
        self.numeric = {p for (_, t, n), p in zip(params, self.params) if p and is_numeric_type(t)}
        self.events = []   # {line, lhs, rhs, kind, src, build}
        self.idents_by_line = {}
        self.writes_by_line = {}
        self.param_sources = {}  # parametre -> "@RequestParam" / "args"
        self.sources = []        # [(satır, kaynak adı)] input_sources için

        main_args = self.params[0] if _is_main(node, params) else None
        for (p, _, pname), name_ in zip(params, self.params):
            ann = [a for a in _annotations(p) if a in SOURCE_ANNOTATIONS]
            if name_ and ann:
                src = "@" + ann[0]
                self.param_sources[name_] = src
                self.events.append({"line": _line(p), "lhs": name_, "rhs": [],
                                    "kind": "source", "src": src, "build": False})
                self.sources.append((_line(p), src))

        body = node.child_by_field_name("body")
        skip = set()  # metot adı / alan adı olan identifier'lar değişken değildir
        self.consts = const_flow.analyze(node)
        for n in const_flow.live_walk(body):
            line = _line(n)
            t = n.type
            if t == "method_invocation":
                nm = n.child_by_field_name("name")
                if nm is not None:
                    skip.add(nm.id)
                if is_source_call(n):
                    self.sources.append((call_line(n), call_name(n)))
                if call_name(n) in MUTATING_BUILDERS:
                    lhs = base_name(n.child_by_field_name("object"))
                    rhs = [m for a in call_args(n) for m in mentions(a)]
                    if lhs and rhs and lhs not in self.numeric:
                        self._event(call_line(n), lhs, rhs, True)
                elif call_name(n) in COLLECTION_ADDERS and n.child_by_field_name("object") is not None:
                    lhs = base_name(n.child_by_field_name("object"))
                    args = call_args(n)
                    vals = args
                    if call_name(n) in ("put", "putIfAbsent") and len(args) == 2:
                        key = _key_literal(args[0])
                        if lhs and key is not None:
                            lhs = f"{lhs}#{key}"
                        vals = args[1:]
                    elif call_name(n) in ("add", "set", "insertElementAt") and len(args) == 2:
                        vals = args[1:] if call_name(n) != "insertElementAt" else args[:1]
                    rhs = [m for a in vals for m in mentions(a)]
                    if lhs and rhs and lhs not in self.numeric:
                        self._event(call_line(n), lhs, rhs, any(is_build(a) for a in vals))
            elif t == "field_access":
                f = n.child_by_field_name("field")
                obj = n.child_by_field_name("object")
                if f is not None and not (obj is not None and obj.type == "this"):
                    skip.add(f.id)
            elif t == "identifier" and n.id not in skip:
                name_ = n.text.decode()
                self.idents_by_line.setdefault(line, set()).add(name_)
                if main_args and name_ == main_args:
                    self.events.append({"line": line, "lhs": name_, "rhs": [],
                                        "kind": "source", "src": "args", "build": False})
                    self.sources.append((line, "args"))
            elif t == "local_variable_declaration":
                numeric = is_numeric_type(n.child_by_field_name("type"))
                for d in n.named_children:
                    if d.type != "variable_declarator":
                        continue
                    nm = d.child_by_field_name("name")
                    if nm is None:
                        continue
                    var = nm.text.decode()
                    self._wrote(line, var)
                    if numeric:
                        self.numeric.add(var)
                        continue
                    value = d.child_by_field_name("value")
                    rhs = mentions(value)
                    if rhs:
                        self._event(_line(d), var, rhs, is_build(value))
            elif t == "resource":  # try (T x = değer) { .. }
                nm, value = n.child_by_field_name("name"), n.child_by_field_name("value")
                if nm is not None and value is not None:
                    var = nm.text.decode()
                    self._wrote(line, var)
                    rhs = mentions(value)
                    if rhs and not is_numeric_type(n.child_by_field_name("type")):
                        self._event(_line(n), var, rhs, is_build(value))
            elif t == "assignment_expression":
                left, right = n.child_by_field_name("left"), n.child_by_field_name("right")
                lhs = base_name(left)
                op = n.children[1].type if len(n.children) > 1 else "="
                if op == "=":
                    self._wrote(line, lhs)
                rhs = mentions(right)
                if lhs and rhs and lhs not in self.numeric:
                    self._event(line, lhs, rhs, is_build(right) or op == "+=")
            elif t == "enhanced_for_statement":
                nm, value = n.child_by_field_name("name"), n.child_by_field_name("value")
                if nm is not None:
                    var = nm.text.decode()
                    self._wrote(line, var)
                    if is_numeric_type(n.child_by_field_name("type")):
                        self.numeric.add(var)
                    else:
                        rhs = mentions(value)
                        if rhs:
                            self._event(line, var, rhs, False)
        for line, slot, value in self.consts.slots:
            rhs = mentions(value)
            if rhs:
                self._event(line, slot, rhs, is_build(value))

    def _event(self, line, lhs, rhs, build):
        self.events.append({"line": line, "lhs": lhs, "rhs": rhs, "kind": "assign",
                            "src": None, "build": build})

    def invocations(self):
        if self._invocations is None:
            self._invocations = [n for n in const_flow.live_walk(self.node.child_by_field_name("body")) if n.type == "method_invocation"]
        return self._invocations

    def sink_vars(self, line, ftype):
        if ftype == "sqlInjection":
            calls = [n for n in self.invocations()
                     if call_name(n) in SQL_SINKS and call_line(n) == line and call_args(n)]
            if calls:
                return [m for c in calls for m in mentions(call_args(c)[0])]
        written = self.writes_by_line.get(line, set())
        read = {m for ev in self.events if ev["line"] == line for m in ev["rhs"]}
        return sorted((self.idents_by_line.get(line, set()) - written) | read)

    def call_args_to_params(self, line, callee, callee_params, tainted):
        """line'daki callee(...) çağrısında kirli argümanları callee'nin parametrelerine eşler.
        callee "Sınıf.metot" olabilir; Java'da çağrı sadece metot adıyla eşlenir."""
        simple = callee.split(".")[-1]
        seeds = {}
        for n in self.invocations():
            if call_line(n) != line or call_name(n) != simple:
                continue
            for i, a in enumerate(call_args(n)):
                if i >= len(callee_params) or not callee_params[i]:
                    continue
                hit = next((m for m in self.expanded(mentions(a))
                            if m in tainted or m.startswith("<src:")), None)
                if hit is not None and callee_params[i] not in seeds:
                    seeds[callee_params[i]] = {
                        "func": self.name, "file": self.file, "line": line,
                        "code": self.code(line), "var": callee_params[i],
                        "from": hit, "kind": "call", "src": simple,
                        "src_is_token": hit.startswith("<src:")}
        return seeds


def parse_methods(path):
    """Bir .java dosyasını ayrıştırır. Dönen: (dosya, satırlar, ağaç, [(func, JavaFunctionFlow)]).
    func: {file, name, start, end, call, lang} (context.py'deki fonksiyon kaydıyla aynı yapı)."""
    src = path.read_bytes()
    file = path.as_posix()
    lines = src.decode(errors="replace").splitlines()
    tree = parser().parse(src)
    out = []
    for m in methods(tree):
        nm = m.child_by_field_name("name")
        if nm is None:
            continue
        cls = enclosing_class(m)
        name = f"{cls}.{nm.text.decode()}" if cls else nm.text.decode()
        func = {"file": file, "name": name, "start": _line(m), "end": m.end_point.row + 1,
                "call": nm.text.decode(), "lang": "java"}
        out.append((func, JavaFunctionFlow(file, name, m, lines)))
    return file, lines, tree, out


def _simple_type(node):
    return node.text.decode().split("<")[0].split(".")[-1].strip() if node is not None else None


def declared_types(method):
    """Metotta türü bildirilen adlar: parametre, yerel değişken, try (..) kaynağı ve sınıfın
    alanları. {ad: basit tür adı}."""
    out = {}
    cls = method.parent
    while cls is not None and cls.type not in TYPE_DECLS:
        cls = cls.parent
    body = cls.child_by_field_name("body") if cls is not None else None
    for f in (body.named_children if body is not None else []):
        if f.type == "field_declaration":
            t = _simple_type(f.child_by_field_name("type"))
            for d in f.named_children:
                if d.type == "variable_declarator" and d.child_by_field_name("name") is not None:
                    out[d.child_by_field_name("name").text.decode()] = t
    for _, typ, nm in _param_nodes(method):
        if nm is not None:
            out[nm.text.decode()] = _simple_type(typ)
    for n in _walk(method):
        if n.type == "local_variable_declaration":
            t = _simple_type(n.child_by_field_name("type"))
            for d in n.named_children:
                if d.type == "variable_declarator" and d.child_by_field_name("name") is not None:
                    out[d.child_by_field_name("name").text.decode()] = t
        elif n.type == "resource" and n.child_by_field_name("name") is not None:
            out[n.child_by_field_name("name").text.decode()] = _simple_type(
                n.child_by_field_name("type"))
    return {k: v for k, v in out.items() if v and v != "var"}


def receiver_type(inv, types):
    """Çağrının nesnesinin bildirilen türü (biliniyorsa): x.m() -> x'in türü, this.x.m(),
    new T().m() -> T. Bilinmiyorsa None."""
    obj = inv.child_by_field_name("object")
    while obj is not None and obj.type == "parenthesized_expression":
        obj = obj.named_children[0] if obj.named_children else None
    if obj is None:
        return None
    if obj.type == "object_creation_expression":
        return _simple_type(obj.child_by_field_name("type"))
    if obj.type == "identifier":
        return types.get(obj.text.decode())
    if obj.type == "field_access" and obj.child_by_field_name("object") is not None and \
            obj.child_by_field_name("object").type == "this":
        return types.get(obj.child_by_field_name("field").text.decode())
    return None


def index_file(index, path):
    """context.CodeIndex'e bir .java dosyasının metotlarını, çağrılarını, girdilerini ekler.
    Çağrının nesnesinin türü biliniyorsa (recv_type) context sadece o tür programda tanımlıysa
    çağrıyı programın aynı adlı metoduna bağlar (ctx.search(..) -> DirContext, program değil)."""
    file, lines, tree, funcs = parse_methods(path)
    index.lines[file] = lines
    index._trees.append(tree)
    index.roots["java"].append((file, tree.root_node))
    for n in _walk(tree.root_node):
        if n.type in TYPE_DECLS and n.child_by_field_name("name") is not None:
            index.java_types.add(n.child_by_field_name("name").text.decode())
    for func, fl in funcs:
        index.functions.append(func)
        index.flows[(file, func["name"], func["start"])] = fl
        types = declared_types(fl.node)
        for inv in fl.invocations():
            call = {"file": file, "line": call_line(inv), "callee": call_name(inv),
                    "caller": func["name"], "lang": "java", "inv": inv}
            recv = receiver_type(inv, types)
            if recv:
                call["recv_type"] = recv
            index.calls.append(call)
        seen = set()
        for line, src in sorted(fl.sources):
            if (line, src) not in seen:
                seen.add((line, src))
                index.inputs.append({"file": file, "line": line, "function": func["name"],
                                     "source": src})
