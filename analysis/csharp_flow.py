"""
C# desteği (tree-sitter-c-sharp): metot dizini, çağrılar, girdi kaynakları ve veri akışı.

java_flow.py'nin C# karşılığı; çıktı yapıları aynıdır, böylece call_chain / input_reaches /
input_flow motoru (context.py + flow.py) değişmeden çalışır:
  - Metot adları sınıfla birlikte: "BenchRepository.FindByName". Bağlamda (context.py)
    çağrılar metot adıyla eşlenir; taint_engine hedefi call_targets ile çözer. Aşırı yükleme
    (overload) aynı adla eşleşir (bilinen sınır).
  - CSharpFunctionFlow, flow.FunctionFlow ile aynı arayüzü sağlar.

Girdi kaynakları:
  - Request.Query / Form / Headers / Cookies / QueryString / RouteValues / Body / Params,
    Request["x"] (HttpContext.Request... dahil)
  - [FromQuery] / [FromForm] / [FromBody] / [FromRoute] / [FromHeader] ile işaretli parametreler
    ve Controller / ControllerBase'ten türeyen sınıfların public metotlarının (action)
    sayı olmayan parametreleri
  - Main(string[] args), Console.ReadLine(), Environment.GetEnvironmentVariable()

Akış: atama, tanım (var x = ...), +, +=, $"...{x}..." (interpolasyon), string.Format / Concat /
Join, StringBuilder.Append / AppendFormat / AppendLine / Insert, ToString / Trim / Replace ...
(değeri taşıyan çağrılar), foreach. Sayıya çeviren çağrılar (int.Parse, Convert.ToInt32,
int.TryParse(x, out y) ...) ve sayı / bool türündeki değişkenler kirli sayılmaz.
Sınırlar (Java ile aynı): akış sırasına ve if kontrollerine bakılmaz; diğer çağrıların sonucu
kirli sayılmaz; alanlar (field) sadece this.x biçiminde değişken gibi izlenir.
"""

import re

import const_flow
import flow
import taint_engine

try:
    import tree_sitter_c_sharp
    from tree_sitter import Language, Parser
except ImportError:  # scan.py anlaşılır bir uyarı verir
    tree_sitter_c_sharp = None

CSHARP_EXTENSIONS = {".cs"}

# x.Ad.. / x[..]: x'in türü HttpRequest ise istek okuması
_REQUEST_VAR = re.compile(r"(\w+)(?:\.(\w+)|\[)")
_CONTEXT_VAR = re.compile(r"(\w+)\.Request(?:\.(\w+)|\[)")
# Request.<ad> -> dışarıdan gelen veri
REQUEST_MEMBERS = {"Query", "Form", "Headers", "Cookies", "QueryString", "RouteValues", "Body",
                   "Params", "Path", "PathBase", "Url", "RawUrl", "Files"}
# Dönüş değeri dışarıdan gelen çağrılar (Sınıf.metot)
SOURCE_CALLS = {("Console", "ReadLine"), ("Environment", "GetEnvironmentVariable"),
                ("Environment", "GetCommandLineArgs")}
SOURCE_METHODS = {"ReadLine", "ReadToEnd", "ReadToEndAsync", "ReadLineAsync"}  # reader.ReadLine()
SOURCE_ATTRIBUTES = {"FromQuery", "FromForm", "FromBody", "FromRoute", "FromHeader", "FromUri"}
CONTROLLER_BASES = {"Controller", "ControllerBase", "ApiController", "PageModel"}
# Sonucu, nesnenin ve argümanların değerini taşıyan metotlar
PASSTHROUGH = {"ToString", "Trim", "TrimStart", "TrimEnd", "ToLower", "ToUpper",
               "ToLowerInvariant", "ToUpperInvariant", "Substring", "Replace", "Concat",
               "Format", "Join", "Append", "AppendFormat", "AppendLine", "Insert", "PadLeft",
               "PadRight", "Remove", "Normalize", "First", "FirstOrDefault", "Single",
               "SingleOrDefault", "ElementAt", "GetValueOrDefault", "Value",
               "FromBase64String", "GetBytes", "UrlDecode",  # metin <-> bayt / Base64 / URL
               "Dequeue", "Pop", "Peek", "Last", "LastOrDefault", "ToList", "ToArray",
               "AsEnumerable", "GetValueOrDefault",  # koleksiyondan okuma
               "UnescapeDataString", "ParseQueryString", "ToBase64String", "GetString", "Split", "ToCharArray"}
# Argümanlarının değerini taşıyan nesne oluşturmalar (metin, adres, akış / XML kaynağı)
CARRYING_TYPES = {"String", "string", "StringBuilder", "Uri", "MemoryStream", "StringReader"}
# Argüman taşımayan türler: new T(kirli) temiz (geri kalanlar kirli değeri taşır: FileInfo,
# DirectoryInfo, programın kendi sınıfları ...)
NON_CARRYING_TYPES = {"Object", "object", "Random", "DateTime", "DateTimeOffset", "TimeSpan",
                      "Guid", "CancellationTokenSource", "Exception", "ArgumentException",
                      "InvalidOperationException", "SqlParameter"}


def carries(typ):
    return typ in CARRYING_TYPES or (typ and typ not in NON_CARRYING_TYPES and
                                     typ not in NUMERIC_TYPES)
# Sayı döndüren özellikler: x.Length / x.Count kirli değeri taşımaz
NUMERIC_MEMBERS = {"Length", "Count", "LongLength", "LongCount"}
# Path.<ad>(..): sadece Path sınıfıyla çağrıldığında değeri taşır (yol); GetFileName burada
# yok: sadece son parçayı bırakır (temizleyici). Combine / Join yol parçalarını birleştirir.
PATH_METHODS = {"Combine", "Join", "GetFullPath"}
PATH_JOIN = {"Combine", "Join"}
# Metin oluşturan (birleştiren) metotlar
BUILD_METHODS = {"Concat", "Format", "Join", "Append", "AppendFormat", "AppendLine", "Insert"}
MUTATING_BUILDERS = {"Append", "AppendFormat", "AppendLine", "Insert"}
# Koleksiyona değer ekleyenler: list.Add(x) / dict.Add(k, x) -> koleksiyon kirli
COLLECTION_ADDERS = {"Add", "TryAdd", "AddRange", "Enqueue", "Push", "AddFirst", "AddLast",
                     "InsertRange", "Prepend"}
# Sayıya / bool'a çeviren çağrılar
SANITIZER_METHODS = {"Parse", "TryParse", "ParseExact", "TryParseExact"}
SANITIZER_CONVERT = {"ToInt16", "ToInt32", "ToInt64", "ToUInt16", "ToUInt32", "ToUInt64",
                     "ToByte", "ToSByte", "ToDouble", "ToSingle", "ToDecimal", "ToBoolean",
                     "ToDateTime"}
NUMERIC_TYPES = {"int", "long", "short", "byte", "sbyte", "uint", "ulong", "ushort", "double",
                 "float", "decimal", "bool", "Int16", "Int32", "Int64", "UInt16", "UInt32",
                 "UInt64", "Byte", "SByte", "Double", "Single", "Decimal", "Boolean", "Guid",
                 "DateTime", "DateTimeOffset", "TimeSpan"}
LITERALS = {"string_literal", "verbatim_string_literal", "raw_string_literal", "character_literal",
            "integer_literal", "real_literal", "boolean_literal", "null_literal",
            "this_expression", "base_expression", "lambda_expression", "typeof_expression",
            "nameof_expression", "default_expression", "sizeof_expression", "predefined_type",
            "anonymous_method_expression"}
TYPE_DECLS = {"class_declaration", "struct_declaration", "record_declaration",
              "interface_declaration", "record_struct_declaration"}
METHOD_DECLS = {"method_declaration", "constructor_declaration", "local_function_statement"}

# SQL injection hedefleri
SQL_COMMAND_TYPES = {"SqlCommand", "SqliteCommand", "NpgsqlCommand", "MySqlCommand",
                     "OracleCommand", "OleDbCommand", "OdbcCommand", "SqlDataAdapter",
                     "SqliteDataAdapter", "NpgsqlDataAdapter", "MySqlDataAdapter",
                     "OleDbDataAdapter", "OdbcDataAdapter"}        # new T(sql, ...)
SQL_TEXT_PROPERTIES = {"CommandText"}                                # cmd.CommandText = sql
SQL_RAW_METHODS = {"FromSqlRaw", "ExecuteSqlRaw", "ExecuteSqlRawAsync", "SqlQueryRaw",
                   "FromSql", "ExecuteSqlCommand", "ExecuteSqlCommandAsync"}  # EF: ilk argüman
# Sadece komutu çalıştıran çağrılar (SQL metni yok; metin CommandText / kurucuda verilir)
SQL_EXECUTE_METHODS = {"ExecuteReader", "ExecuteNonQuery", "ExecuteScalar", "ExecuteReaderAsync",
                       "ExecuteNonQueryAsync", "ExecuteScalarAsync"}


def available() -> bool:
    return tree_sitter_c_sharp is not None


_parser = None


def parser():
    global _parser
    if _parser is None:
        _parser = Parser(Language(tree_sitter_c_sharp.language()))
    return _parser


def _walk(node):
    stack = [node]
    while stack:
        n = stack.pop()
        yield n
        stack.extend(reversed(n.children))


def _line(node):
    return node.start_point.row + 1


def _text(node):
    return node.text.decode() if node is not None else ""


def _unwrap_type_name(node):
    """generic_name / qualified_name / identifier -> son ad (System.Data.SqlClient.SqlCommand ->
    SqlCommand, List<int> -> List)."""
    while node is not None:
        if node.type == "identifier":
            return _text(node)
        if node.type == "qualified_name":
            node = node.child_by_field_name("name") or (node.named_children[-1]
                                                       if node.named_children else None)
        elif node.type == "generic_name":
            node = node.named_children[0] if node.named_children else None
        elif node.type == "predefined_type":
            return _text(node)
        elif node.type == "nullable_type":
            node = node.named_children[0] if node.named_children else None
        else:
            return _text(node)
    return ""


def call_name(inv):
    """invocation_expression'ın metot adı: a.b.Run(x) -> Run, Run(x) -> Run."""
    fn = inv.child_by_field_name("function")
    if fn is None:
        return ""
    if fn.type == "member_access_expression":
        return _unwrap_type_name(fn.child_by_field_name("name"))
    if fn.type in ("identifier", "generic_name"):
        return _unwrap_type_name(fn)
    return ""


def call_object(inv):
    fn = inv.child_by_field_name("function")
    if fn is not None and fn.type == "member_access_expression":
        return fn.child_by_field_name("expression")
    return None


def call_line(inv):
    """Çağrının satırı = metot adının satırı (zincirli çağrı birden çok satıra yayılabilir)."""
    fn = inv.child_by_field_name("function")
    if fn is not None and fn.type == "member_access_expression":
        nm = fn.child_by_field_name("name")
        if nm is not None:
            return _line(nm)
    return _line(inv)


def _arg_exprs(arglist):
    out = []
    for a in (arglist.named_children if arglist is not None else []):
        if a.type != "argument":
            continue
        # argument: [ad:] [ref/out/in] ifade -> son adlandırılmış çocuk ifadedir
        out.append(a.named_children[-1] if a.named_children else None)
    return out


def call_args(node):
    """invocation_expression / object_creation_expression argüman ifadeleri."""
    return _arg_exprs(node.child_by_field_name("arguments"))


REQUEST_TYPES = {"HttpRequest", "HttpRequestBase", "HttpRequestWrapper", "HttpListenerRequest"}
_TYPED = {}   # (metot / sınıf düğümü id) -> (düğüm, {ad: tür}); düğüm saklandığı için id tekil kalır


def _scope_types(scope):
    """Metodun parametre / yerel ya da sınıfın alan / özellik adları -> bildirilen tür."""
    if scope.id in _TYPED:
        return _TYPED[scope.id][1]
    out = {}
    if scope.type in METHOD_DECLS:
        for _, t, n in _param_nodes(scope):
            if t is not None and n is not None:
                out[_text(n)] = _unwrap_type_name(t)
        decls = [n for n in _walk(scope) if n.type == "variable_declaration"]
    else:
        decls = []
        for f in const_flow.members(scope.child_by_field_name("body")):
            if f.type == "field_declaration":
                decls += [c for c in f.named_children if c.type == "variable_declaration"]
            elif f.type == "property_declaration":
                out[_text(f.child_by_field_name("name"))] = _unwrap_type_name(
                    f.child_by_field_name("type"))
    for vd in decls:
        for d in vd.named_children:
            if d.type == "variable_declarator":
                t = _unwrap_type_name(vd.child_by_field_name("type"))
                if t == "var" and "ParseQueryString(" in _text(const_flow.declared_value(d)):
                    t = "NameValueCollection"
                elif t == "var" and "ExecuteReader" in _text(const_flow.declared_value(d)):
                    t = "IDataReader"
                out[_text(d.child_by_field_name("name"))] = t
    _TYPED[scope.id] = (scope, out)
    return out


def declared_name_type(node, name):
    """node'un bulunduğu yerde name adının bildirilen türü (yoksa None)."""
    p = node
    while p is not None:
        if p.type in METHOD_DECLS or p.type in TYPE_DECLS:
            t = _scope_types(p).get(name)
            if t:
                return t
        p = p.parent
    return None


# Veritabanı okuyucuları: okunan metin kaynaktır (ikinci dereceden enjeksiyon)
DB_READERS = {"SqlDataReader", "IDataReader", "IDataRecord", "DbDataReader", "SqliteDataReader",
              "NpgsqlDataReader", "MySqlDataReader", "OracleDataReader", "OleDbDataReader",
              "OdbcDataReader"}
DB_READS = {"GetString", "GetValue", "GetFieldValue", "GetSqlString", "GetTextReader"}


def is_db_read(node):
    """reader.GetString(i) / reader["ad"]: okuyucunun türü DB_READERS'ta (var ise ExecuteReader())."""
    if node.type == "invocation_expression":
        obj = call_object(node) if call_name(node) in DB_READS else None
    else:
        obj = node.child_by_field_name("expression")
    return obj is not None and obj.type == "identifier" and \
        declared_name_type(obj, _text(obj)) in DB_READERS


def _is_name_values(obj):
    """ParseQueryString(..) sonucu ya da NameValueCollection türünde değişken."""
    if obj is None:
        return False
    if obj.type == "invocation_expression":
        return call_name(obj) == "ParseQueryString"
    return obj.type == "identifier" and declared_name_type(obj, _text(obj)) == "NameValueCollection"


def is_request_access(node):
    """Request.Query["x"], Request.Form, HttpContext.Request.Headers, Request["x"] ..."""
    t = _text(node).replace(" ", "")
    for prefix in ("HttpContext.Request", "Request", "this.Request", "context.Request",
                   "httpContext.Request", "HttpContext.Current.Request",
                   "System.Web.HttpContext.Current.Request"):
        if t == prefix or t.startswith(prefix + ".") or t.startswith(prefix + "["):
            rest = t[len(prefix):]
            if rest.startswith("["):
                return True
            member = rest[1:].split(".")[0].split("[")[0]
            return member in REQUEST_MEMBERS
    # HttpRequest türündeki başka adlı değişken: req.QueryString["x"], req["x"]
    if t.startswith("this."):
        t = t[5:]
    ctx = _CONTEXT_VAR.match(t)   # HttpContext türündeki değişken: ctx.Request.Form["x"]
    if ctx is not None and declared_name_type(node, ctx.group(1)) in ("HttpContext",
                                                                      "HttpContextBase"):
        return not ctx.group(2) or ctx.group(2) in REQUEST_MEMBERS
    m = _REQUEST_VAR.match(t)
    return m is not None and (not m.group(2) or m.group(2) in REQUEST_MEMBERS) and \
        declared_name_type(node, m.group(1)) in REQUEST_TYPES


def is_source_call(inv):
    name = call_name(inv)
    obj = call_object(inv)
    if obj is not None and (_unwrap_type_name(obj), name) in SOURCE_CALLS:
        return True
    if obj is not None and is_request_access(obj):  # Request.Query["x"].ToString() vb.
        return False  # nesne zaten kaynak; mentions() nesneyi ziyaret eder
    return name in SOURCE_METHODS and obj is not None and \
        _unwrap_type_name(obj) not in ("File",)  # File.ReadLine yok; reader.ReadLine() kaynak


def is_path_call(inv):
    """Path.Combine / Path.Join / Path.GetFullPath (System.IO.Path dahil)."""
    obj = call_object(inv)
    return call_name(inv) in PATH_METHODS and obj is not None and _text(obj).split(".")[-1] == "Path"


def is_sanitizer_call(inv):
    name = call_name(inv)
    obj = call_object(inv)
    if name in SANITIZER_METHODS and obj is not None and _unwrap_type_name(obj) in NUMERIC_TYPES:
        return True
    return name in SANITIZER_CONVERT and obj is not None and _unwrap_type_name(obj) == "Convert"


def is_numeric_type(t):
    if t is None:
        return False
    if t.type == "nullable_type":
        return is_numeric_type(t.named_children[0] if t.named_children else None)
    if t.type == "array_type":  # byte[] / char[] veridir (metin, akış içeriği), sayı değil
        el = t.child_by_field_name("type")
        return el is not None and _text(el) not in ("byte", "char", "Byte", "Char") and \
            is_numeric_type(el)
    return _unwrap_type_name(t) in NUMERIC_TYPES


def base_name(node):
    """Bir ifadenin "ana" değişkeni: args[0] -> args, this.x -> x, sb.Append(a) -> sb."""
    while node is not None:
        t = node.type
        if t == "identifier":
            return _text(node)
        if t == "member_access_expression":
            obj = node.child_by_field_name("expression")
            if obj is None or obj.type == "this_expression" or _text(obj) == "this":
                return _text(node.child_by_field_name("name")) or None
            node = obj
        elif t == "element_access_expression":
            node = node.child_by_field_name("expression")
        elif t == "parenthesized_expression":
            node = node.named_children[0] if node.named_children else None
        elif t == "cast_expression":
            node = node.child_by_field_name("value")
        elif t == "invocation_expression" and call_name(node) in MUTATING_BUILDERS:
            node = call_object(node)
        else:
            return None
    return None


ALLOW_LIST_CHECKS = {"Contains", "ContainsKey"}


def allow_listed(condition, value):
    """İzin listesi kalıbı: Liste.Contains(v) ? v : "sabit". Koşul bir Contains / ContainsKey
    çağrısıysa ve dönen değerin değişkenleri o çağrının argümanında geçiyorsa değer, listede
    olduğu doğrulanmış (sabit kümeden) bir değerdir: kirli sayılmaz."""
    while condition is not None and condition.type == "parenthesized_expression":
        condition = condition.named_children[0] if condition.named_children else None
    if condition is None or condition.type != "invocation_expression" or \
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
    """return ifadeleri ve => gövdesi [(satır, ifade)] (iç lambda / yerel fonksiyon hariç)."""
    body = fl.body
    if body is None:
        return []
    if body.type == "arrow_expression_clause":
        e = body.named_children[0] if body.named_children else None
        return [(_line(e), e)] if e is not None else []
    out, stack = [], [body]
    while stack:
        n = stack.pop()
        if n.id in const_flow.DEAD:
            continue
        if n.id != body.id and n.type in ("lambda_expression", "local_function_statement",
                                        "anonymous_method_expression"):
            continue
        if n.type == "return_statement" and n.named_children:
            out.append((_line(n), n.named_children[0]))
        stack.extend(n.children)
    return out


def numeric_return(fl):
    t = fl.node.child_by_field_name("returns") or fl.node.child_by_field_name("type")
    return t is not None and (_text(t) == "void" or is_numeric_type(t))


def mentions(node):
    """İfadede geçen ve değerini taşıyabilecek değişken adları. Kaynaklar (Request.Query ...,
    Console.ReadLine()) '<src:...>' olarak döner (flow.py ile aynı biçim)."""
    out = []

    def visit(n):
        if n is None or n.id in const_flow.DEAD:  # DEAD: çalışmayan dal
            return
        if n.id in const_flow.RESOLVED:  # liste[sabit]: sadece o eleman
            slot = const_flow.RESOLVED[n.id][1]
            if slot:
                out.append(slot)
            return
        t = n.type
        if t == "identifier":
            out.append(_text(n))
        elif t in LITERALS:
            return
        elif t in ("member_access_expression", "element_access_expression") and is_request_access(n):
            out.append("<src:Request>")
        elif t == "invocation_expression":
            if is_source_call(n):
                out.append(f"<src:{call_name(n)}>")
            elif call_name(n) in ("Get", "GetValues") and call_object(n) is not None and \
                    is_request_access(call_object(n)):   # Request.Params.Get("x")
                out.append("<src:Request>")
            elif call_name(n) in ("Get", "GetValues") and _is_name_values(call_object(n)):
                visit(call_object(n))
            elif is_db_read(n):
                out.append(f"<src:{call_name(n)}>")
            elif is_sanitizer_call(n):
                return
            elif is_path_call(n):
                for a in call_args(n):
                    visit(a)
            elif call_name(n) in PASSTHROUGH:
                if call_name(n) in ("GetString", "GetValueOrDefault") and call_object(n) is not None:
                    RET_CALLS[n.id] = n                # sarmalayıcıdan okuma olabilir
                    out.append(f"<wrap:{n.id}>")
                visit(call_object(n))
                for a in call_args(n):
                    visit(a)
            else:
                # diğer çağrılar: taint_engine programdaki aynı adlı metodun dönüş değerine
                # göre çözer (kütüphane / bilinmeyen: temiz)
                RET_CALLS[n.id] = n
                enc = call_name(n) in taint_engine.ENCODERS and call_object(n) is not None
                out.append(f"<enc:{n.id}>" if enc else f"<ret:{n.id}>")
        elif t == "object_creation_expression":
            typ = _unwrap_type_name(n.child_by_field_name("type"))
            if carries(typ):
                for a in call_args(n):
                    visit(a)
        elif t == "member_access_expression":
            if _text(n.child_by_field_name("name")) in NUMERIC_MEMBERS:
                return  # s.Length / list.Count: sayı
            name = base_name(n)
            if name:
                out.append(name)
        elif t == "element_access_expression" and is_db_read(n):
            out.append("<src:DataReader>")
        elif t == "element_access_expression":
            visit(n.child_by_field_name("expression"))
        elif t == "cast_expression":
            if not is_numeric_type(n.child_by_field_name("type")):
                visit(n.child_by_field_name("value"))
        elif t == "binary_expression":
            op = _text(n.child_by_field_name("operator"))
            if op in ("+", "??"):  # karşılaştırma / mantık işlemlerinin sonucu bool
                visit(n.child_by_field_name("left"))
                visit(n.child_by_field_name("right"))
        elif t == "interpolated_string_expression":
            for c in n.named_children:
                if c.type == "interpolation":
                    for x in c.named_children:
                        if x.type not in ("interpolation_brace", "interpolation_alignment_clause",
                                          "interpolation_format_clause"):
                            visit(x)
        elif t in ("is_expression", "is_pattern_expression", "prefix_unary_expression",
                   "postfix_unary_expression", "lambda_expression", "argument_list"):
            return
        elif t == "conditional_expression":
            cons = n.child_by_field_name("consequence")
            if not allow_listed(n.child_by_field_name("condition"), cons):
                visit(cons)
            visit(n.child_by_field_name("alternative"))
        else:
            for c in n.named_children:
                visit(c)

    visit(node)
    return out


def is_build(node):
    """İfade bir metin oluşturma işlemi mi: a + b, $"..{x}..", string.Format, Append ..."""
    if node is None or node.id in const_flow.DEAD:
        return False
    t = node.type
    if t == "binary_expression":
        return _text(node.child_by_field_name("operator")) == "+"
    if t == "interpolated_string_expression":
        return any(c.type == "interpolation" for c in node.named_children)
    if t == "parenthesized_expression":
        return any(is_build(c) for c in node.named_children)
    if t == "conditional_expression":
        return is_build(node.child_by_field_name("consequence")) or \
            is_build(node.child_by_field_name("alternative"))
    if t == "cast_expression":
        return is_build(node.child_by_field_name("value"))
    if t == "invocation_expression":
        if call_name(node) in BUILD_METHODS:
            return True
        if is_path_call(node):  # Path.Combine(base, x): yol parçaları birleştiriliyor
            return call_name(node) in PATH_JOIN or any(is_build(a) for a in call_args(node))
        if call_name(node) in PASSTHROUGH:  # (a + b).Trim(), sb.Append(x).ToString()
            return is_build(call_object(node)) or any(is_build(a) for a in call_args(node))
    if t == "object_creation_expression":
        return any(is_build(a) for a in call_args(node))
    return False


def _param_nodes(method):
    plist = method.child_by_field_name("parameters")
    out = []
    for p in (plist.named_children if plist else []):
        if p.type == "parameter":
            out.append((p, p.child_by_field_name("type"), p.child_by_field_name("name")))
    return out


def _attributes(param):
    names = []
    for al in param.named_children:
        if al.type != "attribute_list":
            continue
        for a in al.named_children:
            if a.type == "attribute":
                nm = _unwrap_type_name(a.child_by_field_name("name"))
                names.append(nm[:-9] if nm.endswith("Attribute") else nm)
    return names


def _modifiers(method):
    return {_text(c) for c in method.named_children if c.type == "modifier"}


def enclosing_class(node):
    n = node.parent
    while n is not None:
        if n.type in TYPE_DECLS:
            return n
        n = n.parent
    return None


def _class_name(cls):
    return _text(cls.child_by_field_name("name")) if cls is not None else None


def is_controller(cls):
    if cls is None:
        return False
    name = _class_name(cls) or ""
    if name.endswith("Controller"):
        return True
    for c in cls.named_children:
        if c.type == "base_list":
            if any(_unwrap_type_name(b) in CONTROLLER_BASES for b in c.named_children):
                return True
    for al in cls.named_children:  # [ApiController]
        if al.type == "attribute_list" and "ApiController" in _text(al):
            return True
    return False


def _is_main(method, params):
    name = _text(method.child_by_field_name("name"))
    return name == "Main" and len(params) == 1 and \
        _text(params[0][1]).replace(" ", "") in ("string[]", "String[]")


def _is_action(method, cls):
    return method.type == "method_declaration" and is_controller(cls) and \
        "public" in _modifiers(method) and "static" not in _modifiers(method)


def methods(tree):
    """Ağaçtaki metot, kurucu ve yerel fonksiyon tanımları (gövdeli olanlar; => dahil)."""
    for n in _walk(tree.root_node):
        if n.type in METHOD_DECLS and _body(n) is not None:
            yield n


def _body(method):
    b = method.child_by_field_name("body")
    if b is not None:
        return b
    return next((c for c in method.named_children if c.type == "arrow_expression_clause"), None)


class CSharpFunctionFlow(flow.FunctionFlow):
    """Bir C# metodunun içindeki akış olayları; flow.FunctionFlow ile aynı arayüz."""

    def __init__(self, file, name, node, lines, action=False):
        self.file, self.name, self.node, self.lines = file, name, node, lines
        self.call = name.split(".")[-1]
        self._invocations = None
        params = _param_nodes(node)
        self.params = [_text(n) or None for _, _, n in params]
        self.numeric = {p for (_, t, n), p in zip(params, self.params) if p and is_numeric_type(t)}
        self.events = []
        self.idents_by_line = {}
        self.writes_by_line = {}
        self.param_sources = {}
        self.sources = []
        self.body = _body(node)

        main_args = self.params[0] if _is_main(node, params) else None
        for (p, typ, _), pname in zip(params, self.params):
            if not pname:
                continue
            attrs = [a for a in _attributes(p) if a in SOURCE_ATTRIBUTES]
            src = "[" + attrs[0] + "]" if attrs else (
                "controller parametresi" if action and pname not in self.numeric else None)
            if src:
                self.param_sources[pname] = src
                self.events.append({"line": _line(p), "lhs": pname, "rhs": [], "kind": "source",
                                    "src": src, "build": False})
                self.sources.append((_line(p), src))

        skip = set()  # metot / üye adı olan identifier'lar değişken değildir
        self.consts = const_flow.analyze(node)
        for n in const_flow.live_walk(self.body):
            line = _line(n)
            t = n.type
            if t == "invocation_expression":
                fn = n.child_by_field_name("function")
                if fn is not None and fn.type == "member_access_expression":
                    nm = fn.child_by_field_name("name")
                    if nm is not None:
                        skip.add(nm.id)
                elif fn is not None and fn.type == "identifier":
                    skip.add(fn.id)
                if is_source_call(n):
                    self.sources.append((call_line(n), call_name(n)))
                name_ = call_name(n)
                if name_ in MUTATING_BUILDERS:
                    lhs = base_name(call_object(n))
                    rhs = [m for a in call_args(n) for m in mentions(a)]
                    if lhs and rhs and lhs not in self.numeric:
                        self._event(call_line(n), lhs, rhs, True)
                elif name_ in COLLECTION_ADDERS and call_object(n) is not None:
                    lhs = base_name(call_object(n))       # list.Add(x), dict.Add(k, x) ...
                    vals = [a for a in call_args(n) if a is not None]
                    rhs = [m for a in vals for m in mentions(a)]
                    if lhs and rhs and lhs not in self.numeric:
                        self._event(call_line(n), lhs, rhs, any(is_build(a) for a in vals))
                elif name_ in ("TryGetValue", "TryDequeue", "TryPop", "TryPeek") and \
                        call_object(n) is not None:   # dict.TryGetValue(k, out var v): v kirli
                    src_ = mentions(call_object(n))    # Request.Headers -> <src:Request>
                    last = call_args(n)[-1] if call_args(n) else None
                    if last is not None and last.type == "argument":
                        last = last.named_children[-1] if last.named_children else None
                    if last is not None and last.type in ("declaration_expression", "identifier"):
                        v = _text(last.child_by_field_name("name")) if \
                            last.type == "declaration_expression" else _text(last)
                        if v and src_:
                            self._event(call_line(n), v, src_, False)
                if name_ in SANITIZER_METHODS:  # int.TryParse(x, out int y): y sayı
                    for a in call_args(n):
                        if a is not None and a.type == "declaration_expression":
                            v = _text(a.child_by_field_name("name"))
                            if v:
                                self.numeric.add(v)
                                self._wrote(line, v)
            elif t in ("member_access_expression", "element_access_expression") and \
                    is_request_access(n) and (n.parent is None or not is_request_access(n.parent)):
                self.sources.append((line, "Request"))
            elif t == "member_access_expression":
                nm = n.child_by_field_name("name")
                obj = n.child_by_field_name("expression")
                if nm is not None and not (obj is not None and obj.type == "this_expression"):
                    skip.add(nm.id)
            elif t == "identifier" and n.id not in skip:
                name_ = _text(n)
                self.idents_by_line.setdefault(line, set()).add(name_)
                if main_args and name_ == main_args:
                    self.events.append({"line": line, "lhs": name_, "rhs": [],
                                        "kind": "source", "src": "args", "build": False})
                    self.sources.append((line, "args"))
            elif t == "variable_declaration":
                numeric = is_numeric_type(n.child_by_field_name("type"))
                for d in n.named_children:
                    if d.type != "variable_declarator":
                        continue
                    nm = d.child_by_field_name("name")
                    if nm is None:
                        continue
                    var = _text(nm)
                    self._wrote(line, var)
                    if numeric:
                        self.numeric.add(var)
                        continue
                    value = next((c for c in d.named_children if c.id != nm.id
                                  and c.type != "bracketed_argument_list"), None)
                    if value is not None and value.type == "equals_value_clause":
                        value = value.named_children[0] if value.named_children else None
                    rhs = mentions(value)
                    if rhs:
                        self._event(_line(d), var, rhs, is_build(value))
            elif t == "assignment_expression":
                left, right = n.child_by_field_name("left"), n.child_by_field_name("right")
                lhs = base_name(left)
                op = _text(n.child_by_field_name("operator")) or "="
                if op == "=":
                    self._wrote(line, lhs)
                rhs = mentions(right)
                if lhs and rhs and lhs not in self.numeric:
                    self._event(line, lhs, rhs, is_build(right) or op == "+=")
            elif t == "foreach_statement":
                left, right = n.child_by_field_name("left"), n.child_by_field_name("right")
                var = _text(left) if left is not None and left.type == "identifier" else None
                if var:
                    self._wrote(line, var)
                    if is_numeric_type(n.child_by_field_name("type")):
                        self.numeric.add(var)
                    else:
                        rhs = mentions(right)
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
            self._invocations = [n for n in const_flow.live_walk(self.body) if n.type == "invocation_expression"]
        return self._invocations

    def sql_sinks(self):
        """SQL metninin verildiği yerler: [(satır, hedef adı, SQL metni ifadesi)]."""
        out = []
        if self.body is None:
            return out
        for n in const_flow.live_walk(self.body):
            if n.type == "object_creation_expression":
                typ = _unwrap_type_name(n.child_by_field_name("type"))
                args = call_args(n)
                if typ in SQL_COMMAND_TYPES and args and args[0] is not None:
                    out.append((_line(n), f"new {typ}", args[0]))
            elif n.type == "assignment_expression":
                left = n.child_by_field_name("left")
                if left is not None and left.type == "member_access_expression" and \
                        _text(left.child_by_field_name("name")) in SQL_TEXT_PROPERTIES:
                    out.append((_line(n), _text(left.child_by_field_name("name")),
                                n.child_by_field_name("right")))
            elif n.type == "invocation_expression" and call_name(n) in SQL_RAW_METHODS:
                args = call_args(n)
                if args and args[0] is not None:
                    out.append((call_line(n), call_name(n), args[0]))
        return out

    def sink_vars(self, line, ftype):
        if ftype == "sqlInjection":
            exprs = [e for ln, _, e in self.sql_sinks() if ln == line]
            if exprs:
                return [m for e in exprs for m in mentions(e)]
        written = self.writes_by_line.get(line, set())
        read = {m for ev in self.events if ev["line"] == line for m in ev["rhs"]}
        return sorted((self.idents_by_line.get(line, set()) - written) | read)

    def call_args_to_params(self, line, callee, callee_params, tainted):
        """line'daki callee(...) çağrısında kirli argümanları callee'nin parametrelerine eşler."""
        simple = callee.split(".")[-1]
        seeds = {}
        for n in self.invocations():
            if call_line(n) != line or call_name(n) != simple:
                continue
            for i, a in enumerate(call_args(n)):
                if a is None or i >= len(callee_params) or not callee_params[i]:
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
    """Bir .cs dosyasını ayrıştırır. Dönen: (dosya, satırlar, ağaç, [(func, CSharpFunctionFlow)])."""
    src = path.read_bytes()
    file = path.as_posix()
    lines = src.decode("utf-8-sig", errors="replace").splitlines()
    tree = parser().parse(src)
    out = []
    for m in methods(tree):
        nm = m.child_by_field_name("name")
        if nm is None:
            continue
        cls = enclosing_class(m)
        cname = _class_name(cls)
        mname = _text(nm)
        name = f"{cname}.{mname}" if cname else mname
        func = {"file": file, "name": name, "start": _line(m), "end": m.end_point.row + 1,
                "call": mname, "lang": "csharp"}
        out.append((func, CSharpFunctionFlow(file, name, m, lines, action=_is_action(m, cls))))
    return file, lines, tree, out


def index_file(index, path):
    """context.CodeIndex'e bir .cs dosyasının metotlarını, çağrılarını, girdilerini ekler."""
    file, lines, tree, funcs = parse_methods(path)
    index.lines[file] = lines
    index._trees.append(tree)
    index.roots["csharp"].append((file, tree.root_node))
    for func, fl in funcs:
        index.functions.append(func)
        index.flows[(file, func["name"], func["start"])] = fl
        for inv in fl.invocations():
            index.calls.append({"file": file, "line": call_line(inv), "callee": call_name(inv),
                                "caller": func["name"], "lang": "csharp", "inv": inv})
        seen = set()
        for line, src in sorted(fl.sources):
            if (line, src) not in seen:
                seen.add((line, src))
                index.inputs.append({"file": file, "line": line, "function": func["name"],
                                     "source": src})
