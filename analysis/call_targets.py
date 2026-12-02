"""
Çağrı hedefi çözümleme (Java ve C#): bir çağrı programın HANGİ metoduna gider?

taint_engine eskiden çağrıyı sadece metot adı + argüman sayısıyla eşliyordu; çok sınıflı projede
aynı adlı metotlar (process, handle ...) birbirinin özetini kirletiyordu. Program.resolve sırası:
  - m(..) / this.m(..): yerel fonksiyon (C#), sınıfın kendisi ve üst sınıfları, çevreleyen sınıf,
    static import; super.m(..) / base.m(..): sadece üst sınıflar
  - new T().m(..) -> T
  - x.m(..): x'in türü (yerel, parametre, alan, kayıt bileşeni; var ise ilk değerinden; zincirde
    çözülen metodun dönüş türünden) programdaysa T'nin metodu, yoksa üst sınıfınki; T'yi uygulayan /
    ondan türeyen sınıfların aynı adlı metotları da eklenir (sanal çağrı). Tür programda yoksa
    kütüphane.
  - b.m(..), b yerel ve tek değeri new T(..): T (soyut / arayüz türüyle bildirilse de)
  - T.m(..): statik çağrı
Sonuç: ("program", [metot düğümü id'leri]), ("library", tür adı ya da None) ya da None (tür
bilinmiyor; taint_engine ad ile eşler).

carries: programda tanımı olmayan bir türdeki nesnede çağrı (thing.doSomething(x)) argümanının değerini
taşır mı? Uygulama görünmediğinden taşıdığı varsayılır; bilinen kütüphane türleri (JDK, Spring, .NET ..:
davranışları akış modüllerinin tablolarında), statik çağrılar ve adı arama / temizleme / denetim
söyleyen metotlar hariç. source_wrapper: yapıcısına istek nesnesi verilen, programda tanımsız nesnenin okuma
çağrısı (w = new Wrapper(request); w.getX(..)) girdi kaynağıdır.

Aynı adlı birden çok sınıf varsa: iç sınıf / aynı dosya, açık import, aynı paket (namespace),
kalan görünür paketler sırasıyla; hiçbiri değilse hepsi. C# partial parçaları tek sınıf sayılır.
"""

import re

import const_flow
from const_flow import call_parts, strip, text, walk

JAVA_DECLS = {"class_declaration", "interface_declaration", "enum_declaration",
              "record_declaration", "annotation_type_declaration"}
CS_DECLS = {"class_declaration", "struct_declaration", "record_declaration",
            "interface_declaration", "record_struct_declaration", "enum_declaration"}
METHODS = {"method_declaration", "constructor_declaration", "compact_constructor_declaration",
           "local_function_statement"}
CALLS = {"method_invocation", "invocation_expression"}
CREATIONS = {"object_creation_expression", "implicit_object_creation_expression"}
COMMENT_TYPES = const_flow.COMMENTS
LAMBDAS = {"lambda_expression", "anonymous_method_expression"}
WRAP_TYPES = {"Task", "ValueTask"}   # await ile açılan türler
# Bildirimin adını ve türünü doğrudan taşıyan düğümler
TYPED = {"resource", "enhanced_for_statement", "instanceof_expression", "declaration_expression",
         "declaration_pattern", "type_pattern", "foreach_statement", "catch_formal_parameter",
         "catch_declaration", "record_pattern_component"}
# Davranışı bilinen kütüphaneler (paket öneki) ve bunların import'suz / * ile gelen türleri
KNOWN_PACKAGES = re.compile(
    r"(javax?|jakarta|sun|com\.sun|kotlin|org\.(w3c|xml|ietf|springframework|slf4j|apache|hibernate|"
    r"jsoup|json|junit|mockito|owasp\.(esapi|encoder|html|validator))|com\.(google|fasterxml|"
    r"mysql|zaxxer|nimbusds)|io\.(jsonwebtoken|netty|swagger|micrometer)|lombok|reactor|"
    r"System|Microsoft|Newtonsoft|Dapper|Serilog|NLog|log4net|MySql|Npgsql|Oracle)\.")
KNOWN_TYPES = set("""
    String StringBuilder StringBuffer Object Integer Long Short Byte Double Float Boolean Character
    Math System Runtime Process ProcessBuilder Thread Class ClassLoader Iterable CharSequence
    Comparable Runnable Throwable Exception RuntimeException Number Enum Record Void
    List ArrayList LinkedList Map HashMap LinkedHashMap TreeMap ConcurrentHashMap Hashtable Set
    HashSet TreeSet LinkedHashSet Queue Deque ArrayDeque Stack Vector Collection Iterator Optional
    Enumeration Properties Scanner Random UUID Locale Date Calendar Base64 Objects Arrays StringJoiner
    Function Supplier Consumer Predicate BiFunction UnaryOperator Callable Stream
    File Path Paths Files InputStream OutputStream Reader Writer PrintStream PrintWriter
    Pattern Matcher Connection Statement PreparedStatement CallableStatement ResultSet DataSource
    URL URI HttpURLConnection URLConnection Cipher MessageDigest Mac KeyGenerator SecretKey
    HttpServletRequest HttpServletResponse ServletContext HttpSession Cookie RequestDispatcher
    ServletConfig Document DocumentBuilder XPath XPathExpression Context DirContext InitialContext
    EntityManager Query Session Logger Log Charset MessageFormat DateFormat SimpleDateFormat
    string object dynamic Dictionary IDictionary IList ICollection IEnumerable IQueryable
    IReadOnlyList IReadOnlyDictionary IReadOnlyCollection ConcurrentDictionary Hashtable
    Func Action Task Regex Match Uri UriBuilder Encoding Guid DateTime Convert Type Assembly
    HttpContext HttpRequest HttpResponse ISession IConfiguration IMemoryCache IDistributedCache
    IUrlHelper IServiceProvider IWebHostEnvironment IHostEnvironment IFormFile HttpServerUtility
    XmlDocument XPathNavigator XPathDocument XDocument XElement XmlNode DirectoryEntry
    DirectorySearcher SearchResult Aes DES RSA HMACSHA256 SHA256 SHA1 MD5 HashAlgorithm
    RandomNumberGenerator ModelStateDictionary ClaimsPrincipal FileInfo DirectoryInfo
    JavaScriptSerializer BinaryFormatter JsonSerializer Database DatabaseFacade DbSet
""".split())
KNOWN_SUFFIX = re.compile(   # kütüphane türü adı biçimleri (C# import'ta tür adı görünmez)
    r"(Command|Connection|Stream|Reader|Writer|Client|Context|Logger|Encoder|Decoder|Serializer|"
    r"Deserializer|Formatter|Template|Factory|Parameters?|Adapter|Exception|Algorithm|Provider)$")
# Sonucu argümanın kendisi olmayan metot adları: arama, denetim, temizleme, özet / şifre
NOT_CARRYING = re.compile(
    r"(?i)^(get|find|load|fetch|lookup|query|select|search|read|count|size|length|index|compare|"
    r"equals|exists|authenticat|authoriz|is[A-Z_]|has[A-Z_]|can[A-Z_]|contains|matches|verify|check|valid|allow|delete|"
    r"remove|save|insert|update|create|send|log|write|print)|"
    r"escape|encode|saniti[sz]|quote|clean|filter|whitelist|allowlist|valid|hash|digest|encrypt|"
    r"mask|redact")
# Girdi kaynağı nesneleri: bunlardan biriyle kurulan, programda tanımsız nesne "kaynak sarmalayıcı"
REQUEST_TYPES = {"HttpServletRequest", "ServletRequest", "HttpServletRequestWrapper",
                 "MultipartHttpServletRequest", "WebRequest", "NativeWebRequest",
                 "ServerHttpRequest", "ContainerRequestContext", "HttpExchange", "Request",
                 "HttpRequest", "HttpRequestBase", "HttpRequestWrapper", "HttpContext",
                 "HttpContextBase", "HttpContextWrapper", "HttpListenerRequest",
                 "IHttpContextAccessor"}
CLIENT_REQUESTS = re.compile(r"(java\.net\.http|okhttp3|org\.apache\.http|com\.squareup)\.")
READ_METHOD = re.compile(r"(?i)^(get|read|param|header|cookie|query|fetch|value|input|body|form)")
# Okuma metodu adı taşıyan ama kullanıcı girdisi olmayan (ya da temizlenmiş) değerler
NOT_INPUT = re.compile(
    r"(?i)^get(session|context|servlet|remote|local|server|method$|scheme|protocol|principal|"
    r"attribute|class$|auth|dispatcher|response|writer|output|content(type|length)|locale|"
    r"hashcode|type$|int|long|bool|double|float|decimal)|(length|count|size)$|safe|escape|encode|"
    r"saniti[sz]|clean|valid|hash|digest")
UNKNOWN = object()   # ad bildirilmiş ama türü bilinmiyor (lambda parametresi, tür değişkeni)


class Decl:
    def __init__(self, node, name, file, pkg, outer):
        self.node, self.name, self.file, self.pkg, self.outer = node, name, file, pkg, outer
        self.methods = {}     # ad -> [(parametre sayısı, metot düğümü)]
        self.fields = {}      # ad -> (tür düğümü, ilk değer)
        self.supers = []      # tür düğümleri
        self.subs = []        # programda bundan türeyen Decl'ler
        self.partial = False


class Type:
    """Çözülmüş tür: name ve programdaki tanımları (boşsa kütüphane)."""

    def __init__(self, name, decls, node=None):
        self.name, self.decls, self.node = name, decls, node


def type_name(node):
    """Tür düğümünün son adı: a.b.List<String> -> List."""
    if node is None:
        return ""
    s = text(node).split("<")[0].rstrip("?").strip()
    return s.split(".")[-1].split("::")[-1].strip()


def _params(method):
    lst = method.child_by_field_name("parameters")
    return [p for p in (lst.named_children if lst is not None else [])
            if p.type in ("formal_parameter", "spread_parameter", "parameter")]


def _param_name(p):
    n = p.child_by_field_name("name")
    if n is None:   # String... args
        d = next((c for c in p.named_children if c.type == "variable_declarator"), None)
        n = d.child_by_field_name("name") if d is not None else None
    return text(n)


class Program:
    """files: [(dosya, kök düğüm)]; methods: metot düğümü id'si -> taint_engine anahtarı."""

    def __init__(self, files, java):
        self.java = java
        self.by_name, self.by_node, self.files = {}, {}, {}
        self.cache, self.busy, self.over, self.sites = {}, set(), {}, None
        self.locals, self.fields = {}, None
        for file, root in files:
            self._collect(file, root)
        for d in list(self.by_node.values()):
            for s in d.supers:
                t = self._lookup_type(s, d)
                for b in (t.decls if t else []):
                    if b is not d:
                        b.subs.append(d)

    # ---------------------------------------------------------------- sınıf dizini

    def _collect(self, file, root):
        pkg, imports, statics = "", [], []
        for c in root.named_children:
            if c.type == "package_declaration":
                pkg = text(c.named_children[-1]) if c.named_children else ""
            elif c.type == "import_declaration":
                path = next((text(x) for x in c.named_children if "identifier" in x.type), "")
                star = any(x.type == "asterisk" for x in c.children)
                (statics if any(x.type == "static" for x in c.children) else imports).append(
                    (path, star))
            elif c.type == "file_scoped_namespace_declaration":
                pkg = text(c.child_by_field_name("name"))
        if not self.java:
            for c in walk(root):
                if c.type == "using_directive" and c.named_children:
                    path = text(c.named_children[-1])
                    if any(x.type == "static" for x in c.children):
                        statics.append((path, True))
                    else:
                        imports.append((path, True))
        self.files[file] = (pkg, imports, statics)
        decls = JAVA_DECLS if self.java else CS_DECLS

        def visit(n, pkg, outer):
            t = n.type
            d = None
            if t in decls and n.child_by_field_name("name") is not None:
                d = Decl(n, text(n.child_by_field_name("name")), file, pkg, outer)
                self.by_name.setdefault(d.name, []).append(d)
            elif t == "class_body" and n.parent is not None and n.parent.type in (
                    "object_creation_expression", "enum_constant"):
                d = Decl(n, "", file, pkg, outer)   # isimsiz sınıf
            if d is not None:
                self.by_node[n.id] = d
                self._members(d)
                outer = d
            if t == "namespace_declaration":
                nm = text(n.child_by_field_name("name"))
                pkg = f"{pkg}.{nm}" if pkg else nm
            for c in n.named_children:
                visit(c, pkg, outer)

        visit(root, pkg, None)

    def _members(self, d):
        n = d.node
        if not d.name:
            p = n.parent
            if p.type == "object_creation_expression":
                d.supers = [x for x in [p.child_by_field_name("type")] if x is not None]
        for c in n.named_children:
            if c.type == "base_list":
                d.supers += [x.named_children[0] if x.type == "primary_constructor_base_type"
                             else x for x in c.named_children if x.type != "argument_list"]
            elif c.type == "superclass":
                d.supers += c.named_children
            elif c.type in ("super_interfaces", "extends_interfaces"):
                d.supers += [x for lst in c.named_children for x in (
                    lst.named_children if lst.type == "type_list" else [lst])]
            elif c.type == "modifier" and text(c) == "partial":
                d.partial = True
        if n.type in ("record_declaration", "class_declaration", "struct_declaration",
                      "record_struct_declaration"):   # kayıt bileşenleri / birincil kurucu
            plist = n.child_by_field_name("parameters") or next(
                (c for c in n.named_children if c.type == "parameter_list"), None)
            for p in (plist.named_children if plist is not None else []):
                if p.type in ("formal_parameter", "parameter"):
                    d.fields[_param_name(p)] = (p.child_by_field_name("type"), None)
        body = n if n.type == "class_body" else n.child_by_field_name("body")
        kids = const_flow.members(body)
        for c in list(kids):
            if c.type == "enum_body_declarations":
                kids += c.named_children
        for c in kids:
            if c.type in METHODS:
                name = text(c.child_by_field_name("name"))
                d.methods.setdefault(name, []).append((len(_params(c)), c))
            elif c.type in ("field_declaration", "constant_declaration"):
                for v in walk(c):
                    if v.type == "variable_declarator" and v.parent.id in {
                            c.id, *[x.id for x in c.named_children]}:
                        typ = c.child_by_field_name("type") or v.parent.child_by_field_name("type")
                        d.fields[text(v.child_by_field_name("name"))] = (
                            typ, const_flow.declared_value(v))
            elif c.type == "property_declaration":
                d.fields[text(c.child_by_field_name("name"))] = (
                    c.child_by_field_name("type"), None)

    # ---------------------------------------------------------------- türler

    def _decl_at(self, node):
        while node is not None:
            if node.id in self.by_node:
                return self.by_node[node.id]
            node = node.parent
        return None

    def _type_variable(self, name, node):
        while node is not None:
            for c in node.named_children:
                if c.type in ("type_parameters", "type_parameter_list"):
                    for p in c.named_children:
                        if p.type == "type_parameter" and any(
                                text(x) == name for x in p.named_children):
                            return True
            node = node.parent
        return False

    def _named(self, name, full, decl, file):
        """Adı name olan, buradan görünen programdaki tanımlar; kütüphane ise []."""
        cands = self.by_name.get(name, [])
        if not cands:
            return []
        pkg, imports, _ = self.files[file]
        if decl is not None:
            pkg = decl.pkg

        def pick(xs):
            if xs and any(x.partial for x in xs):   # C# partial: bütün parçalar
                return [c for c in cands if any(c.pkg == x.pkg for x in xs)]
            return xs

        if "." in full:   # tam nitelikli ad ya da Dış.İç
            q = [c for c in cands if self._path(c) == full or self._path(c).endswith("." + full)]
            if q:
                return pick(q)
        d = decl
        while d is not None:   # iç sınıf / kendisi
            own = [c for c in cands if c.outer is d or c is d]
            if own:
                return pick(own)
            d = d.outer
        same = [c for c in cands if c.file == file and c.outer is None] or \
            [c for c in cands if c.file == file]
        if same:
            return pick(same)
        for path, star in imports:
            if not star and path.split(".")[-1] == name:
                hit = [c for c in cands if self._path(c) == path]
                return pick(hit) if hit or self.java else hit
        here = [c for c in cands if c.pkg == pkg and c.outer is None] or \
            [c for c in cands if c.pkg == pkg]
        if here:
            return pick(here)
        wild = {p for p, star in imports if star}
        if not self.java:   # çevreleyen namespace'ler de görünür
            parts = pkg.split(".")
            wild |= {".".join(parts[:i]) for i in range(len(parts))}
        seen = [c for c in cands if c.pkg in wild or self._path(c).rsplit(".", 1)[0] in wild]
        return pick(seen or cands)

    @staticmethod
    def _path(d):
        names = []
        x = d
        while x is not None:
            names.append(x.name)
            x = x.outer
        return ".".join(([d.pkg] if d.pkg else []) + names[::-1])

    def _lookup_type(self, node, decl):
        """Tür düğümü -> Type; tür değişkeni / var ise None."""
        if node is None or node.type in ("implicit_type",):
            return None
        if node.type == "ref_type" and node.named_children:
            node = node.named_children[-1]
        name = type_name(node)
        if not name or name in ("var", "dynamic"):
            return None
        if node.type == "array_type":
            return Type(text(node), [], node)
        if self._type_variable(name, node):
            return None
        file = decl.file if decl is not None else self._file_of(node)
        full = text(node).split("<")[0].strip()
        return Type(name, self._named(name, full, decl, file), node)

    def _file_of(self, node):
        d = self._decl_at(node)
        if d is not None:
            return d.file
        return next(iter(self.files))

    def declared(self, name, node):
        """node'un bulunduğu yerde name değişkeninin Type'ı; UNKNOWN: bildirilmiş ama türü
        bilinmiyor; None: böyle bir değişken yok."""
        cur = node
        while cur.parent is not None:
            p = cur.parent
            if p.id in self.by_node and cur.type not in ("superclass", "base_list"):
                hit = self._field(name, self.by_node[p.id], set())
                if hit is not None:
                    return hit
            hit = self._bound(name, p, cur)
            if hit is not None:
                return hit
            cur = p
        return None

    def _bound(self, name, p, cur):
        d = self._decl_at(p)
        for c in const_flow.members(p) if not self.java else p.named_children:
            if c.start_byte > cur.start_byte:
                break
            if c.id == cur.id and c.type not in ("for_statement",):
                continue
            if c.type in ("local_variable_declaration", "local_declaration_statement",
                          "variable_declaration", "using_statement"):
                for v in c.named_children if c.type != "local_declaration_statement" else [
                        x for y in c.named_children for x in y.named_children]:
                    if v.type == "variable_declarator" and \
                            text(v.child_by_field_name("name")) == name:
                        return self._typed(v.parent.child_by_field_name("type"),
                                           const_flow.declared_value(v), d)
            elif c.type == "resource_specification":
                for r in c.named_children:
                    if r.type == "resource" and text(r.child_by_field_name("name")) == name:
                        return self._typed(r.child_by_field_name("type"),
                                           r.child_by_field_name("value"), d)
            elif c.type in ("catch_formal_parameter", "catch_declaration") and \
                    text(c.child_by_field_name("name")) == name:
                typ = next((x for x in c.named_children if x.type == "catch_type"), None)
                typ = typ.named_children[0] if typ is not None and typ.named_children else \
                    c.child_by_field_name("type")
                return self._typed(typ, None, d)
        if p.type == "enhanced_for_statement" and text(p.child_by_field_name("name")) == name or \
                p.type == "foreach_statement" and text(p.child_by_field_name("left")) == name:
            return self._typed(p.child_by_field_name("type"), None, d)
        if p.type in LAMBDAS:
            prm = p.child_by_field_name("parameters")
            if prm is not None:
                if text(prm) == name:
                    return UNKNOWN
                for x in walk(prm):
                    if x.type in ("formal_parameter", "parameter") and _param_name(x) == name:
                        return self._typed(x.child_by_field_name("type"), None, d)
                    if x.type == "identifier" and text(x) == name and \
                            x.parent.type in ("inferred_parameters", "implicit_parameter_list"):
                        return UNKNOWN
        if p.type in METHODS:
            for x in _params(p):
                if _param_name(x) == name:
                    if x.type == "spread_parameter":
                        return Type("[]", [])
                    return self._typed(x.child_by_field_name("type"), None, d)
            for x in walk(p):   # kalıp değişkenleri: x is T t, out T t, o instanceof T t
                if x.type in TYPED and x.type not in ("enhanced_for_statement", "foreach_statement"):
                    if text(x.child_by_field_name("name")) == name and x.type != "resource":
                        return self._typed(x.child_by_field_name("type") or
                                           x.child_by_field_name("right"), None, d)
        return None

    def _typed(self, typ, value, decl):
        t = self._lookup_type(typ, decl)
        if t is None and value is not None and (typ is None or type_name(typ) == "var"):
            t = self.type_of(value)
        return t if t is not None else UNKNOWN

    def _field(self, name, d, seen):
        if d in seen:
            return None
        seen.add(d)
        for part in self._parts(d):
            if name in part.fields:
                typ, value = part.fields[name]
                return self._typed(typ, value, part)
        for s in d.supers:
            t = self._lookup_type(s, d)
            for b in (t.decls if t else []):
                hit = self._field(name, b, seen)
                if hit is not None:
                    return hit
        return None

    def _parts(self, d):
        if not d.partial:
            return [d]
        return [c for c in self.by_name[d.name] if c.pkg == d.pkg and c.partial]

    def decl_of(self, method):
        return self._decl_at(method.parent)

    def part_key(self, d):
        return id(self._parts(d)[0])

    def field_names(self, d):
        return frozenset(f for part in self._parts(d) for f in part.fields)

    def type_of(self, e):
        """İfadenin türü (Type) ya da None."""
        e = strip(e)
        if e is None or e.id in self.busy:
            return None
        self.busy.add(e.id)
        try:
            return self._type_of(e)
        finally:
            self.busy.discard(e.id)

    def _type_of(self, e):
        t = e.type
        d = self._decl_at(e)
        if t in ("this", "this_expression"):
            return Type(d.name, [d]) if d is not None else None
        if t == "object_creation_expression":
            return self._lookup_type(e.child_by_field_name("type"), d)
        if t in ("cast_expression", "as_expression"):
            return self._lookup_type(e.child_by_field_name("type") or
                                     e.child_by_field_name("right"), d)
        if t in ("string_literal", "text_block", "interpolated_string_expression",
                 "verbatim_string_literal"):
            return Type("String", [])
        if t == "identifier":
            v = self.declared(text(e), e)
            if v is not None:
                return v if v is not UNKNOWN else None
            return self._static(e, text(e), d)
        if t in ("field_access", "member_access_expression"):
            obj = e.child_by_field_name("object") or e.child_by_field_name("expression")
            name = text(e.child_by_field_name("field") or e.child_by_field_name("name"))
            if obj is None:
                return None
            if obj.type in ("this", "this_expression"):
                hit = self._field(name, d, set()) if d is not None else None
                return hit if hit is not UNKNOWN else None
            if name == "this":   # Dış.this
                return self._static(obj, text(obj), d)
            if obj.type in ("identifier", "field_access", "member_access_expression"):
                ot = self.type_of(obj)
                for b in (ot.decls if ot else []):
                    hit = self._field(name, b, set())
                    if hit is not None:
                        return hit if hit is not UNKNOWN else None
            return self._static(e, name, d) if text(e).count("(") == 0 else None
        if t == "await_expression":
            ty = self.type_of(e.named_children[-1]) if e.named_children else None
            if ty is not None and ty.name in WRAP_TYPES and ty.node is not None:
                arg = next((x for x in walk(ty.node) if x.type == "type_argument_list"), None)
                if arg is not None and arg.named_children:
                    return self._lookup_type(arg.named_children[0], self._decl_at(ty.node))
            return None
        if t in CALLS:
            r = self.resolve(e)
            if r is not None and r[0] == "program":
                found = {}
                for m in r[1]:
                    ty = self._lookup_type(m.child_by_field_name("type") or
                                           m.child_by_field_name("returns"), self._decl_at(m))
                    if ty is None:
                        return None
                    found[(ty.name, tuple(id(x) for x in ty.decls))] = ty
                if len(found) == 1:
                    return next(iter(found.values()))
        return None

    def _static(self, e, name, d):
        """Büyük harfle başlayan ve değişken olmayan ad: sınıf."""
        if not name[:1].isupper():
            return None
        file = d.file if d is not None else self._file_of(e)
        t = Type(name, self._named(name, text(e), d, file))
        t.static = True
        return t

    # ---------------------------------------------------------------- metotlar

    def _find(self, d, name, n, seen=None):
        """d'de (yoksa üst türlerinde) name/n; (metotlar, üst türlerden biri program dışında mı)."""
        seen = seen if seen is not None else set()
        if d in seen:
            return [], False
        seen.add(d)
        own = [m for part in self._parts(d) for k, m in part.methods.get(name, []) if k == n]
        if own:
            return own, False
        out, ext = [], False
        for part in self._parts(d):
            for s in part.supers:
                t = self._lookup_type(s, part)
                if t is None or not t.decls:
                    ext = True
                for b in (t.decls if t else []):
                    f, x = self._find(b, name, n, seen)
                    out += f
                    ext |= x
        if not out:   # aynı adlı, farklı sayıda parametreli (varargs, seçimlik parametre)
            out = [m for part in self._parts(d) for k, m in part.methods.get(name, [])
                   if self._flexible(m, k, n)]
        return out, ext

    @staticmethod
    def _flexible(m, k, n):
        ps = _params(m)
        if ps and (ps[-1].type == "spread_parameter" or any(
                text(c) == "params" for c in ps[-1].children)):
            return n >= k - 1
        opt = sum(1 for p in ps if any(c.type in ("=", "equals_value_clause") for c in p.children))
        return k - opt <= n <= k

    def _overrides(self, d, name, n):
        key = (d, name, n)
        if key not in self.over:
            self.over[key] = self._find_overrides(d, name, n)
        return self.over[key]

    def _find_overrides(self, d, name, n):
        out, stack, seen = [], list(d.subs), set()
        for part in self._parts(d):
            stack += part.subs
        while stack:
            s = stack.pop()
            if s in seen:
                continue
            seen.add(s)
            out += [m for k, m in s.methods.get(name, []) if k == n]
            stack += s.subs
        return out

    @staticmethod
    def _bodied(ms):
        uniq = {m.id: m for m in ms}
        return [m for m in uniq.values() if m.child_by_field_name("body") is not None or any(
            c.type == "arrow_expression_clause" for c in m.named_children)]

    def resolve(self, inv):
        if inv.id not in self.cache:
            self.cache[inv.id] = (inv, self._resolve(inv))
        return self.cache[inv.id][1]

    def _resolve(self, inv):
        obj, name, args = call_parts(inv)
        name = name.split("<")[0]
        n, obj = len(args), strip(obj)
        d = self._decl_at(inv)
        if obj is None:
            if inv.type == "invocation_expression" and (
                    inv.child_by_field_name("function") is None or
                    inv.child_by_field_name("function").type not in ("identifier", "generic_name")):
                return None
            return self._unqualified(inv, name, n, d)
        if obj.type in ("this", "this_expression"):
            return self._in_class(d, name, n) if d is not None else None
        if obj.type in ("super", "base", "base_expression"):
            out, ext = [], False
            for s in (d.supers if d is not None else []):
                t = self._lookup_type(s, d)
                ext |= t is None or not t.decls
                for b in (t.decls if t else []):
                    f, x = self._find(b, name, n)
                    out += f
                    ext |= x
            out = self._bodied(out)
            return ("program", out) if out else ("library", None)
        t = self.type_of(obj)
        if t is None:
            return None
        if not t.decls:
            return ("library", None if getattr(t, "static", False) else t)
        made = obj if obj.type == "object_creation_expression" else self._made(obj)
        if made is not None and made.id != obj.id:   # Base b = new Alt(); b.m(): Alt
            mt = self.type_of(made)
            if mt is not None and mt.decls:
                t = mt
            else:
                made = None
        exact = made is not None
        out, ext = [], False
        for b in t.decls:
            f, x = self._find(b, name, n)
            out += f
            ext |= x
            if not exact:
                out += self._overrides(b, name, n)
            elif b.subs:   # new T() { .. }: isimsiz alt sınıf
                body = next((c for c in made.named_children if c.type == "class_body"), None)
                if body is not None:
                    out += [m for k, m in self.by_node[body.id].methods.get(name, []) if k == n]
        declared = bool(out)
        out = self._bodied(out)
        if out:
            return ("program", out)
        # metot programda sadece bildirilmiş (uygulaması dışarıda) ya da hiç yok (üretilmiş)
        return ("library", t if declared or ext else None)

    def carries(self, inv):
        """Programda tanımı olmayan türdeki nesnede çağrı: sonuç argümanların değerini taşır mı?"""
        r = self.resolve(inv)
        if r is None or r[0] != "library" or r[1] is None:
            return False
        t, name = r[1], call_parts(inv)[1]
        if NOT_CARRYING.search(name):
            return False
        if t.decls:   # programda sadece bildirilmiş (arayüz / soyut metot)
            return True
        if t.node is None or t.node.type in ("array_type", "predefined_type"):
            return False
        full = self._full_name(t)
        if "." in full:
            return not KNOWN_PACKAGES.match(full)
        return t.name not in KNOWN_TYPES and (self.java or not KNOWN_SUFFIX.search(t.name))

    def source_wrapper(self, inv):
        """new Wrapper(request) ile kurulmuş, türü programda tanımsız nesnede okuma çağrısı mı?"""
        obj, name, _ = call_parts(inv)
        name = name.split("<")[0]
        obj = strip(obj)
        if obj is None or not READ_METHOD.search(name) or NOT_INPUT.search(name):
            return False
        t = self.type_of(obj)
        if t is None or t.decls or getattr(t, "static", False) or t.node is None or \
                t.name in KNOWN_TYPES or KNOWN_PACKAGES.match(self._full_name(t) + "."):
            return False
        if obj.type in CREATIONS:
            return self._takes_request(obj)
        var = obj
        if obj.type in ("field_access", "member_access_expression"):   # this.w
            if text(obj.child_by_field_name("object") or
                    obj.child_by_field_name("expression")) != "this":
                return False
            var = obj.child_by_field_name("field") or obj.child_by_field_name("name")
        if var.type != "identifier":
            return False
        # w'ye verilen değerler: önce metotta; yerel bildirimi yoksa sınıfta (alan)
        scope = inv.parent
        while scope is not None and scope.type not in METHODS:
            scope = scope.parent
        values, local = self._values(scope, text(var))
        if not local:
            d = self._decl_at(inv)
            values = self._values(d.node if d is not None else None, text(var))[0]
        return any(v.type in CREATIONS and self._takes_request(v) for v in values)

    @staticmethod
    def _values(scope, name):
        out, local = [], False
        for n in walk(scope):
            v = None
            if n.type == "variable_declarator" and text(n.child_by_field_name("name")) == name:
                local, v = True, const_flow.declared_value(n)
            elif n.type == "assignment_expression":
                left = n.child_by_field_name("left")
                if text(left) in (name, "this." + name):
                    v = n.child_by_field_name("right")
            if v is not None:
                out.append(strip(v))
        return out, local

    def _takes_request(self, creation):
        lst = creation.child_by_field_name("arguments") or next(
            (c for c in creation.named_children if c.type == "argument_list"), None)
        for a in (lst.named_children if lst is not None else []):
            if a.type == "argument":
                a = a.named_children[-1] if a.named_children else a
            a = strip(a)
            if a is None or a.type in COMMENT_TYPES:
                continue
            t = self.type_of(a)
            if t is not None and t.name in REQUEST_TYPES and not t.decls and not (
                    t.node is not None and CLIENT_REQUESTS.match(self._full_name(t))):
                return True
            if a.type in CALLS and call_parts(a)[1] == "getRequest" and not call_parts(a)[2]:
                return True
            if not self.java and text(a).replace("?", "").split(".")[-1] in (
                    "Request", "HttpContext") and a.type in ("identifier", "member_access_expression"):
                return True   # controller'ın / bağlamın Request özelliği
        return False

    def _full_name(self, t):
        """Türün tam adı: koddaki nitelikli ad ya da açık import."""
        full = text(t.node).split("<")[0].strip()
        d = self._decl_at(t.node)
        for path, star in self.files[d.file if d is not None else self._file_of(t.node)][1]:
            if not star and path.split(".")[-1] == t.name:
                full = path
        return full

    def _made(self, obj):
        """Yerel değişkene metot içinde verilen tek değer (null dışında) new T(..) ise o düğüm."""
        if obj.type != "identifier":
            return None
        name, m = text(obj), obj.parent
        while m is not None and m.type not in METHODS:
            m = m.parent
        if m is None:
            return None
        if m.id not in self.locals:
            found = {}
            for n in walk(m):
                if n.type == "variable_declarator":
                    found.setdefault(text(n.child_by_field_name("name")), []).append(
                        (True, const_flow.declared_value(n)))
            for w, n in const_flow.writes(m):
                found.setdefault(w, []).append((False, n.child_by_field_name("right") if
                                                n.type == "assignment_expression" else n))
            self.locals[m.id] = (m, found)
        defs = self.locals[m.id][1].get(name, [])
        if sum(1 for decl, _ in defs if decl) != 1:
            return None
        vals = [strip(v) for _, v in defs if v is not None]
        vals = [v for v in vals if v is not None and v.type != "null_literal"]
        return vals[0] if len(vals) == 1 and vals[0].type == "object_creation_expression" else None

    def _in_class(self, d, name, n):
        """d'nin kendisi / üst sınıfları + alt sınıfların ezdikleri; yoksa çevreleyen sınıflar."""
        ext = False
        while d is not None:
            found, x = self._find(d, name, n)
            ext |= x
            if found:
                out = self._bodied(found + self._overrides(d, name, n))
                return ("program", out) if out else ("library", Type(d.name, []))
            d = d.outer
        return ("library", None) if ext else None

    def _unqualified(self, inv, name, n, d):
        p = inv.parent
        while p is not None and p.id not in self.by_node:   # yerel fonksiyonlar
            locs = [c for c in const_flow.members(p) if c.type == "local_function_statement" and
                    text(c.child_by_field_name("name")) == name]
            if locs:
                return ("program", locs)
            if p.type == "local_function_statement" and \
                    text(p.child_by_field_name("name")) == name:
                return ("program", [p])
            p = p.parent
        r = self._in_class(d, name, n) if d is not None else None
        if r is not None and r[0] == "program":
            return r
        file = d.file if d is not None else self._file_of(inv)
        for path, star in self.files[file][2]:
            cls = path if star else path.rsplit(".", 1)[0]
            if not star and path.split(".")[-1] != name:
                continue
            decls = [c for c in self.by_name.get(cls.split(".")[-1], []) if self._path(c) == cls]
            out = [m for c in decls for m in self._find(c, name, n)[0]]
            out = self._bodied(out)
            if out:
                return ("program", out)
            if not star and not decls:
                return ("library", None)
        return r
