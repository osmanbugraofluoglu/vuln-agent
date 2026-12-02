"""
Kalıp tabanlı Java / C# kuralları (veri akışı gerekmez; tree-sitter AST'i üzerinde, regex
sadece metin sabitlerinin İÇİNE bakmak için). Kaynak -> hedef kuralları taint_engine.py'de.

| Tür | Bulgu (satır) |
|---|---|
| weakHash CWE-328 | MessageDigest.getInstance("MD5" / "SHA-1" / "SHA" / "MD2" / "MD4"), DigestUtils.md5Hex / sha1Hex ..; C#: MD5 / SHA1 .Create() / .HashData(), new MD5CryptoServiceProvider / SHA1Managed .., HashAlgorithm.Create("MD5") (algoritmanın seçildiği satır) |
| weakCipher CWE-327 | Cipher.getInstance("DES.." / "DESede.." / "RC4" / "RC2" / "../ECB/.." / kipsiz "AES"), KeyGenerator / SecretKeyFactory.getInstance("DES" / "PBEWith..DES"); C#: DES / TripleDES / RC2 .Create(), new ..CryptoServiceProvider, Mode = CipherMode.ECB, EncryptEcb / DecryptEcb |
| insecureRandom CWE-330 | güvenlik bağlamında java.util.Random / Math.random / ThreadLocalRandom; C#: System.Random / Random.Shared (rastgele değerin üretildiği nextX / Next.. çağrısının satırı) |
| hardcodedSecret CWE-798 | adı şifre / anahtar / token olan değişken, alan, özellik ya da atamaya boş olmayan sabit metin; bağlantı metninde Password= / pwd=; getConnection(url, kullanıcı, "şifre"), new NetworkCredential(k, "şifre"), new PasswordAuthentication(k, "şifre"..); şifre adlı değerin sabit metinle karşılaştırılması (sabit metnin satırı) |
| hardcodedKey CWE-321 | sabit bayt dizisi / metin kripto anahtarı oluyor: new SecretKeySpec(..); C#: CreateEncryptor(anahtar, iv), x.Key = .., new HMACSHA256 / AesGcm / SymmetricSecurityKey(..) (anahtar argümanının satırı) |
| insecureCookie CWE-614 | response.addCookie ile eklenen new Cookie'de setSecure(true) yok / setSecure(false); C#: Response.Cookies.Add / Set / AppendCookie'ye verilen new HttpCookie'de ya da Cookies.Append'e verilen new CookieOptions'ta Secure = true yok / false (nesnenin oluşturulduğu satır) |

Ad kuralı (name_tokens): ad camelCase / _ ile parçalanır; parçalardan biri SECRET_WORDS'te ya da
art arda iki parça SECRET_PAIRS'te ise ad şifre adıdır. Son parça NOT_SECRET_LAST'taysa
(header, param, name, url ...) değer bir şifre değil, şifrenin ADI / yeridir: bulgu yok.
Değer: boş, yer tutucu (${..}, {{..}}, %..%) ya da adın kendisi ("password") ise bulgu yok.

Güvenlik bağlamı (CWE-330): rastgele değerin üretildiği metodun adı, değerin yazıldığı
değişken / alan, nextBytes(dizi) dizisi ya da değerin metot içinde atamalarla geçtiği bir
değişken (value -> rememberMeKey) SECURITY_WORDS'ten bir parça içeriyorsa (token, password,
salt, otp, session, key, remember ...); ya da değer (veya türetilen) Cookie'ye, oturuma
(session.setAttribute / Session.SetString) veya yanıt başlığına yazılıyorsa. Güvenlikle ilgisiz rastgelelik (renk, ipucu, gecikme)
bulgu değil; SecureRandom / RandomNumberGenerator hiç bulgu değil.

Algoritma adı sabit metin ya da dosyada sabit metinle tanımlanmış bir ad (static final ALG =
"MD5") olabilir; dışarıdan gelen / bilinmeyen ad bulgu değil.
"""

import re
from pathlib import Path

import call_targets
import const_flow
import csharp_flow
import java_flow
import taint_engine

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


def is_compared_secret(name, value):
    """Karşılaştırmada sır: sır adlı değer ve sırra benzeyen sabit (en az 4 harf / rakam; ayrıştırıcı
    simgeleri token == "(" değil). Adı sadece "key" ile bitiyorsa (map anahtarı da olabilir) sabit
    anahtar gibi görünmeli: boşluksuz, en az 8 karakter, hem harf hem rakam."""
    if not is_secret_value(value, name) or sum(c.isalnum() for c in value) < 4:
        return False
    if is_secret_name(name):
        return True
    toks = name_tokens(name)
    return bool(toks) and toks[-1] == "key" and len(value) >= 8 and not re.search(r"\s", value) \
        and any(c.isdigit() for c in value) and any(c.isalpha() for c in value)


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
            if n.type == "method_invocation" and Java.call_name(n) in (
                    "equals", "equalsIgnoreCase", "contentEquals"):
                args = java_flow.call_args(n)
                if len(args) == 1 and n.child_by_field_name("object") is not None:
                    yield n.child_by_field_name("object"), args[0]
                elif len(args) == 2:                      # Objects.equals(a, b)
                    yield args[0], args[1]
            elif n.type == "binary_expression" and \
                    _text(n.child_by_field_name("operator")) in ("==", "!="):
                yield n.child_by_field_name("left"), n.child_by_field_name("right")

    @staticmethod
    def string_literals(root):
        return (n for n in _walk(root) if n.type in ("string_literal", "text_block"))

    # sabit şifre alan çağrılar: (nesne sonu, metot) / tür -> şifre argümanının sırası
    PASSWORD_CALLS = {("DriverManager", "getConnection"): 2}
    PASSWORD_CREATIONS = {"PasswordAuthentication": 1, "KerberosKey": 1}

    # (sınıf, metot) -> algoritma adı ilk argümanda: "hash" / "cipher" / "key"
    ALGORITHM_CALLS = {("MessageDigest", "getInstance"): "hash", ("Cipher", "getInstance"): "cipher",
                       ("KeyGenerator", "getInstance"): "key",
                       ("SecretKeyFactory", "getInstance"): "key"}
    WEAK_HASH_CALLS = {("DigestUtils", m) for m in ("md2", "md2Hex", "md5", "md5Hex", "sha",
                                                    "shaHex", "sha1", "sha1Hex")}
    WEAK_HASH_TYPES = set()
    WEAK_CIPHER_CALLS = set()
    WEAK_CIPHER_TYPES = set()
    WEAK_CIPHER_METHODS = set()

    RANDOM_TYPES = {"Random"}                        # java.util.Random (SecureRandom değil)
    RANDOM_METHODS = {"nextInt", "nextLong", "nextBytes", "nextDouble", "nextFloat",
                      "nextBoolean", "nextGaussian", "ints", "longs", "doubles"}
    METHOD_DECLS = {"method_declaration", "constructor_declaration", "lambda_expression"}

    @staticmethod
    def random_receiver(obj, random_vars):
        """nextX çağrısının nesnesi güvensiz üreteç mi: new Random(), Random türünde değişken /
        alan, ThreadLocalRandom.current()."""
        obj = _strip(obj)
        if obj is None:
            return False
        if obj.type == "object_creation_expression":
            return Java.creation_type(obj) in Java.RANDOM_TYPES
        if obj.type == "method_invocation":
            return _text(obj).replace(" ", "") == "ThreadLocalRandom.current()"
        return Java.expr_name(obj) in random_vars

    @staticmethod
    def random_vars(root):
        """Türü Random olan değişken / alan / parametre adları."""
        out = set()
        for n in _walk(root):
            if n.type in ("field_declaration", "local_variable_declaration"):
                if _text(n.child_by_field_name("type")).split(".")[-1] in Java.RANDOM_TYPES:
                    out |= {_text(d.child_by_field_name("name")) for d in n.named_children
                            if d.type == "variable_declarator"}
            elif n.type == "formal_parameter" and \
                    _text(n.child_by_field_name("type")).split(".")[-1] in Java.RANDOM_TYPES:
                out.add(_text(n.child_by_field_name("name")))
        return out

    @staticmethod
    def static_random_call(inv):
        """Nesnesiz güvensiz rastgele çağrısı: Math.random()."""
        return Java.call_name(inv) == "random" and \
            _text(inv.child_by_field_name("object")).split(".")[-1] == "Math"

    # Rastgele değerin yazıldığı güvenlik yerleri: new Cookie(.., değer), session.setAttribute,
    # response.addHeader / setHeader / addCookie, cookie.setValue
    CONTEXT_CREATIONS = {"Cookie": "Cookie değerine"}
    CONTEXT_CALLS = {"setAttribute": "oturuma (session.setAttribute)",
                     "putValue": "oturuma (session.putValue)",
                     "addHeader": "yanıt başlığına", "setHeader": "yanıt başlığına",
                     "addCookie": "Cookie'ye", "setValue": "Cookie değerine"}

    @staticmethod
    def context_call(inv):
        return Java.CONTEXT_CALLS.get(Java.call_name(inv))

    @staticmethod
    def context_assignment(left):
        return None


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
            elif n.type == "is_pattern_expression":        # x is "sabit"
                pat = n.child_by_field_name("pattern")
                if pat is not None and pat.type == "constant_pattern" and pat.named_children:
                    yield n.child_by_field_name("expression"), pat.named_children[0]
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

    ALGORITHM_CALLS = {("HashAlgorithm", "Create"): "hash", ("CryptoConfig", "CreateFromName"): "hash",
                       ("SymmetricAlgorithm", "Create"): "key"}
    WEAK_HASH_CALLS = {(c, m) for c in ("MD5", "SHA1") for m in ("Create", "HashData",
                                                                 "HashDataAsync")}
    WEAK_HASH_TYPES = {"MD5CryptoServiceProvider", "MD5Cng", "SHA1CryptoServiceProvider",
                       "SHA1Managed", "SHA1Cng"}
    WEAK_CIPHER_CALLS = {(c, "Create") for c in ("DES", "TripleDES", "RC2")}
    WEAK_CIPHER_TYPES = {"DESCryptoServiceProvider", "TripleDESCryptoServiceProvider",
                         "TripleDESCng", "RC2CryptoServiceProvider"}
    WEAK_CIPHER_METHODS = {"EncryptEcb", "DecryptEcb"}  # aes.EncryptEcb(..)

    RANDOM_TYPES = {"Random"}                        # System.Random (RandomNumberGenerator değil)
    RANDOM_METHODS = {"Next", "NextBytes", "NextDouble", "NextInt64", "NextSingle", "GetItems",
                      "GetHexString", "GetString"}
    METHOD_DECLS = {"method_declaration", "constructor_declaration", "local_function_statement",
                    "lambda_expression"}

    @staticmethod
    def random_receiver(obj, random_vars):
        obj = _strip(obj)
        if obj is None:
            return False
        if obj.type == "object_creation_expression":
            return CSharp.creation_type(obj) in CSharp.RANDOM_TYPES
        if obj.type == "member_access_expression" and _text(obj).replace(" ", "") in (
                "Random.Shared", "System.Random.Shared"):
            return True
        return CSharp.expr_name(obj) in random_vars

    @staticmethod
    def random_vars(root):
        """Türü Random olan (ya da var x = new Random()) değişken / alan / parametre adları."""
        out = set()
        for n in _walk(root):
            if n.type == "variable_declaration":
                typ = _text(n.child_by_field_name("type")).split(".")[-1]
                for d in n.named_children:
                    if d.type != "variable_declarator":
                        continue
                    init = next((c for c in d.named_children if c.type == "object_creation_expression"), None)
                    if typ in CSharp.RANDOM_TYPES or (typ == "var" and init is not None and
                                                      CSharp.creation_type(init) in CSharp.RANDOM_TYPES):
                        out.add(_text(d.child_by_field_name("name")))
            elif n.type == "parameter" and \
                    _text(n.child_by_field_name("type")).split(".")[-1] in CSharp.RANDOM_TYPES:
                out.add(_text(n.child_by_field_name("name")))
        return out

    @staticmethod
    def static_random_call(inv):
        return False

    CONTEXT_CREATIONS = {"CookieOptions": "Cookie'ye", "HttpCookie": "Cookie değerine"}

    @staticmethod
    def context_call(inv):
        """Response.Cookies.Append(k, v), Session.SetString(k, v), Response.Headers.Append / Add."""
        obj, name = _text(CSharp.call_object(inv)), CSharp.call_name(inv)
        if "Cookies" in obj and name in ("Append", "Add", "Set"):
            return "Cookie değerine"
        if "Session" in obj and name in ("SetString", "SetInt32", "Set"):
            return "oturuma (Session)"
        if name in ("AddHeader", "AppendHeader") or \
                "Headers" in obj and name in ("Append", "Add", "TryAdd", "Set"):
            return "yanıt başlığına"
        return None

    @staticmethod
    def context_assignment(left):
        """Response.Headers["X"] = v / Response.Cookies["k"] = v."""
        t = _text(left)
        if "Headers[" in t:
            return "yanıt başlığına"
        if "Cookies[" in t:
            return "Cookie değerine"
        return None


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


SCOPES = {"method_declaration", "constructor_declaration", "local_function_statement"}
CLASSES = {"class_declaration", "struct_declaration", "record_declaration", "enum_declaration",
           "interface_declaration"}


def _enclosing(node, types):
    p = node.parent
    while p is not None and p.type not in types:
        p = p.parent
    return p


def _method_params(method):
    plist = method.child_by_field_name("parameters")
    return [_text(p.child_by_field_name("name")) for p in (
        plist.named_children if plist is not None else [])
        if p.type in ("formal_parameter", "parameter")]


def _definitions(node, name):
    """node'un yerindeki name değişkenine verilen bütün değerler; izlenemiyorsa (parametre, out /
    ref, +=, döngü değişkeni) None. Metotta bildirilmemişse sınıfın alanı."""
    method = _enclosing(node, SCOPES)
    cls = _enclosing(node, CLASSES)
    for scope in (method, cls):
        if scope is None:
            continue
        vals, declared = [], False
        for n in _walk(scope):
            if n.type == "variable_declarator" and _text(n.child_by_field_name("name")) == name:
                if scope is cls and _enclosing(n, SCOPES) is not None:
                    continue                      # başka metodun yerel değişkeni
                declared = True
                v = const_flow.declared_value(n)
                if v is not None:
                    vals.append(v)
        if scope is method and name in _method_params(method):
            return None
        if not declared:
            continue
        for w, n in const_flow.writes(scope):
            if w != name:
                continue
            if n.type != "assignment_expression" or \
                    (_text(n.child_by_field_name("operator")) or "=") != "=":
                return None
            vals.append(n.child_by_field_name("right"))
        for n in _walk(scope):                    # this.x = ..
            if n.type == "assignment_expression" and \
                    _text(n.child_by_field_name("left")) == "this." + name:
                vals.append(n.child_by_field_name("right"))
        return vals
    return None


class Trace:
    """Taranan dosyaların çağrı dizini (ilk istekte kurulur): sabitin parametreyle / dönüş değeriyle
    başka metoda ve sınıfa geçmesi için. Hedef call_targets ile çözülür (türü bilinmiyorsa adla)."""

    def __init__(self, L, files):
        self.L, self.files = L, files          # [(dosya, kök düğüm)]
        self._program = self._sites = None

    @property
    def program(self):
        if self._program is None:
            self._program = call_targets.Program(self.files, java=self.L.lang == "java")
        return self._program

    def callers(self, method):
        """Bu metoda giden çağrılar."""
        if self._sites is None:
            self._sites, self._named = {}, {}
            for _, root in self.files:
                for n in _walk(root):
                    if n.type == self.L.INVOCATION:
                        self._sites.setdefault((self.L.call_name(n), len(self.L.call_args(n))),
                                               []).append(n)
                    elif n.type in SCOPES:
                        key = (_text(n.child_by_field_name("name")), len(_method_params(n)))
                        self._named[key] = self._named.get(key, 0) + 1
        key = (_text(method.child_by_field_name("name")), len(_method_params(method)))
        out = []
        for inv in self._sites.get(key, []):
            r = self.program.resolve(inv)
            if r is None:
                if self._named.get(key, 0) <= taint_engine.MAX_NAME_TARGETS:
                    out.append(inv)
            elif r[0] == "program" and any(m.id == method.id for m in r[1]):
                out.append(inv)
        return out

    def targets(self, inv):
        r = self.program.resolve(inv)
        return r[1] if r is not None and r[0] == "program" else []


TRACED_SINKS = re.compile(
    rb"NetworkCredential|PasswordAuthentication|KerberosKey|getConnection|CreateEncryptor|CreateDecryptor|"
    rb"SecretKeySpec|HMAC|AesGcm|AesCcm|SymmetricSecurityKey|\bKey\s*=|(?i:password|pwd)\s*=")
TRACE = None   # scan() her dil için kurar


CYCLE = object()   # kendine geri dönen tanım (data = kopya, kopya = data): yeni değer getirmez


def _empty(L, node):
    """null / "" / string.Empty: sır değil, başlangıç değeri."""
    return _strip(node).type == "null_literal" or L.literal(node) == "" or \
        _text(_strip(node)) in ("string.Empty", "String.Empty")


def _join(found):
    """Bütün değerler sabitse biri; hepsi döngüyse CYCLE; değilse None."""
    real = [f for f in found if f is not CYCLE]
    if any(f is None for f in real):
        return None
    return real[0] if real else CYCLE if found else None


def _traced(L, node, leaf):
    v = _trace(L, node, leaf)
    return None if v is CYCLE else v


def _trace(L, node, leaf, depth=8, seen=frozenset()):
    """Değer, leaf'in sabit saydığı bir değere kadar izlenir: değişkenin (null / "" dışındaki) bütün
    tanımları sabitse (kopya, if / else'in iki dalı), parametreye bir çağıran sabit veriyorsa, çağrılan
    program metodu sadece sabit döndürüyorsa. Dönen: sabit ya da None."""
    node = _strip(node)
    if node is None or depth < 0:
        return None
    v = leaf(node)
    if v is not None:
        return v
    if node.type == "cast_expression":
        return _trace(L, node.child_by_field_name("value"), leaf, depth, seen)
    if node.type in ("ternary_expression", "conditional_expression"):
        return _join([_trace(L, node.child_by_field_name(f), leaf, depth - 1, seen)
                      for f in ("consequence", "alternative")])
    if node.type == "identifier":
        name, method = _text(node), _enclosing(node, SCOPES)
        key = (method.id if method is not None else None, name)
        if key in seen:
            return CYCLE
        seen = seen | {key}
        defs = _definitions(node, name)
        if defs is not None:
            return _join([_trace(L, d, leaf, depth - 1, seen) for d in defs
                          if not _empty(L, d)])
        params = _method_params(method) if method is not None else []
        if name not in params or TRACE is None or any(
                w == name and n.type not in ("formal_parameter", "parameter")
                for w, n in const_flow.writes(method)):
            return None
        for inv in TRACE.callers(method):
            got = _trace(L, L.call_args(inv)[params.index(name)], leaf, depth - 1, seen)
            if got is not None and got is not CYCLE:
                return got
        return None
    if node.type == L.INVOCATION and TRACE is not None:
        for m in TRACE.targets(node):
            rets = [r.named_children[0] for r in _walk(m) if r.type == "return_statement" and
                    r.named_children and _enclosing(r, SCOPES | {"lambda_expression"}).id == m.id]
            arrow = next((c for c in m.named_children if c.type == "arrow_expression_clause"), None)
            rets += arrow.named_children[:1] if arrow is not None else []
            got = _join([_trace(L, r, leaf, depth - 1, seen) for r in rets])
            if got is not None and got is not CYCLE:
                return got
    return None


def _secret_leaf(L):
    def leaf(node):
        v = _secret_literal(L, node)
        return v if v is not None and is_secret_value(v) else None
    return leaf


def _secret_argument(L, node):
    """Parola argümanı sabit metin mi: doğrudan ya da değişken / parametre üzerinden. Adı şifre adı
    olan değişken tanımında zaten raporlanır."""
    n = _strip(node)
    if n is not None and n.type == L.INVOCATION and L.call_name(n) == "toCharArray":
        n = _strip(L.call_object(n))
    if n is None or L.literal(n) is not None:
        return is_secret_value(_secret_literal(L, node))
    method = _enclosing(n, SCOPES)
    if is_secret_name(L.expr_name(n) or "") and not (
            n.type == "identifier" and method is not None and _text(n) in _method_params(method)):
        return False
    return _traced(L, n, _secret_leaf(L)) is not None


CONN_TAIL = re.compile(r"(?i)(?:^|[;?&\s])(?:password|pwd)\s*=\s*$")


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
            if name and is_compared_secret(name, lit):
                out.append((_line(y), f"'{name}' kodda sabit bir metinle karşılaştırılıyor "
                                      f"(gömülü şifre / arka kapı)"))
    for n in _walk(root):
        if n.type == L.INVOCATION:
            obj = L.call_object(n)
            key = (_text(obj).split(".")[-1] if obj is not None else "", L.call_name(n))
            i = L.PASSWORD_CALLS.get(key)
            args = L.call_args(n)
            if i is not None and i < len(args) and _secret_argument(L, args[i]):
                out.append((_line(args[i]), f"{key[0]}.{key[1]}() çağrısına şifre sabit metin "
                                            f"olarak veriliyor"))
        elif n.type == L.CREATION:
            typ = L.creation_type(n)
            i = L.PASSWORD_CREATIONS.get(typ)
            args = L.call_args(n)
            if i is not None and i < len(args) and _secret_argument(L, args[i]):
                out.append((_line(args[i]), f"new {typ}() şifresi sabit metin olarak veriliyor"))
        elif n.type == "binary_expression":              # "..;Password=" + sabit
            left, right = n.child_by_field_name("left"), n.child_by_field_name("right")
            tail = _strip(left)
            if tail is not None and tail.type == "binary_expression":
                tail = tail.child_by_field_name("right")
            if CONN_TAIL.search(L.literal(tail) or "") and _secret_argument(L, right):
                out.append((_line(right), "Bağlantı metnine sabit şifre (Password= / pwd=) ekleniyor"))
        elif n.type == "interpolation" and n.prev_sibling is not None and                 CONN_TAIL.search(_text(n.prev_sibling)) and any(
                    _secret_argument(L, c) for c in n.named_children
                    if c.type != "interpolation_brace"):
            out.append((_line(n), "Bağlantı metnine sabit şifre (Password= / pwd=) ekleniyor"))
    for n in L.string_literals(root):
        if conn_password(L.literal(n) if n.type != "text_block" else _text(n)):
            out.append((_line(n), "Bağlantı metninde sabit şifre (Password= / pwd=) var"))
    return [(line, f"{msg}; kodu / derlenmiş dosyayı gören herkes bu değere erişir. {SECRET_FIX}.")
            for line, msg in out]


# ---------------------------------------------------------------- CWE-321

KEY_FIX = ("Anahtar koddan çıkarılmalı: anahtar kasasından / KeyStore'dan okunmalı ya da her "
           "kurulumda güvenli üreteçle üretilmeli")
KEY_CREATIONS = {"java": {"SecretKeySpec"},
                 "csharp": {"HMACSHA256", "HMACSHA384", "HMACSHA512", "HMACSHA1", "HMACMD5", "AesGcm",
                            "AesCcm", "SymmetricSecurityKey"}}
KEY_CALLS = {"java": set(), "csharp": {"CreateEncryptor", "CreateDecryptor"}}
DECODERS = {"getBytes", "GetBytes", "decode", "FromBase64String", "FromHexString", "decodeHex",
            "parseHex", "toCharArray", "ToCharArray"}


def _key_leaf(L):
    """Sabit bayt dizisi: "..".getBytes() / GetBytes("..") / decode("..") / {1, 2, ..}."""
    def text_leaf(node):
        return L.literal(node) or None

    def leaf(node):
        if node.type == L.INVOCATION and L.call_name(node) in DECODERS:
            # "..".getBytes("UTF-8"): metin nesnede (argüman karakter kümesi); diğerlerinde argümanda
            on_object = L.call_name(node) in ("getBytes", "toCharArray", "ToCharArray")
            x = L.call_object(node) if on_object else next(iter(L.call_args(node)), None)
            return "sabit" if x is not None and _traced(L, x, text_leaf) is not None else None
        init = node if node.type in ("array_initializer", "initializer_expression") else next(
            (c for c in node.named_children if c.type in ("array_initializer",
                                                          "initializer_expression")), None) \
            if node.type in ("array_creation_expression", "implicit_array_creation_expression",
                             "collection_expression") else None
        els = [_strip(c) for c in (init.named_children if init is not None else [])
               if "comment" not in c.type]
        while els and any(e.type == "cast_expression" for e in els):
            els = [_strip(e.child_by_field_name("value")) if e.type == "cast_expression" else e
                   for e in els]
        ok = bool(els) and all(e.type.endswith("_literal") or e.type == "unary_expression" for e in els)
        return "sabit" if ok else None
    return leaf


def hardcoded_keys(L, root):
    out = []
    for n in _walk(root):
        key = what = None
        if n.type == L.CREATION and L.creation_type(n) in KEY_CREATIONS[L.lang]:
            key, what = L.call_args(n)[:1], f"new {L.creation_type(n)}()"
        elif n.type == L.INVOCATION and L.call_name(n) in KEY_CALLS[L.lang]:
            key, what = L.call_args(n)[:1], f"{L.call_name(n)}()"
        elif n.type == "assignment_expression" and L.lang == "csharp":
            left = n.child_by_field_name("left")
            if _text(left) == "Key" and n.parent.type == "initializer_expression" or \
                    left.type == "member_access_expression" and \
                    _text(left.child_by_field_name("name")) == "Key":
                key, what = [n.child_by_field_name("right")], "Key özelliği"
        if key and _traced(L, key[0], _key_leaf(L)) is not None:
            out.append((_line(key[0]), f"Kripto anahtarı kodda sabit bir değerden oluşturuluyor "
                                       f"({what}); kodu / derlenmiş dosyayı gören herkes şifreyi "
                                       f"çözebilir / imza üretebilir. {KEY_FIX}."))
    return out


# ---------------------------------------------------------------- CWE-328 / CWE-327

WEAK_HASHES = {"MD2", "MD4", "MD5", "SHA1", "SHA"}       # "SHA-1" -> "SHA1"; Java'da "SHA" = SHA-1
WEAK_CIPHERS = {"DES", "DESEDE", "TRIPLEDES", "3DES", "RC2", "RC4", "ARCFOUR"}
BLOCK_CIPHERS = {"AES", "DES", "DESEDE", "TRIPLEDES", "BLOWFISH", "RC2", "CAMELLIA", "SEED",
                 "ARIA"}                                  # kip yazılmazsa ECB
HASH_FIX = "Özet için SHA-256 / SHA-3 (şifre saklamak için PBKDF2 / bcrypt / Argon2) kullanılmalı"
CIPHER_FIX = ("AES-GCM (ya da AES-CBC + HMAC) kullanılmalı; DES / 3DES / RC2 / RC4 ve ECB kipi "
              "kullanılmamalı")
ECB_WHY = "ECB kipi aynı düz metin bloklarını aynı şifreli bloğa çevirir"


def _constants(L, root):
    """Dosyada sabit metinle tanımlanan adlar: {ad: metin} (aynı ad farklı değerlerle
    tanımlanmışsa ad belirsizdir, alınmaz)."""
    vals = {}
    for name, val in L.declarations(root):
        lit = L.literal(val)
        if name and lit is not None:
            vals.setdefault(name, set()).add(lit)
    return {k: next(iter(v)) for k, v in vals.items() if len(v) == 1}


def _algorithm(L, node, consts):
    lit = L.literal(node)
    if lit is None:
        name = L.expr_name(node)
        lit = consts.get(name) if name else None
    return lit


def weak_hash_name(alg):
    return alg is not None and alg.upper().replace("-", "").replace("_", "") in WEAK_HASHES


def weak_cipher_name(alg, kind):
    """Cipher.getInstance dönüşümü ("AES/ECB/PKCS5Padding") ya da anahtar algoritması zayıfsa
    nedeni, değilse None."""
    if alg is None:
        return None
    parts = [p.strip().upper() for p in alg.split("/")]
    base = parts[0].replace("-", "").replace("_", "")
    if base in WEAK_CIPHERS or (kind == "key" and base.startswith("PBEWITH") and
                                any(w in base for w in ("DES", "RC2", "RC4"))):
        return f"{parts[0]} zayıf bir şifreleme algoritması"
    if kind == "cipher" and base in BLOCK_CIPHERS:
        if len(parts) >= 2 and parts[1] == "ECB":
            return ECB_WHY
        if len(parts) == 1:
            return f'kip yazılmamış: "{alg}" varsayılan olarak ECB kipini kullanır'
    return None


def _calls(L, root):
    for n in _walk(root):
        if n.type == L.INVOCATION:
            obj = L.call_object(n)
            yield n, (_text(obj).split(".")[-1] if obj is not None else ""), L.call_name(n)


def weak_hashes(L, root):
    consts = _constants(L, root)
    out = []
    for n, owner, name in _calls(L, root):
        args = L.call_args(n)
        if (owner, name) in L.WEAK_HASH_CALLS:
            out.append((_line(n), f"{owner}.{name}() zayıf bir özet algoritması kullanıyor"))
        elif L.ALGORITHM_CALLS.get((owner, name)) == "hash" and args:
            alg = _algorithm(L, args[0], consts)
            if weak_hash_name(alg):
                out.append((_line(n), f'{owner}.{name}("{alg}") zayıf bir özet algoritması'))
    for n in _walk(root):
        if n.type == L.CREATION and L.creation_type(n) in L.WEAK_HASH_TYPES:
            out.append((_line(n), f"new {L.creation_type(n)}() zayıf bir özet algoritması"))
    return [(line, f"{msg}: çakışma üretilebilir, bütünlük / imza / şifre özeti için güvenli "
                   f"değil. {HASH_FIX}.") for line, msg in out]


def weak_ciphers(L, root):
    consts = _constants(L, root)
    out = []
    for n, owner, name in _calls(L, root):
        args = L.call_args(n)
        kind = L.ALGORITHM_CALLS.get((owner, name))
        if (owner, name) in L.WEAK_CIPHER_CALLS:
            out.append((_line(n), f"{owner}.{name}(): {owner} zayıf bir şifreleme algoritması"))
        elif name in L.WEAK_CIPHER_METHODS:
            out.append((_line(n), f"{name}(): {ECB_WHY}"))
        elif kind in ("cipher", "key") and args:
            why = weak_cipher_name(_algorithm(L, args[0], consts), kind)
            if why:
                out.append((_line(n), f"{owner}.{name}(): {why}"))
    for n in _walk(root):
        if n.type == L.CREATION and L.creation_type(n) in L.WEAK_CIPHER_TYPES:
            out.append((_line(n), f"new {L.creation_type(n)}(): zayıf bir şifreleme algoritması"))
        elif n.type == "assignment_expression" and L.lang == "csharp" and \
                _text(n.child_by_field_name("right")).replace(" ", "").endswith("CipherMode.ECB"):
            out.append((_line(n), f"Mode = CipherMode.ECB: {ECB_WHY}"))
    return [(line, f"{msg}. {CIPHER_FIX}.") for line, msg in out]


# ---------------------------------------------------------------- CWE-330

SECURITY_WORDS = SECRET_WORDS | {"key", "salt", "nonce", "otp", "session", "sessionid", "iv",
                                 "pin", "captcha", "csrf", "xsrf", "reset", "auth", "seed",
                                 "verification", "activation", "signature", "cookie", "jwt",
                                 "remember"}
RANDOM_FIX = ("Güvenlik için SecureRandom (Java) / RandomNumberGenerator (C#) kullanılmalı")


def _security_names(L, inv):
    """Rastgele değerin güvenlik bağlamını gösteren adlar: yazıldığı değişken / alan, nextBytes
    dizisi, içinde bulunduğu metodun adı."""
    names = []
    if L.call_name(inv) in ("nextBytes", "NextBytes"):
        names += [L.expr_name(a) for a in L.call_args(inv)]
    n = inv.parent
    while n is not None and n.type not in L.METHOD_DECLS:
        if n.type == "variable_declarator":
            names.append(_text(n.child_by_field_name("name")))
        elif n.type == "assignment_expression":
            names.append(L.expr_name(n.child_by_field_name("left")))
        n = n.parent
    if n is not None and n.child_by_field_name("name") is not None:
        names.append(_text(n.child_by_field_name("name")))
    return [x for x in names if x]


def _random_flow(L, inv):
    """Rastgele değerin metot içindeki yolu: (değeri taşıyan değişkenler, yazıldığı güvenlik yeri
    ya da None). Değer, onu doğrudan içeren atamadan başlayıp (value -> rememberMeKey ...)
    atamalarla yayılır; Cookie / oturum / yanıt başlığına giden argümanda değerin kendisi ya da bu
    değişkenlerden biri geçiyorsa yeri döner."""
    method = inv.parent
    while method is not None and method.type not in L.METHOD_DECLS:
        method = method.parent
    if method is None:
        return set(), None
    tainted = set()
    if L.call_name(inv) in ("nextBytes", "NextBytes"):
        tainted |= {L.expr_name(a) for a in L.call_args(inv)}
    n = inv.parent
    while n is not None and n.id != method.id:
        if n.type == "variable_declarator":
            tainted.add(_text(n.child_by_field_name("name")))
        elif n.type == "assignment_expression":
            tainted.add(L.expr_name(n.child_by_field_name("left")))
        n = n.parent
    tainted.discard(None)
    tainted.discard("")

    def uses(node):
        if node is None:
            return False
        return any(n.id == inv.id or (n.type == "identifier" and _text(n) in tainted) for n in _walk(node))

    changed = True
    while changed:
        changed = False
        for name, val in L.declarations(method):
            if name and name not in tainted and uses(val):
                tainted.add(name)
                changed = True
    for n in _walk(method):
        where = None
        if n.type == L.INVOCATION:
            where = L.context_call(n)
            parts = L.call_args(n)
        elif n.type == L.CREATION:
            where = L.CONTEXT_CREATIONS.get(L.creation_type(n))
            parts = L.call_args(n)
        elif n.type == "assignment_expression":
            where = L.context_assignment(n.child_by_field_name("left"))
            parts = [n.child_by_field_name("right")]
        if where and any(uses(a) for a in parts):
            return tainted, where
    return tainted, None


def security_context(names):
    """Adlardan biri güvenlik amaçlı bir değeri mi anlatıyor (token, şifre, tuz, kod ...)."""
    for name in names:
        toks = name_tokens(name)
        if any(t in SECURITY_WORDS for t in toks) or any(p in SECRET_PAIRS for p in zip(toks, toks[1:])):
            return name
    return None


def insecure_randoms(L, root):
    rvars = L.random_vars(root)
    out = []
    for n in _walk(root):
        if n.type != L.INVOCATION:
            continue
        insecure = L.static_random_call(n) or (
            L.call_name(n) in L.RANDOM_METHODS and L.random_receiver(L.call_object(n), rvars))
        if not insecure:
            continue
        flow_vars, where = _random_flow(L, n)
        why = security_context(_security_names(L, n) + sorted(flow_vars))
        if why or where:
            gen = "Math.random()" if L.static_random_call(n) else f"{L.call_name(n)}()"
            lib = "java.util.Random" if L.lang == "java" else "System.Random"
            what = f"Güvenlik amaçlı değer ('{why}')" if why else \
                f"{where[0].upper() + where[1:]} yazılan değer"
            out.append((_line(n), f"{what} tahmin edilebilir bir üreteçle ({gen}, {lib}) "
                                  f"üretiliyor; çıktısı gözlenerek sonraki değerler tahmin "
                                  f"edilebilir. {RANDOM_FIX}."))
    return out


# ---------------------------------------------------------------- CWE-614

COOKIE_FIX = "Çerez sadece HTTPS ile gönderilmeli: setSecure(true) (Java) / Secure = true (C#)"
COOKIE_METHODS = {"method_declaration", "constructor_declaration", "local_function_statement"}
COOKIE_SINKS = {"java": {"Cookie": {"addCookie"}},
                "csharp": {"HttpCookie": {"Add", "Set", "SetCookie", "AppendCookie"},
                           "CookieOptions": {"Append"}}}


def _cookie_type(L, n):
    """Oluşturulan nesnenin türü; C#'ta new() ise bildirilen tür ya da Cookies.Append argümanı."""
    if n.type == L.CREATION:
        return L.creation_type(n)
    if n.type != "implicit_object_creation_expression":
        return None
    if n.parent.type == "variable_declarator":
        return _text(n.parent.parent.child_by_field_name("type")).split(".")[-1].rstrip("?")
    inv = _argument_of(L, n)
    return "CookieOptions" if inv is not None and _is_cookie_sink(L, inv, {"Append"}) else None


def _argument_of(L, node):
    """node doğrudan bir çağrının argümanıysa o çağrı."""
    p = node.parent
    while p is not None and p.type in ("argument", "parenthesized_expression", "argument_list"):
        p = p.parent
    return p if p is not None and p.type in (L.INVOCATION, L.CREATION) and any(
        _strip(a) is not None and _strip(a).id == node.id for a in L.call_args(p)) else None


def _is_cookie_sink(L, inv, names):
    if inv.type != L.INVOCATION or L.call_name(inv) not in names:
        return False
    return L.lang == "java" or L.call_name(inv) in ("SetCookie", "AppendCookie") or \
        _text(L.call_object(inv)).split(".")[-1] == "Cookies"


def _secure_value(node):
    """True / False: sabit; None: bilinmiyor."""
    return {"true": True, "Boolean.TRUE": True, "false": False, "Boolean.FALSE": False}.get(
        _text(_strip(node)))


def _cookie_is_insecure(L, n, sinks):
    inv = _argument_of(L, n)
    secure = False
    for c in n.named_children:                          # C#: new CookieOptions { Secure = true }
        for a in c.named_children if c.type == "initializer_expression" else []:
            if a.type == "assignment_expression" and _text(a.child_by_field_name("left")) == "Secure":
                secure = _secure_value(a.child_by_field_name("right"))
    if inv is not None:
        return _is_cookie_sink(L, inv, sinks) and secure is False
    p = n.parent
    if p.type == "variable_declarator":
        var = _text(p.child_by_field_name("name"))
    elif p.type == "assignment_expression" and p.child_by_field_name("left").type == "identifier":
        var = _text(p.child_by_field_name("left"))
    else:
        return False
    method = p
    while method is not None and method.type not in COOKIE_METHODS:
        method = method.parent
    if method is None:
        return False
    added = False
    for u in _walk(method):
        if u.type != "identifier" or _text(u) != var or u.start_byte < n.end_byte:
            continue
        q = u.parent
        if q.type == "assignment_expression" and q.child_by_field_name("left").id == u.id:
            break                                       # değişken yeniden atandı: başka nesne
        inv = _argument_of(L, u)
        if inv is not None:
            if not _is_cookie_sink(L, inv, sinks):
                return False                            # başka yere verildi: orada ayarlanabilir
            if secure is False:
                added = True
            # eklendikten sonra yapılan ayar etkisizdir (Java: başlık yazılmıştır)
            continue
        if q.type == "method_invocation" and q.child_by_field_name("object") is not None and \
                q.child_by_field_name("object").id == u.id:
            if L.call_name(q) == "setSecure" and L.call_args(q):
                secure = _secure_value(L.call_args(q)[0])
        elif q.type == "member_access_expression" and q.parent.type == "assignment_expression" and \
                q.parent.child_by_field_name("left").id == q.id:
            if _text(q.child_by_field_name("name")) == "Secure":
                secure = _secure_value(q.parent.child_by_field_name("right"))
        elif q.type in ("variable_declarator", "equals_value_clause", "return_statement",
                        "assignment_expression", "lambda_expression"):
            return False                                # başka ada atandı / döndürüldü
    return added


def insecure_cookies(L, root):
    out = []
    for n in _walk(root):
        if n.type not in (L.CREATION, "implicit_object_creation_expression"):
            continue
        typ = _cookie_type(L, n)
        sinks = COOKIE_SINKS[L.lang].get(typ)
        if sinks and _cookie_is_insecure(L, n, sinks):
            out.append((_line(n), f"Yanıta eklenen çerezde ({typ}) Secure işareti yok ya da kapalı; "
                                  f"çerez şifresiz HTTP bağlantısında da gönderilir ve ağ üzerinde "
                                  f"okunabilir. {COOKIE_FIX}."))
    return out


# ---------------------------------------------------------------- tarama

RULES = [("hardcodedSecret", hardcoded_secrets), ("hardcodedKey", hardcoded_keys),
         ("weakHash", weak_hashes),
         ("weakCipher", weak_ciphers), ("insecureRandom", insecure_randoms),
         ("insecureCookie", insecure_cookies)]


def _files(target: Path, exts):
    if target.is_file():
        return [target] if target.suffix in exts else []
    return sorted(p for p in target.rglob("*") if p.suffix in exts)


def scan(target: Path) -> list:
    """Hedefteki .java ve .cs dosyalarında kalıp kurallarını çalıştırır. Dönen: scan.py'nin
    pattern bulgularıyla aynı yapıda kayıtlar (+ language, function=None: context.py doldurur)."""
    global TRACE
    out = []
    for L in (Java, CSharp):
        if not L.available():
            continue
        sources = []
        for path in _files(Path(target), L.extensions):
            try:
                sources.append((path.as_posix(), path.read_bytes()))
            except OSError:
                continue
        # sabit izleme gerektiren bir hedef varsa bütün ağaçlar tarama boyunca tutulur (düğüm
        # kimlikleri ortak olsun); yoksa dosyalar teker teker ayrıştırılıp bırakılır (bellek)
        roots = None
        if any(TRACED_SINKS.search(src) for _, src in sources):
            roots = {file: L.parser().parse(src).root_node for file, src in sources}
            TRACE = Trace(L, list(roots.items()))
        for file, src in sources:
            root = roots[file] if roots is not None else L.parser().parse(src).root_node
            seen = set()
            for type_, rule in RULES:
                for line, msg in rule(L, root):
                    if (line, type_) in seen:
                        continue
                    seen.add((line, type_))
                    out.append({"file": file, "line": line, "function": None,
                                "type": type_, "message": msg, "language": L.lang})
        TRACE = None
    return out
