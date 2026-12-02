"""
Kaynak -> akış / birleştirme -> hedef motoru (Java ve C# kuralları için ortak).

İlk olarak java_rules.py / csharp_rules.py'de SQL injection için yazılmıştı; burada açık türünden
bağımsız hale getirildi. Her açık türü bir Rule (hedef + temizleyici tablosu), her dil bir Lang
(AST yardımcıları) olarak verilir.

Köken modeli (her metotta, akış sırasına bakılmadan):
  raw   = değişkene ulaşan kirli kökenler; ("p", i) i. parametre, ("s", ad) dış kaynak
  built = bir metin oluşturma işleminden (+, format, append, $"..", Path.Combine ...) geçmiş
          kirli kökenler
Bulgu (satır = kirli verinin tehlikeli API'ye verildiği satır):
  1. Hedefe giden değer kirli bir değerle oluşturulmuşsa (built), ya da dışarıdan gelen değer
     doğrudan veriliyorsa.
  2. Hedefe sadece bir parametre geliyorsa (genel çalıştırıcı: run(String cmd)) karar
     çağıranlara bırakılır: bir çağıran (en fazla MAX_ROUNDS seviye yukarıda) o parametreye
     oluşturulmuş kirli değer ya da dışarıdan gelen değer veriyorsa bulgu hedef satırında.
  3. Metotlar arası dönüş değeri (Lang.returns): bilinmeyen bir çağrının sonucu dil modülünde
     '<ret:..>' olarak işaretlenir; hedef metot call_targets ile bulunur (tür bilinmiyorsa aynı
     ad + argüman sayısı) ve o metot bir parametresini (ya da ondan türettiğini) / dış kaynağı döndürüyorsa çağrının
     sonucu çağıranın o argümanı kadar kirlidir. Nesnesinin türü bilinen ve programda
     tanımlı olmayan çağrı (kütüphane) ve sayı döndüren metot temizdir. Özetler RET_ROUNDS
     tur yeniden hesaplanır. Uygulaması görünmeyen nesnede çağrı (call_targets.carries)
     argümanlarını taşır (yardımcı -> yardımcı zincirleri). Adı escape / encode /
     sanitize / quote içeren metodun dönüşü temizdir (SANITIZER_NAME).
  C#'ta (Lang.clean_callers) ek: parametresi hedefe oluşturularak giden metodun HER çağıranı
  açıkça temiz değer veriyorsa bulgu çıkmaz (çağıranın parametresiyse onun çağıranlarına bakılır).

Doğrulama temizleyicileri (Rule.validate = True olan türler; SQL injection'da kapalı, sonuçları
değişmesin diye). Dil modülü validations() ile bulur:
  - koruma: if (!x.matches(..) / !liste.contains(x) / !Regex.IsMatch(x, ..) ...) { throw / return }
    ve || ile birleşik biçimleri -> x metodun geri kalanında doğrulanmış
  - bölge: if (x.equals("a") || x == "b") { y = x; } ve  koşul ? x : "sabit"  -> o bölgede x temiz
  - Rule.validators: türe özel doğrulayıcı çağrılar (IsLocalUrl(x) ...), korumada / bölgede
    matches / contains gibi davranır
  - Rule.path_guard: if (!t.startsWith(base)) { throw } ve t normalize edilmişse
    (normalize / toRealPath / getCanonicalPath / GetFullPath) -> t temiz
"""

import re

import const_flow

MAX_ROUNDS = 4
RET_ROUNDS = 5
CLEAN_DEPTH = 8   # "her çağıran temiz" kaç seviye yukarı izlenir
# Türü bilinmeyen nesnede çağrı adla eşlenir; bu kadardan çok aday varsa eşleşme gürültüdür (ve
# süreyi karesel büyütür): hiçbirine bağlanmaz
MAX_NAME_TARGETS = 30
# Kütüphane kodlayıcıları: metot adı -> temizlediği açık türleri. Başka türde değeri taşır
# (encodeForHTML XSS'i temizler, SQL'i temizlemez). Dil modülü '<enc:id>' işareti verir.
_HTML = {"xss"}
ENCODERS = {
    **{m: _HTML for m in (
        "encodeForHTML", "encodeForHTMLAttribute", "encodeForJavaScript", "encodeForCSS",
        "encodeForXML", "encodeForXMLAttribute", "forHtml", "forHtmlContent", "forHtmlAttribute",
        "forHtmlUnquotedAttribute", "forJavaScript", "forJavaScriptAttribute",
        "forJavaScriptBlock", "forCssString", "forXml", "forXmlContent", "forXmlAttribute",
        "htmlEscape", "htmlEscapeDecimal", "htmlEscapeHex", "javaScriptEscape", "escapeHtml",
        "escapeHtml3", "escapeHtml4", "escapeXml", "escapeXml10", "escapeXml11",
        "escapeEcmaScript", "HtmlEncode", "HtmlAttributeEncode", "XmlEncode",
        "XmlAttributeEncode", "JavaScriptStringEncode")},
    # XML kaçışlaması tırnakları da kodlar: XPath metin sabitini korur (HTML kaçışlaması korumaz)
    **{m: {"xss", "xpathInjection"} for m in (
        "escapeXml", "escapeXml10", "escapeXml11", "encodeForXML", "encodeForXMLAttribute",
        "forXml", "forXmlAttribute", "XmlEncode", "XmlAttributeEncode")},
    "encodeForSQL": {"sqlInjection"}, "escapeSql": {"sqlInjection"},
    "encodeForLDAP": {"ldapInjection"}, "encodeForDN": {"ldapInjection"},
    "filterEncode": {"ldapInjection"}, "LdapFilterEncode": {"ldapInjection"},
    "encodeForXPath": {"xpathInjection"}, "encodeForOS": {"commandInjection"},
    "forJava": {"logInjection"}, "escapeJava": {"logInjection"},
}
# Adı temizleyici olduğunu söyleyen program metodu (escapeHtml, EncodeForLdap, sanitizeName,
# quoteIdentifier ...): dönüş değeri temiz sayılır (içi replace zinciri olsa da)
SANITIZER_NAME = re.compile(r"(?i)escape|encode|saniti[sz]|quote")

NEWLINE_ESCAPE = re.compile(r"\\[rn]")  # kaynak koddaki "\n" / "\r" / "[\r\n]"


def outside(mentions, expr, is_clean, sub_mentions, children):
    """expr'deki adlardan, is_clean(alt ifade) olan en dış alt ifadelerin İÇİNDE KALMAYANLAR
    (sayıyla: aynı ad hem içeride hem dışarıda geçiyorsa dışarıdaki sayılır)."""
    from collections import Counter
    left = Counter(mentions(expr))
    stack = [expr]
    while stack:
        n = stack.pop()
        if is_clean(n):  # ifadenin kendisi de olabilir
            left -= Counter(sub_mentions(n))
            continue
        stack.extend(children(n))
    return [m for m, c in left.items() if c > 0]

_SCHEME_HOST = re.compile(r"^[A-Za-z][A-Za-z0-9+.-]*://[^/?#\\]+[/?#]")


def _relative_facts(node, truth):
    """Koşul `truth` iken bilinenler: ("rel", x) = x "/" ile başlıyor, ("nd", x) = "//" ile
    başlamıyor."""
    node = const_flow.strip(node)
    if node is None:
        return set()
    if node.type in const_flow.UNARIES and node.children[0].type == "!":
        return _relative_facts(node.named_children[-1], not truth)
    if node.type == "binary_expression":
        op = const_flow.text(node.child_by_field_name("operator")) or node.children[1].type
        if op == ("&&" if truth else "||"):
            return _relative_facts(node.child_by_field_name("left"), truth) | \
                _relative_facts(node.child_by_field_name("right"), truth)
        return set()
    if node.type in ("method_invocation", "invocation_expression"):
        obj, name, args = const_flow.call_parts(node)
        if name in ("startsWith", "StartsWith") and args and obj is not None and \
                obj.type == "identifier":
            prefix = const_flow.text(args[0])
            if truth and prefix in ('"/"', "'/'"):
                return {("rel", const_flow.text(obj))}
            if not truth and prefix == '"//"':
                return {("nd", const_flow.text(obj))}
    return set()


def relative_regions(nodes, exits, mentions):
    """Hedefin göreli yol olduğu doğrulanmış bölgeler [(başlangıç, bitiş, değişken)]. Koruma
    dönüş / throw ile bitiyorsa kendi bloğunun sonuna kadar, değilse dalının içinde geçerli;
    değişken yeniden yazılırsa biter."""
    facts = []   # (tür, değişken, başlangıç, bitiş)

    def add(fs, node, s=None, e=None):
        if node is not None or s is not None:
            s = s if s is not None else node.start_point.row + 1
            e = e if e is not None else node.end_point.row + 1
            facts.extend((k, v, s, e) for k, v in fs)

    for n in nodes:
        cond = n.child_by_field_name("condition")
        cons, alt = n.child_by_field_name("consequence"), n.child_by_field_name("alternative")
        yes, no = _relative_facts(cond, True), _relative_facts(cond, False)
        if n.type == "if_statement":
            add(yes, cons)
            add(no, alt)
            if exits(cons) and n.parent is not None and n.parent.type == "block":
                add(no, None, n.end_point.row + 2, n.parent.end_point.row + 1)
        else:   # koşul ? x : "/": diğer kol x'i taşımıyorsa
            for fs, arm, other in ((yes, cons, alt), (no, alt, cons)):
                add({(k, v) for k, v in fs if other is not None and v not in mentions(other)}, arm)
    out = []
    for k, v, s, e in facts:
        for k2, v2, s2, e2 in facts:
            if k == "rel" and k2 == "nd" and v == v2 and max(s, s2) <= min(e, e2):
                out.append((max(s, s2), min(e, e2), v))
    return out


def cut_writes(regions, root):
    """Bölge içinde değişken yeniden yazılıyorsa bölge o satırdan önce biter."""
    ws = [(name, n.start_point.row + 1) for name, n in const_flow.writes(root)]
    out = []
    for s, e, v in regions:
        e = min([e] + [ln - 1 for name, ln in ws if name == v and s <= ln <= e])
        if s <= e:
            out.append((s, e, v))
    return out


def fixed_target(prefix):
    """Adresin başındaki sabit metin hostu sabitliyor mu: "/orders/" + x (yerel yol; "//" ve
    "/\\" değil), "https://site/" + x. Spring'in "redirect:" öneki atlanır."""
    if prefix is None:
        return False
    if prefix.startswith("redirect:"):
        prefix = prefix[len("redirect:"):]
    if prefix.startswith("/"):
        return len(prefix) > 1 and prefix[1] not in "/\\"
    return _SCHEME_HOST.match(prefix) is not None


class Rule:
    """Bir açık türü: hedefler (dil modülünün sinks fonksiyonu) + mesaj + temizleyici ayarları."""

    def __init__(self, type, sinks, *, noun, noun_lower, noun_as, vname, fix, validate=False,
                 path_guard=False, clean_calls=(), validators=(), host_check=False,
                 newline_clean=False, relative_guard=False, objects=None, source_only=False):
        self.type = type
        self.sinks = sinks            # fl -> [(satır, hedef ifadesi metni, ifade düğümü)]
        self.noun, self.noun_lower, self.noun_as = noun, noun_lower, noun_as
        self.vname, self.fix = vname, fix
        self.validate = validate
        self.path_guard = path_guard
        self.clean_calls = set(clean_calls)  # Lang.has_unknown_call için bilinen temiz çağrılar
        # bu türe özel doğrulayıcı çağrılar: f(x) doğruysa x temiz (ör. Url.IsLocalUrl(x))
        self.validators = set(validators)
        # adresin hostu kontrol ediliyorsa (izinli.contains(u.getHost()), u.Host == "x") adres temiz
        self.host_check = host_check
        # satır sonlarını silen / değiştiren çağrı (x.replace("\n", "")) değeri temizler (günlük)
        self.newline_clean = newline_clean
        # x.startsWith("/") && !x.startsWith("//") koruması x'i temizler (göreli yol, yönlendirme)
        self.relative_guard = relative_guard
        # ikincil hedefler (new File(x) ..): fl -> [(satır, hedef metni, değer düğümü, izlenen
        # düğüm, başlangıç adları)]; sadece nesne asıl bir hedefe / doğrulamaya gitmiyorsa bulgu
        self.objects = objects
        # sadece parametreyle oluşturulmuş değer bulgu değil: dışarıdan geldiği görülmeli
        self.source_only = source_only


class Lang:
    """Dil yardımcıları. numeric_guard: sayı türündeki atanan değişkenlere akış yazılmaz (C#)."""

    def __init__(self, mentions, is_build, call_name, call_args, call_line, validations=None,
                 has_unknown_call=None, clean_callers=False, numeric_guard=False,
                 returns=None, ret_call=None, numeric_return=None):
        self.mentions, self.is_build = mentions, is_build
        self.call_name, self.call_args, self.call_line = call_name, call_args, call_line
        self.validations = validations
        self.has_unknown_call = has_unknown_call
        self.clean_callers = clean_callers
        self.numeric_guard = numeric_guard
        # metotlar arası dönüş değeri: returns(fl) -> [(satır, ifade)], ret_call('<ret:..>') ->
        # çağrı düğümü, numeric_return(fl) -> metot sayı / void mi döndürüyor
        self.returns, self.ret_call = returns, ret_call
        self.numeric_return = numeric_return


class MethodTaint:
    def __init__(self, func, fl, lang, rule, resolver=None, fields=None):
        self.func, self.fl, self.lang, self.rule = func, fl, lang, rule
        self.resolver = resolver
        self.sanitized, self.regions = set(), []
        if rule.validate and lang.validations is not None:
            self.sanitized, self.regions = lang.validations(fl, rule)
        self.raw, self.built = {}, {}
        for i, p in enumerate(fl.params):
            if p and p not in fl.numeric and p not in self.sanitized:
                self.raw.setdefault(p, set()).add(("p", i))
        for ev in fl.events:
            if ev["kind"] == "source" and ev["lhs"] not in self.sanitized:
                self.raw.setdefault(ev["lhs"], set()).add(("s", ev["src"]))
        for name, (r, b) in (fields or {}).items():   # başka metotta alana yazılan dış girdi
            if name not in self.sanitized:
                self.raw.setdefault(name, set()).update(r | b)
                self.built.setdefault(name, set()).update(b)
        changed = True
        while changed:
            changed = False
            for ev in fl.events:
                if ev["kind"] == "source" or ev["lhs"] in self.sanitized:
                    continue
                if lang.numeric_guard and ev["lhs"] in fl.numeric:
                    continue
                r, b = self._of(self._clean(ev["rhs"], ev["line"]), ev["build"])
                for d, add in ((self.raw, r), (self.built, b)):
                    cur = d.setdefault(ev["lhs"], set())
                    if not add <= cur:
                        cur |= add
                        changed = True

    def _clean(self, names, line):
        const = self.fl.consts.cover.get(line, frozenset())   # burada değeri kesin sabit
        if not self.sanitized and not self.regions and not const:
            return names
        drop = {v for s, e, v in self.regions if s <= line <= e} | self.sanitized | const
        return [m for m in names if m not in drop]

    def _of(self, names, build):
        r, b = set(), set()
        for m in names:
            if m.startswith("<src:"):
                r.add(("s", m[5:-1]))
            elif m.endswith("#*"):   # koleksiyonun bütün anahtarlarındaki değerler (map#k)
                for k in [k for k in self.raw if k.startswith(m[:-1])]:
                    r |= self.raw.get(k, set())
                    b |= self.built.get(k, set())
            elif m.startswith("<enc:"):
                inv = self.lang.ret_call(m)
                program = getattr(self.resolver, "program", None)
                if inv is None or self.rule.type in ENCODERS[self.lang.call_name(inv)] or \
                        _targets(program, inv):   # programın kendi kodlayıcısı: temiz
                    continue
                for a in self.lang.call_args(inv):
                    if a is not None:
                        rr, bb = self.value(a, self.lang.call_line(inv))
                        r |= rr
                        b |= bb
            elif m.startswith("<wrap:"):   # w.get(..): değeri nesneden taşıyan okuma adı
                program = getattr(self.resolver, "program", None)
                inv = self.lang.ret_call(m)
                if program is not None and inv is not None and program.source_wrapper(inv):
                    r.add(("s", self.lang.call_name(inv)))
            elif m.startswith("<ret:"):
                if self.resolver is not None:
                    rr, bb = self.resolver(self, m)
                    r |= rr
                    b |= bb
            elif not (self.lang.numeric_guard and m in self.fl.numeric):
                r |= self.raw.get(m, set())
                b |= self.built.get(m, set())
        if build:
            b |= r
        return r, b

    def value(self, expr, line):
        """Bir ifadenin (raw, built) kökenleri."""
        return self._of(self._clean(self.lang.mentions(expr), line), self.lang.is_build(expr))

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


def _key(fl):
    return (fl.file, fl.name, fl.node.start_point.row)


def _targets(program, inv):
    """Çağrının hedef metot düğümleri; None: çözülemedi (ad ile eşlenir)."""
    r = program.resolve(inv) if program is not None else None
    if r is None:
        return None
    return r[1] if r[0] == "program" else []


def _by_call(flows):
    """(ad, parametre sayısı) -> metotlar; adayı çok olan adlar atılır (MAX_NAME_TARGETS)."""
    out = {}
    for fl in flows:
        out.setdefault((fl.call, len(fl.params)), []).append(fl)
    return {k: v for k, v in out.items() if len(v) <= MAX_NAME_TARGETS}


def _call_sites(flows, lang, program):
    """[(çağıran sırası, çağrı, çağrılan sırası)]; program başına bir kez hesaplanır."""
    if program is not None and getattr(program, "sites", None) is not None:
        return program.sites
    index = {id(fl): i for i, fl in enumerate(flows)}
    by_node = {fl.node.id: i for i, fl in enumerate(flows)}
    by_call = {k: [index[id(fl)] for fl in v] for k, v in _by_call(flows).items()}
    sites = []
    for i, fl in enumerate(flows):
        for inv in fl.invocations():
            found = _targets(program, inv)
            if found is None:
                hits = by_call.get((lang.call_name(inv), len(lang.call_args(inv))), [])
            else:
                hits = [by_node[n.id] for n in found if n.id in by_node]
            sites += [(i, inv, j) for j in hits]
    if program is not None:
        program.sites = sites
    return sites


class Fields:
    """Sınıf alanı üzerinden akış: bir metotta alana (x = .. / this.x = ..) yazılan dış girdi, aynı
    sınıfın o alana hiç yazmayan metotlarında kirlidir. Yerel değişken / parametre alanı gölgeler;
    alanın alt üyesine yazma (x.Ad = ..) sayılmaz."""

    def __init__(self, flows, program):
        self.owner, self.reads, self.writes = [], [], []
        for fl in flows:
            d = program.decl_of(fl.node)
            names = program.field_names(d) if d is not None else frozenset()
            local = set(fl.params)
            assigned, used = set(), set()
            for n in const_flow.walk(fl.node) if names else ():
                if n.type == "variable_declarator":
                    local.add(const_flow.text(n.child_by_field_name("name")))
                elif n.type == "assignment_expression":
                    left = n.child_by_field_name("left")
                    t = const_flow.text(left)
                    assigned.add(t[5:] if t.startswith("this.") else t)
                elif n.type == "identifier":
                    used.add(const_flow.text(n))
            names = names - local
            self.owner.append(program.part_key(d) if d is not None else None)
            self.writes.append(names & assigned)
            self.reads.append((names & used) - assigned)

    def taints(self, methods):
        """{sınıf: {alan: (raw, built)}}; sadece dış kaynak kökenleri."""
        out = {}
        for m, owner, names in zip(methods, self.owner, self.writes):
            for f in names:
                r = frozenset(o for o in m.raw.get(f, ()) if o[0] == "s")
                b = frozenset(o for o in m.built.get(f, ()) if o[0] == "s")
                if r or b:
                    old = out.setdefault(owner, {}).get(f, (frozenset(), frozenset()))
                    out[owner][f] = (old[0] | r, old[1] | b)
        return out

    def seeds(self, i, taints):
        known = taints.get(self.owner[i])
        return {f: known[f] for f in self.reads[i] if f in known} if known else {}


def _with_returns(funcs, lang, rule, program=None):
    """MethodTaint'ler; dil destekliyorsa dönüş değeri özetleriyle (bkz. modül notu 3)."""
    if lang.returns is None:
        return [MethodTaint(func, fl, lang, rule) for func, fl in funcs]
    by_call = _by_call([fl for _, fl in funcs])
    by_call = {k: [_key(fl) for fl in v] for k, v in by_call.items()}
    by_node = {fl.node.id: _key(fl) for _, fl in funcs}
    ret = {}  # metot anahtarı -> (raw, built) dönüş değerinin kökenleri (metodun kendi dilinde)

    def resolver(m, token):
        inv = lang.ret_call(token)
        if inv is None:
            return set(), set()
        args = lang.call_args(inv)
        found = _targets(program, inv)
        if found is None:
            cands = by_call.get((lang.call_name(inv), len(args)), [])
        else:   # kütüphane metodu (String, Map, DirContext ...): hedef yok
            cands = [by_node[n.id] for n in found if n.id in by_node]
            if not cands and program.source_wrapper(inv):
                return {("s", lang.call_name(inv))}, set()
            if not cands and program.carries(inv) and lang.call_name(inv) not in rule.clean_calls:
                raw, built = set(), set()   # uygulaması görünmeyen nesne: argümanlarını taşır
                for a in args:
                    if a is not None:
                        ar, ab = m.value(a, lang.call_line(inv))
                        raw |= ar
                        built |= ab
                return raw, built
        cands = [k for k in cands if k in ret]
        if not cands:
            return set(), set()
        raw, built = set(), set()
        line = lang.call_line(inv)
        for k in cands:
            r_, b_ = ret[k]
            for origin in r_ | b_:
                kind, x = origin
                if kind == "s":
                    (built if origin in b_ else raw).add(origin)
                    raw.add(origin)
                elif x < len(args) and args[x] is not None:
                    ar, ab = m.value(args[x], line)
                    raw |= ar
                    built |= ab
                    if origin in b_:
                        built |= ar
        return raw, built

    resolver.program = program
    methods = [MethodTaint(func, fl, lang, rule, resolver) for func, fl in funcs]
    # dönüş özetleri değişince sadece içinde çağrı sonucu geçen metotlar yeniden hesaplanır
    depends = [any(t.startswith(("<ret:", "<enc:")) for ev in fl.events for t in ev["rhs"])
               for _, fl in funcs]
    fields = taints = None
    if program is not None:
        if program.fields is None:
            program.fields = Fields([fl for _, fl in funcs], program)
        fields, taints = program.fields, {}
    for _ in range(RET_ROUNDS):
        new = {}
        for m in methods:
            if lang.numeric_return(m.fl) or SANITIZER_NAME.search(m.fl.call):
                continue
            r, b = set(), set()
            for line, expr in lang.returns(m.fl):
                rr, bb = m.value(expr, line)
                r |= rr
                b |= bb
            if r or b:
                new[_key(m.fl)] = (frozenset(r), frozenset(b))
        seen = fields.taints(methods) if fields is not None else None
        if new == ret and seen == taints:
            break
        ret.clear()
        ret.update(new)
        taints = seen
        seeds = [fields.seeds(i, taints) if taints else {} for i in range(len(funcs))]
        methods = [MethodTaint(func, fl, lang, rule, resolver, s) if d or s else m
                   for (func, fl), d, m, s in zip(funcs, depends, methods, seeds)]
    return methods


def scan_rule(funcs, lang, rule, program=None):
    """funcs: [(func, FunctionFlow)] (bir hedefteki tüm metotlar); program: çağrı hedefi çözümleyici
    (call_targets.Program; None ise çağrılar ad + argüman sayısıyla eşlenir). Dönen: bulgu kayıtları
    (file, line, function, type, message), (dosya, satır) sırasıyla."""
    all_sinks = [rule.sinks(fl) for _, fl in funcs]
    objects = [rule.objects(fl) if rule.objects is not None else [] for _, fl in funcs]
    if not any(all_sinks) and not any(objects):
        return []
    methods = _with_returns(funcs, lang, rule, program)

    findings = {}

    def report(m, line, msg):
        key = (m.fl.file, line)
        if key not in findings:
            findings[key] = {"file": m.fl.file, "line": line, "function": m.fl.name,
                             "type": rule.type, "message": msg}

    # (çağıran, çağrı düğümü, çağrılan)
    calls = Calls((methods[i], inv, methods[j]) for i, inv, j in _call_sites(
        [fl for _, fl in funcs], lang, program))

    memo, active = {}, set()

    def clean_param(m, i, depth):
        """(temiz mi, kesin mi). Temiz: m'nin i. parametresine HER çağrı yerinde açıkça temiz değer
        veriliyor (sabit, kirli olmayan yerel değişken, sayıya çevrilmiş / temizlenmiş değer) ya da
        çağıranın, kendisine de her yerde temiz verilen parametresi (en çok CLEAN_DEPTH seviye).
        Çağıran yoksa ya da bilinmeyen bir çağrının sonucu (Normalize(x) gibi) veriliyorsa değil.
        Kesin değil: sonuç döngüye / derinliğe bağlı, saklanmaz."""
        key = (id(m), i)
        if key in memo:
            return memo[key], True
        sites = calls.to(m)
        if not sites or depth == 0:
            return False, bool(not sites)
        active.add(key)
        sure, entry = True, False   # entry: döngü dışından en az bir çağrı
        clean = True
        for c, inv in sites:
            args = lang.call_args(inv)
            a = args[i] if i < len(args) else None
            if a is None:
                clean = False
                break
            raw, built = c.value(a, lang.call_line(inv))
            if lang.has_unknown_call(a, rule.clean_calls) or any(k != "p" for k, _ in raw | built):
                clean = False
                break
            params = {j for _, j in raw | built}
            if params and all((id(c), j) in active for j in params):
                sure = False
                continue            # özyineleme: kararı diğer çağrı yerleri verir
            for j in params:
                if (id(c), j) in active:
                    sure = False
                    continue
                ok, certain = clean_param(c, j, depth - 1)
                sure &= certain
                if not ok:
                    clean = False
                    break
            if not clean:
                break
            entry = True
        active.discard(key)
        clean = clean and entry
        if sure or not clean or not active:
            memo[key] = clean
        return clean, sure

    def clean_everywhere(m, params):
        return bool(params) and all(clean_param(m, i, CLEAN_DEPTH)[0] for i in params)

    r = rule
    sinks = {id(m): s for m, s in zip(methods, all_sinks)}
    _scan_sinks(r, lang, methods, calls, sinks, report, clean_everywhere, r.source_only)
    if r.objects is not None:
        loose = {id(m): [(line, target, expr) for line, target, expr, node, seeds in
                         objs if not _settled(m, node, seeds, sinks, calls, lang)]
                 for m, objs in zip(methods, objects)}
        _scan_sinks(r, lang, methods, calls, loose, report, clean_everywhere, True)
    return [findings[k] for k in sorted(findings)]


class Calls(list):
    """Çağrı listesi; çağrılana / çağırana göre dizinli."""

    def __init__(self, items):
        super().__init__(items)
        self._to, self._by = {}, {}
        for c, inv, callee in self:
            self._to.setdefault(id(callee), []).append((c, inv))
            self._by.setdefault(id(c), []).append((inv, callee))

    def to(self, m):
        return self._to.get(id(m), [])

    def by(self, m):
        return self._by.get(id(m), [])


def _names(mentions):
    return {x.split("#")[0].split("@")[0] for x in mentions}


def _inside(node, outer):
    return node is not None and outer is not None and \
        outer.start_byte <= node.start_byte and node.end_byte <= outer.end_byte


def _settled(m, node, seeds, sinks, calls, lang, depth=3):
    """Bu nesne (düğüm ve yazıldığı adlar) asıl bir hedefe ya da doğrulamaya gidiyor mu? Gidiyorsa
    karar oradadır (aynı açık iki kez raporlanmaz, sonradan doğrulanan yol bulgu olmaz). Metodun
    dönüş değeriyse çağıranlara, program metoduna argümansa o metoda bakılır."""
    names, size = set(seeds), -1
    while len(names) != size:
        size = len(names)
        for ev in m.fl.events:
            if names & _names(ev["rhs"]):
                names |= _names([ev["lhs"]])

    def uses(expr):
        return _inside(node, expr) or bool(names & _names(lang.mentions(expr)))

    if names & (m.sanitized | {v for _, _, v in m.regions}):
        return True
    if any(uses(expr) for _, _, expr in sinks[id(m)]):
        return True
    if depth == 0:
        return False
    for inv, callee in calls.by(m):
        for i, a in enumerate(lang.call_args(inv)):
            if a is not None and i < len(callee.fl.params) and callee.fl.params[i] and uses(a) and \
                    _settled(callee, None, {callee.fl.params[i]}, sinks, calls, lang, depth - 1):
                return True
    if lang.returns is not None and any(uses(e) for _, e in lang.returns(m.fl)):
        sites = calls.to(m)
        return bool(sites) and all(
            _settled(c, inv, _names([ev["lhs"] for ev in c.fl.events
                                     if f"<ret:{inv.id}>" in ev["rhs"]]),
                     sinks, calls, lang, depth - 1) for c, inv in sites)
    return False


def _scan_sinks(r, lang, methods, calls, sinks, report, clean_everywhere, source_only):
    """Hedefleri tarar. source_only: sadece parametreyle oluşturulmuş değer tek başına bulgu değil
    (dışarıdan gelen değer ya da kirli veren çağıran gerekir)."""
    summary = {}  # id(metot) -> {param sırası: {(dosya, satır, hedef, metot)}}
    # 1) Metot içi
    for m in methods:
        for line, target, expr in sinks[id(m)]:
            raw, built = m.value(expr, line)
            src = {o for o in raw if o[0] == "s"}
            if source_only:
                built = built if any(o[0] == "s" for o in built) else set()
            if built:
                params = {i for k, i in built if k == "p"}
                if lang.clean_callers and len(params) == len(built) and \
                        clean_everywhere(m, params):
                    continue  # parametre kullanılıyor ama her çağıran sabit / temiz veriyor
                report(m, line, f"{r.noun} dışarıdan gelebilen değerle ({m.describe(built)}) "
                                f"birleştirilip {target} veriliyor; {r.vname} olabilir. {r.fix}.")
            elif src:
                # [FromQuery] / @RequestParam parametresi: kaynak adı parametre adıyla yazılır
                desc = m.describe(src) or m.describe(raw)
                report(m, line, f"Dışarıdan gelen değer ({desc}) doğrudan {target} "
                                f"{r.noun_as} olarak veriliyor; {r.vname} olabilir. {r.fix}.")
            else:
                for kind, i in raw:
                    if kind == "p":
                        summary.setdefault(id(m), {}).setdefault(i, set()).add(
                            (m.fl.file, line, target, m))

    # 2) Metotlar arası
    for _ in range(MAX_ROUNDS):
        changed = False
        for c, inv, callee in calls:
            sinks_by_param = summary.get(id(callee), {})
            args = lang.call_args(inv)
            for i, sinks in list(sinks_by_param.items()):
                if i >= len(args) or args[i] is None:
                    continue
                raw, built = c.value(args[i], lang.call_line(inv))
                src = {o for o in raw if o[0] == "s"}
                if source_only:
                    built = built if any(o[0] == "s" for o in built) else set()
                if built or src:
                    what = f"birleştirilmiş {r.noun_lower}" if built else "dışarıdan gelen değer"
                    for file, line, target, m in sorted(sinks, key=lambda s: (s[0], s[1])):
                        report(m, line,
                               f"{target} verilen '{callee.fl.params[i]}' parametresine "
                               f"{c.fl.name}() içinde (satır {lang.call_line(inv)}) {what} "
                               f"({c.describe(built or src)}) geliyor; {r.vname} olabilir. {r.fix}.")
                for kind, j in raw:
                    if kind == "p":
                        cur = summary.setdefault(id(c), {}).setdefault(j, set())
                        if not sinks <= cur:
                            cur |= sinks
                            changed = True
        if not changed:
            break


# ---------------------------------------------------------------- doğrulama yardımcıları

SHELLS = {"sh", "bash", "zsh", "ksh", "dash", "ash", "cmd", "cmd.exe", "powershell",
          "powershell.exe", "pwsh", "pwsh.exe"}
SHELL_FLAGS = {"-c", "/c", "/C", "/k", "/K", "-Command", "-command", "-EncodedCommand"}
NORMALIZERS = ("normalize", "toRealPath", "getCanonicalPath", "getCanonicalFile", "GetFullPath")


def is_shell(path_literal):
    """'/bin/sh', 'cmd.exe', 'C:\\Windows\\System32\\cmd.exe' -> True."""
    if path_literal is None:
        return False
    base = path_literal.replace("\\", "/").rstrip("/").split("/")[-1]
    return base in SHELLS or base.lower() in SHELLS
