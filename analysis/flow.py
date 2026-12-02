"""
Veri akışı (taint) takibi — tree-sitter AST üzerinde, basit ve "olabilir" mantığıyla.

Soru: Dışarıdan alınan veri (fgets, scanf, argv, getenv ...) bir bulgunun satırına
ulaşıyor mu, ulaşıyorsa hangi değişkenlerden geçerek?

Takip edilenler:
  - Kaynaklar: fgets/gets/read/recv/fread/getline/scanf'in yazdığı değişken,
    getenv/getchar/fgetc/getc'nin dönüş değeri, argv/optarg/environ.
  - Fonksiyon içi: atama (x = ...), tanım (T x = ...), kopyalama fonksiyonları
    (strcpy, strncpy, strcat, memcpy, sprintf, snprintf, sscanf ...).
  - Sonucu girdiyi taşıyan fonksiyonlar (strchr, strtok, atoi, strdup ...): sadece 1. argüman.
  - Fonksiyonlar arası: çağrıdaki argüman -> çağrılan fonksiyonun aynı sıradaki parametresi.

Bilinçli basitleştirmeler (sınırlar):
  - Akış sırasına bakılmaz: bir değişken fonksiyonun herhangi bir yerinde kirlenirse
    fonksiyonun her yerinde kirli sayılır.
  - Diğer fonksiyon çağrılarının sonucu kirli sayılmaz (ör. len = strlen(s)).
  - Struct alanı / dizi elemanı kirlenirse değişkenin tamamı kirli sayılır.
  - İşaretçi takma adları (iki işaretçi aynı belleği gösterir) takip edilmez.
  - Temizleme (sınır kontrolü, doğrulama) anlaşılmaz: kontrol edilmiş veri de kirli kalır.
"""

import re

LABEL_RE = re.compile(r"\s*//\s*(?:VULN|SAFE)\b.*$")  # context.py ile aynı

# kaynak fonksiyon -> dışarıdan gelen veriyi yazdığı argüman(lar)ın sırası
SOURCE_ARGS = {
    "fgets": [0], "gets": [0], "getline": [0], "getdelim": [0], "fread": [0],
    "read": [1], "pread": [1], "recv": [1], "recvfrom": [1], "recvmsg": [1],
    "scanf": "from1", "fscanf": "from2", "vscanf": "from1", "vfscanf": "from2",
}
# dönüş değeri dışarıdan gelen fonksiyonlar
SOURCE_RET = {"getenv", "secure_getenv", "getchar", "fgetc", "getc"}
# dışarıdan veri taşıyan hazır değişkenler
SOURCE_IDENTS = {"argv", "optarg", "environ"}
# dönüş değeri 1. argümandaki veriyi taşıyan fonksiyonlar
PASSTHROUGH = {
    "atoi", "atol", "atoll", "strtol", "strtoul", "strtoll", "strtoull", "strtod",
    "strdup", "strndup", "strchr", "strrchr", "strstr", "strpbrk", "strtok", "memchr",
}
# kopyalama: fonksiyon -> (hedef argüman, kaynak argümanlar)
COPY_FUNCS = {
    "strcpy": (0, [1]), "strncpy": (0, [1]), "strcat": (0, [1]), "strncat": (0, [1]),
    "memcpy": (0, [1]), "memmove": (0, [1]),
    "sprintf": (0, "from1"), "snprintf": (0, "from2"),
    "vsprintf": (0, "from1"), "vsnprintf": (0, "from2"),
}


# Bulgu türü -> tehlikeli işlemde bakılacak argüman(lar). Bu argümanlara dışarıdan veri
# ulaşıyorsa input_reaches = true. ("last" = son argüman, "fromN" = N. ve sonrası)
SINK_ARGS = {
    # strcat'te taşma hedefin MEVCUT uzunluğuna da bağlı: iki argümana da bakılır
    "unsafeStringCopy": {"strcpy": [1], "strcat": [0, 1]},
    "unsafeSprintf": {"sprintf": "from1", "vsprintf": "from1"},
    "formatString": {"printf": [0], "fprintf": [1], "dprintf": [1], "syslog": [1]},
    "commandExecution": {"system": [0], "popen": [0]},
    "allocSizeOverflow": {"malloc": "last", "realloc": "last", "alloca": "last"},
}


def _args(call):
    lst = call.child_by_field_name("arguments")
    return [a for a in lst.named_children if a.type != "comment"] if lst else []


def _callee(call):
    fn = call.child_by_field_name("function")
    return fn.text.decode() if fn is not None else ""


def _indexes(spec, n):
    if spec == "last":
        return [n - 1] if n else []
    if isinstance(spec, str):  # "from2" -> 2..n-1
        return list(range(int(spec[4:]), n))
    return [i for i in spec if i < n]


def _walk(node):
    stack = [node]
    while stack:
        n = stack.pop()
        yield n
        stack.extend(reversed(n.children))


def base_name(node):
    """Bir ifadenin "ana" değişkeni: &x -> x, buf[i] -> buf, r.name -> r, buf + 4 -> buf."""
    while node is not None:
        t = node.type
        if t == "identifier":
            return node.text.decode()
        if t in ("pointer_expression", "subscript_expression", "field_expression"):
            node = node.child_by_field_name("argument")
        elif t == "parenthesized_expression":
            node = node.named_children[0] if node.named_children else None
        elif t == "cast_expression":
            node = node.child_by_field_name("value")
        elif t == "binary_expression":
            node = node.child_by_field_name("left")
        else:
            return None
    return None


def mentions(node):
    """İfadede geçen ve değerini taşıyabilecek değişken adları.
    getenv() gibi kaynak çağrıları '<src:getenv>' olarak döner."""
    out = []

    def visit(n):
        t = n.type
        if t == "identifier":
            out.append(n.text.decode())
        elif t == "call_expression":
            name, args = _callee(n), _args(n)
            if name in SOURCE_RET:
                out.append(f"<src:{name}>")
            elif name in PASSTHROUGH and args:
                visit(args[0])
            # diğer çağrıların sonucu kirli sayılmaz
        elif t in ("sizeof_expression", "string_literal", "char_literal", "number_literal",
                   "field_identifier"):
            return
        else:
            for c in n.named_children:
                visit(c)

    if node is not None:
        visit(node)
    return out


def param_names(func_node):
    """Fonksiyon parametrelerinin adları, sırasıyla (adsız olanlar None)."""
    d = func_node.child_by_field_name("declarator")
    while d is not None and d.type != "function_declarator":
        d = d.child_by_field_name("declarator")
    if d is None:
        return []
    plist = d.child_by_field_name("parameters")
    names = []
    for p in (plist.named_children if plist else []):
        if p.type != "parameter_declaration":
            continue
        n = p.child_by_field_name("declarator")
        while n is not None and n.type != "identifier":
            n = n.child_by_field_name("declarator")
        names.append(n.text.decode() if n is not None else None)
    return names


class FunctionFlow:
    expand = None   # '<ret:..>' -> çağrının taşıdığı adlar (context.CodeIndex verir)

    """Tek bir fonksiyonun içindeki akış olayları (bir kez çıkarılır, çok kez kullanılır)."""

    def __init__(self, file, name, node, lines):
        self.file, self.name, self.node, self.lines = file, name, node, lines
        self.params = param_names(node)
        self.events = []   # {line, lhs, rhs, kind, src}
        self.idents_by_line = {}
        self.writes_by_line = {}  # satır -> o satırda yazılan değişkenler (sağ taraf sabit olsa da)
        body = node.child_by_field_name("body")
        if body is None:
            return
        for n in _walk(body):
            line = n.start_point.row + 1
            if n.type == "identifier":
                name_ = n.text.decode()
                self.idents_by_line.setdefault(line, set()).add(name_)
                if name_ in SOURCE_IDENTS:
                    self.events.append({"line": line, "lhs": name_, "rhs": [],
                                        "kind": "source", "src": name_})
            elif n.type == "call_expression":
                name_, args = _callee(n), _args(n)
                if name_ in SOURCE_ARGS:
                    for i in _indexes(SOURCE_ARGS[name_], len(args)):
                        lhs = base_name(args[i])
                        self._wrote(line, lhs)
                        if lhs:
                            self.events.append({"line": line, "lhs": lhs, "rhs": [],
                                                "kind": "source", "src": name_})
                elif name_ in COPY_FUNCS and args:
                    dst, srcs = COPY_FUNCS[name_]
                    lhs = base_name(args[dst])
                    if name_ not in ("strcat", "strncat"):  # strcat hedefi okur da
                        self._wrote(line, lhs)
                    rhs = [m for i in _indexes(srcs, len(args)) for m in mentions(args[i])]
                    if lhs and rhs:
                        self.events.append({"line": line, "lhs": lhs, "rhs": rhs,
                                            "kind": "copy", "src": name_})
                elif name_ == "sscanf" and len(args) >= 3:
                    rhs = mentions(args[0])
                    for a in args[2:]:
                        lhs = base_name(a)
                        if lhs and rhs:
                            self.events.append({"line": line, "lhs": lhs, "rhs": rhs,
                                                "kind": "copy", "src": name_})
            elif n.type == "assignment_expression":
                lhs = base_name(n.child_by_field_name("left"))
                rhs = mentions(n.child_by_field_name("right"))
                if n.child_by_field_name("operator") is None or \
                        n.child_by_field_name("operator").type == "=":
                    self._wrote(line, lhs)  # x += y ise x okunur da
                if lhs and rhs:
                    self.events.append({"line": line, "lhs": lhs, "rhs": rhs,
                                        "kind": "assign", "src": None})
            elif n.type == "init_declarator":
                d = n.child_by_field_name("declarator")
                while d is not None and d.type != "identifier":
                    d = d.child_by_field_name("declarator")
                rhs = mentions(n.child_by_field_name("value"))
                self._wrote(line, d.text.decode() if d is not None else None)
                if d is not None and rhs:
                    self.events.append({"line": line, "lhs": d.text.decode(), "rhs": rhs,
                                        "kind": "assign", "src": None})

    def _wrote(self, line, var):
        if var:
            self.writes_by_line.setdefault(line, set()).add(var)

    def sink_vars(self, line, ftype):
        """Bulgu satırında, dışarıdan veri ulaşırsa tehlikeli olacak değişkenler.

        Bilinen türlerde sadece tehlikeli argümana bakılır (strcpy'nin kaynağı, malloc'un
        boyutu, dizinin indeksi ...). Diğer türlerde satırda OKUNAN değişkenler; o satırda
        sadece yazılan değişkenler (x = ..., strcpy'nin hedefi, fgets'in tamponu) sayılmaz.
        """
        body = self.node.child_by_field_name("body")
        on_line = [n for n in _walk(body) if n.start_point.row + 1 == line] if body else []
        if ftype == "indexNoBoundCheck":
            subs = [n for n in on_line if n.type == "subscript_expression"]
            if subs:
                return [m for s in subs for m in mentions(s.child_by_field_name("index"))]
        spec = SINK_ARGS.get(ftype)
        if spec:
            calls = [n for n in on_line if n.type == "call_expression" and _callee(n) in spec]
            if calls:
                out = []
                for c in calls:
                    args = _args(c)
                    for i in _indexes(spec[_callee(c)], len(args)):
                        out += mentions(args[i])
                return out
        written = self.writes_by_line.get(line, set())
        read = {m for ev in self.events if ev["line"] == line for m in ev["rhs"]}
        return sorted((self.idents_by_line.get(line, set()) - written) | read)

    def code(self, line):
        # Test etiketleri (// VULN, // SAFE) modele gitmemeli
        if not 0 < line <= len(self.lines):
            return ""
        return LABEL_RE.sub("", self.lines[line - 1]).strip()

    def expanded(self, names):
        """names + program metodu çağrılarının sonucuna geçen argümanların adları."""
        if self.expand is None:
            return names
        out = list(names)
        for m in names:
            if m.startswith("<ret:"):
                out += self.expand(m)
        return out

    def closure(self, seeds):
        """seeds: {değişken: köken} ile başlayıp fonksiyon içindeki kirli değişkenleri bulur.
        Dönen: {değişken: köken}. Köken: {func, file, line, code, var, from, kind, src}."""
        tainted = dict(seeds)
        for ev in self.events:
            if ev["kind"] == "source" and ev["lhs"] not in tainted:
                tainted[ev["lhs"]] = self._origin(ev, None)
        changed = True
        while changed:
            changed = False
            for ev in self.events:
                if ev["kind"] == "source" or ev["lhs"] in tainted:
                    continue
                hit = next((m for m in self.expanded(ev["rhs"])
                            if m in tainted or m.startswith("<src:")), None)
                if hit is not None:
                    if hit.startswith("<src:"):
                        tainted[ev["lhs"]] = self._origin(dict(ev, kind="source", src=hit[5:-1]),
                                                          None)
                    else:
                        tainted[ev["lhs"]] = self._origin(ev, hit)
                    changed = True
        return tainted

    def _origin(self, ev, frm):
        return {"func": self.name, "file": self.file, "line": ev["line"],
                "code": self.code(ev["line"]), "var": ev["lhs"], "from": frm,
                "kind": ev["kind"], "src": ev["src"]}

    def call_args_to_params(self, call_line, callee, callee_params, tainted):
        """call_line'daki callee(...) çağrısında kirli argümanları callee'nin parametrelerine eşler."""
        seeds = {}
        body = self.node.child_by_field_name("body")
        for n in _walk(body):
            if n.type != "call_expression" or n.start_point.row + 1 != call_line:
                continue
            if _callee(n) != callee:
                continue
            for i, a in enumerate(_args(n)):
                if i >= len(callee_params) or not callee_params[i]:
                    continue
                hit = next((m for m in mentions(a) if m in tainted or m.startswith("<src:")),
                           None)
                if hit is not None and callee_params[i] not in seeds:
                    seeds[callee_params[i]] = {
                        "func": self.name, "file": self.file, "line": call_line,
                        "code": self.code(call_line), "var": callee_params[i],
                        "from": hit, "kind": "call", "src": callee,
                        "src_is_token": hit.startswith("<src:")}
        return seeds


IDENT_LABELS = {"argv": "komut satırı argümanı", "optarg": "komut satırı seçeneği",
                "environ": "ortam değişkenleri",
                "args": "komut satırı argümanı"}  # Java main(String[] args), java_flow.py


def plain(step):
    """İç eleman adını (liste@2, const_flow.Slots) gösterimde koleksiyon adına çevirir."""
    return re.sub(r"(?<=[A-Za-z0-9_])@[0-9]+(?![0-9])", "", step)


def describe(origin):
    """Bir köken kaydını okunur adıma çevirir."""
    if origin["kind"] == "source" and origin["src"] == origin["var"]:
        step = f"{origin['var']} ({IDENT_LABELS.get(origin['var'], 'dışarıdan')})"
    elif origin["kind"] == "source":
        step = f"{origin['src']} → {origin['var']}"
    elif origin["kind"] == "call":
        frm = origin["from"][5:-1] if origin.get("src_is_token") else origin["from"]
        step = f"{frm} → {origin['var']} ({origin['src']}() parametresi)"
    else:
        step = f"{origin['from']} → {origin['var']}"
    return {"file": origin["file"], "line": origin["line"], "function": origin["func"],
            "code": origin["code"], "step": plain(step)}


def trace(var, func_name, origins_by_func):
    """var'ın kökenini geriye doğru, kaynağa ulaşana kadar izler. Adımlar kaynaktan başlar."""
    steps, seen = [], set()
    cur_func, cur_var = func_name, var
    while (cur_func, cur_var) not in seen:
        seen.add((cur_func, cur_var))
        o = origins_by_func.get(cur_func, {}).get(cur_var)
        if o is None:
            break
        steps.append(describe(o))
        if o["kind"] == "source":
            break
        if o["kind"] == "call":
            if o.get("src_is_token"):
                break
            cur_var = o["from"]
            cur_func = o["func"]
        else:
            cur_var = o["from"]
    return list(reversed(steps))
