"""
Riskli fonksiyon taraması (pattern / desen taraması).

cppcheck'in kaçırdığı, kullanıcı girdisine bağlı açıklar için basit bir
ön filtre: tehlikeli C fonksiyonlarının çağrıldığı satırları işaretler.
Bulduğu her nokta "kesin açık" değil, "modelin bakması gereken yer"dir.
"""

import re
from pathlib import Path

C_EXTENSIONS = {".c", ".h", ".cpp", ".cc", ".cxx", ".hpp", ".hh"}

# Kural türü -> CWE kimliği (findings.json "cwe" alanı). docs/ARAYUZ.md'deki tabloyla aynı
# tutulmalı. Yeni kural eklenirse buraya da eklenmeli; eksik kalırsa cwe = null olur.
CWE_MAP = {
    "unsafeStringCopy": "CWE-120",
    "unsafeSprintf": "CWE-120",
    "dangerousGets": "CWE-242",
    "formatString": "CWE-134",
    "commandExecution": "CWE-78",
    "allocSizeOverflow": "CWE-190",
    "unboundedScanf": "CWE-120",
    "indexNoBoundCheck": "CWE-129",
    "sqlInjection": "CWE-89",  # Java (java_rules.py), C# (csharp_rules.py)
    "commandInjection": "CWE-78",  # Java, C#
    "pathTraversal": "CWE-22",  # Java, C#
    "xss": "CWE-79",  # Java, C#
    "hardcodedSecret": "CWE-798",  # Java, C# (code_patterns.py)
    "weakHash": "CWE-328",  # Java, C# (code_patterns.py)
    "weakCipher": "CWE-327",  # Java, C# (code_patterns.py)
    "insecureRandom": "CWE-330",  # Java, C# (code_patterns.py)
    "hardcodedKey": "CWE-321",  # Java, C# (code_patterns.py)
    "insecureCookie": "CWE-614",  # Java, C# (code_patterns.py)
    "deserialization": "CWE-502",  # Java, C# (taint_engine)
    "xxe": "CWE-611",  # Java, C# (taint_engine)
    "ssrf": "CWE-918",  # Java, C# (taint_engine)
    "openRedirect": "CWE-601",  # Java, C# (taint_engine)
    "ldapInjection": "CWE-90",  # Java, C# (taint_engine)
    "xpathInjection": "CWE-643",  # Java, C# (taint_engine)
    "logInjection": "CWE-117",  # Java, C# (taint_engine)
    "trustBoundary": "CWE-501",  # Java, C# (taint_engine)
}

# Her zaman riskli sayılan fonksiyonlar: isim -> (type, message)
ALWAYS_RISKY = {
    "gets":     ("dangerousGets", "gets() boyut sınırı olmadan okur; her zaman buffer overflow riski taşır."),
    "strcpy":   ("unsafeStringCopy", "strcpy() hedef boyutunu kontrol etmez; kaynak uzunsa buffer overflow olur."),
    "strcat":   ("unsafeStringCopy", "strcat() hedef boyutunu kontrol etmez; buffer overflow riski."),
    "sprintf":  ("unsafeSprintf", "sprintf() hedef boyutunu kontrol etmez; snprintf() tercih edilmeli."),
    "vsprintf": ("unsafeSprintf", "vsprintf() hedef boyutunu kontrol etmez; vsnprintf() tercih edilmeli."),
    "system":   ("commandExecution", "system() kabuk komutu çalıştırır; girdi kullanıcıdan geliyorsa komut enjeksiyonu olabilir."),
    "popen":    ("commandExecution", "popen() kabuk komutu çalıştırır; girdi kullanıcıdan geliyorsa komut enjeksiyonu olabilir."),
}

# Format string kontrolü: isim -> format parametresinin sırası (0'dan başlar)
FORMAT_FUNCS = {"printf": 0, "fprintf": 1, "syslog": 1, "dprintf": 1}

# Boyut hesabında çarpma varsa tamsayı taşması riski
ALLOC_FUNCS = {"malloc", "realloc", "alloca"}

# Genişlik sınırı olmayan %s okuyan fonksiyonlar
SCANF_FUNCS = {"scanf": 0, "fscanf": 1, "sscanf": 1}

CALL_RE = re.compile(r"\b([A-Za-z_]\w*)\s*\(")


def strip_comments(text: str) -> str:
    """Yorumları boşlukla değiştirir (satır numaraları bozulmasın diye
    satır sonları korunur). Yorumdaki 'strcpy' gibi kelimeler bulgu sayılmasın."""
    out = []
    i, n = 0, len(text)
    state = None  # None, "line", "block", '"', "'"
    while i < n:
        c, nxt = text[i], text[i + 1] if i + 1 < n else ""
        if state is None:
            if c == "/" and nxt == "/":
                state = "line"; out.append("  "); i += 2; continue
            if c == "/" and nxt == "*":
                state = "block"; out.append("  "); i += 2; continue
            if c in "\"'":
                state = c
            out.append(c)
        elif state == "line":
            if c == "\n":
                state = None; out.append(c)
            else:
                out.append(" ")
        elif state == "block":
            if c == "*" and nxt == "/":
                state = None; out.append("  "); i += 2; continue
            out.append("\n" if c == "\n" else " ")
        else:  # string veya karakter sabiti içindeyiz
            if c == "\\":
                out.append(text[i:i + 2]); i += 2; continue
            if c == state:
                state = None
            out.append(c)
        i += 1
    return "".join(out)


def split_args(s: str) -> list:
    """'(' sonrasındaki metni üst düzey virgüllere göre argümanlara böler."""
    args, depth, cur, quote = [], 0, "", None
    i = 0
    while i < len(s):
        c = s[i]
        if quote:
            cur += c
            if c == "\\" and i + 1 < len(s):
                cur += s[i + 1]; i += 1
            elif c == quote:
                quote = None
        elif c in "\"'":
            quote = c; cur += c
        elif c in "([{":
            depth += 1; cur += c
        elif c in ")]}":
            if depth == 0:
                break
            depth -= 1; cur += c
        elif c == "," and depth == 0:
            args.append(cur.strip()); cur = ""
        else:
            cur += c
        i += 1
    args.append(cur.strip())
    return args


def check_call(name: str, args: list):
    """Bir fonksiyon çağrısını kontrol eder; riskliyse (type, message) döner."""
    if name in ALWAYS_RISKY:
        return ALWAYS_RISKY[name]

    if name in FORMAT_FUNCS:
        idx = FORMAT_FUNCS[name]
        if idx < len(args) and args[idx] and not args[idx].startswith('"'):
            return ("formatString",
                    f"{name}() format parametresi sabit metin değil ('{args[idx]}'); "
                    "kullanıcı girdisiyse format string açığı olur.")

    if name in ALLOC_FUNCS:
        size_arg = args[-1] if args else ""
        if "*" in size_arg:
            return ("allocSizeOverflow",
                    f"{name}() boyutu çarpma ile hesaplanıyor ('{size_arg}'); "
                    "değerler büyükse tamsayı taşması olup küçük alan ayrılabilir.")

    if name in SCANF_FUNCS:
        idx = SCANF_FUNCS[name]
        if idx < len(args) and re.search(r"%s|%\[", args[idx]):
            return ("unboundedScanf",
                    f"{name}() genişlik sınırı olmayan %s kullanıyor; buffer overflow riski.")

    return None


# ---------------------------------------------------------------------------
# Kural: kontrolsüz dizi indeksi (indexNoBoundCheck)
#
# Bir dizi, "kirli" (dışarıdan gelen) bir değişkenle indeksleniyorsa ve
# o değişken daha önce bir if/while/for/assert koşulunda <, >, <=, >= ile
# karşılaştırılmamışsa işaretlenir.
#
# Kirli değişken kaynakları:
#   - fonksiyon parametreleri
#   - scanf/fscanf/sscanf ile okunan değişkenler (&x)
#   - atoi/strtol/getchar gibi girdi dönüştüren fonksiyonların sonucu
#   - kirli bir değişkenden türetilen değişkenler (j = i + 1)
# ---------------------------------------------------------------------------

KEYWORDS = {"if", "for", "while", "switch", "return", "else", "do", "sizeof"}
INPUT_FUNCS = r"(?:atoi|atol|atoll|strtol|strtoul|strtoll|strtoull|getchar|fgetc|getc)"
TYPE_WORDS = (r"(?:int|char|short|long|unsigned|signed|float|double|size_t|ssize_t|"
              r"u?int\d+_t|bool|const|static|struct\s+\w+)")

FUNC_DEF_RE = re.compile(
    r"^[A-Za-z_][\w \t\*]*?\b([A-Za-z_]\w*)\s*\(([^;{}()]*)\)\s*\{", re.M)
INDEX_RE = re.compile(r"\b([A-Za-z_]\w*)\s*\[([^\[\]]*)\]")
CMP_RE = re.compile(r"(?<![<>\-])(?:<=?|>=?)(?![<>])")
COND_RE = re.compile(r"\b(?:if|while|for|assert)\s*\(")
DECL_BEFORE_RE = re.compile(TYPE_WORDS + r"[\s\*]*$")


def blank_strings(text: str) -> str:
    """String/karakter sabitlerinin içini boşlukla değiştirir ('[' vb. karışmasın)."""
    return re.sub(r'"(?:\\.|[^"\\\n])*"|\'(?:\\.|[^\'\\\n])*\'',
                  lambda m: m.group(0)[0] + " " * (len(m.group(0)) - 2) + m.group(0)[0],
                  text)


def match_close(text: str, open_pos: int, open_ch: str, close_ch: str) -> int:
    """text[open_pos] açılış karakteri; eşleşen kapanışın konumunu döndürür."""
    depth = 0
    for i in range(open_pos, len(text)):
        if text[i] == open_ch:
            depth += 1
        elif text[i] == close_ch:
            depth -= 1
            if depth == 0:
                return i
    return len(text) - 1


def param_names(params: str) -> set:
    names = set()
    for p in params.split(","):
        p = re.sub(r"\[[^\]]*\]", "", p).strip()
        if not p or p in ("void", "..."):
            continue
        m = re.search(r"([A-Za-z_]\w*)\s*$", p)
        if m:
            names.add(m.group(1))
    return names


def has_word(expr: str, word: str) -> bool:
    return re.search(rf"\b{re.escape(word)}\b", expr) is not None


def tainted_vars(body: str, params: set) -> dict:
    """Fonksiyon gövdesindeki kirli değişkenleri bulur: isim -> kaynak açıklaması."""
    tainted = {p: "fonksiyon parametresinden" for p in params}

    for m in re.finditer(r"\b(?:scanf|fscanf|sscanf)\s*\(", body):
        args = split_args(body[m.end():])
        for a in args:
            am = re.fullmatch(r"&\s*([A-Za-z_]\w*)", a)
            if am:
                tainted[am.group(1)] = "kullanıcı girdisinden (scanf)"

    for m in re.finditer(rf"\b([A-Za-z_]\w*)\s*=\s*(?:\([^)]*\)\s*)?{INPUT_FUNCS}\s*\(", body):
        tainted[m.group(1)] = "kullanıcı girdisinden (dönüştürme fonksiyonu)"

    # Türetilmiş değişkenler: x = <kirli değişken içeren ifade>; (sabit nokta)
    # Fonksiyon çağrılarının argümanları ifadeden çıkarılır: len = strlen(s) gibi
    # bir sonuç, kullanıcının seçtiği bir sayı değil verinin kendi boyutudur.
    # (atoi gibi girdi fonksiyonları yukarıda ayrıca ele alındı.)
    def drop_calls(expr):
        prev = None
        while prev != expr:
            prev, expr = expr, re.sub(r"\b[A-Za-z_]\w*\s*\([^()]*\)", " CALL ", expr)
        return expr

    assigns = [(lhs, drop_calls(rhs)) for lhs, rhs in
               re.findall(r"\b([A-Za-z_]\w*)\s*=(?!=)\s*([^;]*);", body)]
    changed = True
    while changed:
        changed = False
        for lhs, rhs in assigns:
            if lhs in tainted:
                continue
            for t in list(tainted):
                if has_word(rhs, t):
                    tainted[lhs] = f"kirli '{t}' değişkeninden türetilerek"
                    changed = True
                    break
    return tainted


UNSIGNED_RE = re.compile(r"\b(?:unsigned|size_t|uint\d+_t|uintptr_t)\b")


def is_unsigned(var: str, params: str, body: str) -> bool:
    """Değişken unsigned / size_t olarak mı tanımlanmış? (negatif olamaz)"""
    for p in params.split(","):
        if re.search(rf"\b{re.escape(var)}\s*(?:\[[^\]]*\])?\s*$", p.strip()):
            return UNSIGNED_RE.search(p) is not None
    # Gövdedeki tanım: "size_t a, var = 0;" gibi
    m = re.search(rf"\b((?:{TYPE_WORDS}\s+)+)[^;(){{}}]*?\b{re.escape(var)}\b\s*[;,=\[]", body)
    return bool(m and UNSIGNED_RE.search(m.group(1)))


def bound_kinds(cond: str, var: str) -> set:
    """Koşul metninde var için hangi sınırlar kontrol ediliyor?

    Karşılaştırmanın öbür tarafı 0 veya negatif bir sayıysa (i < 0, i >= 0, -1 < i)
    alt sınır, başka bir şeyse (i < 4, i >= n, i < sizeof a) üst sınır sayılır.
    """
    kinds = set()
    for m in CMP_RE.finditer(cond):
        left = re.search(r"(-?\s*[\w.]+)\s*\)*\s*$", cond[:m.start()])
        right = re.match(r"\s*\(*\s*(-?\s*[\w.]+)", cond[m.end():])
        left = left.group(1).replace(" ", "") if left else ""
        right = right.group(1).replace(" ", "") if right else ""
        if left == var:
            other = right
        elif right == var:
            other = left
        else:
            continue
        try:
            kinds.add("lower" if int(other, 0) <= 0 else "upper")
        except ValueError:
            kinds.add("upper")
    return kinds


def checked_bounds(body: str, pos: int, expr: str, var: str) -> set:
    """pos konumundan önce (ve indeks ifadesinin içinde) var için yapılan sınır kontrolleri."""
    before = body[:pos]
    conds = [expr]  # a[(i >= 0 && i < 4) ? i : 0]
    for m in COND_RE.finditer(before):
        open_pos = m.end() - 1
        conds.append(body[open_pos:match_close(body, open_pos, "(", ")") + 1])
    # Aynı ifade içinde üçlü operatörle kontrol: (i < N) ? a[i] : 0
    stmt_start = max(before.rfind(";"), before.rfind("{"), before.rfind("}")) + 1
    stmt = before[stmt_start:]
    if "?" in stmt:
        conds.append(stmt)

    kinds = set()
    for c in conds:
        if has_word(c, var):
            kinds |= bound_kinds(c, var)
    return kinds


def scan_index_rule(clean: str) -> list:
    """Kontrolsüz dizi indekslerini bulur. clean: yorumları silinmiş metin."""
    text = blank_strings(clean)
    results = []
    for fm in FUNC_DEF_RE.finditer(text):
        fname, params = fm.group(1), fm.group(2)
        if fname in KEYWORDS:
            continue
        body_start = fm.end() - 1
        body_end = match_close(text, body_start, "{", "}")
        body = text[body_start:body_end + 1]
        tainted = tainted_vars(body, param_names(params))

        for im in INDEX_RE.finditer(body):
            arr, expr = im.group(1), im.group(2)
            if arr in KEYWORDS:
                continue
            # Dizi tanımı mı? (int a[n]; gibi) -> indeks değil, atla
            line_prefix = body[body.rfind("\n", 0, im.start()) + 1:im.start()]
            if DECL_BEFORE_RE.search(line_prefix) or re.search(r"[,(]\s*" + TYPE_WORDS, line_prefix):
                continue
            for var, source in tainted.items():
                if not has_word(expr, var):
                    continue
                kinds = checked_bounds(body, im.start(), expr, var)
                # unsigned/size_t negatif olamaz: üst sınır yeterli.
                # signed (int vb.): hem alt hem üst sınır gerekli.
                needed = {"upper"} if is_unsigned(var, params, body) else {"lower", "upper"}
                missing = needed - kinds
                if not missing:
                    continue
                if missing == needed:
                    problem = "öncesinde sınır kontrolü (if ile karşılaştırma) yok"
                elif missing == {"lower"}:
                    problem = ("sadece üst sınır kontrol edilmiş; değişken işaretli (signed) "
                               "olduğu için negatif değerle dizinin önüne taşabilir")
                else:
                    problem = "sadece alt sınır kontrol edilmiş; üst sınır kontrolü yok"
                line = text.count("\n", 0, body_start + im.start()) + 1
                results.append({
                    "line": line, "function": fname,
                    "type": "indexNoBoundCheck",
                    "message": f"'{arr}[{expr.strip()}]': indeks '{var}' {source} geliyor; {problem}.",
                })
                break
    return results


def scan_file(path: Path) -> list:
    """Tek bir dosyadaki riskli çağrıları bulur."""
    try:
        text = path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return []
    clean = strip_comments(text)
    lines = clean.splitlines()

    results = []
    for lineno, line in enumerate(lines, start=1):
        for m in CALL_RE.finditer(line):
            name = m.group(1)
            # Çağrı birden fazla satıra yayılabilir; argümanlar için birkaç satır birleştir
            rest = line[m.end():] + " " + " ".join(lines[lineno:lineno + 3])
            hit = check_call(name, split_args(rest))
            if hit:
                results.append({"file": path.as_posix(), "line": lineno,
                                "type": hit[0], "message": hit[1]})

    for hit in scan_index_rule(clean):
        hit["file"] = path.as_posix()  # yollar her işletim sisteminde "/" ile
        results.append(hit)
    return results


def scan(target: Path) -> list:
    """Bir klasör veya dosyadaki tüm C/C++ dosyalarını tarar."""
    files = [target] if target.is_file() else sorted(
        p for p in target.rglob("*") if p.suffix in C_EXTENSIONS)
    results = []
    for f in files:
        results.extend(scan_file(f))
    return results
