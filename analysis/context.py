"""
Model için bağlam toplama (tree-sitter ile).

Her bulguya şu alanları ekler:
  code_context  : bulgunun içinde olduğu fonksiyonun tam kodu (satır numaralı)
  callers       : bu fonksiyonu çağıran yerler
  input_sources : fonksiyonda veya onu çağıranlarda dışarıdan veri alan çağrılar

Ayrıca bulguları fonksiyon bazında gruplar (functions.json için) ve her gruba:
  call_chain    : girdi alan fonksiyona kadar çağıran zinciri (en fazla 4 seviye)
                  + flowing_sources / tainted_params (veri akışı, flow.py)
ve her bulguya input_reaches / input_flow (dışarıdan veri bu satıra ulaşıyor mu) ekler.

Kod regex ile değil, tree-sitter'ın ürettiği sözdizimi ağacıyla (AST) okunur:
yorumlar, string'ler, çok satırlı tanımlar doğru ayrıştırılır.
"""

import re
from pathlib import Path

import call_targets
import csharp_flow
import flow
import java_flow
import taint_engine

try:
    import tree_sitter_c
    from tree_sitter import Language, Parser
except ImportError:  # scan.py anlaşılır bir hata mesajı verir
    Parser = None

C_EXTENSIONS = {".c", ".h", ".cpp", ".cc", ".cxx", ".hpp", ".hh"}
JAVA_EXTENSIONS = java_flow.JAVA_EXTENSIONS
CSHARP_EXTENSIONS = csharp_flow.CSHARP_EXTENSIONS


def language_of(file) -> str:
    """Dosya uzantısına göre dil: "java", "csharp" veya "c" (findings.json "language" alanı)."""
    suffix = Path(str(file)).suffix
    if suffix in JAVA_EXTENSIONS:
        return "java"
    if suffix in CSHARP_EXTENSIONS:
        return "csharp"
    return "c"


def _same_target(call, func, java_types=None) -> bool:
    """Çağrı bu fonksiyona mı? C'de ad, Java'da metot adı (Sınıf olmadan); dil aynı olmalı.
    Java'da çağrının nesnesinin türü biliniyor ve programda tanımlı değilse (DirContext,
    StringBuilder ...) çağrı bir kütüphane metodunadır, programın aynı adlı metoduna değil."""
    if call.get("recv_type") and java_types is not None and call["recv_type"] not in java_types:
        return False
    return call["callee"] == func.get("call", func["name"]) and \
        call.get("lang", "c") == func.get("lang", "c")


# Zincir aramasında bir seviyede tutulan en çok yol (çok çağrılan yardımcılarda patlamasın)
MAX_FRONTIER = 500

# Dışarıdan (kullanıcı, dosya, ağ, ortam) veri alan fonksiyonlar
INPUT_FUNCS = {
    "scanf", "fscanf", "vscanf", "vfscanf",
    "gets", "fgets", "getline", "getdelim", "getchar", "fgetc", "getc",
    "read", "pread", "fread", "recv", "recvfrom", "recvmsg",
    "getenv", "secure_getenv", "getopt", "getopt_long",
}
# Dışarıdan veri taşıyan değişkenler
INPUT_IDENTIFIERS = {"argv", "optarg", "environ"}

LABEL_RE = re.compile(r"\s*//\s*(?:VULN|SAFE)\b.*$")


def available() -> bool:
    return Parser is not None


def _name_of_declarator(node):
    """function_definition'ın declarator'ından fonksiyon adını çıkarır.
    'int *f(void)' gibi işaretçi dönen ve parantezli tanımları da çözer."""
    while node is not None:
        if node.type in ("identifier", "field_identifier"):
            return node.text.decode()
        node = node.child_by_field_name("declarator")
    return None


def _walk(node):
    stack = [node]
    while stack:
        n = stack.pop()
        yield n
        stack.extend(reversed(n.children))


class CodeIndex:
    """Bir klasördeki tüm C dosyalarının fonksiyon, çağrı ve girdi kaynağı dizini."""

    def __init__(self, target: Path):
        self.parser = Parser(Language(tree_sitter_c.language()))
        self.functions = []   # {file, name, start, end}
        self.calls = []       # {file, line, callee, caller}
        self.java_types = set()  # programda tanımlı Java sınıf / arayüz / enum adları
        self.inputs = []      # {file, line, function, source}
        self.lines = {}       # file -> satır listesi
        self.flows = {}       # (file, name, start) -> flow.FunctionFlow
        self.roots = {"java": [], "csharp": []}  # call_targets.Program için (dosya, kök düğüm)
        self._trees = []      # AST'ler bellekte kalsın (FunctionFlow düğümleri onlara bağlı)

        exts = C_EXTENSIONS | (JAVA_EXTENSIONS if java_flow.available() else set()) | \
            (CSHARP_EXTENSIONS if csharp_flow.available() else set())
        files = [target] if target.is_file() else sorted(
            p for p in target.rglob("*") if p.suffix in exts)
        for f in files:
            if f.suffix in JAVA_EXTENSIONS:
                if java_flow.available():
                    java_flow.index_file(self, f)
            elif f.suffix in CSHARP_EXTENSIONS:
                if csharp_flow.available():
                    csharp_flow.index_file(self, f)
            else:
                self._index_file(f)
        self._build_lookup()

    def _build_lookup(self):
        """Dizinler (bir kez): dosya -> fonksiyonlar, fonksiyon -> girdiler, fonksiyon -> çağıranlar.
        Java / C# çağrısının hedefi call_targets ile çözülür; türü bilinmiyorsa adla eşlenir (aday
        çoksa hiç eşlenmez: taint_engine.MAX_NAME_TARGETS)."""
        self._by_file, self._inputs, self._callers, self._memo = {}, {}, {}, {}
        by_node, by_name = {}, {}
        for func in self.functions:
            self._by_file.setdefault(func["file"], []).append(func)
            lang = func.get("lang", "c")
            by_name.setdefault((lang, func.get("call", func["name"])), []).append(func)
            if lang != "c":
                by_node[self._flow(func).node.id] = func
        for i in self.inputs:
            self._inputs.setdefault((i["file"], i["function"]), []).append(i)
        programs = {lang: call_targets.Program(roots, java=lang == "java")
                    for lang, roots in self.roots.items() if roots}
        for c in self.calls:
            lang = c.get("lang", "c")
            r = programs[lang].resolve(c["inv"]) if lang in programs else None
            if r is None:
                targets = by_name.get((lang, c["callee"]), [])
                if lang != "c" and len(targets) > taint_engine.MAX_NAME_TARGETS:
                    targets = []
                targets = [f for f in targets if _same_target(c, f, self.java_types)]
            else:
                targets = [by_node[n.id] for n in r[1] if n.id in by_node] \
                    if r[0] == "program" else []
            for f in targets:
                self._callers.setdefault(id(f), []).append(c)
        self._programs, self._by_node = programs, by_node
        for func in self.functions:
            if func.get("lang") in programs:
                self._flow(func).expand = self._expander(func["lang"])

    def _expander(self, lang):
        module = java_flow if lang == "java" else csharp_flow

        def expand(token, depth=3):
            """Çağrı programın bir metoduna gidiyorsa, dönüş değerine geçen argümanlardaki adlar."""
            inv = module.ret_call(token)
            r = self._programs[lang].resolve(inv) if inv is not None else None
            if r is None or r[0] != "program" or depth == 0:
                return []
            args, out = module.call_args(inv), []
            for i in sorted({i for n in r[1] if n.id in self._by_node
                             for i in carried(self._by_node[n.id], depth)}):
                if i < len(args) and args[i] is not None:
                    for m in module.mentions(args[i]):
                        out.append(m)
                        if m.startswith("<ret:"):
                            out += expand(m, depth - 1)
            return out

        def carried(func, depth):
            """Metodun dönüş değerine geçen parametrelerin sıraları."""
            key = ("carried", id(func), depth)
            if key not in self._memo:
                self._memo[key] = []
                fl = self._flow(func)
                if not module.numeric_return(fl) and not taint_engine.SANITIZER_NAME.search(fl.call):
                    self._memo[key] = [i for i, p in enumerate(fl.params)
                                       if p and p not in fl.numeric and returns(fl, p, depth - 1)]
            return self._memo[key]

        def returns(fl, param, depth):
            names, size = {param}, 0
            while size != len(names):
                size = len(names)
                for ev in fl.events:
                    if ev["kind"] != "source" and ev["lhs"] not in names and any(
                            m in names or m.startswith("<ret:") and set(expand(m, depth)) & names
                            for m in ev["rhs"]):
                        names.add(ev["lhs"])
            return any(m in names or m.startswith("<ret:") and set(expand(m, depth)) & names
                       for _, e in module.method_returns(fl) for m in module.mentions(e))

        return expand

    def _calls_to(self, func):
        return self._callers.get(id(func), [])

    def _index_file(self, path: Path):
        src = path.read_bytes()
        file = path.as_posix()  # yollar her işletim sisteminde "/" ile (findings.json ile aynı)
        self.lines[file] = src.decode(errors="replace").splitlines()
        tree = self.parser.parse(src)
        self._trees.append(tree)

        for node in _walk(tree.root_node):
            if node.type != "function_definition":
                continue
            name = _name_of_declarator(node.child_by_field_name("declarator"))
            if not name:
                continue
            func = {"file": file, "name": name,
                    "start": node.start_point.row + 1, "end": node.end_point.row + 1}
            self.functions.append(func)
            self.flows[(file, name, func["start"])] = flow.FunctionFlow(
                file, name, node, self.lines[file])

            body = node.child_by_field_name("body")
            if body is None:
                continue
            seen_ident_lines = set()
            for n in _walk(body):
                line = n.start_point.row + 1
                if n.type == "call_expression":
                    fn = n.child_by_field_name("function")
                    callee = fn.text.decode() if fn is not None else "?"
                    self.calls.append({"file": file, "line": line,
                                       "callee": callee, "caller": name})
                    if callee in INPUT_FUNCS:
                        self.inputs.append({"file": file, "line": line,
                                            "function": name, "source": callee})
                elif n.type == "identifier" and n.text.decode() in INPUT_IDENTIFIERS:
                    key = (line, n.text.decode())
                    if key not in seen_ident_lines:
                        seen_ident_lines.add(key)
                        self.inputs.append({"file": file, "line": line,
                                            "function": name, "source": n.text.decode()})

    # ---- sorgular ----

    def line_text(self, file, line):
        lines = self.lines.get(file, [])
        return LABEL_RE.sub("", lines[line - 1]).strip() if 0 < line <= len(lines) else ""

    def function_at(self, file, line):
        """Satırı içeren en içteki fonksiyon tanımı."""
        best = None
        for f in self._by_file.get(file, []):
            if f["start"] <= line <= f["end"]:
                if best is None or f["start"] >= best["start"]:
                    best = f
        return best

    def code_context(self, func):
        # Test etiketleri (// VULN, // SAFE) modele gitmemeli: cevabı önceden söylemiş oluruz
        lines = self.lines[func["file"]]
        return "\n".join(f"{n:4d} | {LABEL_RE.sub('', lines[n - 1])}"
                         for n in range(func["start"], func["end"] + 1))

    def callers(self, func):
        if ("callers", id(func)) not in self._memo:
            self._memo["callers", id(func)] = [
                {"file": c["file"], "line": c["line"], "function": c["caller"],
                 "code": self.line_text(c["file"], c["line"])} for c in self._calls_to(func)]
        return self._memo["callers", id(func)]

    def _inputs_in(self, func):
        return self._inputs.get((func["file"], func["name"]), [])

    def _up(self, func):
        """[(çağrı, çağıran fonksiyon)]"""
        if ("up", id(func)) not in self._memo:
            pairs = [(c, self.function_at(c["file"], c["line"])) for c in self._calls_to(func)]
            self._memo["up", id(func)] = [(c, f) for c, f in pairs if f is not None]
        return self._memo["up", id(func)]

    def _reaches(self, func, depth):
        """En çok depth seviye yukarıda girdi alan bir fonksiyon var mı (zincir araması budansın)."""
        key = ("reach", id(func), depth)
        if key not in self._memo:
            self._memo[key] = bool(self._inputs_in(func)) or depth > 0 and any(
                self._reaches(f, depth - 1) for _, f in self._up(func))
        return self._memo[key]

    def call_chains(self, func, max_depth=4, max_chains=5):
        """func'tan yukarı doğru çağıran zincirini, dışarıdan veri alan bir fonksiyona
        (scanf, fgets, argv...) ulaşana kadar takip eder.

        - En fazla max_depth çağrı seviyesi yukarı çıkar.
        - Aynı yol üzerinde bir fonksiyona ikinci kez girmez (özyinelemede döngü olmaz).
        - Girdiye ulaşan zincirleri döndürür (en kısası önce); ulaşamayan yollar atılır.
          Boş liste: max_depth seviye içinde girdi kaynağına ulaşılamadı.
        """
        chains, seen_paths = [], set()
        # Seviye seviye (en kısa önce). Eleman: (şu anki fonksiyon, yol [hedef ... şu anki],
        # çağrılar [aşağıdan yukarı])
        level = [(func, [func], [])] if self._reaches(func, max_depth) else []
        while level:
            level = self._chain_level(level, max_depth, chains, seen_paths)
            if len(chains) >= max_chains:
                break
        chains.sort(key=lambda ch: (ch["depth"], ch["path"]))
        return chains[:max_chains]

    def _chain_level(self, level, max_depth, chains, seen_paths):
        """Bir seviyedeki yollar: girdiye ulaşanlar chains'e, diğerleri bir üst seviyeye (dönen)."""
        above = []
        for cur, path, calls in level:
            inputs = self._inputs_in(cur)
            if inputs:
                names = tuple(f["name"] for f in reversed(path))
                if names not in seen_paths:
                    seen_paths.add(names)
                    chains.append({
                        "_funcs": list(reversed(path)),  # iç kullanım (flow için), çıktıya girmez
                        "depth": len(path) - 1,
                        "path": list(names),  # girdinin alındığı fonksiyon -> ... -> bu fonksiyon
                        "calls": [dict(c) for c in reversed(calls)],
                        "input_sources": [{"file": i["file"], "line": i["line"],
                                           "function": i["function"], "source": i["source"],
                                           "code": self.line_text(i["file"], i["line"])}
                                          for i in inputs],
                    })
                continue  # girdiye ulaşıldı, bu yoldan daha yukarı çıkma
            if len(path) - 1 >= max_depth:
                continue
            left = max_depth - len(path)
            for c, caller in reversed(self._up(cur)):
                if len(above) >= MAX_FRONTIER:
                    break
                if caller in path or not self._reaches(caller, left):  # döngü koruması
                    continue
                step = {"file": c["file"], "line": c["line"], "caller": caller["name"],
                        "callee": cur["name"], "code": self.line_text(c["file"], c["line"])}
                above.append((caller, path + [caller], calls + [step]))
        return above

    def _flow(self, func):
        return self.flows[(func["file"], func["name"], func["start"])]

    def annotate_flow(self, func, chains, findings):
        """Veri akışı: her zincire flowing_sources / tainted_params, her bulguya
        input_reaches / input_flow ekler.

        input_reaches: true  = dışarıdan gelen veri bu satırdaki bir değişkene ulaşıyor
                       false = girdi kaynağı var (zincir bulundu) ama bu satıra ulaşmıyor
                       null  = zincir yok, bilinmiyor
        """
        target = self._flow(func)
        per_finding = [[] for _ in findings]  # her bulgu için ulaşan izler
        for ch in chains:
            funcs = ch.pop("_funcs")
            origins = {}
            top = self._flow(funcs[0])
            tainted = top.closure({})
            origins[top.name] = tainted
            for k in range(len(funcs) - 1):
                caller, callee = self._flow(funcs[k]), self._flow(funcs[k + 1])
                seeds = caller.call_args_to_params(ch["calls"][k]["line"], callee.name,
                                                   callee.params, origins[caller.name])
                tainted = callee.closure(seeds)
                origins[callee.name] = tainted

            if ch["depth"] > 0:
                ch["tainted_params"] = [p for p in target.params
                                        if p and tainted.get(p, {}).get("kind") == "call"]
                start_vars = ch["tainted_params"]
            else:
                ch["tainted_params"] = []
                start_vars = []

            for i, f in enumerate(findings):
                cands = target.sink_vars(f["line"], f["type"])
                hits = list(dict.fromkeys(v for v in cands if v in tainted))
                # Bulgu satırına kirli olarak GELEN değişkeni tercih et
                hits.sort(key=lambda v: tainted[v]["line"] == f["line"])
                if hits:
                    steps = flow.trace(hits[0], target.name, origins)
                    steps.append({"file": target.file, "line": f["line"],
                                  "function": target.name, "code": target.code(f["line"]),
                                  "step": f"{flow.plain(hits[0])} → bulgu ({f['type']})"})
                    per_finding[i].append(steps)
                    if ch["depth"] == 0:
                        start_vars.append(hits[0])

            sources, seen = [], set()
            for v in start_vars:
                tr = flow.trace(v, target.name, origins)
                if tr:
                    s0 = tr[0]
                    key = (s0["file"], s0["line"])
                    if key not in seen:
                        seen.add(key)
                        sources.append({"file": s0["file"], "line": s0["line"],
                                        "function": s0["function"],
                                        "source": s0["step"].split(" → ")[0],
                                        "code": s0["code"]})
            ch["flowing_sources"] = sources

        for f, traces in zip(findings, per_finding):
            if traces:
                f["input_reaches"], f["input_flow"] = True, traces[0]
            elif chains:
                f["input_reaches"], f["input_flow"] = False, []
            else:
                f["input_reaches"], f["input_flow"] = None, []

    def input_sources(self, func, callers):
        """Fonksiyonun kendisindeki ve onu doğrudan çağıran fonksiyonlardaki girdi kaynakları."""
        scopes = [(func["file"], func["name"], "function")]
        scopes += [(c["file"], c["function"], "caller") for c in callers]
        result, seen = [], set()
        for file, name, where in scopes:
            for i in self._inputs.get((file, name), []):
                key = (i["file"], i["line"], i["source"])
                if key not in seen:
                    seen.add(key)
                    result.append({"file": i["file"], "line": i["line"],
                                   "function": i["function"], "source": i["source"],
                                   "where": where,
                                   "code": self.line_text(i["file"], i["line"])})
        return result


def function_units(target: Path, strip_comments: bool = True):
    """Hedefteki TÜM fonksiyonlar (statik bulgusu olsun olmasın), modelin bağımsız açık
    araması (agent/discovery.py) için: satır numaralı kod + çağıranlar + girdi kaynakları +
    çağrı zinciri (tainted_params / flowing_sources ile). Statik bulgular EKLENMEZ: model
    statik analizin ne dediğini bilmeden bakar.

    strip_comments: yorumlar boşlukla değiştirilir (satır numaraları korunur); test
    etiketleri ve örneklerin açıklayıcı yorumları cevabı söylemesin."""
    import patterns  # analysis/ sys.path'te (scan.py, evaluate.py ile aynı)
    index = CodeIndex(target)
    if strip_comments:
        for ls in index.lines.values():  # yerinde: FunctionFlow'lar aynı listeyi kullanıyor
            ls[:] = patterns.strip_comments("\n".join(ls)).split("\n")
    # Programın kendi fonksiyonları (basit ad): bir satır sadece bunları çağırıyorsa açık
    # o satırda değil, çağrılan fonksiyonda aranır (o da ayrıca taranır)
    program = sorted({f["name"].split(".")[-1] for f in index.functions})
    units = []
    for func in index.functions:
        chains = index.call_chains(func)
        index.annotate_flow(func, chains, [])  # bulgu yok: sadece zincirdeki akış bilgisi
        callers = index.callers(func)
        units.append({
            "file": func["file"],
            "language": language_of(func["file"]),
            "function": func["name"],
            "start_line": func["start"],
            "end_line": func["end"],
            "code_context": "\n".join(f"{n:4d} | {index.lines[func['file']][n - 1].rstrip()}"
                                      for n in range(func["start"], func["end"] + 1)),
            "callers": callers,
            "input_sources": index.input_sources(func, callers),
            "call_chain": chains,
            "program_functions": program,
        })
    return units


def enrich(findings: list, target: Path):
    """findings listesine bağlam alanlarını ekler ve fonksiyon bazlı grupları döndürür."""
    index = CodeIndex(target)
    groups = {}
    funcs_by_key = {}

    for f in findings:
        func = index.function_at(f["file"], f["line"])
        if func is None:  # global alan (fonksiyon dışı) bulgusu
            f.update({"code_context": None, "callers": [], "input_sources": []})
            key = (f["file"], None)
        else:
            callers = index.callers(func)
            f["function"] = func["name"]  # AST'ten gelen ad regex tahmininden daha güvenilir
            f.update({"code_context": index.code_context(func),
                      "callers": callers,
                      "input_sources": index.input_sources(func, callers)})
            key = (func["file"], func["name"], func["start"])

        # Güvenlikle ilgisiz bulgular (cppcheck stil vb.) findings.json'da kalır,
        # functions.json'a yani modele gitmez.
        if not f.get("security_relevant", True):
            continue

        if key not in groups:
            funcs_by_key[key] = func
            groups[key] = {
                "file": f["file"],
                "language": f.get("language") or language_of(f["file"]),
                "function": func["name"] if func else None,
                "start_line": func["start"] if func else None,
                "end_line": func["end"] if func else None,
                "code_context": f["code_context"],
                "callers": f["callers"],
                "input_sources": f["input_sources"],
                "call_chain": index.call_chains(func) if func else [],
                "findings": [],
            }
        groups[key]["findings"].append({k: f.get(k) for k in
                                        ("line", "type", "tool", "message", "cwe")})

    for key, g in groups.items():
        func = funcs_by_key.get(key)
        if func is not None:
            index.annotate_flow(func, g["call_chain"], g["findings"])
        else:
            for f in g["findings"]:
                f["input_reaches"], f["input_flow"] = None, []
    return list(groups.values())
