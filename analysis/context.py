"""
Model için bağlam toplama (tree-sitter ile).

Her bulguya şu alanları ekler:
  code_context  : bulgunun içinde olduğu fonksiyonun tam kodu (satır numaralı)
  callers       : bu fonksiyonu çağıran yerler
  input_sources : fonksiyonda veya onu çağıranlarda dışarıdan veri alan çağrılar

Ayrıca bulguları fonksiyon bazında gruplar (functions.json için).

Kod regex ile değil, tree-sitter'ın ürettiği sözdizimi ağacıyla (AST) okunur:
yorumlar, string'ler, çok satırlı tanımlar doğru ayrıştırılır.
"""

import re
from pathlib import Path

try:
    import tree_sitter_c
    from tree_sitter import Language, Parser
except ImportError:  # scan.py anlaşılır bir hata mesajı verir
    Parser = None

C_EXTENSIONS = {".c", ".h", ".cpp", ".cc", ".cxx", ".hpp", ".hh"}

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
        self.inputs = []      # {file, line, function, source}
        self.lines = {}       # file -> satır listesi

        files = [target] if target.is_file() else sorted(
            p for p in target.rglob("*") if p.suffix in C_EXTENSIONS)
        for f in files:
            self._index_file(f)

    def _index_file(self, path: Path):
        src = path.read_bytes()
        file = str(path)
        self.lines[file] = src.decode(errors="replace").splitlines()
        tree = self.parser.parse(src)

        for node in _walk(tree.root_node):
            if node.type != "function_definition":
                continue
            name = _name_of_declarator(node.child_by_field_name("declarator"))
            if not name:
                continue
            func = {"file": file, "name": name,
                    "start": node.start_point.row + 1, "end": node.end_point.row + 1}
            self.functions.append(func)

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
        return lines[line - 1].strip() if 0 < line <= len(lines) else ""

    def function_at(self, file, line):
        """Satırı içeren en içteki fonksiyon tanımı."""
        best = None
        for f in self.functions:
            if f["file"] == file and f["start"] <= line <= f["end"]:
                if best is None or f["start"] >= best["start"]:
                    best = f
        return best

    def code_context(self, func):
        # Test etiketleri (// VULN, // SAFE) modele gitmemeli: cevabı önceden söylemiş oluruz
        lines = self.lines[func["file"]]
        return "\n".join(f"{n:4d} | {LABEL_RE.sub('', lines[n - 1])}"
                         for n in range(func["start"], func["end"] + 1))

    def callers(self, func):
        return [{"file": c["file"], "line": c["line"], "function": c["caller"],
                 "code": self.line_text(c["file"], c["line"])}
                for c in self.calls if c["callee"] == func["name"]]

    def _inputs_in(self, func):
        return [i for i in self.inputs
                if i["file"] == func["file"] and i["function"] == func["name"]]

    def call_chains(self, func, max_depth=4, max_chains=5):
        """func'tan yukarı doğru çağıran zincirini, dışarıdan veri alan bir fonksiyona
        (scanf, fgets, argv...) ulaşana kadar takip eder.

        - En fazla max_depth çağrı seviyesi yukarı çıkar.
        - Aynı yol üzerinde bir fonksiyona ikinci kez girmez (özyinelemede döngü olmaz).
        - Girdiye ulaşan zincirleri döndürür (en kısası önce); ulaşamayan yollar atılır.
          Boş liste: max_depth seviye içinde girdi kaynağına ulaşılamadı.
        """
        chains, seen_paths = [], set()
        # Yığın elemanı: (şu anki fonksiyon, yol [hedef ... şu anki], çağrılar [aşağıdan yukarı])
        stack = [(func, [func], [])]
        while stack:
            cur, path, calls = stack.pop()
            inputs = self._inputs_in(cur)
            if inputs:
                names = tuple(f["name"] for f in reversed(path))
                if names not in seen_paths:
                    seen_paths.add(names)
                    chains.append({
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
            for c in self.calls:
                if c["callee"] != cur["name"]:
                    continue
                caller = self.function_at(c["file"], c["line"])
                if caller is None or caller in path:  # döngü koruması
                    continue
                step = {"file": c["file"], "line": c["line"], "caller": caller["name"],
                        "callee": cur["name"], "code": self.line_text(c["file"], c["line"])}
                stack.append((caller, path + [caller], calls + [step]))
        chains.sort(key=lambda ch: (ch["depth"], ch["path"]))
        return chains[:max_chains]

    def input_sources(self, func, callers):
        """Fonksiyonun kendisindeki ve onu doğrudan çağıran fonksiyonlardaki girdi kaynakları."""
        scopes = [(func["file"], func["name"], "function")]
        scopes += [(c["file"], c["function"], "caller") for c in callers]
        result, seen = [], set()
        for file, name, where in scopes:
            for i in self.inputs:
                key = (i["file"], i["line"], i["source"])
                if i["file"] == file and i["function"] == name and key not in seen:
                    seen.add(key)
                    result.append({"file": i["file"], "line": i["line"],
                                   "function": i["function"], "source": i["source"],
                                   "where": where,
                                   "code": self.line_text(i["file"], i["line"])})
        return result


def enrich(findings: list, target: Path):
    """findings listesine bağlam alanlarını ekler ve fonksiyon bazlı grupları döndürür."""
    index = CodeIndex(target)
    groups = {}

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
            groups[key] = {
                "file": f["file"],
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

    return list(groups.values())
