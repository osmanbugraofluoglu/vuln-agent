# vuln-agent

*Türkçe: [README.tr.md](README.tr.md)*

**vuln-agent** is a fully **offline**, agent-based vulnerability scanner for **C, Java and C#** source
code. It combines deterministic static analysis (Cppcheck plus custom Tree-sitter taint and pattern
engines) with a **local** open-weight language model served by [Ollama](https://ollama.com)
(`qwen2.5-coder:7b`) and a semantic **RAG** layer over the MITRE CWE catalogue. No cloud service,
external API or internet connection is needed at runtime.

Joint project for the **Secure Coding** and **Scripting Languages** courses.

| | |
|---|---|
| **Group** | 10 |
| **Courses** | Secure Coding (Güvenli Kodlama) and Scripting Languages (Betik Dilleri) |
| **Instructor** | Uraz Yavanoğlu |
| **Term** | 2026-2027 Fall |
| **License** | MIT ([LICENSE](LICENSE)) |

## Team

| Member | GitHub | Responsibility | Contribution |
|---|---|---|---:|
| Osman Buğra Ofluoğlu | [osmanbugraofluoglu](https://github.com/osmanbugraofluoglu) | Static analysis | 40% |
| Ramazan Can Gencer | [Gncrado](https://github.com/Gncrado) | Model + RAG | 35% |
| Hatice Sevde Kaplan | [sevdekaplan](https://github.com/sevdekaplan) | Testing + validation | 25% |
| **Total** | | | **100%** |

## Deliverables

- **RAG tutorial:** [docs/HOW_TO_IMPLEMENT_RAG.md](docs/HOW_TO_IMPLEMENT_RAG.md): how the RAG layer is
  built and how CWE knowledge is embedded with Ollama on Windows and Ubuntu WSL; step-by-step
  implementation, code samples, example runs and real outputs.
- **`rag.zip`:** attached to the [v1.0 release](https://github.com/osmanbugraofluoglu/vuln-agent/releases/tag/v1.0).
  It contains the whole repository (offline installation packages and the embedding model
  `vendor/ollama/all-minilm-22m.zip` included) with the same `HOW_TO_IMPLEMENT_RAG.md` at its root.
  The archive is produced by `scripts/build_rag_zip.py` and is not committed to the repository.
- **Project report:** [docs/PROJE_RAPORU.pdf](docs/PROJE_RAPORU.pdf): AI-assisted secure coding,
  prompt-injection defense, RAG, agent tool boundaries, model and dataset governance, and evaluation.

## Key features

- **Offline by design.** Installation uses only bundled, SHA-256-verified packages. At runtime the only
  network endpoint is the local Ollama server.
- **Static analysis first, AI second.** Deterministic findings are produced before the model is asked
  anything. A static finding is never dropped or downgraded by the model.
- **Three languages, one engine.** C (Cppcheck + custom patterns), Java and C# (shared Tree-sitter
  taint engine with inter-procedural data flow).
- **Independent model discovery.** The model also inspects every function on its own, to catch issue
  types that have no static rule.
- **Semantic RAG over 984 CWE records**, used during discovery and in the final report.
- **Single-file HTML report** plus machine-readable JSON.
- **Windows-first.** Runs on a stock Windows 10/11 with PowerShell 5.1, no administrator rights and no
  pre-installed Python. Also runs on Ubuntu / WSL.

## How it works

```
 source code
     │
     ▼
 [1] Static analysis ─────────► findings.json / functions.json
     Cppcheck + Tree-sitter taint & pattern rules (C, Java, C#)
     │
     ▼
 [2] Model verification ──────► model_results.json
     qwen2.5-coder:7b reviews each function that has static findings
     │
     ▼
 [3] Discovery (+ RAG) ───────► discovery findings
     the model scans every function independently; top-2 CWE snippets
     retrieved by semantic search are added to the prompt as reference
     │
     ▼
 [4] Report ──────────────────► rapor/rapor.html + rapor/rapor.json
     findings merged and prioritised; "Related CWE (RAG)" for each finding
```

- **Priorities.** Static findings are always *high*. Findings reported only by the model are *medium*.
  Findings that are not security-relevant (style, portability) are *info*. When static analysis and
  the model agree, the finding is marked "model also found".
- **Robustness.** If the model returns malformed output it is retried once; if it still fails, the
  static findings are written unchanged with an error note. If Ollama or the model is missing, the
  model stages are skipped and the static report is still produced.

## Supported vulnerability classes

**Java and C#** (data-flow rules, `analysis/taint_engine.py`):

| Rule | CWE | Rule | CWE |
|---|---|---|---|
| SQL injection | CWE-89 | Server-side request forgery | CWE-918 |
| OS command injection | CWE-78 | Open redirect | CWE-601 |
| Path traversal | CWE-22 | LDAP injection | CWE-90 |
| Cross-site scripting | CWE-79 | XPath injection | CWE-643 |
| Unsafe deserialization | CWE-502 | Log injection | CWE-117 |
| XML external entities | CWE-611 | Trust boundary violation | CWE-501 |

**Java and C#** (pattern rules, `analysis/code_patterns.py`): hard-coded secrets (CWE-798),
hard-coded cryptographic keys (CWE-321), weak hashes (CWE-328), weak ciphers (CWE-327), insecure
randomness in security contexts (CWE-330), cookies without the Secure flag (CWE-614).

**C** (Cppcheck + `analysis/patterns.py`): unsafe string copies and `sprintf` (CWE-120), `gets`
(CWE-242), format strings (CWE-134), command execution (CWE-78), allocation size overflow (CWE-190),
unbounded `scanf` (CWE-120) and array indexing with unchecked tainted values (CWE-129), together with
Cppcheck's own memory-safety checks.

The taint engine follows values across methods and classes, through collections and object fields,
and recognises sanitisers per vulnerability type (type-appropriate encoders, allow-lists, constant
lookups, path normalisation checks, relative-URL checks and so on). Constant conditions, dead branches
and reassignment to constants are resolved to avoid false alarms.

## Quick start

No administrator rights and no internet connection are required. On Windows, Python does not need to
be installed: if it is missing, `setup_offline.ps1` silently installs the bundled Python 3.14 into the
project folder. The model stages need a local [Ollama](https://ollama.com) installation with the
`qwen2.5-coder:7b` model; without it the tool skips those stages and still produces the static report.

**Windows (PowerShell 5.1)**

```powershell
powershell -ExecutionPolicy Bypass -File .\setup_offline.ps1               # install (once)
.\.venv\Scripts\python.exe scripts\rag_offline.py import                 # embedding model -> Ollama (once)
powershell -ExecutionPolicy Bypass -File .\run.ps1 -Target .\examples      # scan + model + report
start .\rapor\rapor.html
```

**Linux / WSL (Ubuntu 26.04, amd64)**

```bash
sudo -v && ./setup_offline.sh                                  # install (once)
.venv/bin/python analysis/scan.py examples/                    # findings.json + functions.json
.venv/bin/python analysis/evaluate.py functions.json --src examples/ --lang java
.venv/bin/python -m agent.run --input functions.json --output model_results.json --limit 0
```

## Usage

```powershell
powershell -ExecutionPolicy Bypass -File .\run.ps1 -Target <folder>
```

`-Target` is the folder to scan; C, Java and C# files are detected by extension. The pipeline runs
static analysis, model verification, discovery and the report in order, showing progress and the
estimated remaining time.

| Option | Effect |
|---|---|
| *(none)* | Full pipeline with RAG enabled |
| `-NoModel` | Static analysis only (seconds); RAG is also off |
| `-NoDiscovery` | Skip the independent discovery stage |
| `-NoRag` | Disable semantic CWE retrieval in discovery and in the report |

**Runtime.** Static analysis takes seconds (about 85 s for 1,650 C# files). Model verification takes
about 35-50 s per function with static findings and discovery about 10-20 s per function on a 4 GB
GPU, so the total depends on the number of functions. A full run on `tests/independent`
(555 functions) took 229 minutes with 0 model errors.

### The report

`rapor/rapor.html` is a single self-contained HTML file that opens without internet access:

1. a summary table of all findings (file, line, CWE, priority, source: static / static + model /
   model only);
2. an overview (files and findings, distribution by language and CWE, run time, RAG status);
3. every finding, starting with the highest priority: file and line, vulnerability type (CWE and name),
   the code fragment, the path along which the input reaches the dangerous call, and the model's
   verdict and explanation;
4. **Related CWE (RAG)** under each security finding: the three most relevant CWE records found by
   semantic search over the finding's message and line, with similarity scores. If the finding's own
   CWE is among them it is highlighted. These references never change the finding's priority or CWE.

The same content is written to `rapor/rapor.json` (`rag_refs` on each finding, `rag` at the top).
If Ollama or the embedding model is unavailable, the report is still produced with
`rag.durum = "kullanilamadi"` and empty `rag_refs`.

## Results

All figures below are for the static analysis stage unless noted otherwise.

| Evaluation set | Result |
|---|---|
| OWASP Benchmark (Java), **2,410 files never used during development** | Recall 1,215/1,250 (97.2%), false-positive rate 70/1,160 (6.0%). All misses and false alarms come from two documented limitations: hash algorithms read from configuration files, and wrapper classes whose source code is not available |
| OWASP Benchmark (Java), 330 files used during development (165 vulnerabilities) | 160/165 detected |
| Independent labelled C# set (~4,400 test cases) | Recall ~94%, 0 false positives |
| Our labelled examples (`examples/`) | Java 227/227, C# 171/171, 0 false positives; C 30/30 with 5 false positives |
| `tests/independent` (independently written labelled set) | Java 63/63, C# 68/68; C 16/21 |
| Scale | 1,650 C# files in 85 s using 1.3 GB of memory |

Results on the external development sets were measured after the missed patterns had been described
and fixed, so they are not fully independent for those patterns; the 2,410-file OWASP sample is.
Details: [docs/DURUM.md](docs/DURUM.md).

### Semantic RAG A/B test

`tests/independent`, 518 functions, discovery with `qwen2.5-coder:7b`, single run:

| | RAG off | RAG on |
|---|---:|---:|
| True positives | 103 | 101 |
| False positives | 106 | 115 |
| Precision | 49.3% | 46.8% |
| Recall | 80.5% | 78.9% |
| Correct CWE (among true positives) | 61 | 66 |
| Run time | 2,792 s | 3,604 s |

RAG increased the number of correctly classified CWEs, did not improve detection or the false-positive
count, and increased run time by about 29%. Because this is a single run, the differences may be within
measurement noise. Details: [docs/RAG_AB_RESULTS.md](docs/RAG_AB_RESULTS.md).

## Installation details

### Windows

Everything needed is in `vendor/windows/`; SHA-256 digests are listed in `vendor/windows/SHA256SUMS`.
Windows PowerShell 5.1 (the Windows default) is enough.

```powershell
git clone https://github.com/osmanbugraofluoglu/vuln-agent.git
cd vuln-agent
powershell -ExecutionPolicy Bypass -File .\setup_offline.ps1
```

`setup_offline.ps1`:

- verifies the digests of the Python installer, the Cppcheck MSI and all wheels, and stops on any
  mismatch;
- looks for Python 3.14 via `py -3.14`, then `python` on `PATH`. If none is found, it runs the bundled
  official python.org installer (`vendor\windows\python-3.14.7-amd64.exe`) **silently and without
  administrator rights**, for the current user only, into `vendor\tools\python`. It does not touch
  `PATH`, the `py` launcher, file associations or the Start menu. The installer log is written to
  `vendor\tools\python-install.log`. To uninstall, use *Apps* in Windows settings or run
  `vendor\windows\python-3.14.7-amd64.exe /uninstall /quiet`;
- creates the `.venv` virtual environment and installs the Tree-sitter packages from
  `vendor\windows\wheels` with `pip --no-index --require-hashes` (pip never contacts the internet);
- extracts the Cppcheck 2.19.0 MSI with `msiexec /a` into `vendor\tools\cppcheck\` without installing
  it (no writes to Program Files, the registry or the system `PATH`);
- can be re-run safely; completed steps are skipped.

`-ExecutionPolicy Bypass` applies only to that command and does not change system settings. To test the
bundled-Python path on a machine that already has Python, set `$env:VULN_AGENT_FORCE_BUNDLED_PY = '1'`
before running the setup. If the same Python version (3.14.7) is already registered, the script does
not run the installer, so that the existing installation is not modified.

### Linux / WSL

Clone into the WSL home directory (`~/`), not under `/mnt/c/...`, where file permissions can break and
the tool runs slowly.

```bash
git clone https://github.com/osmanbugraofluoglu/vuln-agent.git ~/vuln-agent
cd ~/vuln-agent
sudo -v
./setup_offline.sh
```

- System packages (Cppcheck, `python3.14-venv`) are installed from `vendor/debs/`. apt is isolated from
  the online repositories, so nothing is downloaded even when the network is available.
- Python packages are installed from `vendor/wheels/` into `.venv`.
- Run `sudo -v` first: when several lines are pasted into a terminal and sudo asks for a password, it
  swallows the following lines as password input.

**Requirement:** Ubuntu 26.04, amd64, `python3.14` version `3.14.4-1ubuntu0.2`
(check with `dpkg -l python3.14`). The bundled `python3.14-venv` package depends on exactly this
version. If yours is older, `sudo apt update && sudo apt upgrade -y` brings it to the same version. If
it is newer, the packages in `vendor/debs/` have to be downloaded again for that version
(`apt-get download cppcheck libtinyxml2-11 python3-pygments python3.14-venv python3-pip-whl
python3-setuptools-whl`, then regenerate `SHA256SUMS`).

### Ollama and the models

1. Install [Ollama](https://ollama.com) and pull the analysis model once on a machine with internet
   access: `ollama pull qwen2.5-coder:7b`.
2. Import the bundled embedding model (offline):
   `.\.venv\Scripts\python.exe scripts\rag_offline.py import` and verify it with
   `scripts\rag_offline.py verify --model all-minilm:22m`.
3. Check readiness: `scripts\rag_offline.py preflight` prints `RAG READY` or lists what is missing
   (also written to `rag_status.json`).

The full walkthrough is in [docs/HOW_TO_IMPLEMENT_RAG.md](docs/HOW_TO_IMPLEMENT_RAG.md).

## Semantic RAG

The CWE knowledge base (984 MITRE CWE records) is split into 2,569 chunks of up to 600 characters
(description, extended details and the first two mitigations), embedded locally with Ollama's
`all-minilm:22m` model (384-dimensional, L2-normalised vectors) and stored in
`data/cwe/embeddings_index.json`. The index is bound to the SHA-256 digest of
`data/cwe/cwe_records.json`, computed independently of line-ending style. The embedding model is
separate from the analysis model.

| Task | Command |
|---|---|
| Package the embedding model | `python scripts/rag_offline.py export --model all-minilm:22m` |
| Import it on the target machine | `python scripts/rag_offline.py import` |
| Report missing components | `python scripts/rag_offline.py preflight` → `rag_status.json` |
| Rebuild the index | `python -m agent.rag_semantic build` |
| Example query | `python -m agent.rag_semantic search "unsafe copy into fixed size buffer"` |
| Disable RAG | `run.ps1 -NoRag` or `VULN_AGENT_DISCOVERY_RAG=0` |

> **Offline scope:** `vendor/ollama/all-minilm-22m.zip` carries only the embedding model. Ollama itself
> and the Qwen analysis model must be available on the target machine. A missing model is never hidden:
> `preflight` reports it through its exit code and the `errors` field of `rag_status.json`.

## Running individual tools

```powershell
.\.venv\Scripts\python.exe analysis\scan.py examples\                                  # findings.json + functions.json
.\.venv\Scripts\python.exe analysis\scan.py examples\ --no-context                     # without call-chain context
.\.venv\Scripts\python.exe analysis\evaluate.py functions.json --src examples\ --lang java   # measure against labels
.\.venv\Scripts\python.exe -m unittest discover -s tests -v                             # unit tests
```

On Linux use `.venv/bin/python` and forward slashes. `scan.py` looks for Cppcheck in
`vendor/tools/cppcheck` first, then on `PATH`. The output on `examples/` is byte-for-byte identical on
Windows and Linux (UTF-8, LF line endings, paths always with `/`).

**Labels.** Test files mark expected results with end-of-line comments: `// VULN` (a real
vulnerability that must be found), `// VULN CWE-89` (with the expected CWE) and `// SAFE` (must not be
reported). `analysis/evaluate.py` counts detections, misses and false alarms from these labels; an
unlabelled line with a finding also counts as a false alarm.

## Repository layout

| Path | Contents |
|---|---|
| `analysis/` | Static analysis: `scan.py`, C rules `patterns.py`, Java / C# rules `taint_engine.py`, `java_rules.py`, `csharp_rules.py`, `code_patterns.py`, call resolution `call_targets.py`, constant folding `const_flow.py`, context `context.py`, evaluation `evaluate.py` |
| `agent/` | Model layer: verification (`run.py`), discovery (`discovery.py`), RAG (`rag.py`, `rag_semantic.py`), report (`report.py`) |
| `data/cwe/` | CWE records and the prebuilt embedding index |
| `scripts/` | `rag_offline.py` (package / import / verify the embedding model), `build_rag_zip.py` |
| `tests/` | Unit tests, `tests/independent/` labelled evaluation set, performance test |
| `examples/` | Intentionally vulnerable sample code labelled with `// VULN` / `// SAFE` |
| `vendor/` | Offline installation packages: `debs/` and `wheels/` (Linux), `windows/` (Python installer, Cppcheck MSI, wheels, `SHA256SUMS`), `ollama/` (embedding model). `vendor/tools/` is created during setup and is not committed |
| `docs/` | Documentation |
| `run.ps1`, `setup_offline.ps1`, `setup_offline.sh` | Entry points |

## Documentation

- [docs/HOW_TO_IMPLEMENT_RAG.md](docs/HOW_TO_IMPLEMENT_RAG.md): RAG tutorial (deliverable)
- [docs/PROJE_RAPORU.pdf](docs/PROJE_RAPORU.pdf): project report (English)
- [docs/RAG_AB_RESULTS.md](docs/RAG_AB_RESULTS.md): RAG A/B measurement
- [docs/RAG_OFFLINE.md](docs/RAG_OFFLINE.md): offline RAG installation summary
- [docs/ARAYUZ.md](docs/ARAYUZ.md): finding format and rule table (Turkish)
- [docs/DURUM.md](docs/DURUM.md): development log, all measurements and known limitations (Turkish)
- [docs/RAMAZAN_MODEL.md](docs/RAMAZAN_MODEL.md), [docs/SEVDE_DOGRULAMA.md](docs/SEVDE_DOGRULAMA.md):
  model and validation guides (Turkish)

## Known limitations

- A hash algorithm name read from a configuration file cannot be judged statically.
- When a wrapper class's source code is not part of the scanned project, values read through it are
  treated as user input, which can cause false alarms if they are actually constants.
- Data flow through another class's static fields and through serialisation is not tracked.
- Model discovery is noisy (precision around 47-49%); its findings are listed separately at medium
  priority.
- On a 4 GB GPU, `qwen2.5-coder:7b` runs partly on the CPU, so full runs on large projects take hours.
  `-NoModel` gives the static report in seconds.

## License

Released under the [MIT License](LICENSE).
