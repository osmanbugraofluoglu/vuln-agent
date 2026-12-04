"""Create professor-facing rag.zip from the full vuln-agent repository root."""
from pathlib import Path
from zipfile import ZipFile, ZIP_DEFLATED

ROOT = Path(__file__).resolve().parents[1]
FILES = [
    'agent/__init__.py', 'agent/config.py', 'agent/rag.py', 'agent/rag_semantic.py',
    'agent/discovery.py', 'agent/llm.py',
    'data/cwe/cwe_records.json', 'data/cwe/embeddings_index.json',
    'vendor/ollama/all-minilm-22m.zip',
    'scripts/rag_offline.py', 'docs/RAG_OFFLINE.md',
    'docs/RAG_AB_RESULTS.md',
    'README.md', 'LICENSE', 'rag_status.json',
]

# Discovery demosu icin gerekli moduller ve ornek kod.
FILES += [
    p.relative_to(ROOT).as_posix()
    for p in sorted((ROOT / "analysis").glob("*.py"))
]

FILES += [
    "tests/independent/csharp/ExtendedWebCases.cs",
    "requirements.txt",
    "requirements-windows.txt",
]

# Windows ve Linux icin offline Python kutuphaneleri.
for folder in ("vendor/windows/wheels", "vendor/wheels"):
    FILES += [
        p.relative_to(ROOT).as_posix()
        for p in sorted((ROOT / folder).glob("*.whl"))
    ]

# Bu rapor bilgisayara ozeldir; hedefte yeniden uretilmeli.
FILES.remove("rag_status.json")

missing = [p for p in FILES if not (ROOT / p).is_file()]
if missing:
    raise SystemExit('Missing files (complete offline bundle first): ' + ', '.join(missing))
import json
status = json.loads((ROOT / 'rag_status.json').read_text(encoding='utf-8'))
if status.get('rag_status') != 'ready':
    raise SystemExit('RAG preflight unavailable: fix rag_status.json errors first')
with ZipFile(ROOT / 'rag.zip', 'w', ZIP_DEFLATED, compresslevel=1) as bundle:
    for p in FILES:
        bundle.write(ROOT / p, p)
    bundle.write(ROOT / 'docs/RAG_OFFLINE.md', 'HOW_TO_IMPLEMENT_RAG.md')
print('OK: rag.zip created with HOW_TO_IMPLEMENT_RAG.md and offline model archive')
