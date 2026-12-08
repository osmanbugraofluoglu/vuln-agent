"""Offline Ollama model bundle and RAG readiness check.

Requires only Python's standard library. Run from the repository root.
"""

import argparse
import hashlib
import json
import os
import re
import shutil
import sys
import tempfile
import urllib.error
import urllib.request
import zipfile
from datetime import datetime, timezone
from pathlib import Path

DEFAULT_MODEL = 'all-minilm:22m'
ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:  # python scripts/rag_offline.py: agent paketi bulunabilsin
    sys.path.insert(0, str(ROOT))
from agent.rag_semantic import cwe_sha256  # noqa: E402  (indeksle aynı, satır sonundan bağımsız özet)
DIGEST = re.compile(r'^sha256:([0-9a-f]{64})$')
MODEL_NAME = re.compile(r'^[A-Za-z0-9_.-]+(?:/[A-Za-z0-9_.-]+)?:[A-Za-z0-9_.-]+$')


def store_path(explicit=None):
    if explicit:
        return Path(explicit).expanduser().resolve()
    if os.environ.get('OLLAMA_MODELS'):
        return Path(os.environ['OLLAMA_MODELS']).expanduser().resolve()
    if os.name == 'nt':
        return Path.home() / '.ollama' / 'models'
    # Linux service installs commonly run as user 'ollama'. Pass --store if necessary.
    return Path.home() / '.ollama' / 'models'


def manifest_rel(model):
    if not MODEL_NAME.fullmatch(model):
        raise ValueError('Model reference must look like all-minilm:22m')
    full, tag = model.rsplit(':', 1)
    namespace, name = full.split('/', 1) if '/' in full else ('library', full)
    return Path('manifests') / 'registry.ollama.ai' / namespace / name / tag


def parse_manifest(data):
    manifest = json.loads(data)
    layers = [manifest.get('config', {})] + manifest.get('layers', [])
    blobs = {}
    for layer in layers:
        digest = layer.get('digest', '')
        match = DIGEST.fullmatch(digest)
        if not match:
            raise ValueError(f'Unexpected Ollama manifest digest: {digest!r}')
        blobs['sha256-' + match.group(1)] = int(layer.get('size', -1))
    if not blobs:
        raise ValueError('No blobs found in manifest')
    return blobs


def sha256_stream(stream):
    h = hashlib.sha256()
    size = 0
    while True:
        chunk = stream.read(1024 * 1024)
        if not chunk:
            break
        h.update(chunk)
        size += len(chunk)
    return h.hexdigest(), size


def validate_blob(path, expected_name, expected_size):
    if not path.is_file():
        raise FileNotFoundError(f'Missing model blob: {path}')
    with path.open('rb') as handle:
        digest, size = sha256_stream(handle)
    if digest != expected_name[7:] or size != expected_size:
        raise ValueError(f'Corrupt model blob: {path} ({size} bytes)')


def export_model(args):
    root = store_path(args.store)
    rel = manifest_rel(args.model)
    source = root / rel
    if not source.is_file():
        raise FileNotFoundError(f'Model manifest not found: {source}; check OLLAMA_MODELS')
    manifest = source.read_bytes()
    blobs = parse_manifest(manifest)
    out = Path(args.output)
    out.parent.mkdir(parents=True, exist_ok=True)
    # Validate sources before writing the archive.
    for name, size in blobs.items():
        validate_blob(root / 'blobs' / name, name, size)
    with zipfile.ZipFile(out, 'w', compression=zipfile.ZIP_DEFLATED, compresslevel=1) as archive:
        archive.writestr('BUNDLE_META.json', json.dumps({'model': args.model}, indent=2))
        archive.writestr('models/' + rel.as_posix(), manifest)
        for name in sorted(blobs):
            archive.write(root / 'blobs' / name, arcname='models/blobs/' + name)
    print(f'Exported {args.model}: {len(blobs)} blobs -> {out} ({out.stat().st_size:,} bytes)')


def import_model(args):
    root = store_path(args.store)
    with zipfile.ZipFile(args.archive, 'r') as archive:
        meta = json.loads(archive.read('BUNDLE_META.json'))
        model = meta['model']
        rel = manifest_rel(model)
        manifest = archive.read('models/' + rel.as_posix())
        blobs = parse_manifest(manifest)
        # Stage files one by one; only create manifest after all verified blobs are present.
        target_dir = root / 'blobs'
        target_dir.mkdir(parents=True, exist_ok=True)
        for name, size in blobs.items():
            target = target_dir / name
            if target.exists():
                validate_blob(target, name, size)
                continue
            fd, temp = tempfile.mkstemp(dir=target_dir, prefix='.import-')
            try:
                with os.fdopen(fd, 'wb') as out, archive.open('models/blobs/' + name) as inp:
                    shutil.copyfileobj(inp, out)
                validate_blob(Path(temp), name, size)
                os.replace(temp, target)
            finally:
                if os.path.exists(temp):
                    os.remove(temp)
        destination = root / rel
        destination.parent.mkdir(parents=True, exist_ok=True)
        destination.write_bytes(manifest)
    print(f'Imported {model} into {root} ({len(blobs)} blobs). Run: ollama list')


def verify_model(args):
    root = store_path(args.store)
    source = root / manifest_rel(args.model)
    blobs = parse_manifest(source.read_bytes())
    for name, size in blobs.items():
        validate_blob(root / 'blobs' / name, name, size)
    print(f'OK: {args.model}, {len(blobs)} verified blobs at {root}')


def preflight(args):
    errors = []
    status = {
        'checked_at_utc': datetime.now(timezone.utc).isoformat(),
        'model': args.model,
        'ollama_url': args.ollama_url,
        'index': str(args.index),
        'cwe_source': str(args.cwe),
        'errors': errors,
    }
    try:
        with urllib.request.urlopen(args.ollama_url.rstrip('/') + '/api/tags', timeout=5) as r:
            models = json.load(r).get('models', [])
        names = [x.get('name') for x in models]
        status['installed_models'] = names
        if args.model not in names:
            errors.append(f'Embedding model not installed: {args.model} (no automatic download)')
        else:
            payload = json.dumps({'model': args.model, 'input': ['offline RAG check']}).encode('utf-8')
            request = urllib.request.Request(
                args.ollama_url.rstrip('/') + '/api/embed', data=payload,
                headers={'Content-Type': 'application/json'}, method='POST',
            )
            try:
                with urllib.request.urlopen(request, timeout=60) as r:
                    vectors = json.load(r).get('embeddings', [])
                if not vectors or not vectors[0]:
                    errors.append('Embedding API returned no vector')
                else:
                    status['embedding_dimensions'] = len(vectors[0])
            except (OSError, ValueError, KeyError, TypeError) as exc:
                errors.append(f'Embedding request failed: {type(exc).__name__}: {exc}')
    except (OSError, ValueError) as exc:
        errors.append(f'Ollama unavailable: {type(exc).__name__}: {exc}')

    index = ROOT / args.index
    source = ROOT / args.cwe
    if not source.is_file():
        errors.append(f'CWE database missing: {source}')
    if not index.is_file():
        errors.append(f'Embedding index missing: {index}; run python -m agent.rag_semantic build')
    if source.is_file() and index.is_file():
        try:
            idx = json.loads(index.read_text(encoding='utf-8'))
            actual_sha = cwe_sha256(source)
            if idx.get('model') != args.model:
                errors.append(f'Index model mismatch: {idx.get("model")!r} != {args.model!r}')
            if idx.get('cwe_sha256') != actual_sha:
                errors.append('CWE source hash differs from embedding index; rebuild index')
            status['index_chunks'] = len(idx.get('chunks', []))
        except (OSError, ValueError, TypeError) as exc:
            errors.append(f'Invalid embedding index: {type(exc).__name__}: {exc}')
    status['rag_status'] = 'ready' if not errors else 'unavailable'
    target = ROOT / args.report
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(json.dumps(status, indent=2, ensure_ascii=False), encoding='utf-8')
    print(f'RAG {status["rag_status"].upper()} -> {target}')
    for err in errors:
        print('ERROR:', err, file=sys.stderr)
    return 0 if not errors else 1


def main():
    parser = argparse.ArgumentParser(description='Bundle Ollama models and report offline RAG readiness')
    commands = parser.add_subparsers(dest='command', required=True)
    exp = commands.add_parser('export', help='Export model manifest + verified blobs into a zip')
    exp.add_argument('--model', default=DEFAULT_MODEL)
    exp.add_argument('--output', default='vendor/ollama/all-minilm-22m.zip')
    exp.add_argument('--store', help='Ollama model store (overrides OLLAMA_MODELS)')
    imp = commands.add_parser('import', help='Install model from zip, without network')
    imp.add_argument('--archive', default='vendor/ollama/all-minilm-22m.zip')
    imp.add_argument('--store')
    ver = commands.add_parser('verify', help='Verify local model blobs by SHA-256')
    ver.add_argument('--model', default=DEFAULT_MODEL)
    ver.add_argument('--store')
    pre = commands.add_parser('preflight', help='Write explicit RAG status JSON (no pull)')
    pre.add_argument('--model', default=os.getenv('VULN_AGENT_EMBED_MODEL', DEFAULT_MODEL))
    pre.add_argument('--ollama-url', default=os.getenv('VULN_AGENT_OLLAMA_URL', 'http://127.0.0.1:11434'))
    pre.add_argument('--index', default='data/cwe/embeddings_index.json')
    pre.add_argument('--cwe', default='data/cwe/cwe_records.json')
    pre.add_argument('--report', default='rag_status.json')
    args = parser.parse_args()
    try:
        if args.command == 'export':
            export_model(args)
        elif args.command == 'import':
            import_model(args)
        elif args.command == 'verify':
            verify_model(args)
        else:
            return preflight(args)
    except (OSError, ValueError, KeyError, zipfile.BadZipFile) as exc:
        print(f'ERROR: {type(exc).__name__}: {exc}', file=sys.stderr)
        return 1
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
