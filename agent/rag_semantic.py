
"""CWE chunking, embedding ve anlamsal arama."""

import argparse
import hashlib
import json
import math
import operator
import os
import textwrap
import urllib.request

from agent.config import OLLAMA_URL
from agent.rag import DATA_FILE
from functools import lru_cache
from pathlib import Path

MODEL = os.getenv("VULN_AGENT_EMBED_MODEL", "all-minilm:22m")

INDEX_FILE = DATA_FILE.parent / "embeddings_index.json"
PARTIAL_FILE = DATA_FILE.parent / "embeddings_index.partial.json"

CHUNK_CHARS = 600
BATCH_SIZE = 16


def cwe_sha256(path=DATA_FILE):
    """CWE kaynağının satır sonundan bağımsız SHA-256 özeti (CRLF -> LF normalize edilir).

    Windows'ta git autocrlf ile çıkan kopya (CRLF), GitHub ZIP'i / WSL / rag.zip (LF) aynı
    özeti vermeli; yoksa aynı içerik için "Indeks uyumsuz" hatası çıkar. Hem indeks üretimi /
    arama hem scripts/rag_offline.py preflight bunu kullanır.
    """
    data = Path(path).read_bytes().replace(b"\r\n", b"\n")
    return hashlib.sha256(data).hexdigest()


def source_hash():
    return cwe_sha256(DATA_FILE)


def split_text(raw):
    text = " ".join(str(raw).split())
    if not text:
        return []

    return textwrap.wrap(
        text,
        width=CHUNK_CHARS,
        break_long_words=False,
        break_on_hyphens=False,
    )


def make_chunks(records):
    chunks = []

    for record in records:
        sections = [
            ("definition", record.get("description", "")),
            ("details", record.get("extended_description", "")),
        ]

        sections += [
            ("mitigation", m)
            for m in record.get("mitigations", [])[:2]
        ]

        for section, value in sections:
            for part, content in enumerate(split_text(value), 1):
                chunks.append({
                    "id": record["id"],
                    "name": record["name"],
                    "section": section,
                    "part": part,
                    "source": record.get("source", ""),
                    "text": (
                        f"{record['id']} {record['name']} "
                        f"— {section}: {content}"
                    ),
                })

    return chunks


def embed(texts):
    payload = json.dumps({
        "model": MODEL,
        "input": texts,
    }).encode("utf-8")

    request = urllib.request.Request(
        f"{OLLAMA_URL}/api/embed",
        data=payload,
        headers={"Content-Type": "application/json"},
        method="POST",
    )

    with urllib.request.urlopen(request, timeout=180) as response:
        vectors = json.load(response).get("embeddings", [])

    if len(vectors) != len(texts) or any(not v for v in vectors):
        raise RuntimeError("Ollama embedding cevabi gecersiz")

    return vectors


def unit(vector):
    magnitude = math.sqrt(
        sum(float(x) ** 2 for x in vector)
    )

    if magnitude == 0:
        raise ValueError("Sifir uzunluklu embedding")

    return [
        round(float(x) / magnitude, 7)
        for x in vector
    ]


def save_json(path, payload):
    temporary = path.with_name(path.name + ".tmp")

    temporary.write_text(
        json.dumps(
            payload,
            ensure_ascii=False,
            separators=(",", ":"),
        ),
        encoding="utf-8",
    )

    temporary.replace(path)


def build_index():
    records = json.loads(
        DATA_FILE.read_text(encoding="utf-8")
    )

    chunks = make_chunks(records)
    fingerprint = source_hash()
    completed = []

    # Yarida kesilen indeksleme islemine devam et.
    if PARTIAL_FILE.exists():
        partial = json.loads(
            PARTIAL_FILE.read_text(encoding="utf-8")
        )

        prior = partial.get("chunks", [])

        if (
            partial.get("model") != MODEL
            or partial.get("cwe_sha256") != fingerprint
            or len(prior) > len(chunks)
            or any(
                x["text"] != y["text"]
                for x, y in zip(prior, chunks)
            )
        ):
            raise RuntimeError(
                "Kismi indeks uyumsuz; dosyayi kontrol et"
            )

        completed = prior
        print(
            f"Kaydedilen noktadan devam: "
            f"{len(completed)}/{len(chunks)}"
        )

    print(
        f"CWE: {len(records)} | Chunk: {len(chunks)}"
    )

    for start in range(
        len(completed), len(chunks), BATCH_SIZE
    ):
        batch = chunks[start:start + BATCH_SIZE]

        vectors = embed([
            item["text"] for item in batch
        ])

        for item, vector in zip(batch, vectors):
            completed.append({
                **item,
                "vector": unit(vector),
            })

        print(
            f"Embedding: {len(completed)}/{len(chunks)}",
            flush=True,
        )

        # Ara kayit: hata olursa bastan baslamayalim.
        if len(completed) % (BATCH_SIZE * 8) == 0:
            save_json(PARTIAL_FILE, {
                "model": MODEL,
                "cwe_sha256": fingerprint,
                "chunks": completed,
            })

    payload = {
        "model": MODEL,
        "cwe_sha256": fingerprint,
        "chunks": completed,
    }

    save_json(INDEX_FILE, payload)
    PARTIAL_FILE.unlink(missing_ok=True)

    print(f"Tamamlandi: {INDEX_FILE}")

@lru_cache(maxsize=1)
def load_index_cached(mtime_ns, file_size):
    """Indeksi bellekten kullan; dosya degisirse yenile."""
    return json.loads(
        INDEX_FILE.read_text(encoding="utf-8")
    )


def search(query, top_k=3):
    if not INDEX_FILE.exists():
        raise FileNotFoundError(
            "Indeks yok. Once build calistir."
        )

    index_stat = INDEX_FILE.stat()

    index = load_index_cached(
        index_stat.st_mtime_ns,
        index_stat.st_size
    )

    if (
        index.get("model") != MODEL
        or index.get("cwe_sha256") != source_hash()
    ):
        raise RuntimeError(
            "Indeks uyumsuz. Yeniden olustur."
        )

    query_vector = unit(embed([query])[0])
    scored = []

    for chunk in index["chunks"]:
        vector = chunk["vector"]

        if len(vector) != len(query_vector):
            raise RuntimeError(
                "Embedding boyutlari uyusmuyor"
            )

        similarity = sum(
            a * b
            for a, b in zip(query_vector, vector)
        )

        scored.append((similarity, chunk))

    scored.sort(
        key=lambda pair: pair[0],
        reverse=True,
    )

    results = []
    seen = set()

    for similarity, chunk in scored:
        if chunk["id"] in seen:
            continue

        seen.add(chunk["id"])

        results.append({
            "id": chunk["id"],
            "name": chunk["name"],
            "section": chunk["section"],
            "text": chunk["text"],
            "source": chunk["source"],
            "score": round(similarity, 4),
        })

        if len(results) >= top_k:
            break

    return results


def search_many(queries, top_k=3):
    """Birden çok sorgu için search() ile aynı sonuç biçimi (sorgu sırasıyla liste listesi).

    İndeks bir kez yüklenir ve kontrol edilir; sorgular BATCH_SIZE'lık gruplarla embed edilir.
    Rapor (agent/report.py) her bulgu için bunu kullanır: bulgu başına ayrı search() çağrısı
    yüzlerce bulguda dakikalar sürer.
    """
    if not INDEX_FILE.exists():
        raise FileNotFoundError("Indeks yok. Once build calistir.")
    index_stat = INDEX_FILE.stat()
    index = load_index_cached(index_stat.st_mtime_ns, index_stat.st_size)
    if index.get("model") != MODEL or index.get("cwe_sha256") != source_hash():
        raise RuntimeError("Indeks uyumsuz. Yeniden olustur.")

    chunks = index["chunks"]
    vectors = [chunk["vector"] for chunk in chunks]
    mul = operator.mul
    out = []
    for start in range(0, len(queries), BATCH_SIZE):
        batch = list(queries[start:start + BATCH_SIZE])
        for raw in embed(batch):
            query_vector = unit(raw)
            if len(query_vector) != len(vectors[0]):
                raise RuntimeError("Embedding boyutlari uyusmuyor")
            scored = sorted(
                ((sum(map(mul, query_vector, v)), i) for i, v in enumerate(vectors)),
                reverse=True,
            )
            results, seen = [], set()
            for similarity, i in scored:
                chunk = chunks[i]
                if chunk["id"] in seen:
                    continue
                seen.add(chunk["id"])
                results.append({
                    "id": chunk["id"],
                    "name": chunk["name"],
                    "section": chunk["section"],
                    "text": chunk["text"],
                    "source": chunk["source"],
                    "score": round(similarity, 4),
                })
                if len(results) >= top_k:
                    break
            out.append(results)
    return out


def main():
    parser = argparse.ArgumentParser()

    parser.add_argument(
        "action",
        choices=["chunks", "build", "search"],
    )

    parser.add_argument(
        "query",
        nargs="?",
    )

    args = parser.parse_args()

    if args.action == "chunks":
        records = json.loads(
            DATA_FILE.read_text(encoding="utf-8")
        )
        chunks = make_chunks(records)

        print(
            f"CWE kaydi: {len(records)} | "
            f"Chunk: {len(chunks)}"
        )

        print(json.dumps(
            chunks[:2],
            indent=2,
            ensure_ascii=False,
        ))

    elif args.action == "build":
        build_index()

    else:
        if not args.query:
            parser.error("search icin sorgu gir")

        print(json.dumps(
            search(args.query),
            indent=2,
            ensure_ascii=False,
        ))


if __name__ == "__main__":
    main()
