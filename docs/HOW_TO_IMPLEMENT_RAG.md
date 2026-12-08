# HOW TO IMPLEMENT RAG — Offline Agentic AI Security Analyzer

**Proje:** `vuln-agent`  
**Kapsam:** CWE bilgi tabanından yerel embedding indeksi oluşturma, kodla ilişkili referansları getirme ve Qwen'e yardımcı bağlam olarak verme  
**Çalışma şekli:** İnternetsiz; Ollama ve gereken modeller hedef bilgisayarda önceden bulunur veya önceden hazırlanmış arşivlerden yüklenir  
**Doğrulanan ortam:** Windows CMD, Python, yerel Ollama; Ubuntu WSL için eşdeğer komutlar aşağıdadır.

> **Bu belge uygulamanın nasıl kurulduğunu ve nasıl çalıştırıldığını anlatır.** Yalnızca kurulumu içeren `docs/RAG_OFFLINE.md` dosyasının yerine geçmek üzere hazırlanmıştır. Alttaki A/B sonuçları 2–3 Aralık 2026'da kaydedilmiş gerçek koşulara aittir; model çıktıları tekrar çalıştırıldığında birebir aynı olmak zorunda değildir.

## 1. RAG nedir? Bizim projede ne işe yarar?

**RAG (Retrieval-Augmented Generation)**, dil modeline yalnızca kendi öğrendiği bilgileri kullandırmak yerine, soruyla ilgili harici belgeleri de çalışma sırasında sağlamaktır. Bizim harici bilgi kaynağımız MITRE CWE kayıtlarıdır. CWE kayıtları güvenlik zayıflıklarının açıklamalarını ve önlemlerini içerir.

```text
C/Java/C# kaynak kodu
    │
    ▼
Discovery: fonksiyon ve kod bağlamını çıkar
    │
    ▼
RAG arama sorgusu oluştur (kod/ilgili işlemler)
    │
    ▼
all-minilm:22m → sorgu embedding'i (vektör)
    │
    ▼
CWE embedding indeksinde kosinüs benzerliği
    │
    ▼
En ilişkili top-k CWE referansını getir (Discovery: k=2)
    │
    ▼
Qwen 2.5 Coder 7B prompt'una 'reference only, not proof' olarak ekle
    │
    ▼
Qwen kaynak kodu inceler → satır, kod kanıtı, açıklama, varsa CWE
    │
    ▼
Discovery son işleme/raporlama
```

**Temel ayrım:** RAG'in `CWE-89` getirmesi SQL Injection bulunduğunun kanıtı değildir. **Açık tespiti**, girdinin hangi işleme ulaştığına ve mevcut korumalara dayanır. CWE numarası yardımcı sınıflandırmadır; projenin asıl hedefi gerçek açığı ve kod kanıtını bulmaktır.

Kullanılan temel dosyalar:

| Dosya | İşlev |
|---|---|
| `data/cwe/cwe_records.json` | 984 CWE kaydı; açıklamalar ve önlemler |
| `agent/rag_semantic.py` | Parçalama, `/api/embed`, indeksleme ve benzerlik araması |
| `data/cwe/embeddings_index.json` | Hazır vektör indeksi (kaydedilen koşuda 2.569 parça) |
| `agent/discovery.py` | Koddan sorgu oluşturma, top-k referansı prompt'a ekleme ve bulgu üretme |
| `agent/rag.py` | CWE kayıtlarına doğrudan erişim ve diğer RAG akışları |
| `scripts/rag_offline.py` | Offline model `export`/`import`/`verify` ve `preflight` |
| `docs/RAG_AB_RESULTS.md` | Tam A/B sonuç raporu |

## 2. CWE kayıtlarını parçalara ayırma (chunking)

Kaynak veri `data/cwe/cwe_records.json` içinde JSON listesi şeklindedir. Her kaydın `id`, `name`, `description`, `extended_description`, `mitigations`, `source` alanları bulunabilir.

Parçalama `agent/rag_semantic.py` içindeki `split_text()` ve `make_chunks()` ile yapılır. Ayarlar:

| Ayar | Değer |
|---|---|
| Parça boyu | `CHUNK_CHARS = 600` karakter (token değil) |
| Örtüşme (overlap) | Yok — komşu parçaların metni tekrarlanmaz |
| Kayıt başına bölümler | tanım (`description`) + ayrıntı (`extended_description`) + ilk 2 önlem (`mitigations[:2]`) |
| Embedding grubu | `BATCH_SIZE = 16` parça / istek |
| Sonuç | 984 CWE kaydı → 2.569 parça |

Yöntem:

1. Bir CWE kaydının **tanımını**, **ayrıntılı açıklamasını** ve **ilk iki önlemini** ayrı bölümler olarak ele al; boş bölüm parça üretmez.
2. Bölüm metnindeki boşlukları tek boşluğa indir ve **en fazla 600 karakterlik** parçalara ayır (sözcük ortasından bölmeden).
3. Her parçaya CWE kimliği, başlığı, bölüm türü, parça sırası ve kaynak bağlantısını ekle; embedding'e giden `text`, kimlik + başlık + bölüm adıyla başlar.

`agent/rag_semantic.py`'deki gerçek kod:

```python
CHUNK_CHARS = 600
BATCH_SIZE = 16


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
```

**Neden bu seçim?** Tanım, ayrıntı ve önlemler farklı soru tiplerine yanıt verir; ayrı parçalanmaları daha hedefli erişim sağlar. 600 karakterlik kısa parçalar küçük embedding modelinin bağlamını gereksiz uzatmaz. Örtüşme olmadığı için parça sınırına denk gelen bir ilişki iki parçaya bölünebilir. Çok uzun, bölünemeyen bir sözcük varsa `textwrap` 600 sınırını aşabilir; bu bir üst hedeftir, kesin uzunluk garantisi değildir.

**Parça sayısını ve ilk iki parçayı görmek** (model gerektirmez):

```cmd
.\.venv\Scripts\python.exe -m agent.rag_semantic chunks
```

Bu makinedeki çıktının ilk satırı:

```text
CWE kaydi: 984 | Chunk: 2569
```

Ardından ilk iki parça JSON olarak yazdırılır.

## 3. Ollama embedding çağrısı: `/api/embed`

Embedding, metni sayısal bir vektöre dönüştürür. Bizim yerel embedding modelimiz **`all-minilm:22m`**; testte dönen vektörün boyutu **384** olarak doğrulanmıştır. Embedding ve Qwen **ayrı modellerdir**.

### 3.1 cURL (Ubuntu WSL / Linux terminali)

```bash
curl -sS http://127.0.0.1:11434/api/embed \
  -H 'Content-Type: application/json' \
  -d '{"model":"all-minilm:22m","input":["unsafe copy into fixed size buffer"]}'
```

### 3.2 cURL (Windows CMD)

Windows CMD'de JSON kaçış sorunlarını önlemek için önce istek gövdesini dosyaya yazın:

```cmd
echo {"model":"all-minilm:22m","input":["unsafe copy into fixed size buffer"]} > embed_payload.json
curl.exe -sS http://127.0.0.1:11434/api/embed -H "Content-Type: application/json" --data-binary "@embed_payload.json"
```

Yanıtın `embeddings` alanında sayı dizileri olur. Bu komut uzun bir 384 elemanlı liste yazdırır; JSON'daki sayıları elle kullanmak gerekmez. Deneme sonrasında `embed_payload.json` silinebilir.

### 3.3 Python — yalnızca standart kütüphane

Aşağıdaki kodu örneğin `embed_demo.py` adıyla kaydedip çalıştırın (Windows: `.\.venv\Scripts\python.exe embed_demo.py`, WSL: `.venv/bin/python embed_demo.py`):

```python
import json
import urllib.request

url = "http://127.0.0.1:11434/api/embed"
payload = {"model": "all-minilm:22m", "input": ["unsafe copy into fixed size buffer"]}
request = urllib.request.Request(
    url,
    data=json.dumps(payload).encode("utf-8"),
    headers={"Content-Type": "application/json"},
    method="POST",
)
with urllib.request.urlopen(request, timeout=180) as response:
    vectors = json.load(response)["embeddings"]
print("Embedding dimensions:", len(vectors[0]))
print("First 5 values:", vectors[0][:5])
```

**Çalışma mantığı:** `agent/rag_semantic.py` içindeki `embed(texts)` aynı API'ye bir veya birden çok metin gönderir. İndeksleme sırasında parçalar **16'lık gruplarla** (`BATCH_SIZE = 16`) gönderilir; 2.569 parça için 161 istek yapılır. Gruplama API isteklerinin sayısını azaltır.

Resmî API belgesi: https://docs.ollama.com/api/embed

## 4. Vektör indeksini oluşturma ve formatı

Depo kökünden:

**Windows CMD:**

```cmd
set VULN_AGENT_EMBED_MODEL=all-minilm:22m
.\.venv\Scripts\python.exe -m agent.rag_semantic build
```

**Ubuntu WSL:**

```bash
export VULN_AGENT_EMBED_MODEL=all-minilm:22m
.venv/bin/python -m agent.rag_semantic build
```

Bu komut kodda bulunan `build_index()` yolunu çalıştırır:

1. CWE JSON dosyasını oku ve parçala.
2. Her parça için yerel Ollama embedding'i üret.
3. Vektörleri **L2-normalize et** (birim uzunluğa getir).
4. `data/cwe/embeddings_index.json` dosyasını yaz.
5. İndekste model adı ve CWE kaynak dosyasının SHA-256 hash'ini sakla; uyumsuzsa arama sırasında yeniden oluşturma gerektiğini bildir.

**Gerçek koşu:** İndeksleme **2.569/2.569 parçada** tamamlandı. Komut önce `CWE: 984 | Chunk: 2569`, her grupta `Embedding: 16/2569` … `Embedding: 2569/2569` ilerleme satırını, sonunda `Tamamlandi: <yol>\data\cwe\embeddings_index.json` satırını yazar. Her 128 parçada bir `embeddings_index.partial.json` ara kaydı alınır; komut yarıda kesilirse tekrar çalıştırıldığında kaldığı yerden devam eder.

Depodaki hazır indeksi kontrol etmek (model gerektirmez):

```cmd
.\.venv\Scripts\python.exe -c "import json; d=json.load(open('data/cwe/embeddings_index.json',encoding='utf-8')); c=d['chunks']; print(d['model'], len(c), len(c[0]['vector']))"
```

Çıktı:

```text
all-minilm:22m 2569 384
```

İndeks yapısının **şematik ve kısaltılmış** örneği (vektörün tamamı gösterilmemiştir):

```json
{
  "model": "all-minilm:22m",
  "cwe_sha256": "<cwe_records.json dosyasinin gercek SHA-256 degeri>",
  "chunks": [
    {
      "id": "CWE-120",
      "name": "Buffer Copy without Checking Size of Input",
      "source": "https://cwe.mitre.org/data/definitions/120.html",
      "section": "definition",
      "part": 1,
      "text": "CWE-120 ...",
      "vector": [0.0123, -0.0456]
    }
  ]
}
```

**Not:** Buradaki `vector` değerleri örnek amaçlıdır; gerçek kayıtta 384 sayısal değer bulunur. CWE kaydı ve model değişmediyse hazır indeks kullanılabilir, her çalıştırmada 2.569 embedding tekrar hesaplanmaz.

## 5. Kosinüs benzerliği ve top-k araması

İki vektörün benzerliği:

\[
\operatorname{cos}(q,d)=\frac{q\cdot d}{\lVert q\rVert_2\lVert d\rVert_2}
\]

Vektörler önceden **normalize** edildiğinden bizim aramada bu hesap **noktasal çarpıma** indirgenir. `search()` indeksteki her parçayı skorlar, büyükten küçüğe sıralar, aynı CWE'nin yinelenen parçalarını eler ve ilk `top_k` farklı CWE kaydını döndürür.

Kısaltılmış arama kodu:

```python
def search_in_index(query_vector, chunks, top_k=3):
    scored = []
    for chunk in chunks:
        score = sum(a * b for a, b in zip(query_vector, chunk["vector"]))
        scored.append((score, chunk))
    scored.sort(key=lambda x: x[0], reverse=True)

    results, seen = [], set()
    for score, chunk in scored:
        if chunk["id"] in seen:
            continue
        seen.add(chunk["id"])
        results.append({"id": chunk["id"], "name": chunk["name"], "score": round(score, 4)})
        if len(results) == top_k:
            break
    return results
```

`query_vector` da `normalize(embed([query])[0])` ile hazırlanır. Projedeki `agent.rag_semantic.search()` bunu kendisi yapar; normalde doğrudan onu kullanın.

**Kopyala-yapıştır arama testi — Windows CMD veya WSL:**

```cmd
.\.venv\Scripts\python.exe -c "from agent.rag_semantic import search; print([(r['id'],r['score']) for r in search('unsafe copy into fixed size buffer',top_k=3)])"
```

**Gerçek çıktı (8 Aralık 2026, depodaki indeksle yeniden çalıştırıldı):**

```text
[('CWE-120', 0.7032), ('CWE-787', 0.5795), ('CWE-806', 0.5764)]
```

2–3 Aralık'ta başka bir makinedeki koşuda ikinci skor `0.5794` idi; sıralama aynıdır. Skorlar indeks, model ve Ollama sürümüne bağlıdır. `CWE-120` ilk sırada olması yalnızca **metinsel ilişkiyi** gösterir, analiz edilen kodda otomatik olarak açık olduğu anlamına gelmez.

## 6. RAG çıktısı Qwen prompt'una nasıl eklenir?

`agent/discovery.py` içindeki `semantic_context_for(unit)` genel olarak şunları yapar:

1. `code_context` içindeki `52 | ...` gibi satır numarası öneklerini arama sorgusundan çıkarır.
2. `build_rag_query(unit)` ile kod ve ilgili işlemlerden bir arama metni hazırlar.
3. `semantic_search(query, top_k=2)` ile CWE referanslarını getirir.
4. `id`, `name` ve kısa `text` alanlarını prompt'a ekler.
5. `VULN_AGENT_DISCOVERY_RAG=0` ise semantic RAG referanslarını eklemez; `1` ise ekler.

Akışın **sadeleştirilmiş** kod örneği:

```python
query = build_rag_query(unit)
matches = semantic_search(query, top_k=2)
rag_context = "\n".join(
    f"- {item['id']} {item['name']}: {item['text'][:300]}"
    for item in matches
)

prompt = f"""
You are a security auditor. Find REAL security vulnerabilities.
Retrieved CWE background (reference only, not proof):
{rag_context}
Use retrieved information only as background knowledge.
Report vulnerabilities only when source code provides evidence.
Source code:
{unit['code_context']}
Return ONLY JSON.
"""
```

Qwen'in beklenen bulgu şeması:

```json
{
  "bulgular": [
    {
      "satir": 18,
      "kod_kaniti": "strcpy(buf, input)",
      "cwe": "CWE-120",
      "aciklama": "Unbounded copy may overflow the destination buffer."
    }
  ]
}
```

**Bu JSON bir biçim örneğidir, arşivlenmiş gerçek model yanıtı değildir.** Hatalı veya korunan kodlar için beklenen biçim `{"bulgular": []}`'dir. Sistemin gerçek sonuçlarında son işleme, satır eşleştirme ve güvenli kodları eleme mantığı da bulunur.

### 6.1 RAG referansları raporda

`agent/report.py`, güvenlikle ilgili her bulgu için bulgunun mesajı ve satırının ±2 satırından
bir sorgu oluşturur ve `search_many()` ile (indeks bir kez yüklenir, sorgular 16'lık gruplarla
embed edilir) en ilgili 3 CWE kaydını getirir. Bunlar `rapor.html`'de **İlgili CWE (RAG)**
başlığında, `rapor.json`'da bulgu başına `rag_refs` alanında, raporun başında da RAG durumu
(`rag.durum`: `calisti` / `kapali` / `kullanilamadi`) olarak görünür. Referanslar önceliği ve
bulgunun CWE'sini değiştirmez; Ollama veya indeks yoksa rapor RAG'siz üretilir. `run.ps1 -NoRag`
(veya `-NoModel`) raporda da RAG'i kapatır. `examples/` üzerinde (434 güvenlikle ilgili bulgu)
ölçülen süre: 34 sn; 160 bulguda bulgunun kendi CWE'si ilk 3 referans içinde.

## 7. İnternetsiz kurulum — Windows

### 7.1 İnternet erişimi olan hazırlık bilgisayarında (bir defalık)

1. Resmî Ollama Windows kurulum dosyasını (`OllamaSetup.exe`) **önceden indirip** USB/offline ortama alın. Hedef bilgisayarda internet kullanmayın. Resmî yönerge: https://docs.ollama.com/windows
2. Kaynak bilgisayarda modeller yüklü olmalı (`ollama list`). Model eksikse **yalnızca hazırlık bilgisayarında**, internet varken `ollama pull qwen2.5-coder:7b` ve `ollama pull all-minilm:22m` çalıştırılabilir. Hedefte `ollama pull` kullanmayın.
3. Mevcut `vendor/ollama/all-minilm-22m.zip` embedding modelinin arşividir. Qwen hedefte zaten yüklü değilse ayrıca dışa aktarın:

```cmd
.\.venv\Scripts\python.exe scripts\rag_offline.py export --model qwen2.5-coder:7b --output vendor\ollama\qwen2.5-coder-7b.zip
```

Qwen arşivi büyük olabilir ve **mevcut `rag.zip` içinde bulunmaz**; ayrı taşınmalıdır. Ollama'nın kurulum programı da `rag.zip` içinde değildir.

### 7.2 İnternetsiz hedef Windows bilgisayarda

`OllamaSetup.exe` dosyasını kurun; CMD'de `ollama --version` ve `ollama list` kontrol edin. Proje köküne geçin. Ollama uygulaması çalışır durumda olmalı (yerel servis genellikle `127.0.0.1:11434`). Ardından:

```cmd
.\.venv\Scripts\python.exe scripts\rag_offline.py import --archive vendor\ollama\all-minilm-22m.zip
.\.venv\Scripts\python.exe scripts\rag_offline.py verify --model all-minilm:22m
```

Qwen daha önce kurulu değilse ve arşivi ayrıca getirdiyseniz:

```cmd
.\.venv\Scripts\python.exe scripts\rag_offline.py import --archive vendor\ollama\qwen2.5-coder-7b.zip
```

```cmd
ollama list
.\.venv\Scripts\python.exe scripts\rag_offline.py preflight
.\.venv\Scripts\python.exe -c "from agent.rag_semantic import search; print([(x['id'],x['score']) for x in search('unsafe copy into fixed size buffer',top_k=3)])"
```

**Gerçek Windows preflight çıktısı** (yol makineye göre değişir):

```text
RAG READY -> <proje kökü>\rag_status.json
```

**Gerçek import ve doğrulama çıktısı:**

```text
Imported all-minilm:22m into C:\Users\<kullanıcı>\.ollama\models (5 blobs). Run: ollama list
OK: all-minilm:22m, 5 verified blobs at C:\Users\<kullanıcı>\.ollama\models
```

Model zaten yüklüyse `import` mevcut dosyaları yalnızca doğrular, üzerine yazmaz.

Kontrol sonucu `rag_status.json` içindeki `rag_status` alanı `ready` olmalıdır. `preflight` embedding/Ollama/indeks kontrolüdür; **Qwen'in mevcut olduğunu ayrıca `ollama list` ile doğrulayın.** `rag_status.json` her hedef bilgisayarda yeniden üretilir; başka makinedeki raporu hazır/çalışır kanıtı saymayın.

**Özel model klasörü:** `OLLAMA_MODELS` ortam değişkeniyle farklı depo kullanılıyorsa `import`/`verify` için `--store "C:\...\models"` verin; bu dizin çalışan Ollama'nın gerçekten kullandığı model deposu olmalıdır.

## 8. İnternetsiz kurulum — Ubuntu WSL / Linux

**Önkoşul:** WSL Ubuntu ve projenin `.venv` ortamı (`setup_offline.sh`) önceden kurulmuş olmalı. Ollama Linux paketini (`ollama-linux-amd64.tar.zst`) resmî indirme adresinden **internetli hazırlık bilgisayarında** edinip hedefe kopyalayın. Bu bölüm x86-64 (amd64) içindir; ARM64 farklı arşiv ister. Resmî bilgi: https://docs.ollama.com/linux

WSL terminalinde, paketin bulunduğu dizinden:

```bash
sudo tar --zstd -xf ollama-linux-amd64.tar.zst -C /usr
ollama --version
```

Ollama servisiniz yoksa **birinci terminalde** çalıştırın:

```bash
ollama serve
```

Aynı WSL kullanıcısının açtığı **ikinci terminalde**, proje kökünden:

```bash
.venv/bin/python scripts/rag_offline.py import \
  --archive vendor/ollama/all-minilm-22m.zip \
  --store "$HOME/.ollama/models"
.venv/bin/python scripts/rag_offline.py verify \
  --model all-minilm:22m \
  --store "$HOME/.ollama/models"
```

Qwen modeli bu kullanıcıdaki Ollama sunucusunda yoksa ve **ayrı Qwen arşivini** getirdiyseniz:

```bash
.venv/bin/python scripts/rag_offline.py import \
  --archive vendor/ollama/qwen2.5-coder-7b.zip \
  --store "$HOME/.ollama/models"
```

```bash
ollama list
.venv/bin/python scripts/rag_offline.py preflight
.venv/bin/python -m agent.rag_semantic search 'unsafe copy into fixed size buffer'
```

**Önemli:** Ollama'yı `systemd` servisi olarak `ollama` kullanıcısı çalıştırıyorsa gerçek model yolu farklı olabilir (ör. `/usr/share/ollama/.ollama/models`). Bu durumda `--store` değerini **servisin kullandığı gerçek yola** göre ayarlayın; gerekirse dosya izinlerini servis sahibiyle uyumlu yönetin. Docker'da Ollama varsa model deposu container volume içindedir; Windows/WSL host deposu otomatik olarak ortak değildir. Hem Windows hem WSL Ollama sunucusunu aynı anda başlatmanız gerekmez: **Discovery hangi `OLLAMA_URL` adresine bağlanıyorsa modeller o sunucuda olmalıdır.**

**Python bağımlılıkları:** RAG indeksleme ve arama kodu standart kütüphaneyi kullanır; Discovery'nin diğer parser/statik analiz bağımlılıkları için projenin hazır offline wheel/kurulum adımlarını ayrıca uygulayın. Eğer gerekli Python wheel'leri pakette bulunmuyorsa hedef makinede bunların kurulabileceği varsayılmamalıdır.

## 9. Gerçek örnek çalıştırmalar (kopyala-yapıştır)

### 9.1 İndeksi sıfırdan üretmek

```cmd
.\.venv\Scripts\python.exe -m agent.rag_semantic build
```

Gerçek testte indeksin tamamı **2.569 parça** için üretilmiştir. Bu komut yerel Ollama'ya birden çok embedding çağrısı yapar. Hazır indeks zaten uyumluysa test gününde bunu yeniden çalıştırmak **zorunlu değildir**.

### 9.2 CWE araması ve skoru

```cmd
.\.venv\Scripts\python.exe -c "from agent.rag_semantic import search; print([(r['id'],r['score']) for r in search('unsafe copy into fixed size buffer',top_k=3)])"
```

**Gerçek çıktı:**

```text
[('CWE-120', 0.7032), ('CWE-787', 0.5795), ('CWE-806', 0.5764)]
```

### 9.3 Preflight

```cmd
.\.venv\Scripts\python.exe scripts\rag_offline.py preflight
```

**Gerçek çıktı:**

```text
RAG READY -> <proje kökü>\rag_status.json
```

Eksik model/indeks durumunda araç `RAG UNAVAILABLE` yazıp `rag_status.json` içinde `errors` alanına sebebi koyar; ağdan otomatik indirme yapmaz.

### 9.4 Aynı dosyada Discovery: RAG kapalı ve açık

> Aşağıdaki Windows CMD komutları **aynı kaynak dosyayı** kullanır. WSL'de `set VAR=1` yerine `export VAR=1`, `.\.venv\Scripts\python.exe` yerine `.venv/bin/python`, `\` yerine `/` kullanın. `qwen2.5-coder:7b` de kurulu olmalıdır.

**RAG kapalı:**

```cmd
set VULN_AGENT_DISCOVERY_RAG=0
.\.venv\Scripts\python.exe -m agent.discovery --target tests\independent\csharp\ExtendedWebCases.cs --output demo_web_off.json
.\.venv\Scripts\python.exe analysis\discovery_test.py compare-fn demo_web_off.json
```

**RAG açık:**

```cmd
set VULN_AGENT_DISCOVERY_RAG=1
.\.venv\Scripts\python.exe -m agent.discovery --target tests\independent\csharp\ExtendedWebCases.cs --output demo_web_on.json
.\.venv\Scripts\python.exe analysis\discovery_test.py compare-fn demo_web_on.json
```

**Aynı dosyaya ait 2–3 Aralık 2026 tarihli *tam veri seti* A/B koşularından alınan GERÇEK değerlendirme özeti** (bu dosya o testlerin parçasıydı; komutları yeni sürümle yeniden çalıştırmak farklı sonuç verebilir):

| `ExtendedWebCases.cs` | RAG kapalı | RAG açık |
|---|---:|---:|
| Etiketli gerçek açık | 7 | 7 |
| Üretilen bulgu | 10 | 8 |
| Eşleşen gerçek açık | 7 | 6 |
| Yanlış alarm | 3 | 2 |

Bu dosyada RAG açıkken yanlış alarm azalmış, **bir gerçek açık kaçırılmıştır**; tek dosya üzerinden RAG'e genel bir başarı atfedilemez. Daha sonraki **V2 prompt denemesi** aynı dosyada 7/7 tespit ve 2 yanlış alarm üretmiştir; bu deneme önceki A/B ile aynı kod/prompt sürümü olmadığı için ayrı değerlendirilir.

**Aynı komutların 8 Aralık 2026'da güncel kodla yeniden çalıştırılması** (16 fonksiyon, Qwen 2.5 Coder 7B, yerel Ollama):

| `ExtendedWebCases.cs` | RAG kapalı | RAG açık |
|---|---:|---:|
| Eşleşen gerçek açık | 7/7 | 7/7 |
| Yanlış alarm | 3 | 2 |
| Doğru CWE | 0/7 | 2/7 |
| Süre / hata | 242 sn / 0 | 242 sn / 0 |

`compare-fn` özet satırları:

```text
# RAG kapalı
Discovery tek başına: bulundu 7/7 (tam satır 6, yakın 1); yanlış alarm 3 (SAFE'te/yanında 3); kesinlik 7/10; tekrar 0
CWE doğru: 0/7
# RAG açık
Discovery tek başına: bulundu 7/7 (tam satır 5, yakın 2); yanlış alarm 2 (SAFE'te/yanında 2); kesinlik 7/9; tekrar 0
CWE doğru: 2/7
```

### 9.5 Tam A/B ölçüm özeti — GERÇEK çıktılar

2–3 Aralık 2026 tarihinde, `tests/independent` veri setinde **518 analiz birimi** ve **128 etiketli güvenlik açığı** için ölçülen sonuçlar:

| Metrik | RAG kapalı | RAG açık |
|---|---:|---:|
| Tespit edilen açık (TP) | 103/128 | 101/128 |
| Yanlış alarm (FP) | 106 | 115 |
| Kaçırılan açık (FN) | 25 | 27 |
| Precision | %49,3 | %46,8 |
| Recall | %80,5 | %78,9 |
| Doğru CWE (yakalanan açıklar içinde) | 61/103 | 66/101 |
| Süre | 2792 sn (46:32) | 3604 sn (60:04) |
| Hata veren analiz birimi | 1 | 3 |

`compare-fn` konsolunun kaydedilmiş özetleri:

```text
# RAG kapalı
Discovery tek başına: bulundu 103/128 (tam satır 83, yakın 20); yanlış alarm 106 (SAFE'te/yanında 55); kesinlik 103/209; tekrar 0
CWE doğru: 61/103
Süre: 518 fonksiyon, toplam 2792 s, ortalama 5.4 s, en uzun 26.4 s; hata 1

# RAG açık
Discovery tek başına: bulundu 101/128 (tam satır 78, yakın 23); yanlış alarm 115 (SAFE'te/yanında 53); kesinlik 101/216; tekrar 0
CWE doğru: 66/101
Süre: 518 fonksiyon, toplam 3604 s, ortalama 7.0 s, en uzun 29.4 s; hata 3
```

**Yorum:** RAG doğru CWE sınıflandırması sayısını **61 → 66** yükseltmiştir. Buna karşılık **gerçek açık tespitini artırmamış** (103 → 101), yanlış alarm sayısı **106 → 115** yükselmiş, toplam süre **812 saniye (%29,1)** artmıştır. Bu sürenin tamamı embedding maliyeti değildir; ek prompt metni ve sistem yükü de etkili olabilir.

`examples` klasöründe ilk **30 analiz birimiyle sınırlı** ayrı A/B deneyinde her iki koşuda da 7 bulgu (5 doğru, 2 yanlış), doğru CWE 4; süre RAG kapalı **181 sn**, açık **229–230 sn**, her iki koşuda **1 hata** görülmüştür. **Burada `5/169` recall değildir:** `compare-fn`, işlenmeyen dosyaların etiketlerini de saymaktadır. Ayrıntı: `docs/RAG_AB_RESULTS.md`.

## 10. Sınırlamalar, hata analizi ve gelecekteki iyileştirmeler

- **Sıfır gün:** Sistem geçmiş CWE bilgisini kullanarak kod davranışını incelemeye yardım eder; hiç görülmemiş bir açığı kesin bulacağını iddia edemeyiz.
- **Retrieval != tespit:** En yakın CWE kaydı yanlış olabilir. Güvenli kodda ilgili CWE dönmesi gerçek açık değildir.
- **Bağlam:** Kod penceresi/fonksiyon sınırı, koddan sorgu çıkarma ve embedding modelinin bağlam sınırı bazı veri akışlarını kaçırabilir.
- **Chunking:** Parçalar en fazla 600 karakterdir ve **örtüşme yoktur**; parça sınırına denk gelen ilişkiler bölünebilir. Kayıt başına yalnızca ilk 2 önlem indekslenir.
- **Benzerlik:** Ham kosinüs skoru olasılık veya güvenlik açığı olasılığı değildir; doğrudan bir önem/seviye eşiği diye yorumlanmaz.
- **Yanlış alarm:** Güvenli SQL işlemleri, delegasyon ve veri akışı değerlendirmelerinde çok sayıda yanlış alarm ölçülmüştür. Doğrulama katmanı geliştirilmelidir.
- **CWE sınıflandırması:** RAG bu deneyde CWE doğruluğunu artırdı; ancak doğru CWE bulmak gerçek tespit kadar önemli değildir.
- **Model/servis hataları:** Testlerde `HTTP 500` ve `JSONDecodeError: Unterminated string` gözlenmiştir. Hatalı analizler sonuçtan sessizce düşürülmemeli, ayrıca raporlanmalıdır.
- **Donanım:** Ölçülen koşuda Qwen CPU/GPU karışık çalışmış; **CPU-only performansı ölçülmemiştir**. Tam testleri tekrar etmek uzun sürebilir.
- **Tekrar üretilebilirlik:** A/B verileri tek seferlik koşulardır; modelin örnekleme davranışı, prompt sürümü, cihaz yükü ve fonksiyon hataları sonuçları etkileyebilir.
- **Offline sınırı:** `rag.zip` içinde embedding model arşivi bulunur; **Ollama çalıştırılabilir dosyası ve Qwen 7B ağırlıkları bulunmaz**. Bu iki bileşen hedefte hazır değilse ayrıca offline taşınmalıdır.

## 11. Kurulum doğrulama kontrol listesi

- [ ] `rag.zip` açıldı; `HOW_TO_IMPLEMENT_RAG.md` kökte ve `agent/`, `data/`, `scripts/` dosyaları mevcut.
- [ ] Ollama önceden alınan Windows/WSL kurulum paketiyle internetsiz kuruldu.
- [ ] `all-minilm:22m` `import` edildi; `verify` çıktısı **5 verified blobs**.
- [ ] `qwen2.5-coder:7b` hedefte yüklü (`ollama list`) veya ayrı offline arşivden aktarıldı.
- [ ] `.\.venv\Scripts\python.exe scripts\rag_offline.py preflight` (WSL: `.venv/bin/python scripts/rag_offline.py preflight`) **RAG READY** döndürüyor.
- [ ] `data/cwe/embeddings_index.json` bulundu; uygun indeks varsa `build` zorunlu değil.
- [ ] `.\.venv\Scripts\python.exe -m agent.rag_semantic search "unsafe copy into fixed size buffer"` (WSL: `.venv/bin/python -m agent.rag_semantic search 'unsafe copy into fixed size buffer'`) çalıştı ve skorlu CWE döndü (ilk sırada `CWE-120`).
- [ ] Gerekli offline Python/parser bağımlılıkları hazırlandı; `.\.venv\Scripts\python.exe -m agent.discovery ...` çalıştı.
- [ ] Aynı kaynak dosyada RAG `0`/`1` karşılaştırması yapıldı; **doğru tespit, yanlış alarm, süre ve hata** ayrı kaydedildi.
- [ ] Ağ kapalıyken yeni `ollama pull`, `pip install` veya dış HTTP isteği yapılmadı.

## Kaynaklar

- Projedeki uygulama: `agent/rag_semantic.py`, `agent/discovery.py`, `scripts/rag_offline.py`
- Projedeki ölçümler: `docs/RAG_AB_RESULTS.md`
- MITRE CWE: https://cwe.mitre.org/
- Ollama API: https://docs.ollama.com/api/embed
- Ollama Windows: https://docs.ollama.com/windows
- Ollama Linux: https://docs.ollama.com/linux
