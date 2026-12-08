# Offline Semantic RAG: Kurulum, Embedding ve Ornek Calistirma

Bu belge **vuln-agent** deposunun kok dizininde calistirilmak uzere hazirlanmistir. Semantic RAG; CWE kayitlarini parcalara ayirir, Ollama'nin yerel `all-minilm:22m` embedding modeli ile vektorize eder, sorgu vektorlerini yerel CWE indeksine karsilastirir ve ilgili CWE referanslarini kodu inceleyen Qwen modeline baglam olarak iletir. **RAG referansi acik bulundugunun kaniti degildir.**

## Gereksinimler

- Windows: Ollama ve `setup_offline.ps1` ile kurulan `.venv` (Python 3.14 yoksa betik paketteki yükleyiciyle kurar).
- Linux/Ubuntu WSL: calisan Ollama servisi, proje Python ortami (`.venv`) ve gerekiyorsa `setup_offline.sh`.
- CWE veri dosyasi: `data/cwe/cwe_records.json`.
- Semantik indeks: `data/cwe/embeddings_index.json` (mevcutsa yeniden olusturulmasi zorunlu degildir).
- Embedding modeli: `all-minilm:22m`.
- Kod analiz modeli: varsayilan `qwen2.5-coder:7b` (embedding modelinden **ayridir**).

**Ag gerekmemesi icin:** Ollama uygulamasi ve Qwen kod modeli hedef makinada onceden mevcut olmali veya ayrica offline tasinmalidir. Bu paketin `all-minilm-22m.zip` dosyasi **yalnizca embedding modelini** tasir; Qwen'i ve Ollama uygulamasini icermez. `ollama pull` komutu internet ister ve offline kurulum adimlarinda kullanilmaz.

## A. Hazir bilgisayarda embedding modelini pakete koyma (Windows CMD)

Depo kokunde:

```cmd
ollama list
python scripts\rag_offline.py verify --model all-minilm:22m
python scripts\rag_offline.py export --model all-minilm:22m --output vendor\ollama\all-minilm-22m.zip
```

Olusturulan ZIP, **yalniz bu modele ait** Ollama manifestini ve SHA-256 ile dogrulanmis blob dosyalarini icerir. Varsayilan Windows model dizini `%USERPROFILE%\.ollama\models`'tur. `OLLAMA_MODELS` ayarlandiysa arac bu dizini kullanir. Ollama baska bir model deposu kullaniyorsa `--store "C:\...\models"` verin.

`vendor/ollama/all-minilm-22m.zip` dosyasini teslim paketine ekleyin.

## B. Hedef Windows bilgisayarda internet olmadan modeli yukleme

Ollama onceden yuklu ve calisiyor olmalidir. Depo kokunde:

```cmd
python scripts\rag_offline.py import --archive vendor\ollama\all-minilm-22m.zip
ollama list
python scripts\rag_offline.py verify --model all-minilm:22m
python scripts\rag_offline.py preflight
```

`ollama list` icinde `all-minilm:22m` gorunmeli. `preflight`, `rag_status.json` dosyasini olusturur. Eksik model, Ollama sunucusu veya uyumsuz indeks varsa `rag_status: unavailable`, acik hata listesi ve sifirdan farkli cikis kodu verir; internetten model indirmeye calismaz.

## C. Ubuntu WSL / Linux

Ollama servisinin model depolama dizinini bulun. Standart servis kurulumlarinda genellikle `/usr/share/ollama/.ollama/models`, kullanici kurulumunda `$HOME/.ollama/models` kullanilir. Gerekirse `OLLAMA_MODELS` ayarini kontrol edin.

```bash
python3 scripts/rag_offline.py import \
  --archive vendor/ollama/all-minilm-22m.zip \
  --store /usr/share/ollama/.ollama/models
ollama list
python3 scripts/rag_offline.py verify \
  --model all-minilm:22m \
  --store /usr/share/ollama/.ollama/models
python3 scripts/rag_offline.py preflight
```

Sistem Ollama kullanicisi tarafindan yonetiliyorsa yazma izni gerekebilir. Yukaridaki yol sadece tipik servis kurulumuna ornektir; servisin gercekte kullandigi dizini esas alin. Gerekirse import komutunu uygun yetkiyle calistirin. Docker tabanli Ollama'da **container volume** dizini kullanilir; Windows host dizinine yuklemek Docker icindeki modele otomatik olarak yansimaz.

## D. Embedding indeksini yeniden olusturma

CWE kayitlari veya embedding modeli degistiginde indeksin yeniden uretilmesi gerekir. **Ollama ve `all-minilm:22m` modeli yerel olarak hazir olmalidir.**

Windows CMD:

```cmd
set VULN_AGENT_EMBED_MODEL=all-minilm:22m
python -m agent.rag_semantic build
python scripts\rag_offline.py preflight
```

Ubuntu WSL:

```bash
export VULN_AGENT_EMBED_MODEL=all-minilm:22m
.venv/bin/python -m agent.rag_semantic build
.venv/bin/python scripts/rag_offline.py preflight
```

Bu islem yerel `data/cwe/cwe_records.json` icinden CWE parcaciklari olusturur ve `data/cwe/embeddings_index.json` dosyasini gunceller. Ilk olusturma sirasinda 2.569 parcacigin embedding'i hesaplanmasi gerekebilir. Kayitlar degismediyse depo ile verilen hazir indeks kullanilabilir.

## E. Ornek RAG embedding sorgusu

```cmd
python -c "from agent.rag_semantic import search; print([(x['id'], x['score']) for x in search('untrusted user input concatenated into LDAP directory search filter', top_k=3)])"
```

Benzer sekilde Discovery'yi RAG ile calistirmak icin (analiz modeli **ayrica yuklu** olmalidir):

```cmd
set VULN_AGENT_DISCOVERY_RAG=1
python -m agent.discovery --target tests\independent\csharp\ExtendedWebCases.cs --output demo_rag.json
python analysis\discovery_test.py compare-fn demo_rag.json
```

`VULN_AGENT_DISCOVERY_RAG=0` ayni modeli semantic RAG olmadan calistirir. Embedding referanslari destekleyicidir: koda dair teknik kanit olmadan guvenlik acigi raporlanmamalidir.

## F. Hata ayiklama

- **Embedding model not installed**: `all-minilm:22m` hedef Ollama servisinin model deposunda yoktur; B adimini calistirin.
- **Ollama unavailable**: sunucu acik degildir veya `VULN_AGENT_OLLAMA_URL` yanlistir.
- **Embedding index missing**: D adimiyla indeks olusturun.
- **CWE source hash differs**: indeks, degismis `cwe_records.json` ile uyumsuzdur; yeniden olusturun.
- **Index model mismatch**: model adi/embedding boyutu indeksle uyusmaz; `VULN_AGENT_EMBED_MODEL` degerini kontrol edip yeniden olusturun.
- **Yukleme sonrasi `ollama list` model gostermiyor**: import edilen dizin ile Ollama servisinin kullandigi dizin farkli olabilir (`OLLAMA_MODELS`, Docker volume, Windows servis). Model dosyalarinin hash'leri `verify` ile kontrol edilebilir.

## G. Teslim kontrolu

- [ ] `vendor/ollama/all-minilm-22m.zip` olusturuldu ve test edildi.
- [ ] `data/cwe/embeddings_index.json` versiyon kontrolunde veya teslim paketinde mevcut.
- [ ] `python scripts/rag_offline.py preflight` `ready` donuyor ve `rag_status.json` uretiyor.
- [ ] Hedef bilgisayarda `ollama list` embedding modelini goruyor.
- [ ] Ornek semantik sorgu ve Discovery calisiyor.
- [ ] README: grup no, ekip uyeleri ve MIT lisansi kontrol edildi.
- [ ] Qwen analiz modeli ve Ollama uygulamasinin offline erisilebilirligi ekip tarafindan ayrica dogrulandi.
