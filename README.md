# vuln-agent

C, Java ve C# kaynak kodundaki güvenlik açıklarını statik analiz + yerel bir dil modeliyle bulan,
**internetsiz** çalışan ajan tabanlı bir araç (Güvenli Kodlama ve Betik Dilleri dersleri ortak projesi).

**Grup No: 10**

**Dersler:** Güvenli Kodlama (Secure Coding) ve Betik Dilleri (Scripting Languages) — Öğretim Üyesi: Uraz Yavanoğlu — 2026-2027 Güz

| Üye | GitHub | Sorumluluk | Katkı Oranı |
|---|---|---|---:|
| Osman Buğra Ofluoğlu | [osmanbugraofluoglu](https://github.com/osmanbugraofluoglu) | Statik analiz | %40 |
| Ramazan Can Gencer | [Gncrado](https://github.com/Gncrado) | Model + RAG | %35 |
| Hatice Sevde Kaplan | [sevdekaplan](https://github.com/sevdekaplan) | Test + doğrulama | %25 |
| **Toplam** | | | **%100** |

**Lisans:** MIT ([LICENSE](LICENSE))

## Teslim

- **RAG tutorial'ı:** [docs/HOW_TO_IMPLEMENT_RAG.md](docs/HOW_TO_IMPLEMENT_RAG.md): RAG'in Ollama /
  Ubuntu WSL'de nasıl kurulup embed edildiği; adım adım uygulama, kod örnekleri, örnek çalıştırmalar
  ve gerçek çıktılar.
- **`rag.zip`:** deponun [v1.0 sürümünün](https://github.com/osmanbugraofluoglu/vuln-agent/releases/tag/v1.0)
  ekinden indirilir. İçinde depodaki bütün dosyalar (internetsiz kurulum paketleri ve embedding modeli
  `vendor/ollama/all-minilm-22m.zip` dahil) ve kökte aynı `HOW_TO_IMPLEMENT_RAG.md` vardır. Paket
  `scripts/build_rag_zip.py` ile üretilir; depoya konmaz.
- **Proje raporu:** [docs/PROJE_RAPORU.pdf](docs/PROJE_RAPORU.pdf): AI destekli güvenli kodlama,
  prompt injection savunması, RAG, ajan sınırları, model yönetişimi ve değerlendirme.

## Hızlı başlangıç

Yönetici yetkisi ve internet gerekmez. Windows'ta Python kurulu olması gerekmez: yoksa
`setup_offline.ps1` paketteki Python 3.14 yükleyicisini proje klasörüne sessizce kurar. Model adımları için yerel
[Ollama](https://ollama.com) ve `qwen2.5-coder:7b` modeli; yoksa araç model adımlarını atlar, statik
raporu yine üretir.

**Windows (PowerShell 5.1)**

```powershell
powershell -ExecutionPolicy Bypass -File .\setup_offline.ps1                       # kurulum (bir kez)
.\.venv\Scripts\python.exe scripts\rag_offline.py import                         # embedding modeli -> Ollama (bir kez)
powershell -ExecutionPolicy Bypass -File .\run.ps1 -Target .\examples              # tarama + model + rapor
start .\rapor\rapor.html
```

Seçenekler: `-NoModel` (sadece statik, saniyeler; RAG de kapalı), `-NoDiscovery`, `-NoRag`
(anlamsal CWE araması discovery'de ve raporda kapalı; varsayılan açık).

**Linux / WSL (Ubuntu 26.04, amd64)**

```bash
sudo -v && ./setup_offline.sh                                  # kurulum (bir kez)
.venv/bin/python analysis/scan.py examples/                    # findings.json + functions.json
.venv/bin/python analysis/evaluate.py functions.json --src examples/ --lang java
.venv/bin/python -m agent.run --input functions.json --output model_results.json --limit 0
```

## Sonuçlar (özet)

| Ölçüm | Sonuç |
|---|---|
| Bağımsız C# seti (~4400 test durumu) | yakalama ~%94, yanlış alarm 0 (statik analiz) |
| OWASP Benchmark (Java), geliştirmede **hiç kullanılmamış** 2.410 dosya | yakalama 1215/1250 (%97,2), yanlış alarm 70/1160 (%6,0); kaçan ve yanlış alarmların tamamı iki belgelenmiş sınırdan: ayar dosyasından okunan hash algoritması, kaynağı görünmeyen sarmalayıcı sınıf (statik analiz) |
| OWASP Benchmark (Java), geliştirmede kullanılan 330 dosya (165 açık) | 160/165 yakalandı (statik analiz) |
| Kendi etiketli örneklerimiz (`examples/`) | Java 227/227, C# 171/171, yanlış alarm 0; C 30/30, 5 yanlış alarm |
| `tests/independent` (Sevde'nin etiketli seti) | Java 63/63 (1 yanlış alarm), C# 68/68; C 16/21 |
| Ölçek | 1650 C# dosyası 85 sn / 1,3 GB |

Dış setlerdeki sonuçlar, kaçan kalıplar tarif edilip düzeltildikten sonraki ölçümlerdir; o kalıplar
için tam bağımsız sayılmaz. Ayrıntı: [docs/DURUM.md](docs/DURUM.md).

**Anlamsal RAG A/B** (`tests/independent`, 518 birim, discovery, `qwen2.5-coder:7b`, tek koşu):

| | RAG kapalı | RAG açık |
|---|---:|---:|
| Doğru tespit | 103 | 101 |
| Yanlış alarm | 106 | 115 |
| Precision | %49,3 | %46,8 |
| Recall | %80,5 | %78,9 |
| Doğru CWE (doğru tespitler içinde) | 61 | 66 |
| Süre | 2792 sn | 3604 sn |

RAG doğru CWE sayısını artırdı, tespiti ve yanlış alarmı iyileştirmedi, süreyi ~%29 uzattı. Tek
koşu olduğu için farklar ölçüm oynaklığı içinde olabilir. Ayrıntı:
[docs/RAG_AB_RESULTS.md](docs/RAG_AB_RESULTS.md).

## Dokümanlar

- [docs/ARAYUZ.md](docs/ARAYUZ.md): bulgu formatı ve kural tablosu
- [docs/DURUM.md](docs/DURUM.md): yapılanlar, bütün ölçümler, bilinen sınırlar
- [docs/RAG_OFFLINE.md](docs/RAG_OFFLINE.md): internetsiz RAG kurulum özeti; ayrıntılı anlatım: [docs/HOW_TO_IMPLEMENT_RAG.md](docs/HOW_TO_IMPLEMENT_RAG.md)
- [docs/RAG_AB_RESULTS.md](docs/RAG_AB_RESULTS.md): RAG A/B ölçümü
- [docs/RAMAZAN_MODEL.md](docs/RAMAZAN_MODEL.md), [docs/SEVDE_DOGRULAMA.md](docs/SEVDE_DOGRULAMA.md): model ve doğrulama rehberleri

---

## Ayrıntılı kullanım (Windows)
**2. Çalıştırma** (`-Target` taranacak klasör; C, Java ve C# dosyaları)

```powershell
powershell -ExecutionPolicy Bypass -File .\run.ps1 -Target .\examples
```

Sırasıyla statik analiz → yerel modelle doğrulama → discovery (model, statik analizden
bağımsız olarak her fonksiyonda açık arar; statik kuralı olmayan türler için) → rapor.
İlerleme ve tahmini kalan süre ekranda görünür. Doğrulama statik bulgulu fonksiyon başına
~35 sn, discovery her fonksiyon için ~10 sn sürer; toplam süre fonksiyon sayısına bağlıdır.
- Sadece statik analiz (saniyeler içinde): komutun sonuna `-NoModel` ekleyin.
- Discovery'siz: `-NoDiscovery`.
- Ollama çalışmıyorsa veya model (`qwen2.5-coder:7b`) yüklü değilse betik durmaz: model
  adımlarını atlar, raporu statik sonuçlarla üretir ve bunu raporun başında yazar.

**3. Raporu açma**

```powershell
start .\rapor\rapor.html
```

Tek dosyalık HTML, internetsiz açılır. En üstte tüm bulguların kısa tablosu (dosya, satır,
CWE, öncelik, kaynak: statik / statik + model de buldu / sadece model buldu), sonra özet
(dosya / bulgu sayısı, dile ve CWE'ye göre dağılım, süre), sonra yüksek öncelikliden
başlayarak her bulgu: dosya ve satır, açık türü
(CWE + adı), kod parçası, girdinin geldiği yol, modelin kararı ve açıklaması. Model "açık
değil" dese bile bulgu raporda kalır, sadece önceliği düşer. Makine için aynı içerik:
`rapor\rapor.json`.

**RAG raporda:** raporun başında RAG durumu (kullanıldı / kapalı / kullanılamadı ve nedeni)
yazar. Güvenlikle ilgili her bulgunun altında **İlgili CWE (RAG)**: bulgunun mesajı ve
satırından yapılan anlamsal aramayla en ilgili 3 CWE kaydı ve benzerlik skoru; bulgunun kendi
CWE'si listedeyse işaretlenir. `rapor.json`'da her bulguda `rag_refs`, en üstte `rag`. Bu
referanslar önceliği ve bulgunun CWE'sini değiştirmez. Ollama ya da embedding modeli yoksa rapor
yine üretilir (`rag.durum = "kullanilamadi"`, `rag_refs` boş). ~430 bulguda ~35 sn sürer.

---

Güvenli Kodlama ve Betik Dilleri dersleri ortak projesi.

**Amaç:** C, Java ve C# kaynak kodundaki güvenlik açıklarını bulan, **internetsiz** çalışan,
ajan tabanlı bir sistem. Kodu araçlarla tarıyoruz, şüpheli yerleri yerel bir açık modele (Ollama ile
Qwen / Llama / Mistral) soruyoruz.

## 3 parça, 3 kişi

```
 Kaynak ──► [2] Statik analiz ──► functions.json ──► [1] Model + ajan ──► model cevapları
                                                                              │
                     [3] Doğrulama + test seti + rapor ◄──────────────────────┘
```

| # | Parça | Sorumlu | Ne yapar |
|---|---|---|---|
| 1 | Model + ajan + RAG | Ramazan ([Gncrado](https://github.com/Gncrado)) | `functions.json`'ı okur, her fonksiyonu modele sorar: "bu bulgular gerçek açık mı?" |
| 2 | Statik analiz | Osman ([osmanbugraofluoglu](https://github.com/osmanbugraofluoglu)) | Kodu cppcheck + kendi kurallarıyla (C, Java, C#) tarar, şüpheli yerleri bağlamıyla birlikte JSON'a yazar |
| 3 | Doğrulama + test seti + rapor | Sevde ([sevdekaplan](https://github.com/sevdekaplan)) | Etiketli test kodu yazar, sistemin ne kadar doğru bulduğunu ölçer, raporu hazırlar |

Parçalar arasındaki ortak format: **[docs/ARAYUZ.md](docs/ARAYUZ.md)**

## Windows (PowerShell) — kurulum ve çalıştırma

Yönetici yetkisi gerekmez; kurulum internetsizdir (her şey `vendor/windows/` içinde,
SHA-256 özetleri `vendor/windows/SHA256SUMS`).

**Ön koşul:** Yok. Windows PowerShell 5.1 (Windows'un varsayılanı) yeterlidir. Python 3.14
(x64) kuruluysa o kullanılır; değilse kurulum betiği paketteki `vendor\windows\python-3.14.7-amd64.exe`
(python.org'un resmî, imzalı yükleyicisi) ile Python'u proje içine kurar (aşağıda 2. adım).

1. Depoyu klonla (ilk kez, internet gerekir; depo private olduğu için GitHub girişi ister):

   ```powershell
   git clone https://github.com/osmanbugraofluoglu/vuln-agent.git
   cd vuln-agent
   ```

2. Kurulum (bir kez, internetsiz):

   ```powershell
   powershell -ExecutionPolicy Bypass -File .\setup_offline.ps1
   ```

   - `vendor\windows\SHA256SUMS` ile Python yükleyicisi, MSI ve wheel'lerin özetini kontrol eder;
     uymazsa durur.
   - Python 3.14'ü önce `py -3.14`, sonra PATH'teki `python` ile arar. Bulamazsa paketteki
     yükleyiciyi **yönetici istemeden, sessizce** çalıştırır:
     `/quiet InstallAllUsers=0 PrependPath=0 Include_launcher=0 Include_test=0 AssociateFiles=0
     Shortcuts=0 TargetDir=<proje>\vendor\tools\python`. Python sadece bu kullanıcı için ve proje
     klasörüne kurulur; PATH'e, `py` başlatıcısına, dosya ilişkilerine ve Başlat menüsüne
     dokunmaz. Yükleyici günlüğü: `vendor\tools\python-install.log`. Bir sonraki çalıştırmada
     `vendor\tools\python` yeniden kullanılır. (Bu Python, Windows'un "Uygulamalar" listesinde
     "Python 3.14.7" olarak görünür; kaldırmak için oradan veya
     `vendor\windows\python-3.14.7-amd64.exe /uninstall /quiet`.)
   - Kurulu Python'u görmezden gelip paketteki yolu denemek için:
     `$env:VULN_AGENT_FORCE_BUNDLED_PY = '1'` sonra kurulum komutu. Not: aynı sürüm (3.14.7)
     kayıt defterinde zaten görünüyorsa betik yükleyiciyi **çalıştırmaz** (mevcut kurulumu
     değiştirmesin diye) ve durur; o durumda değişkeni kaldırın, kurulu Python kullanılır.
   - `.venv` sanal ortamını bulunan Python ile kurar, tree-sitter paketlerini `vendor\windows\wheels`'ten
     `pip --no-index --require-hashes` ile kurar (pip internete hiç bakmaz).
   - cppcheck 2.19.0 MSI'ını **kurmadan** `msiexec /a` ile `vendor\tools\cppcheck\` klasörüne
     açar (Program Files'a / kayıt defterine yazmaz, sistem PATH'ine dokunmaz).
   - Tekrar çalıştırılabilir: kurulu olanları atlar.
   - `-ExecutionPolicy Bypass` sadece o komut için geçerlidir, sistem ayarını değiştirmez.
     (Windows `.ps1` betiklerini varsayılan olarak engeller; ZIP'ten açılan dosyalar da
     "internetten geldi" işaretlidir.)

3. Çalıştırma:

   ```powershell
   .\.venv\Scripts\python.exe analysis\scan.py examples\                          # findings.json + functions.json
   .\.venv\Scripts\python.exe analysis\evaluate.py functions.json --src examples\ --lang c     # ölçüm (C)
   .\.venv\Scripts\python.exe analysis\evaluate.py functions.json --src examples\ --lang java  # ölçüm (Java)
   .\.venv\Scripts\python.exe -m unittest discover -s tests -v                     # testler
   ```

   `scan.py` cppcheck'i önce `vendor\tools\cppcheck` içinde, yoksa PATH'te arar.
   Çıktı Linux'takiyle **bayt bayt aynıdır** (dosyalar UTF-8 + LF, yollar her zaman `/` ile).

> Aşağıdaki "Depoyu alma", "Kurulum" ve "Sürüm farklıysa" bölümleri **Linux / WSL** içindir.

## Depoyu alma (ilk kez, internet gerekir)

Depo private: https://github.com/osmanbugraofluoglu/vuln-agent

1. Osman'ın gönderdiği GitHub davetini kabul et (e-posta veya github.com bildirimleri).
2. Ön koşulu kontrol et: `dpkg -l python3.14` → sürüm `3.14.4-1ubuntu0.2` olmalı.
   Farklıysa kuruluma geçme, önce [Sürüm farklıysa](#sürüm-farklıysa-ne-yapmalı) bölümüne bak.
3. WSL terminalinde GitHub'a giriş yap ve depoyu klonla:

```bash
sudo -v
sudo apt install -y gh
gh auth login          # GitHub.com → HTTPS → Y → Login with a web browser
git clone https://github.com/osmanbugraofluoglu/vuln-agent.git ~/vuln-agent
cd ~/vuln-agent
```

> ⚠️ **WSL'in kendi klasörüne (`~/`) klonla, `/mnt/c/...` altına değil.** `/mnt/c` altında
> dosya izinleri bozulabilir (`setup_offline.sh` çalıştırılamaz) ve araç yavaş çalışır.

Sonraki güncellemeleri almak için: `git pull`

## Kurulum (internetsiz)

Gereken her şey `vendor/` klasöründe hazır (cppcheck ve Python paketleri). Depo klasöründe:

```bash
sudo -v
./setup_offline.sh
```

> ⚠️ **Önce `sudo -v` çalıştırın.** Terminale birden fazla satırlık komut yapıştırırken
> sudo şifre sorarsa, yapıştırdığınız **sonraki satırları şifre olarak yutar**: komutlar
> çalışmaz, şifre de yanlış girilmiş olur. `sudo -v` şifreyi önceden sorar ve birkaç dakika
> hatırlar; sonra yapıştırılan satırlar düzgün çalışır.

- Sistem paketlerini `vendor/debs/` içinden kurar (sudo şifresi ister). İnternet açık olsa
  bile internete gitmez: apt depolardan yalıtılmıştır, sadece yerel paketleri görür.
- Python paketlerini (tree-sitter) `vendor/wheels/` içinden `.venv` klasörüne kurar.
- **Ön koşul:** Ubuntu 26.04, amd64, `python3.14` sürümü `3.14.4-1ubuntu0.2`
  (kontrol: `dpkg -l python3.14`). Farklıysa aşağıdaki bölüme bak.

## Sürüm farklıysa ne yapmalı

**Neden önemli:** `vendor/debs/` içindeki paketler Osman'ın makinesine göre indirildi.
`python3.14-venv` paketi **tam olarak** `python3.14 = 3.14.4-1ubuntu0.2` ister. Senin
sürümün farklıysa kurulum şu tür bir hatayla durur:

```
python3.14-venv : Depends: python3.14 (= 3.14.4-1ubuntu0.2) but 3.14.x-... is to be installed
```

Amaç: **herkes aynı sürümde olsun.** Ubuntu güncellemeleri sürümü sadece ileri götürür,
bu yüzden herkes en güncel sürümde buluşur.

### Adım 1 — Önce sen güncelle (çoğu zaman bu yeter)

Senin sürümün daha eskiyse güncelleme ile eşitlenir (internet gerekir):

```bash
sudo -v
sudo apt update && sudo apt upgrade -y
dpkg -l python3.14          # tekrar kontrol et
```

Sürüm artık `3.14.4-1ubuntu0.2` ise sorun çözüldü, kuruluma geç.

### Adım 2 — Hâlâ farklıysa Osman'a şu bilgiyi gönder

Güncellemeden sonra sürümün `3.14.4-1ubuntu0.2`'den **yeniyse**, Ubuntu bu arada yeni bir
güncelleme yayınlamış demektir; bu durumda paketleri Osman'ın yenilemesi gerekir.
Kuruluma **geçme**, şu komutun çıktısını Osman'a gönder:

```bash
lsb_release -ds; dpkg --print-architecture; dpkg-query -W python3.14 python3
```

Örnek çıktı:

```
Ubuntu 26.04.1 LTS
amd64
python3	3.14.3-0ubuntu2
python3.14	3.14.4-1ubuntu0.2
```

Ubuntu sürümü 26.04 değilse veya mimari `amd64` değilse bunu da mutlaka belirt; o durumda
paketler hiç uymaz, ayrı çözüm gerekir.

Osman paketleri güncelleyip push ettiğini söyleyince:

```bash
cd ~/vuln-agent
git pull
sudo -v
./setup_offline.sh
```

### Osman ne yapar (paketleri yenileme)

Arkadaşın daha yeni sürümdeyse Osman kendi makinesini de o sürüme getirir ve **tüm**
.deb paketlerini yeniden indirir (sadece birini değiştirmek yetmez; diğer paketler de
güncellenmiş olabilir):

```bash
sudo -v
sudo apt update && sudo apt upgrade -y
dpkg-query -W python3.14            # arkadaşınkiyle aynı olmalı
cd ~/vuln-agent/vendor/debs
rm -f *.deb
apt-get download cppcheck libtinyxml2-11 python3-pygments \
    python3.14-venv python3-pip-whl python3-setuptools-whl
sha256sum *.deb > SHA256SUMS
```

Sonra:
1. `README.md` ve `docs/DURUM.md` içindeki `3.14.4-1ubuntu0.2` sürüm numaralarını
   yenisiyle değiştirir (`grep -rn 3.14.4-1ubuntu0.2 --include=*.md .` ile hepsi bulunur).
2. Gerçek kurulum testini yapar (paketleri kaldır, `apt-get clean`, `.venv`'i sil,
   **ağ açıkken** `./setup_offline.sh`; çıktıda `ubuntu.com` geçmemeli; bkz. `docs/DURUM.md`).
3. Commit + push eder ve arkadaşına "güncelledim, `git pull` yap" der.

## Çalıştırma

Linux / WSL (Windows için yukarıdaki bölüme bakın):

```bash
.venv/bin/python analysis/scan.py examples/        # findings.json + functions.json üretir
.venv/bin/python analysis/evaluate.py functions.json --src examples/             # ölçüm
.venv/bin/python analysis/evaluate.py findings.json --src examples/ --type indexNoBoundCheck
python3 -m unittest discover -s tests -v                                       # evaluate.py testleri
```

## Klasörler

| Klasör / dosya | İçerik |
|---|---|
| `analysis/` | Statik analiz araçları (`scan.py`, C kuralları `patterns.py`, Java / C# kuralları `taint_engine.py` + `java_rules.py` / `csharp_rules.py` + `code_patterns.py`, bağlam `context.py`, ölçüm `evaluate.py`) |
| `agent/` | Model katmanı: doğrulama (`run.py`), discovery, RAG (`rag.py`, `rag_semantic.py`), rapor |
| `data/cwe/` | CWE kayıtları ve hazır embedding indeksi |
| `scripts/` | `rag_offline.py` (embedding modeli paketle / yükle / kontrol), `build_rag_zip.py` |
| `tests/` | Birim testleri, `tests/independent/` bağımsız etiketli set, ölçek testi |
| `examples/` | Bilerek açık içeren test kodları (`// VULN` / `// SAFE` etiketli) |
| `vendor/` | İnternetsiz kurulum paketleri: `debs/` + `wheels/` (Linux), `windows/` (cppcheck MSI + wheel'ler + `SHA256SUMS`). `vendor/tools/` kurulumda üretilir, depoya girmez |
| `docs/` | Dokümanlar |

## Semantic RAG / Offline kurulum

Bu projede CWE bilgi tabani yerel Ollama `all-minilm:22m` modeli ile vektorize edilmistir. `data/cwe/embeddings_index.json` hazir indeksi icerir. Kod analiz modeli (varsayilan `qwen2.5-coder:7b`) embedding modelinden ayridir.

- **Offline embedding modelini paketle:** `python scripts/rag_offline.py export --model all-minilm:22m`
- **Hedef bilgisayarda internetsiz yukle:** `python scripts/rag_offline.py import`
- **Eksikleri JSON raporla:** `python scripts/rag_offline.py preflight` -> `rag_status.json`
- **Indeksi yeniden olustur:** `python -m agent.rag_semantic build`
- **Ornek semantik sorgu:** `python -c "from agent.rag_semantic import search; print(search('LDAP injection via unsafe directory filter', top_k=2))"`
- **RAG Discovery varsayılan açık;** kapatmak için `run.ps1 -NoRag` ya da `VULN_AGENT_DISCOVERY_RAG=0`.

Kurulum ve ornekler: [docs/RAG_OFFLINE.md](docs/RAG_OFFLINE.md)

A/B olcum raporu: [docs/RAG_AB_RESULTS.md](docs/RAG_AB_RESULTS.md)

> **Offline siniri:** Bu depodaki `vendor/ollama/all-minilm-22m.zip`, sadece embedding modelini tasir. Ollama uygulamasi ve Qwen analiz modeli hedefte ayri olarak hazir bulunmalidir. Model eksikligi saklanmaz; `preflight` cikis koduyla ve `rag_status.json` icindeki `errors` alaniyla bildirilir.
