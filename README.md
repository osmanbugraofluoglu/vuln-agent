# vuln-agent

## Hızlı başlangıç (Windows, PowerShell) — 3 adım

Proje klasöründe bir PowerShell penceresi açın. Yönetici yetkisi ve internet gerekmez.

**1. Kurulum** (bir kez; ön koşul: Python 3.14 x64 kurulu)

```powershell
powershell -ExecutionPolicy Bypass -File .\setup_offline.ps1
```

**2. Çalıştırma** (`-Target` taranacak klasör; C ve Java dosyaları)

```powershell
powershell -ExecutionPolicy Bypass -File .\run.ps1 -Target .\examples
```

Sırasıyla statik analiz → yerel modelle doğrulama → discovery (model, statik analizden
bağımsız olarak her fonksiyonda açık arar; statik kuralı olmayan türler için) → rapor.
İlerleme ve tahmini kalan süre ekranda görünür. Doğrulama statik bulgulu fonksiyon başına
~35 sn, discovery her fonksiyon için ~10 sn sürer (`examples\` için toplam ~40 dk).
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

---

Güvenli Kodlama dersi grup projesi.

**Amaç:** C kaynak kodundaki güvenlik açıklarını bulan, **internetsiz** çalışan, ajan tabanlı
bir sistem. Kodu araçlarla tarıyoruz, şüpheli yerleri yerel bir açık modele (Ollama ile
Qwen / Llama / Mistral) soruyoruz.

## 3 parça, 3 kişi

```
 C kodu ──► [2] Statik analiz ──► functions.json ──► [1] Model + ajan ──► model cevapları
                                                                              │
                     [3] Doğrulama + test seti + rapor ◄──────────────────────┘
```

| # | Parça | Sorumlu | Ne yapar |
|---|---|---|---|
| 1 | Model + ajan | Ramazan ([Gncrado](https://github.com/Gncrado)) | `functions.json`'ı okur, her fonksiyonu modele sorar: "bu bulgular gerçek açık mı?" |
| 2 | Statik analiz | Osman ([osmanbugraofluoglu](https://github.com/osmanbugraofluoglu)) | Kodu cppcheck + kendi kurallarıyla tarar, şüpheli yerleri bağlamıyla birlikte JSON'a yazar |
| 3 | Doğrulama + test seti + rapor | Sevde ([sevdekaplan](https://github.com/sevdekaplan)) | Etiketli test kodu yazar, sistemin ne kadar doğru bulduğunu ölçer, raporu hazırlar |

Parçalar arasındaki ortak format: **[docs/ARAYUZ.md](docs/ARAYUZ.md)**

## Windows (PowerShell) — kurulum ve çalıştırma

Yönetici yetkisi gerekmez; kurulum internetsizdir (her şey `vendor/windows/` içinde,
SHA-256 özetleri `vendor/windows/SHA256SUMS`).

**Ön koşul:** Python **3.14 (x64)** kurulu olmalı (python.org yükleyicisi; `py -3.14 --version`
ile kontrol). Windows PowerShell 5.1 (Windows'un varsayılanı) yeterlidir.

1. Depoyu klonla (ilk kez, internet gerekir; depo private olduğu için GitHub girişi ister):

   ```powershell
   git clone https://github.com/osmanbugraofluoglu/vuln-agent.git
   cd vuln-agent
   ```

2. Kurulum (bir kez, internetsiz):

   ```powershell
   powershell -ExecutionPolicy Bypass -File .\setup_offline.ps1
   ```

   - `vendor\windows\SHA256SUMS` ile MSI ve wheel'lerin özetini kontrol eder; uymazsa durur.
   - `.venv` sanal ortamını kurar, tree-sitter paketlerini `vendor\windows\wheels`'ten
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
| `analysis/` | Statik analiz araçları (`scan.py`, `patterns.py`, `context.py`, `evaluate.py`) |
| `examples/` | Bilerek açık içeren test kodları (`// VULN` / `// SAFE` etiketli) |
| `vendor/` | İnternetsiz kurulum paketleri: `debs/` + `wheels/` (Linux), `windows/` (cppcheck MSI + wheel'ler + `SHA256SUMS`). `vendor/tools/` kurulumda üretilir, depoya girmez |
| `docs/` | Dokümanlar |

## Dokümanlar

- [docs/ARAYUZ.md](docs/ARAYUZ.md) — `findings.json` ve `functions.json` formatı (herkes)
- [docs/RAMAZAN_MODEL.md](docs/RAMAZAN_MODEL.md) — model tarafı için rehber ve taslak prompt (Ramazan)
- [docs/SEVDE_DOGRULAMA.md](docs/SEVDE_DOGRULAMA.md) — etiketleme ve ölçüm rehberi (Sevde)
- [docs/DURUM.md](docs/DURUM.md) — şu anki durum, ölçümler, açık sorular

## Şu anki durum (kısaca)

- ✅ Statik analiz çalışıyor: cppcheck + 8 kendi kuralımız, bağlam (fonksiyon kodu, çağıranlar,
  girdi kaynakları) tree-sitter ile ekleniyor.
- ✅ Java: SQL injection (CWE-89) kuralı tree-sitter-java ile; `examples/java/` 10/10, 10/10.
  Komut enjeksiyonu / path traversal / C# henüz yok (bkz. [docs/PLAN_COK_DIL.md](docs/PLAN_COK_DIL.md)).
- ✅ İnternetsiz kurulum ve çalışma gerçek sudo testiyle doğrulandı: ağ açıkken temiz
  kurulumda internetten 0 bayt indirildi (3 testin hikâyesi: [docs/DURUM.md](docs/DURUM.md)).
- ⏳ Model tarafı (Ramazan) ve bağımsız test seti (Sevde) henüz başlamadı.

Ayrıntı: [docs/DURUM.md](docs/DURUM.md)
## Semantic RAG / Offline kurulum

Bu projede CWE bilgi tabani yerel Ollama `all-minilm:22m` modeli ile vektorize edilmistir. `data/cwe/embeddings_index.json` hazir indeksi icerir. Kod analiz modeli (varsayilan `qwen2.5-coder:7b`) embedding modelinden ayridir.

- **Offline embedding modelini paketle:** `python scripts/rag_offline.py export --model all-minilm:22m`
- **Hedef bilgisayarda internetsiz yukle:** `python scripts/rag_offline.py import`
- **Eksikleri JSON raporla:** `python scripts/rag_offline.py preflight` -> `rag_status.json`
- **Indeksi yeniden olustur:** `python -m agent.rag_semantic build`
- **Ornek semantik sorgu:** `python -c "from agent.rag_semantic import search; print(search('LDAP injection via unsafe directory filter', top_k=2))"`
- **RAG Discovery'yi ac:** Windows CMD `set VULN_AGENT_DISCOVERY_RAG=1`.

Kurulum ve ornekler: [docs/RAG_OFFLINE.md](docs/RAG_OFFLINE.md)

A/B olcum raporu: [docs/RAG_AB_RESULTS.md](docs/RAG_AB_RESULTS.md)

> **Offline siniri:** Bu depodaki `vendor/ollama/all-minilm-22m.zip`, sadece embedding modelini tasir. Ollama uygulamasi ve Qwen analiz modeli hedefte ayri olarak hazir bulunmalidir. Model eksikligi saklanmaz; `preflight` cikis koduyla ve `rag_status.json` icindeki `errors` alaniyla bildirilir.
