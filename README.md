# vuln-agent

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
| 1 | Model + ajan | 1. kişi | `functions.json`'ı okur, her fonksiyonu modele sorar: "bu bulgular gerçek açık mı?" |
| 2 | Statik analiz | Osman | Kodu cppcheck + kendi kurallarıyla tarar, şüpheli yerleri bağlamıyla birlikte JSON'a yazar |
| 3 | Doğrulama + test seti + rapor | 3. kişi | Etiketli test kodu yazar, sistemin ne kadar doğru bulduğunu ölçer, raporu hazırlar |

Parçalar arasındaki ortak format: **[docs/ARAYUZ.md](docs/ARAYUZ.md)**

## Depoyu alma (ilk kez, internet gerekir)

Depo private: https://github.com/osmanbugraofluoglu/vuln-agent

1. Osman'ın gönderdiği GitHub davetini kabul et (e-posta veya github.com bildirimleri).
2. Ön koşulu kontrol et: `dpkg -l python3.14` → sürüm `3.14.4-1ubuntu0.2` olmalı.
   Farklıysa kurulumdan önce Osman'a haber ver.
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
  (kontrol: `dpkg -l python3.14`). Farklıysa Osman'a haber ver.

## Çalıştırma

```bash
.venv/bin/python analysis/scan.py examples/        # findings.json + functions.json üretir
.venv/bin/python analysis/evaluate.py findings.json --type indexNoBoundCheck   # ölçüm
```

## Klasörler

| Klasör / dosya | İçerik |
|---|---|
| `analysis/` | Statik analiz araçları (`scan.py`, `patterns.py`, `context.py`, `evaluate.py`) |
| `examples/` | Bilerek açık içeren test kodları (`// VULN` / `// SAFE` etiketli) |
| `vendor/` | İnternetsiz kurulum paketleri |
| `docs/` | Dokümanlar |

## Dokümanlar

- [docs/ARAYUZ.md](docs/ARAYUZ.md) — `findings.json` ve `functions.json` formatı (herkes)
- [docs/KISI1_MODEL.md](docs/KISI1_MODEL.md) — model tarafı için rehber ve taslak prompt (1. kişi)
- [docs/KISI3_DOGRULAMA.md](docs/KISI3_DOGRULAMA.md) — etiketleme ve ölçüm rehberi (3. kişi)
- [docs/DURUM.md](docs/DURUM.md) — şu anki durum, ölçümler, açık sorular

## Şu anki durum (kısaca)

- ✅ Statik analiz çalışıyor: cppcheck + 8 kendi kuralımız, bağlam (fonksiyon kodu, çağıranlar,
  girdi kaynakları) tree-sitter ile ekleniyor.
- ✅ İnternetsiz kurulum ve çalışma gerçek sudo testiyle doğrulandı: ağ açıkken temiz
  kurulumda internetten 0 bayt indirildi (3 testin hikâyesi: [docs/DURUM.md](docs/DURUM.md)).
- ⏳ Model tarafı (1. kişi) ve bağımsız test seti (3. kişi) henüz başlamadı.

Ayrıntı: [docs/DURUM.md](docs/DURUM.md)
