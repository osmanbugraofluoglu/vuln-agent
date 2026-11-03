# Durum — Statik analiz (Osman)

Son güncelleme: 3 Kasım 2026

## Yapılanlar

1. **cppcheck taraması** → bulgular ortak JSON formatına çevriliyor.
2. **Riskli fonksiyon kuralları** (`analysis/patterns.py`): `strcpy`, `printf(degisken)`,
   `system`, `malloc(a*b)`, `scanf("%s")`, `gets`, `sprintf`.
3. **`indexNoBoundCheck` kuralı:** dışarıdan gelen değerle (parametre, scanf, atoi...) dizi
   indeksleme, sınır kontrolü yoksa veya yarımsa işaretlenir. Signed değişkende alt+üst sınır,
   unsigned/size_t'de sadece üst sınır aranır.
4. **Bağlam** (`analysis/context.py`, tree-sitter ile): her bulguya fonksiyonun kodu,
   çağıranlar ve girdi kaynakları ekleniyor. Fonksiyon bazlı `functions.json` üretiliyor.
5. **Ölçüm aracı** (`analysis/evaluate.py`) ve `// VULN` / `// SAFE` etiket sistemi.
6. **İnternetsiz kurulum:** cppcheck, python3.14-venv ve tree-sitter `vendor/` içinde,
   sürüm ve SHA-256 sabitli. `./setup_offline.sh` ile kuruluyor.
7. **`cwe` alanı** (Ramazan'ın CWE kataloğu RAG'ı için): cppcheck bulgularında XML'deki `cwe`
   niteliğinden, pattern bulgularında `CWE_MAP` eşlemesinden. `examples/`: 28/28 bulguda CWE
   var. Sistemdeki 22 gerçek C dosyası: 62'de 56; eksik 6'sı cppcheck `returnImplicitInt`.

## Ölçüm sonuçları

| Test | Sonuç | Not |
|---|---|---|
| Kolay örnek (`examples/vulnerable.c`, 7 açık) | **7/7** (cppcheck) | +2 gereksiz uyarı (stil / tekrar) |
| Zor örnek (`examples/hard_vulnerable.c`, 5 açık) — sadece cppcheck | **0/5** | Girdiye bağlı açıkları görmüyor |
| Zor örnek — riskli fonksiyon kuralları eklenince | **4/5** | `get_score` kaçtı |
| Zor örnek — `indexNoBoundCheck` eklenince | **5/5** | |
| `indexNoBoundCheck`, etiketli test (11 açık, 13 güvenli) | **Yakalama 11/11, kesinlik 11/12** | 1 yanlış alarm: `table[i & 3]` |
| `indexNoBoundCheck`, gerçek kod (sistemdeki 22 C dosyası, ~2750 satır) | **1 bulgu, o da yanlış alarm** | İlk sürümde 4 yanlış alarm vardı |
| İnternetsiz çalışma | ✅ | Ağ kapalıyken (`unshare -rn`) tarama aynı çıktıyı verdi |
| İnternetsiz kurulum — Python paketleri | ✅ | Ağ kapalıyken kuruldu |
| İnternetsiz kurulum — .deb paketleri | ✅ | 3 gerçek sudo testinin sonuncusunda: ağ açıkken, sıfırdan kurulumda internetten **0 bayt** (aşağıdaki hikâyeye bakın) |

⚠️ Etiketli testleri kuralı yazan kişi (ben) yazdı → sonuçlar **iyimser.** Gerçek başarıyı
Sevde'nin bağımsız test seti gösterecek.

⚠️ Gerçek kod testinde hiç gerçek açık yoktu → oradan sadece yanlış alarm sayısı çıkıyor,
yakalama oranı çıkmıyor.

## İnternetsiz kurulumun hikâyesi: 3 gerçek test

Simülasyonlar (sudo olmadan, `apt-get -s` ile) "her şey tamam" dedi. Gerçek sudo testleri
ise iki ayrı sorun çıkardı.

### Test 1 — ağ kapalı: ❌ BAŞARISIZ (`_apt` izin hatası)

**Hata:** `File not found - .../vendor/debs/cppcheck_2.19.0-3_amd64.deb (13: Permission denied)`
ve `Temporary failure resolving 'archive.ubuntu.com'`.

**Sebep (doğrulandı):** apt root olarak çalışsa bile dosyaları okurken güvenlik için `_apt`
kullanıcısına geçer (`APT::Sandbox::User "_apt"`). `_apt` sadece `nogroup` grubunda, ev
klasörü `/home/osman` ise `drwxr-x---` (750). `_apt` ev klasörüne giremedi, .deb'i okuyamadı,
apt de paketi internetten almaya çalıştı.

**Düzeltme:** Betik .deb'leri `/tmp` altında geçici bir klasöre kopyalıyor (755 / 644), özetleri
orada kontrol ediyor, `sudo -u _apt test -r` ile okunabildiğini doğruluyor, apt'yi oradan
çalıştırıyor. (`dpkg -i` seçilmedi: eksik bağımlılıkta paketleri yarım kurulu bırakır,
düzeltmek internet ister.)

**Simülasyon neden yakalayamadı:** (1) `apt-get -s` sadece bağımlılık çözer, .deb dosyasını
hiç açmaz. (2) Sudo olmadan (sahte root) çalıştı; apt `_apt`'ye sadece gerçek root iken geçer.
(3) Betiğin ağsız testinde paketler zaten kuruluydu, apt adımı atlandı. Yani hiçbir test
hatanın olduğu adımı çalıştırmadı.

### Test 2 — ağ kapalı: ✅ çalıştı ama çıktıda şüpheli satırlar

Kurulum ve sonuçlar doğruydu, ama apt çıktısında `Ign: http://archive.ubuntu.com/...` ve
`Get:2 http://archive.ubuntu.com/... cppcheck [2353 kB]` satırları vardı; `Fetched` satırı yoktu.

**Paketler nereden geldi?** Yerelden. Kanıt: (1) Ağ yoktu (`unshare -n`; testin başındaki
`getent` kontrolü başarısız oldu). (2) apt'nin worker kayıtlarıyla (`Debug::pkgAcquire::Worker`)
aynı durum yeniden üretildi: her paket için önce `http` denendi → `TmpResolveFailure`; sonra
`file:/tmp/vuln-agent-debs.../cppcheck_2.19.0-3_amd64.deb` → `201 URI Done`.

**Çıktı neden yanıltıcıydı:** `Get:` satırı paketin **alındığı** yeri değil, apt'nin o paket için
bildiği ilk kaynağı yazıyor. `Fetched` satırı ise sadece ağdan gerçekten bayt indirilince basılıyor.

**Asıl sorun — gizli risk:** Aynı betik **ağ açık** makinede denenince apt paketleri
internetten indirdi (`Fetched 4996 kB in 2s`); `vendor/` hiç kullanılmadı. Sebep: aynı sürüm
depo listesinde de var, apt önce depoyu dener.

**Düzeltme:** apt depolardan yalıtıldı: `Dir::Etc::SourceList=/dev/null`, boş
`SourceParts` ve boş `Dir::State::Lists`. apt artık hiçbir internet deposu bilmiyor, sadece
verilen .deb'leri görüyor. Eksik bağımlılık olursa internete gitmiyor, hiçbir şey kurmadan
hata verip duruyor (bilerek bir paket çıkarılarak denendi).

### Test 3 — ağ AÇIK, temiz kurulum: ✅ BAŞARILI

Paketler kaldırıldı, `apt-get clean` ile önbellek boşaltıldı, `.venv` silindi; ağ açıkken
(`getent` → "ağ açık") `setup_offline.sh` çalıştırıldı:

- `Need to get 0 B/4996 kB of archives` — internetten **0 bayt**
- Tüm `Get:` satırları `/tmp/vuln-agent-debs.../*.deb`
- `ubuntu.com` geçen satır: **0**
- tree-sitter `vendor/wheels/`'ten sıfırdan kuruldu (2 paket)
- Sonuç değişmedi: 28 bulgu, 23 fonksiyon, `indexNoBoundCheck` kesinlik 11/12, yakalama 11/11

Ağ açıkken internete gitmemesi, ağ kapalıyken çalışmasından daha güçlü bir kanıt: internet
varken bile sadece `vendor/` kullanılıyor.

### Öğrenilen dersler

1. **Simülasyon ≠ gerçek test.** `apt-get -s` bağımlılıkların tam olduğunu gösterir; dosya
   okuma, izinler, indirme kaynağı hakkında hiçbir şey söylemez. Kurulum ancak gerçek root
   kurulumuyla (temiz makine ya da paketleri kaldırarak) doğrulanmış sayılır.
2. **Testin hatalı adımı gerçekten çalıştırdığından emin ol.** Paketler zaten kuruluyken
   betik apt adımını atladı; "geçti" sonucu anlamsızdı.
3. **"Çalıştı" ≠ "doğru yerden çalıştı".** Ağ kapalıyken başarı, ağ açıkken internetten
   indirme riskini gizledi. İnternetsizlik ağ **açıkken** de test edilmeli.
4. **Çıktıya güvenme, kanıtla.** `Get: http://...` satırı yanıltıcıydı; gerçek kaynak ancak
   apt'nin debug kayıtlarıyla görüldü.
5. **Şüpheli satırı görmezden gelme.** Test 2 "başarılı" sayılabilirdi; şüpheli satırın
   peşine düşmek asıl riski ortaya çıkardı.

## Bilinen sınırlar

**Kurallar (regex tabanlı):**
- `i & 3` gibi maskelemeyi anlamıyor (yanlış alarm).
- Kontrolün gerçekten o satırı koruyup korumadığına bakmıyor; önceden herhangi bir `if`
  içinde karşılaştırma olması yetiyor.
- `i + 1 < n` gibi ifadelerdeki karşılaştırmayı görmüyor; `i >= 1`'i alt sınır saymıyor.
- Kurallar hâlâ regex ile çalışıyor; sadece bağlam toplama tree-sitter'a geçti.

**Bağlam:**
- `callers` sadece bir seviye yukarı bakıyor (`main → a → b` ise `b` için `main` görünmez).
- Çağrılar isimle eşleşiyor: aynı adlı `static` fonksiyonlar karışabilir, fonksiyon
  işaretçisi çağrıları (`ops->read()`) bulunmuyor.
- `input_sources` verinin bulguya ulaştığını garanti etmiyor.

**CWE alanı:**
- cppcheck'in CWE'si her zaman güvenlik CWE'si değil: gerçek kodda cppcheck bulgularının
  48'de 31'i CWE-398 (kod kalitesi). RAG'da bu kayıt eklenmemeli (bkz. KISI1_MODEL.md).
- Bazı cppcheck uyarılarında CWE hiç yok (`returnImplicitInt`) → `null`.
- Pattern CWE'leri kural türüne göre sabit; aynı tür her zaman aynı CWE'yi alır
  (ör. `strcpy` her zaman CWE-120, gerçekte farklı olsa bile).

**Kurulum:**
- `vendor/debs/` sadece Ubuntu 26.04 amd64 içindir; `python3.14-venv` tam olarak
  `python3.14 = 3.14.4-1ubuntu0.2` istiyor. Sistemi farklı güncellenmiş bir makinede
  kurulmayabilir.
- `vendor/wheels/` sadece Python 3.14 (cp314) içindir.

## Açık sorular

1. **Test dili ne olacak?** Her şey C için kuruldu (cppcheck, tree-sitter-c, kurallar).
   Hoca başka dil (C++, Python, Java) isterse büyük kısım değişir.
2. **Python / Ubuntu sürümlerimiz aynı mı?** Herkes `dpkg -l python3.14` çıktısını paylaşsın.
   Farklıysa `vendor/` paketlerini o sürümler için de hazırlamam gerekir.
3. **Test / sunum makinesi hangisi?** GPU (4 GB VRAM?), işletim sistemi, internet yok mu
   gerçekten? Model boyutunu ve kurulum paketlerini buna göre seçmeliyiz.
4. Model kendi başına yeni açık raporlasın mı? Stil uyarılarını kim filtreleyecek?
   (bkz. [KISI1_MODEL.md](KISI1_MODEL.md))

## Sonraki adımlar

- [x] Gerçek sudo kurulumu (3. testte başarılı, bkz. yukarı)
- [ ] Grup arkadaşlarının makinesinde kurulum (python3.14 sürümü farklı olabilir)
- [ ] Ramazan ile cevap formatını kesinleştirmek, ilk model denemesinin geri bildirimine göre
      `functions.json`'ı düzenlemek
- [ ] Sevde'nin bağımsız test setiyle ölçüm, kaçan/yanlış alarm örneklerine göre kural düzeltme
- [ ] Ramazan'ın RAG'ı: RAG'lı / RAG'sız karşılaştırmalı ölçüm (bkz. KISI1_MODEL.md)
- [ ] `callers`'ı birden fazla seviyeye çıkarmak (girdi kaynağı daha yukarıdaysa)
- [ ] Kuralları da tree-sitter'a taşımak (yanlış alarmı azaltmak için)
