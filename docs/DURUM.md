Not: Bu belgedeki commit numaraları 8 Aralık 2026 geçmiş düzenlemesinden öncekidir.

# Durum — Statik analiz (Osman)

Son güncelleme: 7 Kasım 2026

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
8. **Güvenlikle ilgisiz bulgu filtresi (`security_relevant`):** cppcheck'in `style` /
   `performance` / `portability` uyarıları ve CWE-398/563/783 olanlar findings.json'da kalıyor
   ama `security_relevant: false` oluyor ve functions.json'a (modele) gitmiyor.
9. **Çağrı zinciri (`call_chain`, functions.json):** çağıranlar, dışarıdan veri alan bir
   fonksiyona (scanf, fgets, argv...) ulaşana kadar en fazla 4 seviye takip ediliyor; döngü
   koruması var. Test: `examples/chain_cases.c` (girdi 3 fonksiyondan geçerek açığa ulaşıyor).
10. **Etiketler genişletildi:** `// VULN CWE-129` biçimi (beklenen CWE). `examples/vulnerable.c`
   ve `examples/hard_vulnerable.c` artık tamamen etiketli (önceden sadece `get_score`);
   `evaluate.py` functions.json'ı da okuyor ve `--type` ölçümünde başka CWE'li etiketleri saymıyor.
11. **Veri akışı takibi** (`analysis/flow.py`): her bulguya `input_reaches` (true/false/null) ve
   `input_flow` (kaynaktan bulguya adım adım yol); zincirlere `flowing_sources` (gerçekten akan
   girdiler) ve `tainted_params`. Argüman → parametre, atama, kopyalama fonksiyonları
   (strcpy, snprintf ...) ve strchr/strtok/atoi gibi fonksiyonlar takip ediliyor; bulgu
   türüne göre tehlikeli argümana bakılıyor (strcpy'nin kaynağı, malloc'un boyutu, indeks ...).
   Test: `examples/flow_cases.c` (girdi var ama ulaşmayan durumlar).
12. **evaluate.py hatası düzeltildi (4 Kasım):** etiketler sadece **bulgu çıkan** dosyalardan
   okunuyordu; hiç bulgusu olmayan dosyadaki `// VULN` "kaçırılan" sayılmıyor, yakalama iyimser
   çıkıyordu. Artık `--src <taranan klasör>` içindeki tüm C dosyaları okunuyor (`--src` yoksa
   bulgulu dosyaların klasörleri + uyarı). Test: `tests/test_evaluate.py`
   (`python3 -m unittest discover -s tests`); asıl hata testi eski kodda başarısız oluyor.
13. **Windows (7 Kasım):** `setup_offline.ps1` (yönetici yetkisiz, internetsiz), UTF-8 + `/` yol
   düzeltmeleri. `examples/` çıktısı Windows ve Linux'ta bayt bayt aynı.
14. **Java + SQL injection (7 Kasım, PLAN_COK_DIL.md 2. hafta, ilk parça):** `scan.py` dili dosya
   uzantısından seçiyor; `.java` dosyaları tree-sitter-java ile ayrıştırılıyor
   (`analysis/java_flow.py`: metot dizini `Sınıf.metot`, çağrılar, girdi kaynakları, veri akışı;
   `analysis/java_rules.py`: `sqlInjection` kuralı, kaynak → metin oluşturma → SQL API).
   Format aynı, sadece `language` alanı eklendi. `call_chain` / `input_reaches` / `input_flow`
   Java'da da çalışıyor (motor aynı, Java akış sınıfı aynı arayüzü sağlıyor). `evaluate.py`
   `.java` etiketlerini okuyor; `--lang c|java` ile dil ayrı ölçülüyor. Etiketli örnekler:
   `examples/java/` (3 dosya; ikisi dosyalar arası dağılmış akış). Test: `tests/test_java_rules.py`.
15. **Gerçek modelle uçtan uca test (7 Kasım):** `tests/independent/` ve `examples/` gerçek
   modele (qwen2.5-coder:7b) gönderildi, kararlar etiketlerle karşılaştırıldı
   (`analysis/compare_model.py`, sonuçlar `docs/model_test/`). Aşağıda: [Gerçek model testi](#gerçek-model-testi-7-kasım-statik-analiz--agentrunpy--qwen25-coder7b).
   Ayrıca `agent/discovery.py` (modelin statik analizden bağımsız açık araması) 7 dosyada
   ölçüldü (`analysis/discovery_test.py`): statik analizin kuralı olmayan CWE-78 / CWE-22'yi
   buldu ama yanlış alarm oranı %52, satır numaraları kullanılamaz.
16. **Fonksiyon bazlı discovery + birleşik rapor (7 Kasım):** discovery artık her fonksiyona
   (statik bulgusu olmayanlar dahil) satır numaralı, yorumsuz kodla ve çağrı zinciri bilgisiyle
   bakıyor; bulguları `tool: "model-discovery"` olarak statik bulgularla birleşiyor ve
   `run.ps1`'de 3. adım (`-NoDiscovery` ile atlanır). Aynı 6 dosyada discovery 10/18 → **18/18**,
   yanlış alarm 11 → **9**, süre 413 → **368 sn**; test3.java birleşik **3/3**. Aşağıda:
   [Fonksiyon bazlı discovery](#fonksiyon-bazlı-discovery-7-kasım-runps1e-eklendi).
17. **C# + bilinmeyen diller (25 Kasım):** `.cs` dosyaları tree-sitter-c-sharp ile metotlara
   ayrılıyor (`analysis/csharp_flow.py`: `Sınıf.metot`, çağrı zinciri, `input_reaches`;
   kaynaklar Request.Query/Form/..., `[FromQuery]` vb., controller action parametreleri) ve
   SQL injection statik kuralı var (`analysis/csharp_rules.py`). Fonksiyonlara ayrılamayan her
   kaynak dosya (.py, .js, .ts, .php, .go, .rb ...) discovery'de 60 satırlık, 10 satır örtüşen
   pencerelerle modele gidiyor. Ölçüm: [C# statik ölçümü](#c-statik-ölçümü-25-kasım).
18. **Komut enjeksiyonu, path traversal, XSS (26 Kasım):** SQL injection motoru açık türünden
   bağımsız hale getirildi (`analysis/taint_engine.py`; her tür bir hedef + temizleyici tablosu)
   ve Java / C# için CWE-78, CWE-22, CWE-79 kuralları eklendi. Java 15/37 → **32/37**, C#
   23/42 → **41/42** (yanlış alarm Java 3 → 3, C# 0 → 1). Ölçüm:
   [Kaynak → hedef kuralları](#kaynak--hedef-kuralları-cwe-78--22--79-26-kasım).
19. **Etiket düzeltmeleri + Java SQL injection temizleyicileri (26 Kasım):** iki etiket
   düzeltmesi (`WebSecurityCases.cs` çok satırlı çağrı, `RawFileCases.java` açıklama yorumu) ve
   C#'taki iki temizleyici (izin listesi üçlü ifadesi, her çağıranın temiz vermesi) Java'ya
   açıldı. Java **32/36 – 32/32** (yanlış alarm 3 → 0, kaçırılan açık yok), C# **42/42 – 42/42**.
   Ölçüm: [Java SQL injection temizleyicileri](#java-sql-injection-temizleyicileri-26-kasım).
20. **Rapor önceliği model kararıyla düşmüyor (26 Kasım):** tam koşuda (`tests/independent`,
   statik 90/99, statik + discovery 95/99) model doğrulaması 6 gerçek açığı "düşük"e indirmişti
   (`HtmlRenderer.cs:13`, `BenchRepository.java:33/41/81`, `HtmlRenderer.java:8/14`). Artık
   `agent/report.py`'de güvenlikle ilgili her statik bulgu **yüksek**; model "açık değil" derse
   sadece "Model bu bulguyu açık olarak değerlendirmedi" notu çıkar, veri akışı da önceliği
   değiştirmez. Discovery bulguları orta. Mevcut model sonuçlarından yeniden üretilen rapor:
   yüksek 86 → **93**, orta 105 → 104, düşük 6 → **0**, bilgi 14 (değişen sadece 7 bulgunun
   önceliği; 4'ünde not var).
21. **11 yeni açık türü, Java + C# (27 Kasım):** kalıp tabanlı (`analysis/code_patterns.py`,
   veri akışı yok) CWE-798 gömülü şifre, CWE-328 / 327 zayıf özet / şifreleme, CWE-330
   güvensiz rastgele; kaynak → hedef (`taint_engine` tabloları) CWE-502 seri durumdan çıkarma,
   CWE-611 XXE, CWE-918 SSRF, CWE-601 açık yönlendirme, CWE-90 LDAP, CWE-643 XPath,
   CWE-117 günlük enjeksiyonu. `examples/` Java 10/10 → **54/54**, C# **43/43** (yeni),
   yanlış alarm 0; eski türlerin çıktısı bayt bayt aynı. Ölçüm:
   [Yeni açık türleri](#yeni-açık-türleri-java--c-27-kasım).
22. **Genel veri akışı kalıpları (2 Aralık):** metotlar arası dönüş değeri, nesne / yapıcı akışı,
   koleksiyonlar, istek kaynakları, ara dönüşümler, JdbcTemplate / exec ortamı / Dapper hedefleri,
   CWE-330'da değerin gittiği yer. `tests/independent` (eski 99 etiket) statik 90/99 → **94/99**;
   Sevde'nin yeni dosyalarında ilk bağımsız ölçüm **28/29**, 1 yanlış alarm. Ölçüm:
   [Genel veri akışı](#genel-veri-akışı-kalıpları-2-aralık).

## Ölçüm sonuçları

| Test | Sonuç | Not |
|---|---|---|
| Kolay örnek (`examples/vulnerable.c`, 7 açık) | **7/7** (cppcheck) | +2 gereksiz uyarı (stil / tekrar) |
| Zor örnek (`examples/hard_vulnerable.c`, 5 açık) — sadece cppcheck | **0/5** | Girdiye bağlı açıkları görmüyor |
| Zor örnek — riskli fonksiyon kuralları eklenince | **4/5** | `get_score` kaçtı |
| Zor örnek — `indexNoBoundCheck` eklenince | **5/5** | |
| `indexNoBoundCheck`, etiketli test (11 açık, 13 güvenli) | **Yakalama 11/11, kesinlik 11/12** | 1 yanlış alarm: `table[i & 3]` |
| `indexNoBoundCheck`, gerçek kod (sistemdeki 22 C dosyası, ~2750 satır) | **1 bulgu, o da yanlış alarm** | İlk sürümde 4 yanlış alarm vardı |
| Güvenlik filtresi, `examples/` (o anki 3 dosya), modele giden | **önce 28 → sonra 25 bulgu**; yakalama 22/22 → **22/22**, kesinlik 22/27 → **22/24** | Çıkarılan 3 bulgu: `constVariable`, `unusedAllocatedMemory`, `unassignedVariable`; kaybolan gerçek açık **yok** |
| Güvenlik filtresi, gerçek kod, modele giden | **önce 62 bulgu / 27 fonksiyon → sonra 19 bulgu / 12 fonksiyon** | Çıkarılan 43'ün hepsi `style` / `portability`; kod etiketsiz olduğu için açık kaybı ölçülemez |
| `examples/` tümü (4 dosya, `chain_cases.c` dahil), functions.json | **Yakalama 26/26, kesinlik 26/28** | Yanlış alarmlar: `table[i & 3]`, güvenli `strcpy(p, "merhaba")` |
| `indexNoBoundCheck`, `chain_cases.c` dahil | **Yakalama 12/12, kesinlik 12/13** | |
| `call_chain`, `chain_cases.c` | 3 seviyelik iki zincir bulundu; 5 seviyelik zincir **boş** (sınır çalışıyor); özyinelemeli fonksiyon döngüye girmedi | |
| `call_chain`, gerçek kod (12 fonksiyon) | 4'ünde girdi fonksiyonun kendisinde, 3'ünde 1/2/4 seviye yukarıda, 5'inde bulunamadı; süre ~0.4 s | |
| Veri akışı, `examples/` (5 dosya), zinciri olan bulgular | **16/16 beklendiği gibi**: 13 VULN → `true`, 3 SAFE → `false` | Kalan 20 bulguda zincir yok → `null` (`vulnerable.c` hiç girdi almıyor) |
| Veri akışı, `store_name` / `get_score` | `flowing_sources`: sadece `fgets` / sadece `scanf` (önce `fgets`+`argv` / `fgets`+`scanf` listeleniyordu) | |
| Veri akışı, gerçek kod (19 bulgu) | 6 `true`, 7 `false`, 6 `null`; elle kontrol edilen 12 sonucun 11'i doğru | 12.si `use_conf:215` `false`: veri bir JSON dosyasından jansson kütüphanesi üzerinden geliyor, takip kütüphane çağrısını görmüyor. İlk sürümde 3 yanlış `true` (yazılan değişkeni okunan sanma) ve 2 yanlış `false` (`strcat` hedefi) çıktı → düzeltildi |
| Veri akışı sonrası çıktı uyumu | Yeni alanlar çıkarılınca findings.json ve functions.json **önceki commit'le birebir aynı**; evaluate değişmedi (30/30, 30/35) | |
| Bağımsız test seti (Sevde, `tests/independent/`, 2 dosya, 4 VULN / 2 SAFE), functions.json | **Yakalama 4/4, kesinlik 4/4** | Set küçük ve kolay (tek fonksiyonluk örnekler, girdi/akış yok). Sadece cppcheck: yakalama 1/4. Gövde içi açıklayıcı yorumlar Sevde tarafından kaldırıldı (3870695, 4 Kasım); sonra yeniden ölçüldü: yine 4/4, 4/4 |
| evaluate.py düzeltmesi, önce → sonra (`--src` ile) | Ana ölçümler **değişmedi**: `examples/` functions.json 30/30, 30/35; findings.json 30/30, 30/40; `indexNoBoundCheck` 12/12, 12/13; bağımsız set 4/4 | Değişenler sadece-cppcheck (`--no-patterns`) ölçümleri: `examples/` findings 7/16 → **7/30**, functions **7/7 → 7/30**; bağımsız set functions **1/2 → 1/4**. Hata, bulgusu kalmayan dosyaların açıklarını saklıyordu |
| Windows ↔ Linux (7 Kasım) | `examples/` findings.json / functions.json **bayt bayt aynı** (SHA-256) | Önce Windows'ta `\` yollar yüzünden 33 yerine 29 fonksiyon çıkıyordu → düzeltildi |
| Java `sqlInjection`, `examples/java/` (3 dosya, 10 VULN / 11 SAFE), functions.json | **Yakalama 10/10, kesinlik 10/10**, 11 SAFE'in hepsi sessiz | Dağılmış akışlarda (`main → show → findByName → query`, `main → report → run`) `call_chain` 3 / 2 seviye, `input_reaches: true`. Tek metot içi, çağıranı olmayan 6 bulguda zincir yok → `null`; `getParameter` / `@RequestParam` olan 2 bulguda `true` |
| Java, Sevde'nin `tests/independent/test3.java` (3 VULN / 3 SAFE), `--lang java` | **Yakalama 1/3, kesinlik 1/1**; 3 SAFE sessiz | Bulunan: SQLi (satır 29). Kaçırılan: CWE-78 (`Runtime.exec`, satır 7) ve CWE-22 (`FileReader`, satır 16) — bu kurallar henüz yok (3. hafta). SQLi bulgusunda çağıran yok → `input_reaches: null` |
| C sonuçları, Java eklendikten sonra | **Değişmedi.** `examples/` `--lang c`: functions 30/30, 30/35; findings 30/30, 30/40; bağımsız C seti 4/4, 4/4 | Java kayıtları ve `language` alanı çıkarılınca `examples/` ve `tests/independent/` çıktıları eski commit'le **bayt bayt aynı**. Java dahil çıktılar da Windows ve Linux'ta bayt bayt aynı |
| Ajan (Ramazan, `agent/run.py`) Java ile, kuru çalıştırma | 10/10 Java fonksiyonu hatasız işlendi; prompt'taki `language` her fonksiyonda doğru (`java`; karışık sette `c` ve `java`); RAG CWE-89 kaydını getiriyor; prompt'ta etiket sızıntısı yok | Ollama o sırada yoktu: model çağrısı sahte cevapla değiştirildi. Gerçek model testi: aşağıdaki bölüm |
| **Gerçek model** (qwen2.5-coder:7b), `examples/` | **Açık korunan 36/40 satır, yanlış alarm 5 → 3**; fonksiyon başına ~28 s | Ayrıntı ve modelin 4 davranış sorunu: [Gerçek model testi](#gerçek-model-testi-7-kasım-statik-analiz--agentrunpy--qwen25-coder7b) |
| İnternetsiz çalışma | ✅ | Ağ kapalıyken (`unshare -rn`) tarama aynı çıktıyı verdi |
| İnternetsiz kurulum — Python paketleri | ✅ | Ağ kapalıyken kuruldu |
| İnternetsiz kurulum — .deb paketleri | ✅ | 3 gerçek sudo testinin sonuncusunda: ağ açıkken, sıfırdan kurulumda internetten **0 bayt** (aşağıdaki hikâyeye bakın) |

⚠️ Etiketli testleri kuralı yazan kişi (ben) yazdı → sonuçlar **iyimser.** Gerçek başarıyı
Sevde'nin bağımsız test seti gösterecek.

⚠️ Gerçek kod testinde hiç gerçek açık yoktu → oradan sadece yanlış alarm sayısı çıkıyor,
yakalama oranı çıkmıyor.

## Gerçek model testi (7 Kasım): statik analiz → agent/run.py → qwen2.5-coder:7b

Uçtan uca, kod değiştirilmeden: `scan.py` → `python -m agent.run --limit 0` → modelin
kararı `// VULN` / `// SAFE` etiketleriyle karşılaştırıldı (`analysis/compare_model.py`).
Ortam: Windows 10, Ollama 0.40.15, `qwen2.5-coder:7b` Q4_K_M (varsayılan model;
`VULN_AGENT_MODEL` ayarlı değil), GTX 1650 Ti 4 GB. Kod: commit `7c5d5ed`. Girdiler, model
cevapları ve tekrar ölçme komutları: [model_test/](model_test/README.md).

Satır bazında sayıldı: aynı satırda birden çok bulgu olabilir (ör. `process_data:16`'da
`deallocuse` + `nullPointerOutOfMemory`); biri "açık" dendiyse satır korunmuş sayılır.
"Yanlış alarm" = statik analizin SAFE veya etiketsiz satırdaki bulgusu.

| | `tests/independent/` | `examples/` |
|---|---|---|
| Fonksiyon / bulgu | 5 / 6 (4 C + 1 Java fonksiyon) | 43 / 46 (33 C + 10 Java fonksiyon) |
| **Gerçek açıklara model "açık" dedi** | **4/5 satır** | **36/40 satır** |
| **"Açık değil" dedi (açık kaybı riski)** | **1** (`get_price`) | **4** (hepsi `indexNoBoundCheck`: `lookup`, `only_equality`, `unsigned_unchecked`, `only_lower`) |
| **Yanlış alarmlardan eledi** | — (sette yanlış alarm yok, ölçülemez) | **2/5** (`read_and_print`, `masked`); elenmedi: `show_label:19`, `copy_two:29`, `memory_leak:25` |
| Belirsiz (`gercek_acik: null`) / hata | 0 / 0 | 0 / 0 |
| CWE, model "açık" dediği VULN bulgularında | etiketle aynı 4/5 (farklı olan `nullPointerOutOfMemory`: model CWE-476 dedi, satırın etiketi CWE-416; bulgu için model doğru) | etiketle aynı 29/31 + etikette CWE yok, statikle aynı 6/6; farklı 2: `off_by_one` (etiket 787 / model 788), `copy_overflow` (etiket 120 / model 788) |
| Süre, fonksiyon başına | ortalama 33,4 s, en uzun 44,8 s (`check_password`); toplam 167 s | ortalama **28,0 s** (C 27,9 / Java 28,3), medyan 28,4 s, en uzun **44,4 s** (`copy_overflow`); toplam **20,1 dk** |
| Java SQLi | 1/1 "açık", CWE-89 | **10/10 "açık", CWE-89** |

Statik analizle birlikte (`examples/`, functions.json): statik analiz tek başına 30/30 (C) +
10/10 (Java) açığı ve 5 yanlış alarmı modele veriyor; model sonrası **36/40 açık korunuyor,
yanlış alarm 5 → 3**. Yani model şu an kesinliği az artırıp yakalamayı düşürüyor.

### Modelin 4 davranış sorunu

1. **Gerekçe ile karar çelişiyor (açık kayıplarının çoğu).** 5 kaybın 4'ünde (`get_price`,
   `lookup`, `unsigned_unchecked`, `only_lower`) model açıklamada "indeks için sınır kontrolü
   yok, dizi dışına erişim olabilir" yazıp **`gercek_acik: false`** döndürdü (güven çoğunlukla
   `dusuk`). Kod doğru okunmuş, karar alanı yanlış doldurulmuş. Gerçek bir akıl yürütme hatası
   sadece `only_equality`: `if (i == -1) return 0;` kontrolünü "i'nin geçerli aralıkta olmasını
   sağlıyor" sandı (`yuksek` güvenle).
2. **CWE bağımsız doğrulanmıyor, statik analizinki tekrarlanıyor.** Model "açık" dediği
   **40 bulgunun 40'ında** `acik_turu` = statik analizin `cwe`'si. Etiketle uyuşmayan 2 durumda
   da (`off_by_one`, `copy_overflow`) cppcheck'in CWE-788'ini aynen yazdı. "CWE etiketle aynı"
   oranı bu yüzden modelin değil statik analizin başarısını ölçüyor.
3. **Veri akışı ipucu (`input_reaches`) kullanılmıyor.** `input_reaches: false` (girdi var ama
   bu satıra ulaşmıyor) olan 3 bulgunun 2'sine yine "açık" dedi; elenmeyen yanlış alarmlardan
   ikisi tam bunlar (`show_label:19`, `copy_two:29`). Prompt `input_reaches` / `input_flow`'u
   veriyor ama nasıl kullanılacağını söylemiyor.
4. **Statik analizin mesajını tekrarlıyor, kodu kontrol etmiyor.** 46 bulgunun 4'ünde
   `aciklama`, statik analizin `message`'ının **birebir kopyası** ("strcpy() hedef boyutunu
   kontrol etmez; kaynak uzunsa buffer overflow olur."). Üçüncü elenmeyen yanlış alarm
   `memory_leak:25` böyle: 100 baytlık alana sabit `"merhaba"` kopyalanıyor, kaynak uzun değil,
   ama model `yuksek` güvenle "açık" dedi. Ayrıca `guven` alanı ayırt edici değil: "açık"
   kararlarının 21/40'ı `dusuk`; yanlış kararlar arasında `yuksek` güvenli olanlar var.

Öneriler (Ramazan, `agent/llm.py`; kod değiştirilmedi): (1) gerekçe ile kararın tutarlı olmasını
zorunlu kılmak (ör. önce `kod_kaniti` + `aciklama`, en son karar; ya da gerekçe "kontrol yok"
diyorsa `false` reddedilsin), (2) CWE'yi statik analizin önerisini göstermeden ya da "farklı
olabilir" diye ayrıca sordurmak, (3) `input_reaches: false` / `input_flow` için açık talimat,
(4) `strcpy`'de kaynağın sabit metin olup olmadığına bakmasını istemek. Prompt hâlâ C'ye göre
("buffer sizes"); Java/SQL için `language` alanına göre talimat yok (yine de Java SQLi 11/11).

⚠️ Sınırlar: tek koşu (temperature 0, ama tekrar edilebilirlik denenmedi); `examples/` kuralları
yazan kişi tarafından etiketlendi (iyimser); bağımsız sette yanlış alarm yok, modelin eleme
gücünü sadece 5 örnek ölçüyor.

### Prompt düzeltmesi (7 Kasım, Ramazan'ın izniyle): önce / sonra

Yukarıdaki 4 soruna karşı `agent/llm.py` ve `agent/output_validator.py` değiştirildi
(Ramazan gelmeden, izni var):
1. **Gerekçe–karar tutarlılığı:** prompt'a "kararın gerekçenle tutarlı olmalı; koruma eksikliği
   anlatıp false deme, emin değilsen null" kuralı; çıktıda önce `kod_kaniti` + `aciklama`, en son
   karar. Doğrulayıcı: karar `false` ama gerekçe bir kontrol / doğrulama / sınır eksikliği
   söylüyorsa (`admits_missing_check`, İngilizce + Türkçe desenler) karar `null` (belirsiz)
   yapılır, `dogrulayici_notu` eklenir. Sadece false → null; asla true üretmez. Önceki koşunun
   açıklamalarında denendi: 4 çelişkili kaybın 4'ünde tetikleniyor, gerçekten güvenli 2 durumda
   ve `only_equality`'de tetiklenmiyor (`tests/test_output_validator.py`).
2. **`input_reaches` / `input_flow`** prompt'ta açıkça anlatıldı (true: yolu göster; false: girdi
   ulaşmıyor, girdiye bağlı açıklarda güçlü güvenli işareti; null: bilinmiyor; bellek hataları
   girdiden bağımsız).
3. **CWE bağımsızlığı:** statik CWE modele `candidate_cwe` adıyla "sadece aday" diye gidiyor; model
   önce kendi tahminini yeni `bagimsiz_cwe` alanına yazıyor, sonra `acik_turu`.
4. **Dile göre kontrol listesi:** C (hedef boyutu / kaynak uzunluğu, sabit metin kopyalama, indekste
   iki sınır — signed / unsigned, format, ayırma boyutu, bellek ömrü), Java/C# SQL (parametreli
   sorgu, birleştirme, sayıya çevirme, sadece sabit birleştirme, genel çalıştırıcı), genel (komut,
   dosya yolu). Test örneklerine özel ifadeler (`i == -1`, `i & 3`) bilinçli olarak yazılmadı.

Ölçüm sırasında çıkan ve düzeltilen 2 sağlamlık hatası:
- Aynı satırda iki bulgu olan `copy_overflow`'da yeni prompt'la model tek cevap verdi (2 denemede
  de) → "Model returned an incorrect number of findings", fonksiyon kayboldu. Prompt'a bulgu sayısı
  ve "aynı satırdaki her bulgu ayrı cevap" eklendi; sonra 2/2 geçerli.
- Son tam koşuda `store_name`: model `acik_turu`'na `"CWE-120: Buffer Copy without ..."` yazdı,
  doğrulayıcı reddetti (`run.py` hatada fonksiyonun bulgularını sonuca **hiç yazmıyor** → açık
  kaybı). Doğrulayıcı artık baştaki `CWE-<sayı>`'yı alıyor; `store_name` tek başına yeniden
  çalıştırıldı (dosyalar: [model_test/](model_test/README.md)).

Aynı girdiler (`docs/model_test/*_functions.json`, bayt bayt aynı), aynı model ve makine:

| `examples/` (43 fonksiyon, 46 bulgu; 40 VULN satırı, 5 yanlış alarm satırı) | Önce | Sonra |
|---|---|---|
| **Gerçek açığa "açık" (satır)** | 36/40 | **40/40** |
| **"Açık değil" (açık kaybı riski)** | 4 | **0** |
| Hata (cevap reddedildi) | 0 | 0 (tam koşuda 1, düzeltildi; yukarıda) |
| Doğrulayıcının false → null yaptığı | — | **0** (model kendisi "açık" dedi) |
| **Yanlış alarmdan elenen** | 2/5 (`read_and_print`, `masked`) | **1/5** (`read_and_print`) |
| Model sonrası kesinlik (statik tek başına: 40/45) | 36/39 | 40/44 |
| Model kararı "açık" olan bulgu | 40/46 | **45/46** |
| "Açık" kararlarında güven | 21 düşük / 19 yüksek | **44 düşük / 1 yüksek** |
| CWE kopya (`acik_turu` = statik CWE) | 40/40 | **44/45** |
| `bagimsiz_cwe` = statik CWE (VULN) | — | 40/41 |
| CWE etiketle aynı (VULN, etikette CWE varsa) | 29/31 | 30/31 |
| Açıklama = statik mesajın birebir kopyası | 4/46 | 6/46 |
| Süre, fonksiyon başına (ortalama / en uzun) | 28,0 s / 44 s | 34,3 s / 76 s (prompt daha uzun: ~6,3 bin karakter) |

| `tests/independent/` (5 fonksiyon, 6 bulgu; 5 VULN satırı, yanlış alarm yok) | Önce | Sonra |
|---|---|---|
| Gerçek açığa "açık" (satır) | 4/5 (`get_price` kayıp) | **5/5** |
| CWE kopya | 5/5 | 6/6 |
| Süre (ortalama) | 33,4 s | 33,7 s |

**Değerlendirme:**
- ✅ **Açık kaybı 4 → 0** (bağımsız sette 1 → 0); şart sağlandı. Ama kayıplar doğrulayıcı kuralıyla
  değil, modelin kendi "açık" kararıyla kapandı: kural hiç tetiklenmedi.
- ⚠️ **Asıl neden büyük olasılıkla genel bir kayma:** model artık 46 bulgunun 45'ine "açık" diyor,
  neredeyse hepsine "düşük" güvenle. Ayırt etme gücü artmadı, azaldı: yanlış alarm eleme 2/5 → 1/5;
  `masked` (önce eleniyordu) artık "açık", sabit metin kopyası `memory_leak:25` ilk v2 koşusunda
  elendi, son koşuda elenmedi (koşudan koşuya kararsız). Model şu an statik analizin bulgularını
  neredeyse aynen onaylıyor; kesinliğe katkısı 5 → 4 yanlış alarm.
- ❌ **`input_reaches` talimatı işe yaramadı:** `input_reaches: false` olan `show_label:19` ve
  `copy_two:29` hâlâ "açık".
- ❌ **CWE bağımsızlığı sağlanamadı:** `bagimsiz_cwe` 41'in 40'ında statik CWE'nin aynısı; model
  `candidate_cwe`'yi kopyalıyor. (Bu sette statik CWE zaten çoğunlukla doğru, zarar küçük.)
- Güven alanı artık hiç ayırt edici değil (neredeyse hep "düşük").
- ⚠️ Kontrol listesi bu `examples/` hatalarını gördükten sonra yazıldı → "sonra" sonuçları
  iyimser; bağımsız sette yanlış alarm olmadığı için orada eleme ölçülemiyor.

Sonuç: "gerçek açığı kaybetme" hedefi için yeni prompt daha güvenli (40/40), ama model
(qwen2.5-coder:7b) şu haliyle yanlış alarm süzgeci olarak neredeyse işlevsiz. Raporda statik
analiz ana kaynak kalmalı; modelin kararı "düşük öncelik" ayrımı için kullanılmamalı (önceki
prompt'ta 4 gerçek açığı düşük önceliğe atıyordu). Denenebilecekler: SAFE ağırlıklı bir sette
ölçüm, daha büyük model, bulgu başına ayrı istek, `input_reaches: false` bulguları model yerine
kuralla "düşük öncelik" işaretlemek.

Yeni / değişen çıktı alanları (Ramazan için): model cevabında `bagimsiz_cwe` (yeni), doğrulayıcı
notu `dogrulayici_notu` (yeni, sadece false → null yapıldıysa); prompt'ta bulgu alanı `cwe` →
`candidate_cwe`. `run.py`, `rapor_durumu` ve diğer alanlar aynı.

### Discovery testi (7 Kasım): modelin statik analizden bağımsız, ham kodda açık araması

`agent/discovery.py` (`discover_vulnerabilities(kaynak, dil)`) kod değiştirilmeden, dosya
başına bir istekle ölçüldü (`analysis/discovery_test.py`; ham cevaplar ve ayrıntılı raporlar:
[model_test/](model_test/README.md)). Aynı ortam ve model (qwen2.5-coder:7b). Modele giden kod:
dosyanın kendisi, yorumlar boşlukla değiştirilmiş (etiketler / açıklayıcı yorumlar cevabı
söylemesin; satır numaraları korunur), numarasız (Ramazan'ın demosundaki gibi).
Model satır numaralarını güvenilir vermediği için bulgular `kod_kaniti` metniyle kaynaktaki
satıra eşlendi; etiketsiz ama en yakın etiketi (≤ 2 satır) VULN olan satır "yakın" sayıldı
(ör. path traversal'da `new File(...)` satırı, etiket alttaki `FileReader` satırında).

| | `tests/independent/` (3 dosya) | `examples/` (4 dosya) | Toplam |
|---|---|---|---|
| Gerçek açık bulundu | **5/7** (tam satır 3, yakın 2) | **5/19**; zaman aşımı hariç **5/11** | **10/26**; zaman aşımı hariç **10/18** |
| Yanlış alarm | 3 (hepsi SAFE satırında / yanında) | 8 (SAFE'te / yanında 3, etiketten uzak 5) | **11** |
| Kesinlik (discovery bulgularının ne kadarı gerçek) | 5/8 | 5/13 | **10/21 → yanlış alarm oranı %52** |
| Satır numarası doğru (`satir`) | 0/8 | 0/13 | **0/21** |
| CWE doğru (etikette CWE olan doğru tespitler) | 2/5 | 5/5 | 7/10 |
| Süre (dosya başına) | ortalama 53 s, en uzun 108 s (test3.java, 53 satır) | ortalama 108 s, en uzun 148 s (flow_cases.c, 93 satır) + **1 zaman aşımı** | 7 dosya, toplam ~10 dk |
| Hata | 0 | **`SqlCases.java` (125 satır): `TimeoutError`** — `discovery.py`'deki 180 s sınırı | |

**Aynı 6 dosyada statik analiz (functions.json) ile karşılaştırma** (`SqlCases.java` hariç):

| | Yakalama | Yanlış alarm | Kesinlik |
|---|---|---|---|
| Statik analiz (kurallar + cppcheck) | **16/18** | 3 | **16/19** |
| Discovery (model tek başına) | 10/18 | 11 | 10/21 |
| Statik ∪ discovery | **18/18** | | |

**Statik analizin bulamadığı ama discovery'nin bulduğu: 2 açık, ikisi de test3.java'da** —
tam da statik kuralı olmayan ikisi:
- **CWE-78, satır 7** (`Runtime.getRuntime().exec("ping -c 1 " + input)`): bulundu, açık adı
  doğru ("Command Injection") ama **CWE numarası CWE-89 yazılmış**.
- **CWE-22, satır 16** (`new FileReader(file)`): satır 15'teki `new File("/var/www/uploads/" +
  filename)` gösterilerek bulundu ("yakın"), CWE-22 doğru.
`examples/`'te discovery'nin bulup statiğin bulmadığı açık **yok**.

**Discovery'nin sorunları:**
1. **Satır numaraları kullanılamaz:** 21 bulgunun hiçbirinde `satir` doğru değil (çoğunlukla
   gerçek satırdan birkaç satır geride; ör. test3.java SQLi için 10, gerçek 27). Rapora ya da
   etiketlerle ölçüme doğrudan konamaz; satır `kod_kaniti`'den bulunmak zorunda.
2. **CWE numarası ile açık adı karışabiliyor:** test3.java'da SQL injection'a CWE-78, komut
   enjeksiyonuna CWE-89 yazdı (adlar doğru, numaralar yer değiştirmiş). test2.c'de use-after-free
   için CWE-415 (double free) dedi.
3. **Güvenli dediğini de listeliyor:** test3.java'da PreparedStatement'lı sorgu ("SQL
   injection'ı önlemeye yardımcı olur") ve sabit `ping` komutu ("komut enjeksiyonuna açık değil")
   bulgu listesinde. Çıktıda "gerçek açık mı" alanı yok; listede olan her şey bulgu sayılıyor.
4. **Açığa benzeyen her şeyi işaretliyor:** `flow_cases.c`'de güvenli `strcpy`'ler (SAFE, satır
   19 ve 29) ve `fgets(buf, sizeof(buf), stdin)` satırları (59, 69, 79) "buffer overflow" dendi.
   `hard_vulnerable.c`'de asıl açıklar (satır 40 `malloc` taşması, 52 indeks) yerine `main`'deki
   çağrı satırları (71, 72) CWE-120 ile işaretlendi; format string (24) kaçırıldı.
5. **Dosyalar arası akışı göremez:** `UserRepository.java`'da açık `query()` / `run()`'ın
   başka dosyadan birleştirilmiş sorguyla çağrılması; tek dosyaya bakan discovery iki SQL
   satırını da (22, 27) kaçırdı. Sorgunun birleştirildiği `findByName` satırını (15) gösterdi;
   anlam olarak aynı açığı işaret ediyor ama etiket kuralına göre (SQL API satırı, 7 satır
   uzakta) yanlış alarm sayıldı. Aynı gövdeli `run` (VULN) / `runFixed` (SAFE) farkı tek
   dosyadan zaten anlaşılamaz.
6. **Büyük dosyada zaman aşımı:** 125 satırlık `SqlCases.java` 180 s'yi aştı, hiç sonuç yok.
   Süre dosya boyu ve bulgu sayısıyla artıyor (17 satır 18 s, 53 satır 108 s, 93 satır 148 s).

**Sonuç:** Discovery tek başına statik analizin yerini tutmuyor (yakalama 10/18'e karşı 16/18,
yanlış alarm 11'e karşı 3) ama **statik kuralın olmadığı açık türlerinde ek kaynak olarak işe
yarıyor**: test3.java'daki CWE-78 ve CWE-22'yi sadece o buldu; ikisinin birleşimi 18/18. Öneri
(Ramazan, kod değiştirilmedi): discovery'yi fonksiyon bazında (code_context, satır numaralı)
çalıştırmak (zaman aşımı + satır sorunu), cevapta `gercek_acik` alanı istemek, CWE'yi açık
adıyla tutarlılık açısından doğrulamak; discovery bulgularını "statik analizin kuralı olmayan
türler" için aday olarak kullanmak ve statik bulguyla aynı satırdakileri birleştirmek.

### Fonksiyon bazlı discovery (7 Kasım, run.ps1'e eklendi)

Önceki testteki önerilerin uygulanması (`agent/discovery.py`, `analysis/context.py`
`function_units`). Ham sonuçlar: `docs/model_test/*_discovery_fn.json`, ayrıntılı
karşılaştırma: `*_discovery_fn_rapor.txt`.

**Ne değişti:**
- **Birim fonksiyon:** hedefteki her fonksiyon ayrı istekle (`examples/` 84, `tests/independent/`
  13 fonksiyon); statik bulgusu olmayanlar da (sıfır gün adayları için asıl önemli olanlar).
  Kod satır numaralı (`"  52 | kod"`), yorumlar boşlukla değiştirilmiş (etiketler cevabı
  söylemesin), yanında çağıranlar ve çağrı zinciri (dışarıdan gelen verinin taşındığı
  parametreler, girdinin girdiği satır). **Statik bulgular modele verilmez.**
- **Ayıklama (deterministik):** model satırı kod_kaniti ile tutmazsa kanıtın fonksiyondaki
  satırına düzeltilir; kanıt fonksiyonda yoksa ve satır fonksiyon dışındaysa bulgu düşer;
  açıklamasında "güvenli / önler / açık değil" diyen bulgu düşer (ama "kontrol yok" diyen
  düşmez); satırda sadece programın kendi fonksiyonlarına çağrı varsa düşer (çağrılan
  fonksiyon zaten ayrıca taranıyor; eski testte `main`'deki çağrı satırları bu yüzden yanlış
  alarmdı); format argümanı sabit metin olan printf satırına CWE-134 denmişse düşer.
- **Birleştirme:** aynı satırda güvenlikle ilgili statik bulgu varsa (ya da aynı fonksiyonda,
  aynı CWE ile ≤ 2 satır uzakta: model SQL metninin kurulduğu satırı, statik analiz
  `executeQuery` satırını göstermiş olabilir) yeni bulgu eklenmez, statik bulgu "model de buldu"
  diye işaretlenir. Statik bulgu hiçbir durumda düşmez. Raporda sadece discovery'nin bulduğu
  bulgular "Sadece model buldu, statik kural yok" etiketiyle, **orta** öncelikle.
- **Hız:** fonksiyon başına istek kısa (num_ctx 4096), çıktı kısa (kanıt sadece tehlikeli
  çağrı, açıklama ≤ 12 kelime). Süre çıktı üretiminden geliyor: bu makinede ~6,5 token/sn
  (model GPU'ya yarı sığıyor), bulgu başına ~10 sn; bulgusuz fonksiyon ~3 sn.

**Önceki discovery testiyle aynı dosyalar** (`analysis/discovery_test.py compare-fn`; eşleştirme
kuralları önceki testle aynı: etiket satırı = tam, ≤ 2 satır yakın VULN = yakın):

| | Önce (dosya bazlı) | Sonra (fonksiyon bazlı) |
|---|---|---|
| 6 dosya (SqlCases.java hariç): discovery yakalama | 10/18 | **18/18** (tam satır 13, yakın 5) |
| 6 dosya: yanlış alarm | 11 | **9** (SAFE'te / yanında 4) |
| 6 dosya: süre | 413 sn | **368 sn** |
| 6 dosya: statik ∪ discovery | 18/18 | **18/18** |
| SqlCases.java (125 satır) | zaman aşımı, sonuç yok | 7/8, 4 yanlış alarm, 119 sn |
| 7 dosya toplam süre | ~593 sn (zaman aşımı dahil) | **487 sn**, hata 0 |
| Satır numarası kod_kaniti ile tutuyor | 0/21 | **38/38** (`examples/` tümünde 48/49; 1 tanesi kanıttan düzeltildi) |
| CWE doğru (etikette CWE olan doğru tespitler) | 7/10 | **24/25** |

**Birleşik sonuç (statik + discovery, merge sonrası; raporda görünen bulgular):**

| | `tests/independent/` | `examples/` (84 fonksiyon) |
|---|---|---|
| Statik tek başına (güvenlikle ilgili) | 5/7, yanlış alarm 0 | 40/40, yanlış alarm 5 (kesinlik 40/45) |
| Discovery tek başına | 7/7, yanlış alarm 1 | 33/40, yanlış alarm 16 |
| **Birleşik yakalama** | **7/7** (test3.java **3/3**) | **40/40** |
| **Birleşik kesinlik** | **7/8** | **40/58** |
| Discovery'nin eklediği yeni bulgu | 3 (CWE-78 satır 7, CWE-22 satır 15, SAFE'te 1) | 14 (hepsi yanlış alarm ya da tekrar) |
| Discovery süresi | 142 sn | 628 sn (ortalama 7,5 sn, en uzun 33 sn) |

**Yorum:**
- `tests/independent/`'te discovery işini yapıyor: statik kuralı olmayan **CWE-78 ve CWE-22 artık
  raporda** (test3.java 3/3), karşılığında 1 yanlış alarm (`readFileSafe`'teki allow-list'li
  yol). CWE-22'yi `new File(...)` satırında (15) gösterdi, etiket `FileReader` satırında (16):
  "yakın" sayıldı, raporda ayrı bulgu olarak 15. satırda.
- `examples/`'te statik analiz zaten 40/40; discovery yeni gerçek açık bulmuyor, **13 yanlış
  alarm + 1 tekrar ekliyor** (kesinlik 40/45 → 40/58). Bunlar raporda orta öncelikte ve
  "Sadece model buldu" etiketiyle ayrı duruyor; yüksek öncelikli liste değişmiyor. Yanlış
  alarmların çoğu güvenli ikizler (SAFE'te / yanında 8: sabit metin `strcpy`, parametreli
  sorgu, `UserRepository.runFixed`) ve etiket kuralı farkı (SQL'in birleştirildiği satır, 2:
  `UserController.report`, `UserRepository.findByName`; anlam olarak aynı açık, etiket
  çalıştırıcı satırda). Model bulgusuz dönmekte zorlanıyor: güvenli ikizlerin çoğunu açık
  sayıyor.
- Bilinçli bir düşüş: `flow_cases.c:48` `sprintf(msg, "Merhaba %s", name)` (gerçek açık, CWE-120)
  modele göre "format string" (CWE-134); format sabit olduğu için ayıklama bunu düşürüyor.
  Statik analiz bu satırı zaten buluyor; birleşik sonuç değişmiyor.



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

### Bağımsız Java seti eksikleri (2 Aralık)

Dış ölçüm (Osman, `2b6b3a7`, ikinci bir bağımsız Java seti, ~5000 test durumu): genel eksikler çıktı. Her
madde ayrı commit; sonrası dış sette ölçülmedi. Sütunlar: yakalama = kesinlik, yanlış alarm 0; eski
dosyaların çıktısı her maddede aynı, C değişmedi.

| Madde | examples Java | examples C# | independent Java | independent C# |
|---|---|---|---|---|
| başlangıç | 208/208 | 163/163 | 51/51 | 56/56 |
| 1 sorgu metni ayrıştırma | 216/216 | 170/170 | 51/51 | 56/56 |
| 2 XML kaçışlaması XPath'te temiz | 219/219 | 170/170 | 51/51 | 56/56 |
| 3 boş başlangıç / getBytes | 221/221 | 171/171 | 51/51 | 56/56 |
| 4 KerberosKey | 224/224 | 171/171 | 51/51 | 56/56 |

- 1: eksik olan `StringTokenizer.nextToken`, `subSequence` ve C# `HttpUtility.ParseQueryString` idi;
  `split` / `substring` / for-each / `Url.Query` zaten izleniyordu.
- 2: `escapeXml / 10 / 11`, `encodeForXML(Attribute)`, `forXml(Attribute)`, C# `XmlEncode`. HTML
  kaçışlaması (tek tırnağı kodlamaz) XPath'te hâlâ bulgu. `encodeForXPath` zaten vardı.
- 3: asıl neden boş başlangıç değil, `data.getBytes("UTF-8")`'deki karakter kümesinin sabit anahtar
  sanılmasıydı (2 Aralık'ta eklenen hardcodedKey hatası). C#'ta `string.Empty` de boş sayılıyor.
- 4: `PasswordAuthentication` zaten vardı; `KerberosKey` eklendi.
- 5 (ölçüldü, uygulanmadı) `Properties.getProperty` kaynak olsa: aynı metotta `load(..)` şartıyla 0 yeni
  bulgu (eldeki dosyalarda hedefe giden böyle bir okuma yok, yani riski ölçmüyor); her `Properties`
  nesnesinde 2 yeni bulgu, ikisi de bizim SAFE örneğimiz. tests/independent'ta bu okuma hiç yok.

### Dış ölçüm özeti (`2b6b3a7`, 2 Aralık)

Ölçen: Osman; dosyalar depoda değil, kuralları yazan görmedi. Kaçak kalıpları tarif edilip düzeltildiği
için tekrarlanan ölçümler tam bağımsız sayılmaz.

| Set | Önce | Sonra (`2b6b3a7`) |
|---|---|---|
| bağımsız C# seti (~4400 test durumu) | yakalama ~%91 (`078cfd3`; en başta ~%40), yanlış alarm ~400 | yakalama %94, yanlış alarm 0 |
| bağımsız Java seti (165 açık) | 160 | 160 (değişmedi) |
| süre / bellek, 1650 C# dosyası | 87 sn / 1,1 GB (en başta 25 dk'yı geçiyordu) | 85 sn / 1,3 GB |

Kalan kaçakların nedeni incelenmedi; büyük ihtimalle başka sınıfın static alanı ve serileştirme
üzerinden akış. Şimdilik bırakıldı.

### Çok seviyeli temizlik, somut tür, sabit izleme, alan akışı (2 Aralık)

Dış ölçüm (Osman, `078cfd3`): C# setinde yakalama ~%40 → ~%91; 600 dosya 8 sn / 174 MB, 1650 dosya
87 sn / 1,1 GB. Dört maddeden sonrası hemen aşağıda. Sütunlar: yakalama = kesinlik; Java ve C#'ta
yanlış alarm 0, C değişmedi, eski dosyaların bulguları ve functions.json kayıtları her maddede aynı.

| Madde | examples Java | examples C# | independent Java | independent C# |
|---|---|---|---|---|
| başlangıç | 194/194 | 146/146 | 51/51 | 56/56 |
| 1 her çağıran temiz, çok seviyeli | 197/197 | 149/149 | 51/51 | 56/56 |
| 2 somut türle sanal çağrı | 201/201 | 153/153 | 51/51 | 56/56 |
| 3 sabit izleme | 206/206 | 160/160 | 51/51 | 56/56 |
| 4 alan akışı | 208/208 | 163/163 | 51/51 | 56/56 |

Sentetik 1000 dosya: 41 sn, 550 MB (önce 51 sn, 520 MB).

- 1: en çok 8 seviye (`CLEAN_DEPTH`), memo'lu. Özyinelemeli çağrı kararı diğer çağrı yerlerine bırakır;
  hiç çağıranı olmayan zincir başı temiz sayılmaz (bulgu kalır).
- 2: yerel değişkenin metottaki tek değeri (null hariç) `new T(..)` ise; iki atama varsa eski davranış.
- 3: en çok 8 adım, dosyalar arası (`code_patterns.Trace`). Sabiti HERHANGİ bir çağıran veriyorsa bulgu.
  Alan, dizi / liste ve birleştirme (`a + b`) üzerinden izlenmez.
- 4: sadece aynı sınıf; alana dış girdi yazan metot ve alana hiç yazmayan okuyan metot. Başka sınıfın
  alanı (`X.alan`), miras alınan alan, parametreyle (kurucu / setter) yazılan alan izlenmez. Metotların
  çalışma sırası bilinmediği için, başka metotta temizlenen / doğrulanan alan yanlış alarm olabilir.
  Risk ölçümü: eski dosyalarda yeni bulgu 0, ama alana dış girdi yazılıp başka metotta okunan yer de
  orada yok; yani bu sayı riski ÖLÇMÜYOR.

### Büyük C# seti: performans ve kök nedenler (2 Aralık)

Dış ölçüm (Osman, ~9000 C# dosyası, dosyalar bizde değil): 600 dosyada ~4 GB / OOM. Her madde ayrı
commit. Sütunlar: yakalama = kesinlik (Java ve C#'ta yanlış alarm 0). C değişmedi.

| Madde | examples Java | examples C# | independent Java | independent C# | eski bulgular |
|---|---|---|---|---|---|
| başlangıç | 167/167 | 104/104 | 51/51 | 56/56 | |
| 0 performans | 167/167 | 104/104 | 51/51 | 56/56 | aynı; bağlam alanları değişti (aşağıda) |
| 1 önişlemci | 167/167 | 107/107 | 51/51 | 56/56 | aynı |
| 2 türle yanıt / istek | 172/172 | 116/116 | 51/51 | 56/56 | aynı |
| 3 günlük | 177/177 | 127/127 | 51/51 | 56/56 | aynı |
| 4 veritabanı kaynağı | 181/181 | 131/131 | 51/51 | 56/56 | aynı |
| 5 Exists | 186/186 | 138/138 | 51/51 | 56/56 | aynı |
| 6 sabit parola / anahtar | 194/194 | 146/146 | 51/51 | 56/56 | aynı |

**Performans** (`tests/perf_synthetic.py`, her dosyada aynı adlı metotlar, ~120 satır; bu makinede):

| dosya | önce, bağlamlı | sonra, bağlamlı | önce, bağlamsız | sonra, bağlamsız |
|---|---|---|---|---|
| 40 | 15 sn | 2 sn | | |
| 200 | (denenmedi) | 10 sn | 18 sn | 6 sn |
| 400 | (denenmedi) | 17 sn, 260 MB | | 13 sn, 218 MB |
| 1000 | (denenmedi) | 51 sn, 520 MB (bütün maddelerle) | | 33 sn, 512 MB |

- Bağlam: çağıran dizini bir kez kuruluyor, hedef `call_targets.Program` ile çözülüyor; zincir araması
  girdiye ulaşamayan dalları buduyor (`_reaches`) ve seviye seviye gidiyor.
- Motor: çağrı listesi program başına bir kez ve çağrılana göre dizinli, düğüm listeleri metot başına bir
  kez, hedefi olmayan tür hiç hesaplanmıyor, dönüş özeti değişmeyen metot yeniden kurulmuyor. Türü
  bilinmeyen nesnede adla eşleme 30'dan çok adayda yapılmıyor (`MAX_NAME_TARGETS`).
- `functions.json`: bulgular (dosya, satır, tür, mesaj) aynı; adla yanlış eşlenen çağıran / zincirler
  gitti. Akış artık program metodunun dönüş değerinden de geçiyor: independent'ta 12, examples'ta 15
  bulguda `input_reaches` false → true; true → false yok.
- Sentetik dosyalar bizim; gerçek 600 / 1650 dosyalık klasörde ölçülmedi. Koruma: `tests/test_perf.py`.

**insecureRandom bağlamsız olsun mu?** Denendi, uygulanmadı: kendi örneklerimiz + tests/independent'ta
17 bulgu → 24; eklenen 7'nin 7'si SAFE etiketli (renk, zar, ipucu, gecikme). tests/independent'a eklenen
yok. Bu tür için kesinlik 17/17 → 17/24. Örnek az ve bizim; karar Osman'da.

Diğer notlar:
- 4: veritabanından okunan metin bütün türlerde kaynak (XSS ve günlük dahil). `ExecuteScalar`,
  `DataRow` kaynak değil. Bağlamdaki `input_sources` listesine eklenmedi.
- 5: Exists zaten temizleyici değildi; eksik olan tek şey `Directory.Exists` hedefiydi.
- 6: sabit değer değişken, aynı sınıftaki çağıran ve aynı sınıftaki metodun dönüşü üzerinden izlenir.
- Kapsam dışı (bilinen eksik): sınıf alanı / başka sınıfın static alanı ve serileştirme üzerinden akış;
  CWE-113 (response splitting) ve CWE-470 (unsafe reflection) kuralları yok.

### Kaynak sarmalayıcı (2 Aralık)

Dış ölçüm (Osman, `a6fcea1`): 149/165, yanlış alarm 0. Kalan kaçakların biri dışında hepsi
`w = new Wrapper(request); w.getX("ad")` kalıbı (Wrapper programda tanımlı değil). Artık yapıcısına
istek nesnesi verilen, programda tanımsız ve bilinen kütüphane olmayan nesnenin okuma çağrısı
(get*, read*, param*, header*, cookie*, query*, fetch*, value* ..) kaynaktır
(`call_targets.source_wrapper`); sınıf programdaysa gövdesinden özet.

| | examples Java | examples C# | independent Java | independent C# | eski çıktı |
|---|---|---|---|---|---|
| önce | 161/161 | 101/101 | 51/51 | 56/56 | |
| sonra (yeni örneklerle) | 167/167 | 104/104 | 51/51 | 56/56 | bayt aynı |

- Kaynak sayılmaz: oturum / bağlam / uzak adres / sayı okuyan adlar (`getSession`, `getContextPath`,
  `getRemoteAddr`, `getInt` ..) ve temizleyici adlar (`getSafeX`, `getEncodedX`).
- Sınırlar: sarmalayıcı parametreyle geliyorsa, fabrikayla (`Wrapper.of(request)`) ya da setter ile
  kuruluyorsa tanınmaz. Girdiyi yok sayıp sabit dönen okuma metodu görünmediği için yanlış alarm olur.
- Bağlam (`context.py` `input_sources` / `input_reaches`) bu kaynağı bilmez: statik bulgu çıkar, modele
  giden `input_reaches` değişmedi.

### pathTraversal kapsamı, insecureCookie, trustBoundary (2 Aralık)

Dış ölçüm (Osman, `8f3d60a`): 116/165 yakalama, yanlış alarm 0. Bu üç maddeden sonra 149/165, 0.
Sütunlar: yakalama = kesinlik. C değişmedi.

| Madde | examples Java | examples C# | independent Java | independent C# | eski çıktı |
|---|---|---|---|---|---|
| başlangıç | 136/136 | 86/86 | 51/51 | 56/56 | |
| 1 pathTraversal: dosya nesnesi | 147/147 | 91/91 | 51/51 | 56/56 | aynı |
| 2 insecureCookie (CWE-614) | 155/155 | 96/96 | 51/51 | 56/56 | `RandomFlowCases.java:17, 34` eklendi |
| 3 trustBoundary (CWE-501) | 161/161 | 101/101 | 51/51 | 56/56 | aynı |

- 1: nesne asıl bir dosya işlemine ya da doğrulamaya gidiyorsa karar orada (`taint_engine._settled`):
  aynı açık iki kez raporlanmaz, sonradan `startsWith` ile doğrulanan yol bulgu olmaz. Sadece
  `getName` / `getFileName` alınan nesne temiz. Yalnız parametreyle oluşan yol, kirli veren çağıran
  yoksa bulgu değil (kurucuya verilen ayar klasörü gibi).
- 2: `RandomFlowCases.java`'daki iki çerezde Secure gerçekten yok; `// VULN CWE-614` etiketi eklendi.
  C#'ta seçeneksiz `Cookies.Append(ad, değer)` kapsam dışı (istenen biçim seçenek nesnesi).
- 3: tests/independent'ta bu iki yeni türün hiç örneği yok; sayılar sadece kendi örneklerimiz.

### Çağrı hedefi çözümleme (2 Aralık)

Dış ölçüm (Osman, gizli set): 113/165 yakalama, yanlış alarm 55 → 49; dosyalar tek tek taranınca
109/165 ve 13 yanlış alarm. Fark, çağrıların sadece adla eşlenmesinden geliyordu (4 tespit de sadece
bu karışma sayesinde bulunuyordu). Üç madde, ayrı commit'ler; sütunlar: yakalama – kesinlik. C değişmedi
(examples 30/30 – 30/40, tests/independent 16/21 – 16/32; etiketsiz satırlar dahil).

| Madde | examples Java | examples C# | independent Java | independent C# | eski dosyaların çıktısı |
|---|---|---|---|---|---|
| başlangıç | 123/123 – 123/123 | 75/75 – 75/75 | 51/51 – 51/51 | 56/56 – 56/56 | |
| 1 çağrı hedefi (`call_targets.py`) | 129/129 – 129/129 | 81/81 – 81/81 | aynı | aynı | aynı |
| 2 tanımı olmayan türde çağrı | 133/133 – 133/133 | 84/84 – 84/84 | aynı | aynı | aynı |
| 3 haritada yeniden atama | 136/136 – 136/136 | 86/86 – 86/86 | aynı | aynı | aynı |

- Tümü ile dosya dosya tarama: ad çakışmasından gelen fark 0 (yeni örneklerde önce 10'du). Kalan 3
  fark gerçek dosyalar arası akış, eşitlenmemeli: `UserRepository.java:27` (kirli değer denetleyici
  dosyasından geliyor), `BenchRepository.cs:159` ve `BenchRepository.java:122` (bütün çağıranların
  temiz değer verdiği ancak birlikte taranınca görülüyor). Sürekli test:
  `tests/test_call_targets.py` (34 hedef çözümleme durumu + bu karşılaştırma).
- Madde 2'nin sınırı: JDK / Spring / .NET gibi bilinen kütüphane türleri ve adı arama, denetim,
  temizleme ya da özet söyleyen metotlar (get*, find*, is*, *encode*, *hash* ...) argümanını taşımaz.
- Madde 3: harita metot içinde oluşturulmalı, sadece sabit anahtarla yazılmalı, başka yere
  verilmemeli. Yazma sırasına bakılmaz: aynı anahtara bir kez kirli yazıldıysa sabit sayılmaz.
- Türü bulunamayan nesnede (lambda parametresi, kütüphane zincirinin sonucu, kütüphaneden gelen var)
  çağrı hâlâ adla eşlenir. `context.py` çağrı zinciri (modele giden bağlam) değişmedi.

### Yanlış alarm azaltma (2 Aralık)

Dış ölçüm (Osman, gizli set): yakalama 113/165, yanlış alarm 55/165. Yedi madde, her biri ayrı
commit; önce `examples/java` + `examples/csharp` örneği (aynı kalıbın SAFE ve VULN hali). Eski
dosyaların çıktısı her maddede öncekiyle bayt bayt karşılaştırıldı. Sütunlar: yakalama, kesinlik.
C sonuçları hiç değişmedi (examples 30/30 – 30/35, tests/independent 16/21 – 16/19).

| Madde | examples Java | examples C# | independent Java | independent C# | eski çıktı |
|---|---|---|---|---|---|
| başlangıç | 90/90 – 90/90 | 55/55 – 55/55 | 51/51 – 51/52 | 55/56 – 55/55 | |
| 1 kodlayıcılar (türe göre) | 94/94 – 94/94 | 57/57 – 57/57 | 51/51 – 51/52 | 55/56 – 55/55 | bayt aynı |
| 2 ölü dal | 98/98 – 98/98 | 60/60 – 60/60 | 51/51 – 51/52 | 55/56 – 55/55 | bayt aynı |
| 3 sabite yeniden atama | 104/104 – 104/104 | 64/64 – 64/64 | 51/51 – 51/52 | 55/56 – 55/55 | bayt aynı |
| 4 sabit indeks | 110/110 – 110/110 | 67/67 – 67/67 | 51/51 – 51/52 | 55/56 – 55/55 | bayt aynı |
| 5 switch | 114/114 – 114/114 | 70/70 – 70/70 | 51/51 – 51/52 | 55/56 – 55/55 | bayt aynı |
| 6 göreli yönlendirme | 118/118 – 118/118 | 72/72 – 72/72 | 51/51 – **51/51** | 55/56 – 55/55 | tek fark: `ExtendedWebCases.java:113` yanlış alarmı gitti |
| 7 sır karşılaştırması | 123/123 – 123/123 | 75/75 – 75/75 | 51/51 – 51/51 | **56/56 – 56/56** | tek fark: `CryptoAndSecretCases.cs:18` bulundu |

- Madde 1 yanlış alarmı değil kaçırmayı azaltır: kütüphane kodlayıcıları zaten her türde temizdi;
  artık sadece kendi türünü temizliyor. Adı escape / encode geçen PROGRAM metodu hâlâ her türde temiz.
- Yakalama koruması: `tests/test_const_flow.py`, sabit çözümlemesinin susturmaması gereken 36 zor
  akış (döngü, try, lambda, ref / out, goto, koşullu ekleme ...).
- Bağımsızlık: 6 ve 7'deki iki fark `tests/independent` ölçümünde önceden görülmüştü; o iki satır
  artık bağımsız kanıt değil. Dış sette yeniden ölçüm bekleniyor.
- Sınırlar: ok (->) biçimli switch deyiminde "bütün case'ler sabit" birleşmez; liste başka yerde de
  kullanılıyorsa indeks izlenmez; alan, arayüz arkasındaki metot ve nesne durumu hesaplanmaz.

### Genel veri akışı kalıpları (2 Aralık)

Gizli bir dış sette (60 açıktan ~2) görülen eksikler; her madde ayrı commit (`efb61a4` ..
`b80e4a1`), önce / sonra etiket bazında karşılaştırıldı: kaybolan tespit ve eski etiketlerde
yeni yanlış alarm yok. **Dış sette yeniden ölçüm yapılmadı** (set bizde değil).

| Madde | examples Java | examples C# | tests/independent Java |
|---|---|---|---|
| başlangıç | 54/54 | 43/43 | 32/36 |
| 1 dönüş değeri | 56/56 | 44/44 | 32/36 |
| 2 nesne / yapıcı, tam nitelikli adlar | 62/62 | 45/45 | 32/36 |
| 3 koleksiyon / dizi | 66/66 | 47/47 | 32/36 |
| 4 kaynaklar | 73/73 | 49/49 | 32/36 |
| 5 dönüşümler | 78/78 | 50/50 | 32/36 |
| 6 hedefler | 87/87 | 52/52 | **36/36** |
| 7 CWE-330 | 90/90 | 55/55 | 36/36 |

examples puanları kendi örneklerimizden; kanıt değeri düşük. examples'ta yanlış alarm 0 (Java /
C#); examples C 30/30 – 30/35, tests/independent C 16/21 – 16/19, C# 42/42 değişmedi.

**İlk bağımsız ölçüm (Sevde, 29 Kasım; kurallar bu dosyalar görülmeden bitti):** CWE eşleşmesiyle

| Dosya | Yakalama | Yanlış alarm |
|---|---|---|
| java/CryptoAndSecretCases | 7/7 | 0 |
| java/ExtendedWebCases | 8/8 | 1 |
| csharp/CryptoAndSecretCases | 6/7 | 0 |
| csharp/ExtendedWebCases | 7/7 | 0 |
| **toplam** | **28/29** | **1** |

- Kaçırılan: `CryptoAndSecretCases.cs:18` `key == "hardcoded-api-key-12345"`: tek başına `key`
  adı bilerek şifre adı sayılmıyor (map / döngü anahtarları yanlış alarm verir).
- Yanlış alarm: `ExtendedWebCases.java:113`: `!startsWith("/") || startsWith("//")` yerel yol
  koruması yönlendirmede tanınmıyor.
- Kurallar bu ikisine göre ayarlanmadı; düzeltilirse bu dosyalar o kural için bağımsız olmaktan
  çıkar. Dosyalarla birlikte toplam: Java 51/51 – 51/52, C# 55/56 – 55/55, C 16/21 – 16/19.

**Bilinen sınırlar:** listeler indekse duyarsız (`list.get(0)` sabitse bile liste kirliyse kirli);
sabit koşullar hesaplanmaz (hiç çalışmayan dal da sayılır); nesne alanları (getter / setter)
izlenmez; metotlar ad + argüman sayısıyla eşlenir; adı escape / encode / sanitize / quote içeren
program metodu içine bakılmadan temiz sayılır (yetersiz bir `sanitize` kaçırılır).

### Yeni açık türleri: Java + C# (27 Kasım)

Her tür için önce `examples/java/*Cases.java` ve `examples/csharp/*Cases.cs`'e etiketli VULN +
güvenli ikiz SAFE örnekleri yazıldı, sonra kural; tür başına ayrı commit. Ölçüm
`scan.py examples` → functions.json + `evaluate.py --lang java|csharp --type <tür>` (model
yok). "Önce" her türde 0 (kural yoktu).

| Tür | CWE | Yöntem | Java (yakalama, yanlış alarm) | C# |
|---|---|---|---|---|
| `hardcodedSecret` | CWE-798 | kalıp | 0/7 → **7/7**, 0 | 0/7 → **7/7**, 0 |
| `weakHash` | CWE-328 | kalıp | 0/4 → **4/4**, 0 | 0/4 → **4/4**, 0 |
| `weakCipher` | CWE-327 | kalıp | 0/7 → **7/7**, 0 | 0/5 → **5/5**, 0 |
| `insecureRandom` | CWE-330 | kalıp | 0/5 → **5/5**, 0 | 0/4 → **4/4**, 0 |
| `deserialization` | CWE-502 | kaynak → hedef | 0/3 → **3/3**, 0 | 0/3 → **3/3**, 0 |
| `xxe` | CWE-611 | kaynak → hedef | 0/4 → **4/4**, 0 | 0/4 → **4/4**, 0 |
| `ssrf` | CWE-918 | kaynak → hedef | 0/4 → **4/4**, 0 | 0/4 → **4/4**, 0 |
| `openRedirect` | CWE-601 | kaynak → hedef | 0/3 → **3/3**, 0 | 0/3 → **3/3**, 0 |
| `ldapInjection` | CWE-90 | kaynak → hedef | 0/2 → **2/2**, 0 | 0/3 → **3/3**, 0 |
| `xpathInjection` | CWE-643 | kaynak → hedef | 0/2 → **2/2**, 0 | 0/3 → **3/3**, 0 |
| `logInjection` | CWE-117 | kaynak → hedef | 0/3 → **3/3**, 0 | 0/3 → **3/3**, 0 |
| **toplam** (`examples`, tüm türler) | | | 10/10 → **54/54 – 54/54** | **43/43 – 43/43** |

- **Eski türler değişmedi:** her commit'te yeni türler ve yeni dosyalar çıkarılınca
  `examples` ve `tests/independent` findings.json / functions.json bayt bayt aynı (examples C
  30/30 – 30/35; tests/independent C 16/21 – 16/19, Java 32/36 – 32/32, C# 42/42 – 42/42).
- **tests/independent'ta yeni tür bulgusu yok:** orada bu türlerin hiçbir yapısı (logger,
  MD5, Random, XML ayrıştırıcı, yönlendirme, LDAP, XPath, gömülü şifre ...) yok. Yani yeni
  kuralların **bağımsız test verisiyle ölçümü yok**; örnekleri kuralları yazan kişi yazdı.
  (2 Aralık: Sevde'nin dosyalarıyla ölçüldü, 28/29.)
  Bağımsız etiketli örnek eklenmeli (Sevde).
- **Temizleyiciler (hepsi genel kalıp):** izin listesi / regex / eşitlik korumaları (her
  türde), SSRF ve yönlendirmede host kontrolü (`izinli.contains(u.getHost())`,
  `uri.Host != "x"` sonrası çıkış: `Rule.host_check`), `Url.IsLocalUrl` (`Rule.validators`),
  sabit yerel yol / sabit host ile başlayan adres (`taint_engine.fixed_target`), XML'de DTD /
  dış varlık kapatma ayarları ve `XmlResolver = null`, `setObjectInputFilter`, günlükte CR / LF
  silen çağrı (`Rule.newline_clean`, değişkende ya da satır içinde), kodlayıcılar (bilinmeyen
  çağrı: temiz). Her temizleyici en az bir SAFE ikizle sınanıyor.
- **Akış / bağlam değişiklikleri (eski çıktıyı değiştirmeden):** `URL`, `URI.create`, akış ve
  XML kaynağı sarmalayıcıları (`ObjectInputStream`, `InputSource`, `StringReader`,
  `MemoryStream`, `Uri` ...) ve `getBytes` / `decode` / `FromBase64String` değer taşıyor;
  `try (T x = ..)` kaynağı atama sayılıyor; `byte[]` / `char[]` sayı türü sayılmıyor.
  context.py Java çağrı grafiği: nesnesinin bildirilen türü programda tanımlı olmayan
  çağrı (`ctx.search(..)`, `DirContext`) programın aynı adlı metoduna (`SqlCases.search`)
  bağlanmıyor; bu olmadan yeni örnek dosya eski bir fonksiyonun bağlamını değiştiriyordu.
- `flow.SINK_ARGS` sadece C içindir (Java / C#'ta hedef ifadesini kural verir), RAG CWE
  listesi (`data/cwe/cwe_records.json`) 11 CWE'nin hepsini zaten içeriyor: değişmedi.
- Testler: `tests/test_code_patterns.py` (kalıp türleri, ad / değer kuralları),
  `tests/test_taint_examples.py` (kaynak → hedef türleri examples etiketleriyle,
  `fixed_target`, Java çağrı grafiği).

### Java SQL injection temizleyicileri (26 Kasım)

`scan.py tests/independent` → functions.json + `evaluate.py` (model yok).

| Ölçüm | Önce | Sonra |
|---|---|---|
| C# toplam (`WebSecurityCases.cs` etiketi 57 → 55) | 41/42 – 41/42 | **42/42 – 42/42** |
| Java toplam (`RawFileCases.java:49` `// VULN:` → `// Not:`) | 32/37 – 32/35 | 32/36 – 32/35 |
| Java CWE-89, temizleyiciler açıldıktan sonra | 15/19, 3 yanlış alarm | **15/19, 0** |
| Java toplam, temizleyiciler açıldıktan sonra | 32/36 – 32/35 | **32/36 – 32/32** |
| Java CWE-78 / 22 / 79, C, `examples/` | | aynı |

- Kod değişikliğinin farkı (findings.json ve functions.json): **sadece** 3 bulgu silindi,
  eklenen / değişen yok; `examples/` çıktısı bayt bayt aynı.
  - `BenchRepository.java:89`, `InlineController.java:112`: `Liste.contains(v) ? v : "sabit"`
    (`java_flow.allow_listed`, C#'taki ile aynı).
  - `BenchRepository.java:122` (`findByFixedFilter`): tek çağıranı
    `ROLE_FILTERS.getOrDefault(normalize(role), "role = 'user'")` veriyor. C#'taki "her çağıran
    temiz" kuralı tek başına yetmedi (`normalize(..)` bilinmeyen çağrı); ek genel kural: sınıfın
    `static final Map.of(..)` / `Map.ofEntries(..)` alanı ve bütün değerleri sabitse
    `get(k)` / `getOrDefault(k, "sabit")` sonucu temiz, anahtar ne olursa olsun
    (`java_rules.constant_lookup`). Değiştirilebilir map ya da sabit olmayan varsayılan temiz
    sayılmaz.
- Java'da kaybolan gerçek açık yok; kalan 4 kaçırılan (`SqlInjectionCases.java:111-127`)
  eskisi gibi.
- Testler: `tests/test_injection_rules.py` `SqlInjectionSanitizerTest` (izin listesi, başka
  değişkeni kontrol eden üçlü ifade, sabit / karışık / sabit tablo / değiştirilebilir tablo
  çağıranları, çağıranı olmayan metot). Üç parçanın her biri kapatılınca test düşüyor.

### Kaynak → hedef kuralları: CWE-78 / 22 / 79 (26 Kasım)

`scan.py tests/independent` + dile ve CWE'ye göre etiket karşılaştırması (model yok). Her CWE
ayrı commit; her adımda SQL injection, C ve `examples/` çıktıları (findings.json ve
functions.json) bayt bayt aynı kaldı.

| Dil | CWE | Önce (yakalama, yanlış alarm) | Sonra |
|---|---|---|---|
| Java | CWE-78 komut enjeksiyonu | 0/6 | **6/6**, 0 |
| Java | CWE-22 path traversal | 0/6 | **6/6**, 0 |
| Java | CWE-79 XSS | 0/5 | **5/5**, 0 |
| Java | CWE-89 SQL injection | 15/19, 3 | 15/19, 3 (değişmedi) |
| Java | toplam (`evaluate.py --lang java`) | 15/37 – 15/18 | **32/37 – 32/35** |
| C# | CWE-78 | 0/7 | **7/7**, 0 |
| C# | CWE-22 | 0/6 | **6/6**, 0 |
| C# | CWE-79 | 0/6 | **5/6**, 1 |
| C# | CWE-89 | 23/23, 0 | 23/23, 0 (değişmedi) |
| C# | toplam (`--lang csharp`) | 23/42 – 23/23 | **41/42 – 41/42** |
| C | toplam | 16/21 – 16/19 | aynı |
| `examples/` | C / Java | 30/30 – 30/35, 10/10 | aynı |

- **C# CWE-79'daki 1 kaçırılan + 1 yanlış alarm aynı açık:** `WebSecurityCases.cs`'te çok
  satırlı `return Content(` çağrısı 55. satırda başlıyor (bulgu orada, SQL ile aynı kural:
  çağrının başladığı satır), etiket kapanış satırında (57). Kural SEVDE_DOGRULAMA.md'ye
  eklendi; etiket taşınırsa 6/6. (Taşındı: C# 42/42 – 42/42.)
- **Java'daki "kaçırılan" 1 satır etiket değil:** `RawFileCases.java:49` bir açıklama yorumu
  (`// VULN: Girdi hiçbir kontrolden ...`); evaluate.py `// VULN` ile başladığı için etiket
  sayıyor. Gerçek etiket 52. satırda ve bulunuyor. (`// Not:` yapıldı: Java 32/36.)
- Java SQL injection'daki 4 kaçırılan / 3 yanlış alarm bu işin kapsamı dışında (SQLi
  sonuçları değişmesin istendi). 3 yanlış alarmın 2'si `Liste.contains(v) ? v : "sabit"` izin
  listesi, 1'i her çağıranın sabit verdiği `findByFixedFilter`; C#'taki iki temizleyici Java
  SQLi'ye açılırsa üçü de gider (ayrı iş, SQLi sonucunu değiştirir). (Yapıldı: 3 → 0, bkz.
  [Java SQL injection temizleyicileri](#java-sql-injection-temizleyicileri-26-kasım).)
- Temizleyicilerin hepsi genel kalıp (tek örneğe göre değil): kabuksuz argv dizisi, regex /
  izin listesi / eşitlik listesi korumaları ve üçlü ifadeleri, normalize + startsWith,
  getFileName, HTML kodlayıcılar. Normalize edilmeden yapılan startsWith temizleyici sayılmaz.
  Hepsi `tests/test_injection_rules.py`'de ayrı örneklerle test ediliyor.

### C# statik ölçümü (25 Kasım)

`python analysis/scan.py tests/independent/csharp` + `evaluate.py --lang csharp` (model yok):

| | Yakalama | Kesinlik |
|---|---|---|
| SQL injection (`--type sqlInjection`, 23 VULN etiketi) | **23/23** | **23/23** |
| Tüm C# etiketleri (42 VULN) | 23/42 | 23/23 |

- **Etiket düzeltmesi sonrası** (araç değişmedi). İlk ölçüm 20/23 – 20/23 idi: kaçırılan 3 ve
  yanlış alarm 3 **aynı üç açıktı**. `RawAdoNetCases.cs` satır 27/144/162'de SQL metni
  `new SqlCommand(...)` / `CommandText = ...` ile veriliyor (bulgu orada), VULN etiketi ise bir alt
  satırdaki yorum satırındaydı (`// cmd.ExecuteReader(); // VULN CWE-89`). 3 VULN ve aynı
  kalıptaki 3 SAFE etiketi kod satırına taşındı. Kural artık
  [SEVDE_DOGRULAMA.md](SEVDE_DOGRULAMA.md)'de C# örneğiyle yazılı ("Test kodu yazma kuralları" 1).
- Statik kuralı olmayan 19 açık (CWE-78 ×7, CWE-22 ×6, CWE-79 ×6) discovery'ye kalıyor; C#
  artık fonksiyon bazlı (203 metot), model koşusu yapılmadı.
- İlk sürümde 4 yanlış alarm daha vardı, iki genel kuralla gitti (sadece C#):
  izin listesi `Liste.Contains(v) ? v : "sabit"` (3 tane: ORDER BY sütunu) ve "parametresi SQL'e
  birleştirilen metodun her çağıranı açıkça temiz değer veriyorsa bulgu yok"
  (`FindByFixedFilter`: çağıran sabit bir eşlemeden seçiyor). İkinci kuralın daha geniş hali
  (her zaman çağıranlara bırakmak) 4 gerçek açığı kaybettirdi: çağıranlar değeri
  `Normalize(x)` gibi izlenmeyen yardımcılardan geçiriyor; o yüzden bilinmeyen çağrı = kirli.
- C ve Java: `examples/` ve `tests/independent/` çıktıları (C# kayıtları çıkarılınca) bayt bayt
  aynı (examples C 30/30–30/35, Java 10/10; tests/independent C 16/21–16/19, Java 15/37–15/18).

## Bilinen sınırlar

**Kurallar (regex tabanlı):**
- `i & 3` gibi maskelemeyi anlamıyor (yanlış alarm).
- Kontrolün gerçekten o satırı koruyup korumadığına bakmıyor; önceden herhangi bir `if`
  içinde karşılaştırma olması yetiyor.
- `i + 1 < n` gibi ifadelerdeki karşılaştırmayı görmüyor; `i >= 1`'i alt sınır saymıyor.
- Kurallar hâlâ regex ile çalışıyor; sadece bağlam toplama tree-sitter'a geçti.

**Bağlam:**
- `callers` sadece bir seviye yukarı bakıyor; daha yukarısı `call_chain` ile en fazla 4 seviye.
  5. seviyedeki girdi bulunmaz (`chain_cases.c` → `deep5` bunu gösteriyor).
- `call_chain[].input_sources` zincirin tepesindeki **bütün** girdileri listeler; gerçekten
  akanlar `flowing_sources`'ta.

**Veri akışı (`flow.py`):**
- Akış sırasına bakılmıyor: değişken fonksiyonun herhangi bir yerinde kirlenirse her yerde
  kirli sayılır.
- Kontrolleri (uzunluk, sınır) anlamıyor: kontrol edilmiş veri de "ulaşıyor" sayılır.
- İşaretçi takma adları, global değişkenler, struct içi ayrıntı, fonksiyon işaretçileri ve
  4 seviyeden uzak girdiler görülmüyor → `false` "bulamadım" demek, "güvenli" değil.
- Diğer fonksiyonların dönüş değeri kirli sayılmıyor (strchr, atoi gibi listedekiler hariç).
  Kütüphane üzerinden gelen dış veri (ör. `json_loadf` ile okunan dosya) görülmüyor.
- Bellek sızıntısı, null pointer gibi girdiden bağımsız açıklarda `input_reaches` anlamsız.
- `input_reaches` için otomatik ölçüm (evaluate.py) yok; beklentiler `flow_cases.c`'de
  fonksiyonların üstüne yorum olarak yazılı.
- Çağrılar isimle eşleşiyor: aynı adlı `static` fonksiyonlar karışabilir, fonksiyon
  işaretçisi çağrıları (`ops->read()`) bulunmuyor; bu yüzden zincir de bu çağrılarda kopar.
- `input_sources` verinin bulguya ulaştığını garanti etmiyor.

**Java (`java_flow.py`, `java_rules.py`):**
- Sadece SQL injection var; komut enjeksiyonu (CWE-78), path traversal (CWE-22), XSS yok.
- SQL API'leri sadece JDBC (`Statement`, `Connection.prepareStatement`); Spring `JdbcTemplate.query`,
  JPA `createQuery` / `createNativeQuery`, Hibernate henüz yok (`JdbcTemplate.execute` adı
  tuttuğu için yakalanır).
- Çağrılar metot adı + argüman sayısıyla eşleniyor (nesnenin türü bilinmiyor); aynı adlı
  aşırı yüklemeler (overload) karışabilir. Kurucular (constructor) çağrı olarak izlenmiyor.
- Alanlar (field) ve başka metotların dönüş değerleri izlenmiyor: sorgu bir alanda veya
  `buildQuery()` gibi bir metodun dönüşünde oluşturulursa kaçar.
- `if` ile doğrulama (izin listesi, `matches(...)`) anlaşılmıyor; sadece sayıya çevirme ve
  sayı türü güvenli sayılıyor. Akış sırasına bakılmıyor (C ile aynı).
- Metot parametresi "kirli" sayıldığı için, çağıranı olmayan `public` metotlarda bulgu çıkar
  ama `input_reaches: null` olur (girdi kaynağı görülmedi).

**CWE alanı:**
- cppcheck'in CWE'si her zaman güvenlik CWE'si değil: gerçek kodda cppcheck bulgularının
  48'de 31'i CWE-398 (kod kalitesi). RAG'da bu kayıt eklenmemeli (bkz. RAMAZAN_MODEL.md).
- Bazı cppcheck uyarılarında CWE hiç yok (`returnImplicitInt`) → `null`.

**Güvenlik filtresi:**
- Kural cppcheck'in `severity` değerine güveniyor. `portability` içinde sınırda olanlar da
  modele gitmiyor: `varFuncNullUB` (CWE-475, tanımsız davranış), `returnImplicitInt`.
- Filtreyi test eden etiketli cppcheck açıkları az (7 tane, hepsi `error`); `warning`
  önceliğinde bir gerçek açık hiç test edilmedi.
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
4. Model kendi başına yeni açık raporlasın mı? (bkz. [RAMAZAN_MODEL.md](RAMAZAN_MODEL.md))
   Stil uyarılarını kimin filtreleyeceği cevaplandı: statik analiz (`security_relevant`).

## Sonraki adımlar

> **Kapsam değişti (4 Kasım):** Windows/PowerShell, Java + C# (SQL injection ve web açıkları),
> C buffer overflow korunuyor. Geçiş planı ve takvim: [PLAN_COK_DIL.md](PLAN_COK_DIL.md).


- [x] Gerçek sudo kurulumu (3. testte başarılı, bkz. yukarı)
- [ ] Grup arkadaşlarının makinesinde kurulum (python3.14 sürümü farklı olabilir)
- [ ] Ramazan ile cevap formatını kesinleştirmek, ilk model denemesinin geri bildirimine göre
      `functions.json`'ı düzenlemek
- [ ] Sevde'nin bağımsız test setiyle ölçüm, kaçan/yanlış alarm örneklerine göre kural düzeltme
- [ ] Ramazan'ın RAG'ı: RAG'lı / RAG'sız karşılaştırmalı ölçüm (bkz. RAMAZAN_MODEL.md)
- [x] Çağıranları birden fazla seviyeye çıkarmak → `call_chain` (en fazla 4 seviye)
- [x] Veri akışı takibi: hangi girdinin gerçekten bu bulguya aktığı (`input_reaches` / `input_flow`)
- [ ] `input_reaches` için evaluate.py'ye otomatik ölçüm (etiket biçimi gerekir)
- [ ] Kuralları da tree-sitter'a taşımak (yanlış alarmı azaltmak için) — Java kuralları baştan tree-sitter ile
- [x] Java: dil seçimi, tree-sitter-java, `sqlInjection` (CWE-89), `language` alanı (7 Kasım)
- [ ] C#: `sqlInjection` (`SqlCommand`, `CommandText`, EF `FromSqlRaw`, Dapper)
- [ ] Java/C#: `commandInjection` (CWE-78), `pathTraversal` (CWE-22), `xss` (CWE-79) — test3.java'daki kaçırılan 2 açık
- [ ] Java SQLi: Spring `JdbcTemplate.query*`, JPA / Hibernate hedefleri; alan ve dönüş değeri akışı
- [ ] Ramazan: prompt hâlâ C'ye göre ("buffer sizes"); `language` alanına göre Java/SQL talimatı
- [x] Gerçek model testindeki 4 soruna prompt düzeltmesi + önce/sonra ölçümü (7 Kasım): açık kaybı
      4 → 0, ama yanlış alarm eleme 2/5 → 1/5, CWE hâlâ kopya, `input_reaches` kullanılmıyor
- [ ] Model yanlış alarmları ayırt edemiyor (45/46 "açık"): SAFE ağırlıklı setle ölçüm; daha büyük
      model / bulgu başına istek denemesi; `input_reaches: false`'u kuralla düşük öncelik yapmak
- [x] `run.py` bulgu kaybı (7 Kasım): model hata verirse / cevap doğrulayıcıdan geçmezse 1 kez
      yeniden deneniyor; yine olmazsa fonksiyonun statik bulguları `status: "model_hatasi"`,
      her bulguda `rapor_durumu: "model_hatasi"` ile aynen yazılıyor. Bağlamı olmayan ve `--limit`
      ile atlanan gruplar da `not_analyzed` olarak sonuçta. Her kayıtta `start_line`. İlerleme
      satırında tahmini kalan süre. Test: `tests/test_agent_run.py` (yanlış bulgu sayısı, bozuk
      CWE, JSON olmayan cevap, Ollama kapalı → hiçbir statik bulgu düşmüyor)
- [x] Tek komut + rapor (7 Kasım): `run.ps1 -Target <klasör> [-NoModel]` → statik analiz → model →
      `agent/report.py` (`rapor/rapor.json` + tek dosyalık, internetsiz `rapor/rapor.html`).
      Öncelik: model "açık" → yüksek, "açık değil" → düşük (raporda kalır); karar yoksa
      `input_reaches` true/null/false → yüksek/orta/düşük; güvenlikle ilgisiz → bilgi.
      Denendi (`tests/independent/`, Windows PowerShell 5.1): gerçek modelle 3,5 dk, 11/11 bulgu
      raporda; `-NoModel`, Ollama'ya ulaşılamıyor (yanlış adres) ve model yüklü değil yollarında
      ~7 sn, 11/11 bulgu, neden raporda yazıyor. Denerken bulunan Türkçe Windows hataları: süre
      `0,3` biçiminde gidiyordu (InvariantCulture), boş argüman düşüyordu (`--ad=deger`).
      Test: `tests/test_report.py`. Ollama adresi `VULN_AGENT_OLLAMA_URL` / `-OllamaUrl`.
- [ ] `run.ps1`'i temiz makinede (Windows Sandbox) ve `examples/` üzerinde tam model koşusuyla denemek
- [x] Discovery fonksiyon bazında (7 Kasım): satır numaralı + yorumsuz kod + çağrı zinciri, her
      fonksiyon (bulgusuz olanlar dahil); satır kanıttan düzeltiliyor, "güvenli" denenler ve
      program içi çağrı satırları düşüyor; `tool: "model-discovery"` ile statik bulgularla
      birleşiyor; `run.ps1` 3. adım (`-NoDiscovery`). Aynı 6 dosyada 10/18 → 18/18, yanlış alarm
      11 → 9, süre 413 → 368 sn. `run.ps1` tam koşu (`tests/independent/`, doğrulama + discovery):
      5,8 dk, 14 bulgu (11 statik + 3 sadece model), test3.java CWE-78 / CWE-22 raporda.
      Test: `tests/test_discovery.py`
- [x] C# (25 Kasım): metot dizini + çağrı zinciri + SQL injection kuralı (`tests/test_csharp.py`);
      bilinmeyen diller discovery'de pencereli. SQL injection 23/23 – 23/23 (etiket düzeltmesi sonrası).
- [x] `RawAdoNetCases.cs`'teki etiketler (3 VULN + 3 SAFE) yorum satırından kod satırına taşındı;
      etiket kuralı SEVDE_DOGRULAMA.md'de C# örneğiyle
- [x] CWE-78 / 22 / 79 statik kuralları, Java ve C# (26 Kasım): Java 32/37 – 32/35, C# 41/42 – 41/42
- [x] `WebSecurityCases.cs` CWE-79 etiketi çok satırlı çağrının başladığı satıra (57 → 55); C# 42/42 – 42/42
- [x] `RawFileCases.java:49`'daki `// VULN: ...` açıklama yorumu `// Not: ...` yapıldı
- [x] Java SQL injection'a izin listesi + "her çağıran temiz" temizleyicileri (26 Kasım):
      yanlış alarm 3 → 0, Java 32/36 – 32/32
- [x] 11 yeni tür, Java + C# (27 Kasım): CWE-798 / 328 / 327 / 330 (kalıp), CWE-502 / 611 /
      918 / 601 / 90 / 643 / 117 (kaynak → hedef); examples Java 54/54, C# 43/43
- [x] Yeni 11 tür için bağımsız etiketli örnekler (Sevde, 29 Kasım): 28/29, 1 yanlış alarm
- [x] Genel veri akışı kalıpları 1-7 (2 Aralık): tests/independent eski etiketler 90/99 → 94/99
- [x] Çağrı hedefi çözümleme, tanımı olmayan türde çağrı, haritada yeniden atama (2 Aralık)
- [x] pathTraversal kapsamı, insecureCookie (CWE-614), trustBoundary (CWE-501) (2 Aralık)
- [ ] insecureCookie ve trustBoundary için bağımsız etiketli örnek (Sevde)
- [x] Kaynak sarmalayıcı (2 Aralık)
- [x] Performans + C# kök nedenleri 1-6 (2 Aralık)
- [ ] Karar: bağlamsız insecureRandom (ölçüm yukarıda)
- [x] Çok seviyeli temizlik, somut tür, sabit izleme, aynı sınıfta alan akışı (2 Aralık)
- [ ] (şimdilik bırakıldı) başka sınıfın static alanı ve serileştirme üzerinden akış; CWE-113, CWE-470
- [x] Bağımsız Java seti eksikleri 1-4 (2 Aralık)
- [ ] Karar: `Properties.getProperty` kaynak olsun mu
- [x] Gizli dış sette yeniden ölçüm (`2b6b3a7`): C# %94, yanlış alarm 0; Java 160/165
- [x] Yönlendirmede yerel yol koruması (`startsWith("/")` + `startsWith("//")`)
- [x] Yanlış alarm azaltma 1-7 (2 Aralık)
- [ ] Model koşusu: `run.ps1 -Target .\tests\independent` (464 fonksiyon; discovery ~1 sa +
      doğrulama) — gece
- [ ] Discovery'nin `examples/`'te eklediği 13 yanlış alarm (güvenli ikizler): model "bulgu yok"
      demekte zorlanıyor; ikinci bir doğrulama turu (agent/run.py ile) süreyi ikiye katlar
- [ ] Gerçek model testinin tekrar edilebilirliği (aynı girdiyle 2–3 koşu) ve
      `tests/independent/`'a yanlış alarm üreten örnekler (modelin eleme gücünü ölçmek için)
