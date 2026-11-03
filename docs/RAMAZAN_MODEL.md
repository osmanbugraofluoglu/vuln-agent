# Ramazan için: model tarafı

Bu doküman, statik analiz çıktısının sana nasıl geleceğini ve modele nasıl verebileceğini
anlatır. Prompt'lar **taslaktır**; denedikçe değiştir, neyin işe yaradığını bana da söyle.

## Sana ne geliyor

`functions.json` — her eleman bir fonksiyon ve içindeki bulgular.
Format: [ARAYUZ.md](ARAYUZ.md). Gerçek örnek: [ornek/functions_ornek.json](ornek/functions_ornek.json)

Önerim: **fonksiyon başına bir istek.** Aynı fonksiyondaki 2-3 bulgu tek seferde sorulur,
model kodu bir kez okur.

## Neyi sana bıraktım, ne bekliyorum

**Statik analiz yapmıyor, sana bırakıyor:**
- Bulgunun **gerçek açık mı, yanlış alarm mı** olduğuna karar vermek
- **CWE**'yi kesinleştirmek. Her bulguda araçtan gelen aday bir `cwe` alanı var (ör. `"CWE-129"`),
  bazen `null`. Model bunu onaylar ya da düzeltir. Ayrıntı: [ARAYUZ.md](ARAYUZ.md#cwe-alanı-cwe)
- Fonksiyonlar arası akışı **doğrulamak**. Her bulguda `input_reaches` / `input_flow` var
  (girdi bu satıra ulaşıyor mu, hangi yoldan); ama bu basit bir takip: arada bir kontrol
  (uzunluk, sınır) olup olmadığını anlamaz. Ayrıntı:
  [ARAYUZ.md](ARAYUZ.md#veri-akışı-input_reaches--input_flow)
- Kalan gürültüyü elemek. cppcheck'in stil / kod kalitesi uyarılarını (`constVariable`,
  CWE-398 vb.) **ben eliyorum**: `functions.json`'a hiç girmiyorlar
  (bkz. [ARAYUZ.md](ARAYUZ.md#güvenlikle-ilgisiz-bulgular-security_relevant)). Ama bizim
  kuralların yanlış alarmları (ör. güvenli bir `strcpy`) hâlâ geliyor.
- Aynı satıra gelen tekrar bulguları (cppcheck + pattern) birleştirmek

**Senden beklediğim:**
1. Aşağıdaki cevap formatında anlaşalım (Sevde de bunu ölçecek).
2. Hangi alanlar işe yaradı, hangileri gereksiz / eksik — söyle; çıktıyı ona göre değiştiririm.
3. Bağlam penceresine sığmayan fonksiyon çıkarsa haber ver (uzun fonksiyonları kırpmam gerekebilir).

## Küçük model için notlar (4 GB VRAM)

- 4 GB'a yaklaşık **3B–4B parametreli, Q4** model sığar. Bu boyutta modeller uzun prompt'ta
  kaybolur → prompt'u kısa tut, gereksiz alanları gönderme.
- Modele **sadece şunları** ver: `code_context`, `findings` (satır + tür + mesaj + cwe),
  her bulgunun `input_reaches` ve `input_flow[].step / code` alanları, `callers[].code`.
  `input_sources` ve `call_chain[].input_sources` artık gerekmez: verisi gerçekten akmayan
  girdileri de listeliyorlar; `input_flow` sadece akan yolu verir ve daha kısa.
  Dosya yolları ve `where` gibi alanlar da gerekmez.
- Ollama'nın varsayılan bağlam penceresi (`num_ctx`) küçük olabilir; uzun fonksiyonda
  prompt'un başı sessizce kesilir. `num_ctx` değerini kontrol et.
- Cevabı JSON'a zorla: Ollama'da `format` parametresi (`"json"` veya JSON şeması).
- `temperature: 0` → aynı girdiye aynı cevap (ölçüm için önemli).
- Küçük modeller "0.83" gibi sayısal güven değerlerini iyi ayarlayamaz → güven için
  `yuksek / orta / dusuk` öneriyorum.

## TASLAK sistem prompt'u

```text
Sen bir C güvenlik denetçisisin. Sana bir C fonksiyonu ve statik analiz araçlarının
o fonksiyonda bulduğu şüpheli satırlar verilecek. Her bulgu için karar ver:
gerçek bir güvenlik açığı mı, yoksa yanlış alarm mı?

Kurallar:
- Sadece verilen kodu kullan. Emin değilsen guven "dusuk" yaz.
- Girdi dışarıdan geliyorsa (scanf, fgets, argv, read...) ve kontrol edilmiyorsa açık olma ihtimali yüksektir.
- "Dışarıdan veri: ulaşmıyor" yazan taşma / format / komut bulguları çoğu zaman yanlış alarmdır;
  yine de kodu kontrol et (takip her durumu göremez).
- Stil uyarıları (ör. "const olabilir") güvenlik açığı değildir: gercek_acik=false.
- Sık CWE'ler: CWE-120 buffer overflow, CWE-129 dizi indeksi, CWE-134 format string,
  CWE-78 komut enjeksiyonu, CWE-190 tamsayı taşması, CWE-416 use-after-free,
  CWE-415 double free, CWE-476 null pointer, CWE-401 bellek sızıntısı, CWE-457 başlatılmamış değişken.
- Sadece JSON döndür, başka metin yazma.
```

> RAG eklenince "Sık CWE'ler" satırını silebilirsin; o bilgi her istekte ilgili CWE kayıtlarıyla
> gelir ve prompt kısalır.

## TASLAK kullanıcı mesajı şablonu

`{...}` yerleri functions.json'dan doldurulur:

```text
Fonksiyon: {function}

Kod:
{code_context}

Bu fonksiyonu çağıranlar:
{her callers elemanı için: "- satır {line}: {code}"   | yoksa: "- (bulunamadı)"}

Şüpheli bulgular:
{her findings elemanı için, 1'den numaralı: "[{no}] satır {line} — {type} ({cwe}): {message}"}
{cwe null ise parantez yerine "(CWE bilinmiyor)" yaz}
{hemen altına, girintili, input_reaches'e göre:
   true  -> "    Dışarıdan veri: ulaşıyor" + her input_flow adımı için
            "      satır {line} ({function}): {code}   [{step}]"
   false -> "    Dışarıdan veri: bu satıra ulaşmıyor"
   null  -> "    Dışarıdan veri: bilinmiyor"}

{RAG kullanıyorsan: "İlgili CWE kayıtları:" + kısaltılmış kayıtlar (aşağıya bak)}

Her bulgu için cevap ver.
```

**Doldurulmuş örnek** (`get_score`):

```text
Fonksiyon: get_score

Kod:
  49 | int get_score(int index)
  50 | {
  51 |     int scores[5] = {10, 20, 30, 40, 50};
  52 |     return scores[index];
  53 | }

Bu fonksiyonu çağıranlar:
- satır 72: printf("%d\n", get_score(index));

Şüpheli bulgular:
[1] satır 52 — indexNoBoundCheck (CWE-129): 'scores[index]': indeks 'index' fonksiyon parametresinden geliyor; öncesinde sınır kontrolü (if ile karşılaştırma) yok.
    Dışarıdan veri: ulaşıyor
      satır 69 (main): if (scanf("%u %d", &count, &index) != 2)   [scanf → index]
      satır 72 (main): printf("%d\n", get_score(index));   [index → index (get_score() parametresi)]
      satır 52 (get_score): return scores[index];   [index → bulgu (indexNoBoundCheck)]

Her bulgu için cevap ver.
```

## Modelden beklenen cevap formatı

Yukarıdaki `get_score` örneğine cevap:

```json
{
  "bulgular": [
    {
      "no": 1,
      "satir": 52,
      "gercek_acik": true,
      "acik_turu": "CWE-129",
      "aciklama": "index main'de scanf ile okunuyor ve kontrol edilmeden dizi indeksi olarak kullanılıyor; negatif veya 4'ten büyük değer dizinin dışını okur.",
      "guven": "yuksek"
    }
  ]
}
```

Yanlış alarm için cevap örneği (`examples/vulnerable.c`, `memory_leak` içindeki güvenli
`strcpy(p, "merhaba")`; `p` 100 byte):

```json
{ "no": 1, "satir": 25, "gercek_acik": false, "acik_turu": null,
  "aciklama": "Hedef 100 byte, kopyalanan sabit metin 8 byte; taşma olmaz.", "guven": "yuksek" }
```

| Alan | Tür | Açıklama |
|---|---|---|
| `no` | sayı | Bulgunun prompt'taki numarası. *(Benim eklediğim öneri: aynı satırda iki bulgu olabildiği için satır tek başına yetmiyor.)* |
| `satir` | sayı | Bulgunun satırı |
| `gercek_acik` | true / false | Gerçek açık mı |
| `acik_turu` | string / null | CWE kimliği, ör. `"CWE-129"`; açık değilse `null` |
| `aciklama` | string | Kısa gerekçe (1–2 cümle) |
| `guven` | string | `"yuksek"`, `"orta"`, `"dusuk"` |

## RAG: CWE kataloğu önerilerim

CWE kataloğunu (cwe.mitre.org, sürüm 5.0) RAG ile kullanacaksın. Benim çıktım buna doğrudan
bağlanabilsin diye her bulguya `cwe` alanı ekledim. Önerilerim:

### 1. Kataloğun tamamını değil, küçük bir alt küme kullan

CWE'nin tamamı çok büyük ve çoğu kayıt C ile ilgisiz (web, Java, donanım...). Küçük modelde
ilgisiz kayıt gelmesi doğrudan zarar verir. Önerim:

- **"Software Written in C" görünümü** (CWE-658): C'ye özgü zayıflıklar.
- **CWE Top 25** görünümü: en sık görülen zayıflıklar. (Hangi yılın listesinin hangi görünüm
  ID'sine karşılık geldiğini indirirken cwe.mitre.org'dan kontrol et.)
- **+ bizim araçların ürettiği tüm CWE'ler.** cppcheck'in verdiği bazı CWE'ler (ör. CWE-788,
  CWE-665) bu iki görünümde olmayabilir. Doğrudan eşleme boşa düşmesin diye `findings.json`
  içinde görülen her CWE kaydı da alt kümeye eklenmeli. İndirdikten sonra şununla kontrol et:
  `ARAYUZ.md`'deki tablolardaki her CWE alt kümende var mı?

Bu birleşim yüzlerce kayıt mertebesinde kalır; büyük bir vektör veritabanına gerek kalmayabilir.

### 2. Önce doğrudan eşleme, embedding araması sadece `cwe` boşsa

```text
her bulgu için:
    cwe dolu  →  kataloğa ID ile bak (sözlük araması, hızlı ve kesin)
    cwe null  →  embedding araması: "{type}: {message}" + bulgu satırının kodu → en yakın 1–2 kayıt
```

- Doğrudan eşleme hem hızlı hem deterministik; embedding araması yanlış kayıt getirebilir.
- Şu an `examples/` için `cwe` 28/28 dolu; gerçek kodda 62'de 56 dolu. Boş kalanlar
  cppcheck'in CWE vermediği uyarılar (`returnImplicitInt`).
- CWE-398 / 563 / 783 (kod kalitesi) olan bulgular artık `functions.json`'a hiç girmiyor
  (`security_relevant: false`); bu kayıtları katalog alt kümesine eklemene gerek yok.
- Aynı fonksiyonda iki bulgu aynı CWE'yi gösteriyorsa kaydı **bir kez** koy.

### 3. Kayıtları kısaltarak prompt'a koy

Bir CWE kaydının tam hali (açıklamalar, örnekler, ilişkiler, referanslar) çok uzun. 4 GB'lık
modelde bağlam penceresini doldurur ve asıl kodun önüne geçer. Her kayıttan sadece şunları al:

```text
CWE-129 — Improper Validation of Array Index
Tanım: <Description alanının ilk 1–2 cümlesi>
Önlem: <Potential Mitigations içinden en kısa bir madde>
```

- Kayıt başına yaklaşık 60–100 token hedefle; istek başına en fazla 3 kayıt.
- Kısaltmayı **önceden** yap (kataloğu indirirken), her istekte değil. Böylece prompt'a
  ne gittiği sabit olur, ölçüm tekrarlanabilir.

### 4. Embedding modeli ve vektör veritabanı da internetsiz kurulmalı

Proje kuralı: her şey `vendor/` üzerinden, internetsiz kurulacak.

- **CWE verisi:** Seçilen sürümün (5.0) XML/CSV dosyasını bir kez indir, kısaltılmış halini
  (ör. `vendor/cwe/cwe_c_subset.json`) depoya koy. Kaynağı, sürümü ve SHA-256 özetini yaz.
- **Embedding modeli:** Ollama zaten kurulacağı için embedding'i de Ollama ile yapmak
  (ör. `nomic-embed-text` gibi bir embedding modeli) ek Python paketi gerektirmez.
  ⚠️ Model dosyaları GitHub'ın **dosya başına 100 MB** sınırını aşar; depoya koyma.
  USB / paylaşılan klasörle taşı ve özetini (SHA-256) dokümana yaz.
- **Vektör veritabanı:** Birkaç yüz kayıt için ayrı bir veritabanı gerekmeyebilir:
  embedding'leri bir dosyada tutup kosinüs benzerliğini Python'da hesaplamak yeterli.
  Yine de bir kütüphane kullanırsan, wheel'ini ve **tüm bağımlılıklarını** `vendor/wheels/`
  içine koyup `requirements.txt`'e SHA-256 ile ekle (tree-sitter'da yaptığımız gibi).
  Python 3.14 (cp314) için hazır wheel'i olduğunu önceden kontrol et.
- Kurulumu ağ **açıkken** test et (`docs/DURUM.md`'deki ders: ağ kapalıyken çalışması,
  internetten indirmediğini kanıtlamaz).

### 5. RAG'lı ve RAG'sız karşılaştırmalı ölçüm

RAG'ın gerçekten işe yarayıp yaramadığını ancak karşılaştırarak görürüz. Sevde'yle birlikte:

| Ayar | Aynı tutulacaklar |
|---|---|
| A: RAG'sız (sadece kod + bulgular) | aynı model, aynı `functions.json`, `temperature: 0`, aynı test seti |
| B: RAG'lı (+ kısaltılmış CWE kayıtları) | |

Ölçülecekler:

| Ölçü | Nasıl |
|---|---|
| `gercek_acik` kesinlik / yakalama | `// VULN` / `// SAFE` etiketlerine göre |
| CWE doğruluğu | `acik_turu` beklenen CWE ile aynı mı. Bunun için etiket `// VULN CWE-129` biçiminde yazılabilir: `evaluate.py` bunu hâlâ VULN olarak okur, `context.py` de satırın tamamını modele giden koddan siler (denendi). |
| Prompt uzunluğu ve istek süresi | RAG prompt'u uzatır; küçük modelde süre ve bağlam taşması önemli |

RAG sadece CWE doğruluğunu artırıp `gercek_acik` kararlarını kötüleştiriyorsa (ör. uzun
prompt yüzünden), bunu raporda açıkça yazalım.

## Açık sorular (birlikte karar verelim)

- Model, **bizim bulamadığımız** açıkları da raporlasın mı? (ör. ek bir `ek_bulgular` listesi)
  Küçük modelde yanlış alarmı artırabilir.
- ~~Stil bulgularını ben mi filtreleyeyim, yoksa model mi elesin?~~ → Ben filtreliyorum
  (`security_relevant`). Filtre bir gerçek açığı kaçırırsa söyle, kuralı gevşetirim.
- Ajan, `callers` yetmediğinde başka fonksiyonun kodunu isteyebilsin mi? (Bunun için
  "fonksiyon kodu getir" gibi bir araç yazabilirim.)
