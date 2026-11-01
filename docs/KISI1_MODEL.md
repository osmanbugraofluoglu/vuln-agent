# Ramazan için (1. kişi): model tarafı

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
- **CWE** türünü belirlemek
- Fonksiyonlar arası akışı yorumlamak (girdi gerçekten bu satıra ulaşıyor mu?)
- Stil uyarılarını (`constVariable` gibi) elemek
- Aynı satıra gelen tekrar bulguları (cppcheck + pattern) birleştirmek

**Senden beklediğim:**
1. Aşağıdaki cevap formatında anlaşalım (Sevde de bunu ölçecek).
2. Hangi alanlar işe yaradı, hangileri gereksiz / eksik — söyle; çıktıyı ona göre değiştiririm.
3. Bağlam penceresine sığmayan fonksiyon çıkarsa haber ver (uzun fonksiyonları kırpmam gerekebilir).

## Küçük model için notlar (4 GB VRAM)

- 4 GB'a yaklaşık **3B–4B parametreli, Q4** model sığar. Bu boyutta modeller uzun prompt'ta
  kaybolur → prompt'u kısa tut, gereksiz alanları gönderme.
- Modele **sadece şunları** ver: `code_context`, `findings` (satır + tür + mesaj),
  `callers[].code`, `input_sources[].code`. Dosya yolları ve `where` gibi alanlar gerekmez.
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
- Stil uyarıları (ör. "const olabilir") güvenlik açığı değildir: gercek_acik=false.
- Sık CWE'ler: CWE-120 buffer overflow, CWE-129 dizi indeksi, CWE-134 format string,
  CWE-78 komut enjeksiyonu, CWE-190 tamsayı taşması, CWE-416 use-after-free,
  CWE-415 double free, CWE-476 null pointer, CWE-401 bellek sızıntısı, CWE-457 başlatılmamış değişken.
- Sadece JSON döndür, başka metin yazma.
```

## TASLAK kullanıcı mesajı şablonu

`{...}` yerleri functions.json'dan doldurulur:

```text
Fonksiyon: {function}

Kod:
{code_context}

Bu fonksiyonu çağıranlar:
{her callers elemanı için: "- satır {line}: {code}"   | yoksa: "- (bulunamadı)"}

Dışarıdan veri alınan yerler:
{her input_sources elemanı için: "- satır {line} ({function}): {code}"   | yoksa: "- (yok)"}

Şüpheli bulgular:
{her findings elemanı için, 1'den numaralı: "[{no}] satır {line} — {type}: {message}"}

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

Dışarıdan veri alınan yerler:
- satır 61 (main): if (fgets(input, sizeof(input), stdin) == NULL)
- satır 69 (main): if (scanf("%u %d", &count, &index) != 2)

Şüpheli bulgular:
[1] satır 51 — constVariable: Variable 'scores' can be declared as const array
[2] satır 52 — indexNoBoundCheck: 'scores[index]': indeks 'index' fonksiyon parametresinden geliyor; öncesinde sınır kontrolü (if ile karşılaştırma) yok.

Her bulgu için cevap ver.
```

## Modelden beklenen cevap formatı

```json
{
  "bulgular": [
    {
      "no": 1,
      "satir": 51,
      "gercek_acik": false,
      "acik_turu": null,
      "aciklama": "Stil uyarısı, güvenlik açığı değil.",
      "guven": "yuksek"
    },
    {
      "no": 2,
      "satir": 52,
      "gercek_acik": true,
      "acik_turu": "CWE-129",
      "aciklama": "index main'de scanf ile okunuyor ve kontrol edilmeden dizi indeksi olarak kullanılıyor; negatif veya 4'ten büyük değer dizinin dışını okur.",
      "guven": "yuksek"
    }
  ]
}
```

| Alan | Tür | Açıklama |
|---|---|---|
| `no` | sayı | Bulgunun prompt'taki numarası. *(Benim eklediğim öneri: aynı satırda iki bulgu olabildiği için satır tek başına yetmiyor.)* |
| `satir` | sayı | Bulgunun satırı |
| `gercek_acik` | true / false | Gerçek açık mı |
| `acik_turu` | string / null | CWE kimliği, ör. `"CWE-129"`; açık değilse `null` |
| `aciklama` | string | Kısa gerekçe (1–2 cümle) |
| `guven` | string | `"yuksek"`, `"orta"`, `"dusuk"` |

## Açık sorular (birlikte karar verelim)

- Model, **bizim bulamadığımız** açıkları da raporlasın mı? (ör. ek bir `ek_bulgular` listesi)
  Küçük modelde yanlış alarmı artırabilir.
- Stil bulgularını (`constVariable` vb.) ben mi filtreleyeyim, yoksa model mi elesin?
- Ajan, `callers` yetmediğinde başka fonksiyonun kodunu isteyebilsin mi? (Bunun için
  "fonksiyon kodu getir" gibi bir araç yazabilirim.)
