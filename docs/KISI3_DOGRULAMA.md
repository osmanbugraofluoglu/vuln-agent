# Sevde için (3. kişi): doğrulama ve test seti

Bu doküman etiketli test kodlarının nasıl yazılacağını ve `evaluate.py` ile nasıl ölçüm
yapılacağını anlatır.

## Neden senin test kodun önemli

Şu ana kadarki test kodlarını (`examples/`) **kuralları yazan kişi, yani ben** yazdım.
Bir kişi hem kuralı hem testi yazınca, farkında olmadan kuralın yakalayabileceği örnekleri
yazar. Bu yüzden şu anki ölçümler (ör. 11/11 yakalama) **iyimserdir.**

Kuralları bilmeden yazılan **bağımsız** test kodu, sistemin gerçek başarısını gösterir.
Bu yüzden önerim: test kodunu yazmadan önce `analysis/patterns.py`'ye **bakma.**

## Etiketleme sistemi

Test kodunda, satır sonuna yorum olarak etiket koy:

```c
int lookup(int i)
{
    return table[i]; // VULN
}

int checked(int i)
{
    if (i < 0 || i >= 4)
        return -1;
    return table[i]; // SAFE
}
```

| Etiket | Anlamı |
|---|---|
| `// VULN` | Bu satırda gerçek bir açık var → araç **bulmalı** |
| `// SAFE` | Bu satır güvenli (ama araç yanılabilir) → araç **bulmamalı** |
| etiketsiz | Bu satırda bulgu çıkarsa **yanlış alarm** sayılır |

## Test kodu yazma kuralları

1. **Etiketi, tehlikeli işlemin olduğu satıra koy.** Örneğin `strcpy(...)` satırı,
   `dizi[i]` satırı. Girdinin okunduğu satır (`scanf`) değil.
2. **Her açık türü için hem VULN hem SAFE örnek yaz.** SAFE örnekleri "açığa benzeyen ama
   güvenli" kodlar olsun (kontrol edilmiş indeks, `strncpy` ile doğru kullanım...). Yanlış
   alarmı ancak bunlarla ölçebiliriz.
3. **Fonksiyon gövdesinin içine açığı anlatan yorum yazma.** Fonksiyonun kodu modele aynen
   gider; "burada overflow var" yazarsan model cevabı okur. Açıklamaları fonksiyonun **üstüne**
   yaz (o kısım modele gitmez). `// VULN` / `// SAFE` etiketleri otomatik temizlenir.
4. **Sadece kolay örnek yazma.** Fonksiyonlara dağılmış, girdiye bağlı, birkaç adımda oluşan
   açıklar da olsun. Kolay örnekleri cppcheck zaten buluyor.
5. Her dosya derlenebilir olsun. gcc kuruluysa `gcc -fsyntax-only dosya.c` ile kontrol
   edebilirsin (gcc internetsiz paketlere dahil değil; gerekirse söyle, ekleyeyim).
6. Dosyaları ayrı bir klasöre koy, ör. `tests/bagimsiz/`, `examples/` ile karışmasın.

## evaluate.py kullanımı

```bash
.venv/bin/python analysis/scan.py tests/bagimsiz/ -o sonuc.json --functions-output sonuc_fn.json
.venv/bin/python analysis/evaluate.py sonuc.json
```

Çıktı:

```
Doğru tespit (gerçek açık, bulundu)   : 11
Kaçırılan    (gerçek açık, bulunamadı): 0
Yanlış alarm (güvenli, ama işaretlendi): 1
    examples/index_cases.c:111
Doğru sessiz (güvenli, işaretlenmedi)  : 12

Kesinlik (bulguların ne kadarı gerçek): 11/12
Yakalama (açıkların ne kadarı bulundu): 11/11
```

- **Kesinlik:** araç "açık" dediğinde ne kadar haklı? (düşükse çok yanlış alarm var)
- **Yakalama:** gerçek açıkların ne kadarını buldu? (düşükse çok açık kaçıyor)

Seçenekler:

| Seçenek | Ne yapar |
|---|---|
| `--type indexNoBoundCheck` | Sadece bir bulgu türünü ölçer |
| `--labeled-only` | Sadece içinde etiket olan dosyaları sayar |

**Dikkat:** `examples/vulnerable.c` etiketsiz. Tüm `examples/` klasörünü `--type` vermeden
ölçersen oradaki cppcheck bulguları da "yanlış alarm" sayılır. Bu yüzden ya `--type` ver ya da
kendi klasörünü ölç.

## Şu an ne ölçülüyor, ne ölçülmüyor

- `evaluate.py` şu an **statik analiz çıktısını** (`findings.json`) ölçüyor.
- Asıl önemli olan **modelin kararı** (`gercek_acik`). Modelin cevap formatı
  [KISI1_MODEL.md](KISI1_MODEL.md) içinde. Modelin cevaplarını aynı etiketlerle karşılaştıran
  ölçümü sen yazabilirsin, ya da birlikte yazarız.

Rapor için ideal karşılaştırma tablosu:

| | Kesinlik | Yakalama |
|---|---|---|
| Sadece cppcheck | ? | ? |
| cppcheck + bizim kurallar | ? | ? |
| cppcheck + kurallar + model | ? | ? |

## Senden beklediğim

1. **Bağımsız test seti:** her açık türü için birkaç VULN ve SAFE örnek, kuralları görmeden yazılmış.
2. **Ölçüm:** bu set üzerinde `evaluate.py` sonuçları (yukarıdaki tablonun ilk iki satırı).
3. Kaçırılan ve yanlış alarm verilen örnekleri bana gönder — kuralları düzeltirken kullanırım.
   (Ama düzelttiğim kuralları **aynı** test setiyle tekrar ölçmek yine iyimser olur; yeni
   örnekler için ayrı bir küçük set saklamak iyi fikir.)
4. Model hazır olunca: tablonun üçüncü satırı ve rapor.
