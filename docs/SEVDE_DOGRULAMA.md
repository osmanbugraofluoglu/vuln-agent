# Sevde için: doğrulama ve test seti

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
| `// VULN CWE-129` | Aynısı + **beklenen CWE** (önerilen biçim) |
| `// SAFE` | Bu satır güvenli (ama araç yanılabilir) → araç **bulmamalı** |
| etiketsiz | Bu satırda bulgu çıkarsa **yanlış alarm** sayılır |

### CWE'li etiket: `// VULN CWE-129`

```c
static int get_price(int idx)
{
    return prices[idx]; // VULN CWE-129
}
```

Mümkünse VULN etiketlerine beklenen CWE'yi de yaz. Biçim: tek boşluk, sonra `CWE-<sayı>`
(büyük harf, tire, rakam). İki faydası var:

1. **Tek kural ölçümü doğru olur.** `evaluate.py --type indexNoBoundCheck` çalıştırınca,
   CWE'si o kuralın CWE'sine (CWE-129) uymayan VULN etiketleri **sayılmaz**. Örneğin bir
   `strcpy` satırındaki `// VULN CWE-120`, indeks kuralının "kaçırdığı açık" sayılmaz.
   Çıktıda `Sayılmayan (başka CWE'li VULN etiketi) : 14` gibi bir satır görürsün.
   CWE yazılmamış `// VULN` etiketleri her türde sayılır (eski davranış).
2. **Modelin CWE doğruluğu ölçülebilir.** Model cevabındaki `acik_turu` (bkz.
   [RAMAZAN_MODEL.md](RAMAZAN_MODEL.md)) etiketteki CWE ile karşılaştırılabilir.

Etiketin tamamı (`// VULN CWE-129` dahil) modele giden koddan otomatik silinir; model
cevabı göremez (denendi).

Hangi CWE'yi yazacağından emin değilsen en belirgin olanı seç (ör. `strcpy` taşması →
CWE-120, dizi indeksi → CWE-129, format string → CWE-134, use-after-free → CWE-416) ya da
CWE'siz `// VULN` yaz. Yanlış CWE yazmak, hiç yazmamaktan kötü: tek kural ölçümünde açık
sayılmaz.

`examples/` içindeki örnekler: `examples/vulnerable.c`, `examples/hard_vulnerable.c`,
`examples/chain_cases.c`, `examples/flow_cases.c` CWE'li etiket kullanıyor;
`examples/index_cases.c` CWE'siz.

**Veri akışı için test yazarken:** "Girdi var ama bu satıra ulaşmıyor" durumları çok
değerli (ör. fonksiyon `main`'den sabit metinle çağrılıyor). `examples/flow_cases.c`'de her
fonksiyonun üstünde beklenen `input_reaches` değeri yazıyor; sen de aynısını yapabilirsin.
Bunun otomatik ölçümü henüz yok; şimdilik functions.json'daki `input_reaches` ile elle
karşılaştırılıyor.

## Test kodu yazma kuralları

1. **Etiketi, tehlikeli işlemin olduğu satıra koy.** Örneğin `strcpy(...)` satırı,
   `dizi[i]` satırı. Girdinin okunduğu satır (`scanf`) değil. `evaluate.py` bulguyu
   etiketle **satır satır** karşılaştırır: etiket bir satır aşağıda / yukarıda olursa aynı
   açık hem "kaçırılan" hem "yanlış alarm" sayılır.
   - **Etiket her zaman çalışan bir kod satırında olur**, yorum satırında asla. Yorum satırı
     (`// cmd.ExecuteReader(); // VULN`) kod değildir, hiçbir araç orada bulgu üretmez.
   - **SQL injection'da "tehlikeli işlem" = SQL metninin veritabanı API'sine verildiği satır**
     (Java: `executeQuery(sql)` / `prepareStatement(sql)`; C#: `new SqlCommand(sql, ...)`,
     `cmd.CommandText = sql`, `FromSqlRaw(sql)` / `ExecuteSqlRaw(sql)`). Metnin birleştirildiği
     satır ya da `ExecuteReader()` / `ExecuteNonQuery()` (SQL metni almaz, sadece çalıştırır)
     değil. Aynı kural SAFE ikizler için de geçerli.
   - **Diğer türler de aynı mantıkla: kirli verinin tehlikeli API'ye verildiği satır.**
     Komut enjeksiyonu: `Runtime.exec(..)` / `new ProcessBuilder(..)` / `Process.Start(..)` /
     `psi.Arguments = ..` satırı. Path traversal: dosyayı açan / okuyan çağrı
     (`Files.readString(p)`, `new FileInputStream(f)`, `File.ReadAllText(p)`), yolun
     oluşturulduğu `Paths.get` / `new File` / `Path.Combine` satırı değil. XSS: yanıta yazan
     çağrı (`out.println(..)`, `return Content(.., "text/html")`, `Response.WriteAsync(..)`) ya
     da HTML döndüren handler'ın `return` satırı.
     Seri durumdan çıkarma: `readObject()` / `Deserialize(..)` satırı. XXE: `parse(..)` /
     `LoadXml(..)` / `XmlReader.Create(..)` satırı (fabrikanın kurulduğu satır değil). SSRF:
     adresin istek API'sine verildiği `openConnection()` / `HttpRequest.newBuilder(..)` /
     `GetStringAsync(..)` satırı. Açık yönlendirme: `sendRedirect(..)` / `Redirect(..)` /
     `return "redirect:" + x` satırı. LDAP: filtrenin verildiği `search(..)` /
     `searcher.Filter = ..` satırı. XPath: `evaluate(..)` / `SelectSingleNode(..)` satırı.
     Günlük: `log.info(..)` / `_logger.LogWarning(..)` satırı.
   - **Kalıp türlerinde (veri akışı yok) etiket sabitin / algoritmanın yazıldığı satırda:**
     gömülü şifre (CWE-798) sabit metnin satırı (`DB_PASSWORD = "..."`, `"..;Password=..;"`,
     `password.equals("...")`); zayıf algoritma (CWE-327 / 328) algoritmanın seçildiği satır
     (`MessageDigest.getInstance("MD5")`, `MD5.Create()`, `aes.Mode = CipherMode.ECB`);
     güvensiz rastgele (CWE-330) değerin üretildiği `nextInt(..)` / `Next(..)` satırı
     (`new Random()` satırı değil).
   - **Çağrı birden çok satıra yayılıyorsa etiket çağrının başladığı satırda** (metot adının /
     `new`'ün olduğu satır), kapanış parantezinin satırında değil. Etiketi o satırın sonuna
     koy (araya yorum girebilir):

     ```csharp
     return Content( // VULN CWE-79
         "<html><body><div>" + message + "</div></body></html>",
         "text/html");
     ```

   C# örneği (`tests/independent/csharp/RawAdoNetCases.cs`, 25 Kasım'da bu kurala göre
   düzeltildi):

   ```csharp
   // YANLIŞ: etiket yorum satırında, bulgu bir üst satırda -> 1 kaçırılan + 1 yanlış alarm
   SqlCommand cmd = new SqlCommand($"SELECT * FROM Items WHERE Id = {id}", _connection);
   // cmd.ExecuteReader(); // VULN CWE-89

   // DOĞRU: etiket SQL metninin verildiği kod satırında
   SqlCommand cmd = new SqlCommand($"SELECT * FROM Items WHERE Id = {id}", _connection); // VULN CWE-89

   // DOĞRU: metin sonradan CommandText ile veriliyorsa etiket o satırda
   SqlCommand cmd = new SqlCommand();
   cmd.CommandText = "SELECT * FROM Users WHERE Username = '" + cleanUser + "'"; // VULN CWE-89
   cmd.ExecuteReader();

   // DOĞRU (güvenli ikiz): sabit metin + parametre; SAFE de metnin verildiği satırda
   SqlCommand cmd = new SqlCommand("SELECT * FROM Items WHERE Id = @id", _connection); // SAFE
   cmd.Parameters.AddWithValue("@id", id);
   ```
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
.venv/bin/python analysis/evaluate.py sonuc_fn.json --src tests/bagimsiz/   # modele giden bulgular
.venv/bin/python analysis/evaluate.py sonuc.json --src tests/bagimsiz/      # tüm bulgular (stil uyarıları dahil)
```

**`--src` ver:** scan.py'ye verdiğin klasörün aynısı. Etiketler bu klasördeki **tüm** C
dosyalarından okunur; hiç bulgu çıkmayan bir dosyadaki `// VULN` de "kaçırılan" sayılır.
(`--src` verilmezse bulgu olan dosyaların klasörleri okunur ve bir uyarı basılır; tek dosya
taradıysan veya hiç bulgu çıkmadıysa sonuç yanlış olabilir.)

`evaluate.py` iki dosyayı da okur:
- **`functions.json`** → modele **gerçekten giden** bulgular. Güvenlikle ilgisiz cppcheck
  uyarıları (`security_relevant: false`) burada yok. Asıl ölçüm bu.
- **`findings.json`** → tüm bulgular. Filtrenin bir gerçek açığı kaybettirip
  kaybettirmediğini görmek için ikisini karşılaştır: "Doğru tespit" sayısı aynı olmalı.

Örnek çıktı (`examples/`, `functions.json`):

```
Doğru tespit (gerçek açık, bulundu)   : 26
Kaçırılan    (gerçek açık, bulunamadı): 0
Yanlış alarm (güvenli, ama işaretlendi): 2
    examples/index_cases.c:111
    examples/vulnerable.c:25
Doğru sessiz (güvenli, işaretlenmedi)  : 13

Kesinlik (bulguların ne kadarı gerçek): 26/28
Yakalama (açıkların ne kadarı bulundu): 26/26
```

Not: Aynı satırda iki araç bulgu verirse (ör. cppcheck + pattern aynı `strcpy` satırı)
o satır **bir kez** sayılır.

- **Kesinlik:** araç "açık" dediğinde ne kadar haklı? (düşükse çok yanlış alarm var)
- **Yakalama:** gerçek açıkların ne kadarını buldu? (düşükse çok açık kaçıyor)

Seçenekler:

| Seçenek | Ne yapar |
|---|---|
| `--src KLASÖR` | Etiketlerin okunacağı klasör/dosya (scan.py'nin hedefi). Birden fazla verilebilir |
| `--type indexNoBoundCheck` | Sadece bir bulgu türünü ölçer (CWE'si uymayan VULN etiketleri sayılmaz, yukarıya bak) |
| `--labeled-only` | Sadece içinde etiket olan dosyaları sayar |

`examples/` içindeki beş dosyanın hepsi etiketli; tüm klasörü `--type` vermeden ölçebilirsin.

## Şu an ne ölçülüyor, ne ölçülmüyor

- `evaluate.py` şu an **statik analiz çıktısını** (`findings.json` / `functions.json`) ölçüyor.
- Asıl önemli olan **modelin kararı** (`gercek_acik`). Modelin cevap formatı
  [RAMAZAN_MODEL.md](RAMAZAN_MODEL.md) içinde. Modelin cevaplarını aynı etiketlerle karşılaştıran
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
