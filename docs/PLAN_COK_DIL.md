# Geçiş planı: çok dilli analiz + Windows (PowerShell) çalıştırma

Hazırlayan: Osman — 4 Kasım 2026. Durum: **taslak, ekiple konuşulacak** (format değişiklikleri
özellikle: bkz. [5. bölüm](#5-ramazan-ve-sevdeyi-etkileyen-değişiklikler)).
Teslim: **28–29 Kasım 2026** (Kasım'ın son hafta sonu), bugünden ~3,5 hafta.

## 0. Yeni kapsam (hocayla görüşme)

| Konu | Önce | Şimdi |
|---|---|---|
| Çalıştırma ortamı | Ubuntu / WSL, bash | **Hocanın Windows makinesi, PowerShell, lokal.** Nasıl çalıştırılacağını anlatan bir dosya istenecek. Docker zorunlu değil, **bonus** |
| Test dilleri | C | **C#, Java** (web / backend) |
| Açık türleri | C bellek açıkları | **SQL injection** + birkaç web açığı (muhtemelen XSS, komut enjeksiyonu, path traversal) |
| C | Ana dil | **Korunuyor ve Windows'ta da çalışacak.** Buffer overflow (CWE-120/121/122/129) sunumda öne çıkacak. C# `unsafe` blokları da değerlendirilecek |

Bu dokümandaki "**doğrulandı**" işaretli bilgiler 4 Kasım'da denendi; işaretsiz olanlar plan /
tahmindir ve takvimdeki ilgili haftada doğrulanacak.

---

## 1. Mevcut sistemden ne aynen kalır, ne değişir

### Aynen kalır

| Parça | Neden |
|---|---|
| Ortak format: `findings.json` (bulgu bazlı) + `functions.json` (fonksiyon bazlı, sadece güvenlikle ilgili) | Ramazan ve Sevde bunun üzerine çalışıyor; dil bağımsız. Sadece **alan eklenir** (bkz. 5. bölüm) |
| `code_context`, `callers`, `input_sources`, `call_chain`, `input_reaches` / `input_flow` | Kavramlar dil bağımsız. Java/C#'ta "fonksiyon" = metot |
| C tarafı: cppcheck + `patterns.py` kuralları + `flow.py` veri akışı | Hoca buffer overflow'u özellikle istedi. Davranışı **değişmeyecek**; Windows'ta Linux ile birebir aynı çıktıyı vermesi kabul ölçütü |
| `security_relevant` filtresi, `cwe` alanı, `CWE_MAP` | Aynı mantık; yeni türlerin CWE'leri eklenir |
| Etiket sistemi (`// VULN`, `// VULN CWE-89`, `// SAFE`) ve `evaluate.py` | Java ve C# de `//` yorumunu kullanıyor → `LABEL_RE` değişmeden çalışır. `--src` düzeltmesi de geçerli |
| Bağımsız test seti ilkesi (Sevde kuralları görmeden yazar) | Yeni dillerde daha da önemli |
| İnternetsiz kurulum ilkesi: her şey `vendor/` içinde, sürüm + SHA-256 sabit, kurulum ağ **açıkken** test edilir | Windows'ta da aynı kural (DURUM.md'deki 3 testin dersleri) |
| Linux kurulumu (`setup_offline.sh`, `vendor/debs/`) | Geliştirme ve Docker bonusu için kalır |

### Değişir

| Parça | Değişiklik |
|---|---|
| `scan.py` | Dosya uzantısına göre dil seçer: `.c/.h` → mevcut hat (cppcheck + kurallar); `.java` → Java kuralları; `.cs` → C# kuralları. Karışık klasörü tek seferde tarar |
| `context.py` | Şu an sadece `tree-sitter-c`. Dil başına küçük bir "adaptör" (fonksiyon/metot tanımı, çağrı, parametre düğüm adları) + ortak indeks. Java/C#'ta metot adları sınıfla birlikte tutulur (`UserController.Find`); aşırı yükleme (overload) aynı adla eşleşir (bilinen sınır) |
| `flow.py` | C'ye özgü düğüm adları (`call_expression`, `assignment_expression`...) adaptöre taşınır; kirlilik takibi motoru ortak kalır. Java/C#'a özgü: string birleştirme (`+`, `+=`, `String.format`, `$"..."`, `StringBuilder.append`), alan (field) ataması, `var` |
| Kurallar | Java/C# kuralları **regex ile değil, doğrudan tree-sitter ile** yazılır (C'deki regex'in yanlış alarm sınırını tekrarlamamak için). Kural = **kaynak → hedef**, arada **temizleyici (sanitizer)** varsa bulgu `SAFE` adayı |
| C buffer overflow CWE'si | `strcpy` vb. bugün hep CWE-120. Hedef değişkenin türüne göre ayrılacak: yerel dizi → **CWE-121** (stack), `malloc` ile ayrılmış → **CWE-122** (heap), bilinmiyor → CWE-120 |
| Kurulum | + `setup_offline.ps1` (Windows), + `run.ps1` (tek komutla çalıştırma), + `vendor/windows/` |
| Kodda Windows uyumu | Dosya okuma/yazmada `encoding="utf-8"` (Türkçe Windows'ta varsayılan cp1254!); `findings.json`'daki `file` yolları her işletim sisteminde `/` ile; cppcheck yolu `vendor` içinden; satır sonu `\r\n` temizliği. `tests/test_evaluate.py` şu an `src/a.c` bekliyor, Windows'ta `src\a.c` çıkar → düzeltilecek |
| Dokümanlar | `ARAYUZ.md` (yeni türler/alanlar), `RAMAZAN_MODEL.md` (dile göre prompt), `SEVDE_DOGRULAMA.md` (Java/C# etiket örnekleri, SQL etiket satırı kuralı), `README.md` (Windows bölümü), **yeni:** `docs/CALISTIRMA.md` (hoca için) |

---

## 2. Java ve C# analizi: tree-sitter (kendi kurallarımız) mı, Semgrep CE mi?

### Yapılan kontroller (4 Kasım, doğrulandı)

- **tree-sitter:** `tree-sitter 0.25.2` (bizim sürüm) için **cp314 win_amd64** wheel var.
  `tree-sitter-c 0.24.1`, `tree-sitter-java 0.23.5`, `tree-sitter-c-sharp 0.23.5` için
  `abi3 win_amd64` wheel var. Dördü toplam **~0,6 MB**. Java ve C# gramerleri bizim
  `tree-sitter 0.25.2` ile sorunsuz yüklendi; örnek bir Java SQLi metodu ve `unsafe` +
  `stackalloc` içeren C# metodu hatasız ayrıştı (Linux'ta denendi; Windows wheel'leri aynı sürüm).
- **Semgrep CE:** `semgrep 1.183.0` için **win_amd64** wheel var (lisans LGPL-2.1).
  Wheel 59 MB; içinde **257 MB'lık `semgrep-core.exe`** ve 16 DLL. Bağımlılıklarıyla birlikte
  **66 paket, ~70 MB** (+ Windows'a özel `pywin32`: Linux'tan indirirken bu atlandı, ayrıca
  eklenmeli). Bağımlılıklar arasında `opentelemetry` (telemetri), `mcp`, `requests`,
  `cryptography`, `pydantic-core` gibi derlenmiş paketler var. Windows'ta **çalıştırılmadı**.

### Karşılaştırma

| Ölçüt | (a) tree-sitter + kendi kaynak→hedef kurallarımız | (b) Semgrep CE |
|---|---|---|
| **Windows'ta internetsiz çalışma** | ✅ Saf Python + 4 küçük wheel. Ağ kodu yok | ⚠️ Mümkün ama dikkat ister: kurallar yerel YAML olmalı (`--config auto` / `p/java` **internetten** indirir), `--metrics=off`, sürüm kontrolü kapatılmalı; telemetri paketleri kurulu gelir. Windows'ta denenmedi |
| **Kurulum kolaylığı** | ✅ Bugünkü düzenin aynısı: `pip install --no-index` + 4 wheel | ⚠️ 67 paket + 257 MB exe; her birinin SHA-256'sı `requirements.txt`'e. Windows Defender / SmartScreen imzasız büyük exe'ye takılabilir (denenmeli) |
| **"Ticari ürün" riski** | ✅ Yok. tree-sitter MIT; analiz mantığı bizim. Sunumda "ne yaptınız?" sorusunun cevabı net | ⚠️ Semgrep bir şirketin açık çekirdekli (open-core) ürünü. (1) Hoca "hazır ticari aracı çalıştırmışsınız" diyebilir. (2) **Fonksiyonlar arası / dosyalar arası taint ücretli sürümde (Pro)**; CE sadece fonksiyon içi. (3) Hazır kural kütüphanesinin (registry) lisansı motorunkinden ayrı ve kısıtlayıcı ("Semgrep Rules License"), teslim paketine koymak sorun olabilir — kuralları kendimiz yazarsak bu risk kalkar. (4) 2024 sonundaki lisans/özellik değişiklikleri yüzünden topluluk bir çatal (Opengrep) çıkardı: zemin oynak |
| **Doğruluk** | Orta. Fonksiyon içi + mevcut `call_chain` ile **4 seviyeye kadar fonksiyonlar arası** akış (CE'de yok). Framework'leri (Spring, EF, ORM) biz tanıtmazsak kaçırır; temizleyicileri biz listeleriz → yanlış alarm riski | Fonksiyon içinde olgun eşleme motoru (sabit katlama, takma ad, yol duyarlılığı kısmen). Fonksiyonlar arası akış yok → girdi başka metotta okunuyorsa kaçırır. Hazır kuralları kullanamazsak doğruluk bizim yazdığımız kurallar kadar |
| **Süre** | ~8–10 iş günü (SQLi iki dilde ~4 gün; XSS, komut, path ~3 gün; `unsafe` ~1 gün; ölçüm/düzeltme) — `flow.py` motoru zaten var, genelleştirilecek | İlk sonuç 1–2 günde. Ama: kuralları yine kendimiz yazmamız gerekebilir (lisans/internet), çıktıyı formatımıza çevirmek, Windows kurulumu ve **bağlam alanları için yine tree-sitter gerekiyor** (`code_context`, `callers`, `call_chain`, `input_flow` Semgrep'ten gelmiyor) |

### Öneri: (a) tree-sitter + kendi kurallarımız. Semgrep CE sadece isteğe bağlı karşılaştırma için.

Gerekçe:
1. **Bağlam için tree-sitter zaten şart.** Ramazan'a giden `functions.json`'ın değeri
   `code_context` + `call_chain` + `input_flow`'da. Semgrep bunları vermiyor; (b) seçilse de (a)'nın
   yarısını yazacağız. Fark sadece "eşlemeyi kim yapıyor".
2. **Windows + internetsiz + kolay kurulum** üçlüsünde (a) açık ara önde: 4 küçük wheel ↔ 67 paket
   ve 257 MB exe. Hocanın makinesinde kurulum adımı ne kadar az olursa risk o kadar az.
3. **Fonksiyonlar arası akış** bizim farkımız. Sevde'nin "fonksiyonlara dağılmış" test örnekleri
   (girdi controller'da, SQL repository metodunda) tam olarak Semgrep CE'nin kaçırdığı durum.
4. **Ders ve sunum açısından** analiz mantığının bizde olması "ticari ürün" sorusunu ortadan
   kaldırır; C tarafındaki "cppcheck tek başına 7/30, bizimle 30/30" anlatımının aynısını
   Java/C# için kurabiliriz.
5. **Süre riski kontrol edilebilir:** önce SQLi (zorunlu), sonra diğerleri (öncelik sırasıyla).

Semgrep CE'nin yeri: **4. haftada vakit kalırsa**, sadece bizim makinemizde, aynı test setinde
bir karşılaştırma satırı ("Semgrep CE, kendi yazdığımız aynı kurallarla"). Hocanın kurulumuna
**girmez**. 1. haftada yarım günlük bir deneme (Windows'ta ağ kapalı çalışıyor mu?) yapılabilir;
çalışmazsa tamamen bırakılır.

---

## 3. İlk desteklenecek açık türleri, kaynaklar ve hedefler

### Öncelik (MoSCoW)

| Öncelik | Dil | Tür (`type`, öneri) | CWE |
|---|---|---|---|
| **Zorunlu** | Java, C# | `sqlInjection` | **CWE-89** |
| **Zorunlu** | C | buffer overflow: mevcut `unsafeStringCopy`, `unsafeSprintf`, `dangerousGets`, `unboundedScanf`, `indexNoBoundCheck` + yeni `taintedCopySize` (`memcpy`/`strncpy` boyutu dışarıdan) | **CWE-120, CWE-121, CWE-122, CWE-129** (+ cppcheck'ten CWE-787/788) |
| Olmalı | Java, C# | `xss` | CWE-79 |
| Olmalı | Java, C# | `commandInjection` | CWE-78 |
| Olmalı | Java, C# | `pathTraversal` | CWE-22 |
| Olabilir | C# | `unsafeBufferAccess` (`unsafe` blokta işaretçi/`stackalloc` erişimi) | CWE-787, CWE-121 (stackalloc), CWE-122 |
| Olabilir | — | Semgrep CE karşılaştırması, Docker | — |

### Kaynaklar (dışarıdan veri; `input_sources.source` değerleri)

| Dil | Kaynak |
|---|---|
| **Java (Servlet)** | `request.getParameter`, `getParameterValues`, `getParameterMap`, `getHeader`, `getCookies`, `getQueryString`, `getPathInfo`, `getRequestURI`, `getInputStream`, `getReader` |
| **Java (Spring)** | `@RequestParam`, `@PathVariable`, `@RequestBody`, `@RequestHeader`, `@CookieValue`, `@ModelAttribute` ile işaretli metot parametreleri |
| **Java (genel)** | `main(String[] args)`, `Scanner(System.in).next*`, `BufferedReader.readLine`, `System.getenv`, `System.getProperty` |
| **C# (ASP.NET Core)** | `Request.Query[...]`, `Request.Form[...]`, `Request.Headers[...]`, `Request.Cookies[...]`, `Request.RouteValues`, `Request.Body`; `Controller` / `ControllerBase` / `[ApiController]` sınıflarındaki **public action metotlarının parametreleri** (model binding: `[FromQuery]`, `[FromBody]`, `[FromRoute]`, `[FromForm]` veya özniteliksiz); Minimal API `app.MapGet("/x", (string id) => ...)` lambda parametreleri; Razor Pages `OnGet(string id)` |
| **C# (klasik ASP.NET)** | `Request.QueryString[...]`, `Request.Form[...]`, `Request.Params[...]`, `Request["x"]` |
| **C# (genel)** | `Main(string[] args)`, `Console.ReadLine`, `Environment.GetEnvironmentVariable`, `StreamReader.ReadLine` |
| **C (mevcut)** | `scanf`, `fgets`, `gets`, `read`, `recv`, `getenv`, `argv`, `optarg` ... (`context.INPUT_FUNCS`) |

### Hedefler (tehlikeli işlem) ve temizleyiciler

**SQL injection (CWE-89)**

| Dil | Hedef (kirli SQL metni buraya girerse bulgu) | Güvenli kullanım / temizleyici |
|---|---|---|
| Java | `Statement.executeQuery / execute / executeUpdate / executeLargeUpdate / addBatch`; `Connection.prepareStatement / prepareCall` (**birleştirilmiş metinle** çağrılırsa yine açık); Spring `JdbcTemplate.query / queryForObject / queryForList / update / execute / batchUpdate`; JPA `EntityManager.createQuery / createNativeQuery`; Hibernate `Session.createQuery / createNativeQuery / createSQLQuery` | Sabit metin + `?` + `setString/setInt`; JPA isimli parametre (`:id` + `setParameter`); `Integer.parseInt` vb. sayıya çevirme |
| C# | `new SqlCommand(metin, conn)`, `cmd.CommandText = metin` (ve `OleDbCommand`, `OdbcCommand`, `SqliteCommand`, `NpgsqlCommand`, `MySqlCommand` — `*Command` kalıbı); `new SqlDataAdapter(metin, conn)`; EF Core `FromSqlRaw`, `ExecuteSqlRaw`, `SqlQueryRaw`; Dapper `Query / QueryAsync / Execute / ExecuteAsync / QueryFirst*` (ilk argüman) | Sabit metin + `@p` + `Parameters.AddWithValue` / `SqlParameter`; EF `FromSqlInterpolated` / `FromSql($"...")` (parametreye çevirir); `int.Parse` vb. |
| İkisi | Takip edilecek metin oluşturma: `+`, `+=`, `String.format` / `string.Format`, `$"...{x}"`, `StringBuilder.append/Append` → `toString/ToString`, `String.concat` / `string.Concat`, `String.join` | |

⚠️ **Etiket satırı kuralı (Sevde ile anlaşılmalı):** C#'ta açık iki satıra yayılır
(`var cmd = new SqlCommand(q, c);` … `cmd.ExecuteReader();`). `evaluate.py` satır bazında
saydığı için etiket ve bulgu **aynı satırda** olmalı. Öneri: **"kirli SQL metninin SQL API'sine
verildiği satır"** (`new SqlCommand(...)`, `CommandText = ...`, `executeQuery(q)`,
`FromSqlRaw(...)`). `ExecuteReader()` satırı değil.

**XSS (CWE-79)**

| Dil | Hedef | Temizleyici |
|---|---|---|
| Java | `response.getWriter().print / println / write / append / format`, `PrintWriter out = response.getWriter()` sonrası `out.print*` | `StringEscapeUtils.escapeHtml4`, Spring `HtmlUtils.htmlEscape`, OWASP `Encode.forHtml` |
| C# | `Response.WriteAsync`, `Response.Write` (klasik), `Content(html, "text/html")`, `new HtmlString(x)`, `Html.Raw(x)` (sadece `.cs` içinde; `.cshtml` Razor dosyaları kapsam dışı), Blazor `MarkupString` | `HtmlEncoder.Default.Encode`, `WebUtility.HtmlEncode`, `HttpUtility.HtmlEncode` |

**Komut enjeksiyonu (CWE-78)**

| Dil | Hedef | Not |
|---|---|---|
| Java | `Runtime.getRuntime().exec(...)`, `new ProcessBuilder(...)`, `pb.command(...)` | `"sh -c"` / `"cmd /c"` ile tam kabuk |
| C# | `Process.Start(dosya, argümanlar)`, `new ProcessStartInfo(dosya, argümanlar)`, `.FileName = ` / `.Arguments = ` ataması | `cmd.exe /c` ile tam kabuk |

Temizleyici yok sayılır (izin listesi kontrolünü kural anlamaz) → karar modelde.

**Path traversal (CWE-22)**

| Dil | Hedef | Temizleyici |
|---|---|---|
| Java | `new File(x)`, `new File(base, x)`, `Paths.get / Path.of`, `new FileInputStream / FileReader / FileOutputStream`, `Files.readAllBytes / readString / newInputStream / write / delete` | `getCanonicalPath().startsWith(base)`, `normalize()` + `startsWith`, `FilenameUtils.getName` |
| C# | `File.ReadAllText / ReadAllBytes / OpenRead / WriteAllText / Delete`, `new FileStream(x, ...)`, `PhysicalFile(x, ...)`, `Path.Combine(base, x)` (x mutlak yolsa `base` tamamen yok sayılır!) | `Path.GetFileName`, `Path.GetFullPath(x).StartsWith(base)` |

**C buffer overflow (sunumun öne çıkan kısmı)**

| Durum | Bulgu | CWE |
|---|---|---|
| `strcpy / strcat / sprintf / gets / scanf("%s")`, hedef **yerel dizi** (`char buf[16]`) | mevcut kurallar | **CWE-121** (yeni ayrım) |
| Aynısı, hedef **`malloc/calloc` ile ayrılmış** | mevcut kurallar | **CWE-122** (yeni ayrım) |
| Hedefin türü bulunamadı | mevcut kurallar | CWE-120 (bugünkü davranış) |
| Dışarıdan gelen indeks, sınır kontrolü yok | `indexNoBoundCheck` | CWE-129 |
| `memcpy / strncpy / memmove` boyutu dışarıdan geliyor | `taintedCopySize` (yeni) | CWE-120 (+121/122 ayrımı) |
| Sabit sınır aşımı (`buf[10]` 10'luk dizide) | cppcheck | CWE-787 / CWE-788 |

Sunum anlatısı: "cppcheck tek başına `examples/`'ta 30 açığın 7'sini buluyor; kurallar + veri
akışı ile 30/30" + Sevde'nin bağımsız buffer overflow setindeki sonuç + bir `call_chain` /
`input_flow` örneği (girdi 3 fonksiyondan geçip `strcpy`'ye ulaşıyor) + modelin kararı.

**C# `unsafe` (olabilir)**

`tree-sitter-c-sharp` `unsafe` bloğunu, işaretçi türlerini, `stackalloc` ve `fixed`'i ayrıştırıyor
(doğrulandı). Kural: `unsafe` blok / metot içinde, dışarıdan gelen indeksle işaretçi erişimi
(`p[i]`, `*(p + i)`) ve sınır kontrolü yoksa → `indexNoBoundCheck` mantığının aynısı; `stackalloc`
hedefi → CWE-121, `Marshal.AllocHGlobal` hedefi → CWE-122; `Buffer.MemoryCopy`, `Marshal.Copy`,
`Unsafe.CopyBlock` boyutu dışarıdan → CWE-120. Not: `Span<byte> s = stackalloc byte[n]` sınır
kontrollüdür (güvenli), ama dışarıdan gelen büyük `n` yığını tüketir (CWE-770/789; kapsam dışı
bırakılabilir). `unsafe` kodu `AllowUnsafeBlocks` gerektirdiği için gerçek web kodunda nadirdir —
sunumda "C'deki buffer overflow analizinin C#'a taşınması" olarak gösterilir.

---

## 4. Windows'ta PowerShell ile internetsiz kurulum ve çalıştırma

### Hedef: hoca için 3 adım

```powershell
# Proje klasöründe, PowerShell'de:
powershell -ExecutionPolicy Bypass -File .\setup_offline.ps1      # bir kez, internetsiz
powershell -ExecutionPolicy Bypass -File .\run.ps1 -Target .\tests\java   # tarama + model + rapor
```

`-ExecutionPolicy Bypass` sadece o komut için geçerli; sistem ayarını değiştirmez. (Windows'ta
`.ps1` betikleri varsayılan olarak engelli; proje ZIP olarak indirilirse dosyalar "internetten
geldi" işaretli olur, bu da ayrıca engeller.)

### `vendor/windows/` içeriği (planlanan)

| Bileşen | Dosya | Boyut | Depoya girer mi |
|---|---|---|---|
| Python 3.14 (x64) | python.org Windows yükleyicisi (veya "embeddable" zip, aşağıda) | ~30 MB | ✅ (100 MB sınırının altında) |
| tree-sitter + C/Java/C# gramerleri | 4 wheel (`win_amd64`, doğrulandı) | ~0,6 MB | ✅ |
| cppcheck **2.19.0** (Linux'takiyle aynı sürüm) | `cppcheck-2.19.0-x64-Setup.msi` (GitHub sürümünde var, doğrulandı) | 22,7 MB | ✅ |
| Ollama (Windows) | `OllamaSetup.exe` | çok büyük (GPU kütüphaneleri) | ❌ → teslim paketi / USB |
| Model dosyası | GGUF + `Modelfile` (Ramazan seçer) | 2–5 GB | ❌ → teslim paketi / USB |
| `SHA256SUMS` | Hepsinin özeti; betik kurulumdan önce `Get-FileHash` ile kontrol eder | — | ✅ |

### `setup_offline.ps1` adımları

1. **Özet kontrolü:** `vendor\windows\SHA256SUMS` içindeki her dosya `Get-FileHash -Algorithm SHA256`
   ile kontrol edilir; uymazsa durur.
2. **Python:** Kurulu değilse yönetici yetkisi gerektirmeden, kullanıcı için kurulur:
   `python-3.14.x-amd64.exe /quiet InstallAllUsers=0 PrependPath=0 Include_launcher=0 TargetDir=<proje>\.python`.
   Sistem PATH'ine dokunulmaz; betikler bu yolu doğrudan kullanır. Yedek yol: python.org
   "embeddable" zip'i (kurulum yok, sadece açılır; `venv`/`pip` içermez, wheel'ler zip olarak
   açılır). Hangisinin kullanılacağı 1. haftada denenerek seçilir.
3. **Sanal ortam + paketler:** `.venv` oluşturulur;
   `pip install --no-index --find-links vendor\windows\wheels --require-hashes -r requirements-windows.txt`.
   `--no-index` sayesinde pip internete hiç bakmaz.
4. **cppcheck:** Yönetici yetkisi istemeden MSI dosyası klasöre açılır:
   `msiexec /a cppcheck-2.19.0-x64-Setup.msi /qn TARGETDIR=<proje>\vendor\tools\cppcheck`
   (yönetici yetkisiz çalıştığı doğrulanmalı; çalışmazsa normal kurulum + yolu otomatik bulma).
   `scan.py` cppcheck'i önce bu klasörde, sonra PATH'te arar. Gerekli `cfg\std.cfg` exe'nin
   yanında olmalı.
5. **Ollama:** Kurulu değilse `OllamaSetup.exe` (kullanıcı için kurulur, yönetici gerekmez —
   doğrulanmalı). Model: `ollama create <ad> -f vendor\model\Modelfile` (Modelfile'da
   `FROM .\model.gguf`) → internetsiz. `ollama list` ile kontrol.
6. **Doğrulama:** `examples\` üzerinde kısa bir tarama + `python -m unittest` + Ollama'ya tek
   test isteği (`http://localhost:11434`).

### Kodda gereken Windows düzeltmeleri (2. haftadan önce)

| Sorun | Çözüm |
|---|---|
| Türkçe Windows'ta varsayılan kodlama cp1254; `read_text()` UTF-8 dosyaları yanlış okur | Her okuma/yazmada `encoding="utf-8"`; `run.ps1` içinde `$env:PYTHONUTF8=1` |
| `findings.json`'da yollar `examples\vulnerable.c` olur → ekip ve testler `/` bekliyor | Yollar her zaman `/` ile yazılır (`as_posix()`); `evaluate.py` aynı biçimle karşılaştırır |
| `git` Windows'ta satır sonlarını `\r\n` yapabilir → `code_context`'te `\r`, bayt konumları farklı | `.gitattributes` ile `*.c *.h *.java *.cs text eol=lf`; kodda `\r` temizliği |
| `scan.py` cppcheck'i sadece PATH'te arıyor, hata mesajı `apt` diyor | `vendor\tools\cppcheck\cppcheck.exe` → PATH sırası; mesaj işletim sistemine göre |
| cppcheck Windows'ta varsayılan platformu `win64` alabilir (`long` 4 bayt) → bulgular Linux'tan farklı çıkabilir | Her iki sistemde aynı `--platform` değeri açıkça verilir |
| `tests/test_evaluate.py` `src/a.c` bekliyor | Yolları `/` ile karşılaştıracak şekilde düzeltilir |
| PowerShell 5.1 (Windows'un varsayılanı) BOM'suz `.ps1` dosyasını ANSI okur → Türkçe karakter bozulur | `.ps1` dosyaları ya sadece ASCII ya da UTF-8 **BOM'lu**; `&&` gibi PowerShell 7'ye özgü söz dizimi kullanılmaz |

### Kabul testleri (bunlar geçmeden "Windows'ta çalışıyor" denmez)

1. **Aynı çıktı:** `examples\` taraması Windows'ta ve Linux'ta **birebir aynı** `findings.json` /
   `functions.json` üretmeli (C desteğinin korunduğunun kanıtı).
2. **Temiz makine:** WSL değil, gerçek Windows'ta, Python / cppcheck / Ollama hiç yokken.
   En kolayı **Windows Sandbox** (Windows Pro/Education'da var; `.wsb` dosyasında
   `<Networking>Disable</Networking>` ile ağsız açılır). Ağsız ve **ağ açıkken** iki kez
   (DURUM.md dersi: ağ açıkken de internetten bir şey inmemeli).
3. `python -m unittest discover -s tests` Windows'ta geçmeli.
4. Model yanıtı ağ kapalıyken gelmeli; bir fonksiyon için süre ölçülmeli (GPU yoksa CPU'da).

### Docker (bonus, 4. hafta, vakit kalırsa)

Analiz kısmı için Linux imajı (`ubuntu:26.04` + mevcut `vendor/debs` + wheel'ler, yani bugünkü
`setup_offline.sh`). İnternetsiz olması için imaj `docker save` ile dosyaya yazılır, hocanın
makinesinde `docker load`. Ollama konteynere **konmaz** (Windows'ta konteyner içinden GPU
kullanmak karmaşık); konteyner hocanın makinesindeki Ollama'ya `host.docker.internal:11434`
üzerinden bağlanır. Not: Docker Desktop'ın kendisi hocanın makinesinde kurulu olmalı; bu yüzden
ana yol PowerShell, Docker sadece alternatif.

---

## 5. Ramazan ve Sevde'yi etkileyen değişiklikler

### Format (ekiple konuşulacak — önerim)

| Değişiklik | Kimi etkiler | Öneri |
|---|---|---|
| Yeni alan `language`: `"c"`, `"java"`, `"csharp"` (her bulguda ve `functions.json` elemanında) | Ramazan (prompt seçimi), Sevde (dile göre ölçüm) | **Ekle** — geriye uyumlu |
| Yeni `type` değerleri: `sqlInjection`, `xss`, `commandInjection`, `pathTraversal`, `taintedCopySize`, `unsafeBufferAccess` | Ramazan (prompt'taki tür açıklamaları), Sevde (`--type`) | `ARAYUZ.md` tablosuna eklenir |
| `tool`: bizim tree-sitter kurallarımız için de `"pattern"` | — | **Değiştirme** (yeni değer eklemek ikisini de etkiler, faydası az) |
| `function` Java/C#'ta `Sınıf.Metot` biçiminde | Ramazan | Prompt'ta olduğu gibi gösterilir |
| C buffer overflow CWE'si 120 → 121/122'ye ayrılır | Ramazan (RAG alt kümesi), Sevde (etiketteki CWE) | Etiketlerde 120 yazılmışsa `--type` ölçümünde sayılmaz → Sevde en özel CWE'yi yazsın; geçiş döneminde `evaluate.py` 120/121/122'yi aynı aile sayabilir (karar verilecek) |
| `input_sources.source` yeni değerler (`getParameter`, `Request.Query`, `@RequestParam`, `action-param` ...) | Ramazan | Sadece metin; yapı aynı |

### Ramazan (model + ajan)

- **Prompt dile göre:** "Sen bir C güvenlik denetçisisin" → `{language}`'e göre; sık CWE listesi
  dile göre (Java/C#: 89, 79, 78, 22; C: 120/121/122/129/134/...). Kod bloğu dil etiketiyle.
- **RAG alt kümesine** CWE-89, 79, 78, 22, 121, 122, 787 eklenmeli (bugünkü öneri C görünümü
  CWE-658'di; web açıkları orada yok).
- **Ollama Windows'ta:** model seçimi hocanın makinesine göre (GPU yoksa CPU'da süre kritik;
  3–4B Q4 model ve fonksiyon başına süre ölçümü). Python'dan Ollama'ya çağrı için ek paket
  (`ollama`, `httpx`...) yerine standart kütüphane (`urllib`) önerilir — ek wheel / bağımlılık yok.
- **Raporlama (mimarinin 3. adımı):** `run.ps1` sonunda hocanın göreceği rapor (Markdown/HTML)
  kimde? Öneri: Ramazan'ın ajanı üretir, Sevde formatını belirler.
- Ramazan'ın kodu da Windows'ta, ağ kapalıyken kabul testinden geçmeli (4. bölüm).

### Sevde (doğrulama + test seti + rapor)

- **Yeni bağımsız test setleri:** `tests/independent/java/`, `tests/independent/csharp/`,
  `tests/independent/c/` (mevcut C dosyaları buraya taşınabilir). Kurallarımı görmeden; her tür
  için VULN + "açığa benzeyen ama güvenli" SAFE ikizi (`PreparedStatement`, `SqlParameter`,
  `HtmlEncode` ...). Bir kısmı, kurallar düzeltildikten sonra ölçmek için **saklı** tutulmalı.
- **Etiket biçimi aynı:** `// VULN CWE-89`, `// SAFE`. **Satır kuralı:** kirli SQL metninin SQL
  API'sine verildiği satır (3. bölümdeki uyarı).
- **Fonksiyonlara dağılmış örnekler** özellikle değerli: girdi controller'da, SQL repository /
  service metodunda.
- **Derlenebilirlik:** Java/C# test dosyalarının derlenmesi şart değil (tree-sitter derlemeden
  ayrıştırır), ama söz dizimi hatasız olmalı; framework sınıfları (Servlet, Spring, ASP.NET)
  import edilmiş gibi yazılabilir.
- **Buffer overflow seti:** sunum için ayrı küçük bir C seti (stack / heap / indeks, CWE-121/122/129).
- Ölçüm tablosu genişler: dil × {sadece cppcheck (C), bizim kurallar, kurallar + model}.

---

## 6. Haftalık takvim (teslime kadar)

Bugün: Çarşamba 4 Kasım. Teslim: 28–29 Kasım. **Özellik dondurma: Pazartesi 23 Kasım.**

### Hafta 1 — 4–8 Kasım: karar + Windows temeli

| Kim | İş | Bitti sayılır |
|---|---|---|
| Hepsi | Bu planı konuşmak; format önerileri (5. bölüm), SQL etiket satırı kuralı, hocanın makinesi (GPU/RAM, Windows sürümü, Pro mu?) | Kararlar `ARAYUZ.md`'ye yazıldı |
| Osman | Kodda Windows düzeltmeleri (kodlama, yollar, cppcheck yolu, `.gitattributes`, test); `vendor/windows/` (Python, 4 wheel, cppcheck 2.19.0 MSI); `setup_offline.ps1` + `run.ps1` (şimdilik sadece C) | Kabul testi 1 ve 3: kendi Windows'umda (WSL değil) `examples\` çıktısı Linux'la **birebir aynı**; testler geçiyor |
| Osman | (İsteğe bağlı, yarım gün) Semgrep CE'yi Windows'ta ağ kapalı denemek | Çalışıyor / çalışmıyor notu DURUM.md'de |
| Sevde | Java + C# SQLi test seti (VULN + SAFE ikizleri, en az birkaçı fonksiyonlara dağılmış) | `tests/independent/java/`, `csharp/` push edildi |
| Ramazan | Ollama Windows kurulumu, internetsiz model taşıma (GGUF + Modelfile), CPU/GPU süre ölçümü; dile göre prompt taslağı | Ağ kapalıyken Windows'ta modelden cevap |

### Hafta 2 — 9–15 Kasım: SQL injection + C buffer overflow

| Kim | İş | Bitti sayılır |
|---|---|---|
| Osman | `context.py` / `flow.py` dil adaptörü; Java ve C# için fonksiyon indeksi, çağıranlar, `call_chain`; `sqlInjection` kuralı (kaynak → string oluşturma → hedef, temizleyiciler) | Kendi örneklerimde ve Sevde'nin setinde ölçüm (`evaluate.py`), sonuçlar DURUM.md'de |
| Osman | C: CWE-121/122 ayrımı, `taintedCopySize` | `examples/` sonuçları bozulmadı (30/30) + yeni etiketli örnekler |
| Sevde | `evaluate.py` ile ilk ölçüm; model cevaplarını etiketlerle karşılaştıran ölçüm betiği; C buffer overflow seti | Ölçüm tablosunun ilk satırları |
| Ramazan | Uçtan uca hat: `functions.json` → Ollama → cevap JSON (C + Java SQLi); RAG alt kümesine yeni CWE'ler | Bir C ve bir Java fonksiyonu için doğru biçimde cevap |

### Hafta 3 — 16–22 Kasım: diğer web açıkları + bütünleştirme

| Kim | İş | Bitti sayılır |
|---|---|---|
| Osman | `xss`, `commandInjection`, `pathTraversal` (Java + C#); vakit kalırsa C# `unsafe`; Sevde'nin kaçırılan / yanlış alarm listesine göre düzeltme | Her tür için etiketli örnek + ölçüm |
| Osman | `run.ps1` tam hat (tarama → model → rapor); `docs/CALISTIRMA.md` taslağı | Tek komutla rapor |
| Sevde | Saklı (yeni) test setiyle ölçüm; rapor iskeleti | Tablo: dil × araç × kesinlik/yakalama |
| Ramazan | Raporlama çıktısı; RAG'lı / RAG'sız karşılaştırma | Karşılaştırma tablosu |

### Hafta 4 — 23–29 Kasım: dondurma, temiz kurulum, teslim

| Gün | İş |
|---|---|
| Pzt 23 | **Özellik dondurma.** Sadece hata düzeltme |
| Pzt–Sal 23–24 | **Temiz makine testi** (Windows Sandbox, ağ kapalı ve açık): `setup_offline.ps1` + `run.ps1`, hocanın göreceği adımlarla, `CALISTIRMA.md`'yi okuyarak. Ekipten biri (yazmayan biri) uygular |
| Çar 25 | Teslim paketi: depo + `vendor/windows` + Ollama yükleyicisi + model + `SHA256SUMS` (zip / USB). Hocanın depo erişimi (private repo!) |
| Çar–Per 25–26 | Sunum: buffer overflow demosu (cppcheck 7/30 → bizim 30/30 + model kararı), SQLi demosu (girdi controller'dan repository'ye), ölçüm tabloları, bilinen sınırlar |
| Per–Cum 26–27 | **Tampon** (gecikmeler için). Vakit kalırsa: Docker bonusu, Semgrep CE karşılaştırması |
| Cmt–Paz 28–29 | Teslim |

### Riskler

| Risk | Önlem |
|---|---|
| Hocanın makinesinde GPU yok → model çok yavaş | 1. haftada makineyi öğren; CPU'da fonksiyon başına süreyi ölç; gerekirse daha küçük model / sadece `security_relevant` + `input_reaches != false` bulguları modele gönder |
| Windows'ta kurulum sürprizleri (yetki, SmartScreen, Defender, ExecutionPolicy) | 1. haftada gerçek Windows'ta dene; 4. haftada temiz Sandbox testi; `CALISTIRMA.md`'de karşılaşılan uyarılar ekran görüntüsüyle |
| Java/C# kuralları zamana yetişmez | Öncelik sırası: SQLi (zorunlu) → XSS → komut → path → `unsafe`. Her biri ayrı bitirilip ölçülür |
| Format değişikliği ekipte kopukluk yaratır | Sadece alan **ekleme** (geriye uyumlu); `ARAYUZ.md` önce güncellenir, sonra kod |
| Teslim paketi büyük (Ollama + model birkaç GB) | Depoya değil, ayrı paket; `SHA256SUMS` ile; erken (25 Kasım) hazırlanır |
