# Ortak arayüz: findings.json ve functions.json

Statik analiz (`analysis/scan.py`) iki dosya üretir. İkisi de **aynı bilgiyi** içerir,
sadece düzenleri farklıdır:

| Dosya | Düzen | Kim kullanır |
|---|---|---|
| `findings.json` | Her **bulgu** bir kayıt (güvenlikle ilgisiz olanlar dahil) | Sevde (ölçüm), hata ayıklama |
| `functions.json` | Her **fonksiyon** bir kayıt, bulguları içinde; **sadece güvenlikle ilgili bulgular** + `call_chain` + veri akışı | Ramazan (modele fonksiyon başına tek istek) |

> Bu format üç parçanın ortak dilidir. Alan eklemek / değiştirmek gerekirse önce grupça konuşalım.

---

## findings.json

Bir JSON **dizisi**. Her eleman bir bulgu:

| Alan | Tür | Açıklama |
|---|---|---|
| `file` | string | Dosya yolu, her işletim sisteminde `/` ile, ör. `"examples/hard_vulnerable.c"` |
| `language` | string | **Yeni (7 Kasım):** `"c"`, `"java"` veya `"csharp"` (dosya uzantısından; C# 25 Kasım'da eklendi). Geriye uyumlu ek alan |
| `line` | sayı | Bulgunun satırı (1'den başlar) |
| `function` | string / `null` | İçinde olduğu fonksiyon. Fonksiyon dışındaysa `null`. Java ve C#'ta `Sınıf.metot`, ör. `"UserRepository.findByName"` |
| `type` | string | Bulgu türü (aşağıdaki tablo) |
| `tool` | string | `"cppcheck"` veya `"pattern"` (bizim kurallar). Birleşik bulgu listesinde (`agent/discovery.py --merged-output`, rapor) ayrıca `"model-discovery"`: modelin statik analizden bağımsız bulduğu açık (`type: "modelDiscovery"`, ek alan `discovery: {aciklama, kod_kaniti, model_satiri, satir_duzeltildi}`). Statik bulguyla aynı yerdeyse ayrı eklenmez, statik bulguya `model_de_buldu: [...]` eklenir. scan.py çıktısında hiç yoktur |
| `message` | string | Aracın açıklaması |
| `cwe` | string / `null` | CWE kimliği, ör. `"CWE-134"`. Yoksa `null`. Nereden geldiği: [CWE alanı](#cwe-alanı-cwe) |
| `security_relevant` | true / false | `false` = güvenlikle ilgisiz (cppcheck stil vb.), **modele gönderilmez**. Kural: [Güvenlikle ilgisiz bulgular](#güvenlikle-ilgisiz-bulgular-security_relevant) |
| `code_context` | string / `null` | Fonksiyonun tam kodu, satır numaralı: `"  52 |     return scores[index];"` |
| `callers` | dizi | Bu fonksiyonu çağıran yerler (aşağıda) |
| `input_sources` | dizi | Dışarıdan veri alan çağrılar (aşağıda) |

**`callers` elemanı:**

| Alan | Açıklama |
|---|---|
| `file`, `line` | Çağrının yeri |
| `function` | Çağıran fonksiyonun adı |
| `code` | Çağrı satırının kodu |

**`input_sources` elemanı:**

| Alan | Açıklama |
|---|---|
| `file`, `line`, `function` | Yeri |
| `source` | C: `scanf`, `fgets`, `read`, `recv`, `getenv`, `argv`, `optarg` ... Java: `args` (main), `getParameter`, `getHeader`, `getCookies`, `getQueryString`, `readLine`, `nextLine`, `getenv`, `@RequestParam`, `@PathVariable`, `@RequestBody` ... |
| `where` | `"function"` (fonksiyonun kendisinde) veya `"caller"` (onu çağıran fonksiyonda) |
| `code` | O satırın kodu |

**Örnek kayıt:**

```json
{
  "file": "examples/hard_vulnerable.c",
  "line": 16,
  "function": "save_name",
  "type": "unsafeStringCopy",
  "tool": "pattern",
  "message": "strcpy() hedef boyutunu kontrol etmez; kaynak uzunsa buffer overflow olur.",
  "cwe": "CWE-120",
  "security_relevant": true,
  "code_context": "  13 | void save_name(const char *name)\n  14 | {\n  15 |     char buf[16];\n  16 |     strcpy(buf, name);\n  17 |     printf(\"Kaydedildi: %s\\n\", buf);\n  18 | }",
  "callers": [
    { "file": "examples/hard_vulnerable.c", "line": 65, "function": "main", "code": "save_name(input);" }
  ],
  "input_sources": [
    { "file": "examples/hard_vulnerable.c", "line": 61, "function": "main", "source": "fgets",
      "where": "caller", "code": "if (fgets(input, sizeof(input), stdin) == NULL)" },
    { "file": "examples/hard_vulnerable.c", "line": 69, "function": "main", "source": "scanf",
      "where": "caller", "code": "if (scanf(\"%u %d\", &count, &index) != 2)" }
  ]
}
```

---

## functions.json

Bir JSON **dizisi**. Her eleman bir fonksiyon. Sadece `security_relevant: true` bulgular
girer; bulgularının hepsi güvenlikle ilgisiz olan fonksiyon hiç yer almaz.

| Alan | Tür | Açıklama |
|---|---|---|
| `file` | string | Dosya yolu |
| `language` | string | `"c"` / `"java"` (findings.json ile aynı). Prompt'u dile göre seçmek için |
| `function` | string / `null` | Fonksiyon adı (`null` = fonksiyon dışı bulgular); Java ve C#'ta `Sınıf.metot` |
| `start_line`, `end_line` | sayı / `null` | Fonksiyonun ilk ve son satırı |
| `code_context` | string / `null` | findings.json ile aynı |
| `callers` | dizi | findings.json ile aynı (sadece doğrudan çağıranlar) |
| `input_sources` | dizi | findings.json ile aynı (fonksiyonun kendisi + doğrudan çağıranlar) |
| `call_chain` | dizi | Dışarıdan veri alan yere kadar çağıran zinciri (aşağıda). **Sadece functions.json'da** |
| `findings` | dizi | Bu fonksiyondaki bulgular: `{line, type, tool, message, cwe, input_reaches, input_flow}`. Son ikisi: [Veri akışı](#veri-akışı-input_reaches--input_flow) |

**`call_chain`:** Fonksiyondan yukarı doğru, çağıranları takip ederek dışarıdan veri alan
(scanf, fgets, argv, read, getenv ...) bir fonksiyona ulaşan yollar.

- En fazla **4 seviye** yukarı çıkar. Daha uzaktaki girdi bulunmaz.
- Bir yol üzerinde aynı fonksiyona ikinci kez girmez (özyinelemede döngü olmaz).
- Girdiye ulaşan ilk fonksiyonda o yol durur.
- En kısa yol önce; fonksiyon başına en fazla 5 yol.
- **Boş liste (`[]`):** 4 seviye içinde girdi kaynağına ulaşılamadı (veya hiç çağıran yok).
- `depth: 0`: girdi fonksiyonun **kendisinde** alınıyor.

Her eleman:

| Alan | Açıklama |
|---|---|
| `depth` | Kaç çağrı seviyesi yukarıda girdi bulundu |
| `path` | Fonksiyon adları, **girdinin alındığı fonksiyondan bu fonksiyona doğru** |
| `calls` | Yol üzerindeki çağrılar, aynı sırayla: `{file, line, caller, callee, code}` |
| `input_sources` | Yolun en üstündeki fonksiyonda dışarıdan veri alınan **bütün** yerler: `{file, line, function, source, code}` |
| `flowing_sources` | Bunlardan verisi **gerçekten** bu fonksiyona (ya da `depth: 0` ise bulgu satırına) akanlar. Aynı biçim. Boş = girdi var ama ulaşmıyor |
| `tainted_params` | Bu fonksiyonun dışarıdan veri alan parametreleri, ör. `["name"]` (`depth: 0` ise boş) |

Örnek (`examples/chain_cases.c`, `store_name`):

```json
"call_chain": [
  {
    "depth": 3,
    "path": ["main", "handle_request", "parse_name", "store_name"],
    "calls": [
      { "file": "examples/chain_cases.c", "line": 117, "caller": "main", "callee": "handle_request", "code": "handle_request(line);" },
      { "file": "examples/chain_cases.c", "line": 31, "caller": "handle_request", "callee": "parse_name", "code": "parse_name(req + 4);" },
      { "file": "examples/chain_cases.c", "line": 25, "caller": "parse_name", "callee": "store_name", "code": "store_name(p ? p + 1 : line);" }
    ],
    "input_sources": [
      { "file": "examples/chain_cases.c", "line": 114, "function": "main", "source": "fgets", "code": "if (fgets(line, sizeof(line), stdin) == NULL)" },
      { "file": "examples/chain_cases.c", "line": 120, "function": "main", "source": "argv", "code": "int id = atoi(argv[1]);" }
    ],
    "flowing_sources": [
      { "file": "examples/chain_cases.c", "line": 114, "function": "main", "source": "fgets", "code": "if (fgets(line, sizeof(line), stdin) == NULL)" }
    ],
    "tainted_params": ["name"]
  }
]
```

`input_sources` zincirin tepesindeki **bütün** girdileri listeler (`fgets` **ve** `argv`).
`flowing_sources` ise verisi gerçekten `store_name`'e akanları: sadece `fgets`. Modele
`flowing_sources`'ı vermek yeterli.

**Örnek kayıt** (kısaltılmış; tam hali: [ornek/functions_ornek.json](ornek/functions_ornek.json)):

```json
{
  "file": "examples/hard_vulnerable.c",
  "function": "get_score",
  "start_line": 49,
  "end_line": 53,
  "code_context": "  49 | int get_score(int index)\n  50 | {\n  51 |     int scores[5] = {10, 20, 30, 40, 50};\n  52 |     return scores[index];\n  53 | }",
  "callers": [
    { "file": "examples/hard_vulnerable.c", "line": 72, "function": "main",
      "code": "printf(\"%d\\n\", get_score(index));" }
  ],
  "input_sources": [ "... (yukarıdaki gibi) ..." ],
  "call_chain": [ { "depth": 1, "path": ["main", "get_score"], "...": "..." } ],
  "findings": [
    { "line": 52, "type": "indexNoBoundCheck", "tool": "pattern",
      "message": "'scores[index]': indeks 'index' fonksiyon parametresinden geliyor; öncesinde sınır kontrolü (if ile karşılaştırma) yok.",
      "cwe": "CWE-129",
      "input_reaches": true,
      "input_flow": [
        { "file": "examples/hard_vulnerable.c", "line": 69, "function": "main",
          "code": "if (scanf(\"%u %d\", &count, &index) != 2)", "step": "scanf → index" },
        { "file": "examples/hard_vulnerable.c", "line": 72, "function": "main",
          "code": "printf(\"%d\\n\", get_score(index));", "step": "index → index (get_score() parametresi)" },
        { "file": "examples/hard_vulnerable.c", "line": 52, "function": "get_score",
          "code": "return scores[index];", "step": "index → bulgu (indexNoBoundCheck)" }
      ] }
  ]
}
```

## Veri akışı (`input_reaches` / `input_flow`)

Her bulgu için: dışarıdan alınan veri (fgets, scanf, argv, getenv ...) **bu satırdaki
tehlikeli işleme** ulaşıyor mu, ulaşıyorsa hangi değişkenlerden geçerek?
(Kod: `analysis/flow.py`. Sadece functions.json'da.)

| `input_reaches` | Anlamı |
|---|---|
| `true` | Dışarıdan gelen veri bu satırdaki tehlikeli argümana ulaşıyor. `input_flow` adım adım yolu gösterir |
| `false` | Zincirde girdi var ama bu satıra **ulaşmıyor** (ör. fonksiyon sabit metinle çağrılıyor). Yanlış alarm ipucu |
| `null` | Zincir yok (4 seviye içinde girdi bulunamadı) → bilinmiyor |

`input_flow` elemanı: `{file, line, function, code, step}`. `step` okunur bir özet:

| `step` örneği | Anlamı |
|---|---|
| `scanf → index` | `scanf` dışarıdan okuyup `index`'e yazdı |
| `argv (komut satırı argümanı)` | Veri komut satırından geliyor |
| `line → p` | Fonksiyon içinde atama / kopyalama (`p = strchr(line, ':')`) |
| `index → index (get_score() parametresi)` | Çağrıda argüman → parametre |
| `index → bulgu (indexNoBoundCheck)` | Son adım: veri bulgu satırına ulaştı |

**Hangi argümana bakılıyor:** Bilinen türlerde sadece tehlikeli argümana: `strcpy`'nin kaynağı,
`strcat`'in hedefi ve kaynağı, `sprintf`'in format sonrası argümanları, `printf`'in formatı,
`system`'in komutu, `malloc`'un boyutu, dizinin indeksi; Java `sqlInjection`'da SQL API'sinin
ilk argümanı (SQL metni). Diğer türlerde (cppcheck bulguları)
satırda **okunan** değişkenler; o satırda sadece yazılanlar (ör. `fgets(buf, ...)` içindeki
`buf`) sayılmaz.

⚠️ **Dikkat edilecekler:**
- `input_reaches` girdiye bağlı açıklar için anlamlı: taşma (CWE-120/787), format string
  (CWE-134), komut enjeksiyonu (CWE-78), indeks (CWE-129), boyut taşması (CWE-190). Bellek
  sızıntısı, null pointer, double free gibi açıklar girdiden bağımsız olabilir: orada `false`
  "güvenli" demek **değildir**.
- `false` ≠ güvenli. Takip basit: işaretçi takma adları, global değişkenler, struct içi akış,
  fonksiyon işaretçileri ve 4 seviyeden uzak girdiler görülmez. `false` "bulamadım" demektir.
- `true` ≠ açık. Veri ulaşıyor ama arada bir kontrol (uzunluk, sınır) olabilir; takip
  kontrolleri anlamaz. Kararı model verir.
- Akış sırasına bakılmaz: değişken fonksiyonun herhangi bir yerinde kirlenirse her yerde
  kirli sayılır.

---

## Bulgu türleri (`type`)

**Bizim kurallar (`tool: "pattern"`):**

| type | Ne zaman | `cwe` değeri |
|---|---|---|
| `unsafeStringCopy` | `strcpy`, `strcat` | CWE-120 |
| `unsafeSprintf` | `sprintf`, `vsprintf` | CWE-120 |
| `dangerousGets` | `gets` | CWE-242 |
| `formatString` | `printf(degisken)` — format sabit metin değil | CWE-134 |
| `commandExecution` | `system`, `popen` | CWE-78 |
| `allocSizeOverflow` | `malloc(a * b)` — boyutta çarpma | CWE-190 |
| `unboundedScanf` | `scanf("%s")` — genişlik sınırı yok | CWE-120 |
| `indexNoBoundCheck` | Dışarıdan gelen değerle dizi indeksi, sınır kontrolü yok/eksik | CWE-129 |
| `sqlInjection` | **Java, C#.** Kirli değerle birleştirilmiş SQL metni `executeQuery` / `execute` / `executeUpdate` / `executeLargeUpdate` / `addBatch` / `prepareStatement` / `prepareCall`'a (C#: `new SqlCommand`, `CommandText =`, `FromSqlRaw` / `ExecuteSqlRaw`) veriliyor; JdbcTemplate `query* / update / batchUpdate`, C# Dapper (ayrıntı aşağıda) | CWE-89 |
| `commandInjection` | **Java, C#.** Kirli değer kabukta çalışan komut metnine / program adına gidiyor: `Runtime.exec`, `new ProcessBuilder` / `command(..)` (`"sh", "-c", X` → X); C#: `Process.Start`, `new ProcessStartInfo`, `psi.FileName` / `psi.Arguments =` (program kabuksa ya da bilinmiyorsa) | CWE-78 |
| `pathTraversal` | **Java, C#.** Kirli değerle oluşturulmuş yol bir dosya işlemine veriliyor: `Files.readString` / `newInputStream` / ..., `new FileInputStream` / `FileReader` ...; C#: `File.ReadAllText` / `ReadAllBytes` / `OpenRead` ..., `new FileStream`, `PhysicalFile`. Kirli yolla dosya nesnesi oluşturmak da bulgu (`new File`, `Paths.get`, `Path.of`; C#: `new FileInfo / DirectoryInfo`, `File.Exists` gibi denetimler): nesne aynı akışta bir dosya işlemine ya da doğrulamaya gidiyorsa karar orada verilir, ayrıca bulgu çıkmaz | CWE-22 |
| `xss` | **Java, C#.** Kirli değer kodlanmadan HTML yanıtına yazılıyor: `getWriter().print/println/write`, HTML döndüren Spring handler'ı; C#: `Content(x, "text/html")`, `ContentResult` (text/html), `Response.Write(Async)`, `Html.Raw` | CWE-79 |
| `hardcodedSecret` | **Java, C#** (`code_patterns.py`, veri akışı yok). Adı şifre / anahtar / token olan değişken, alan, özellik ya da atamaya boş olmayan sabit metin; bağlantı metninde `Password=` / `pwd=`; `getConnection(url, k, "şifre")`, `new NetworkCredential(k, "şifre")`, `new PasswordAuthentication(..)`, `new KerberosKey(p, "şifre"..)`; şifre adlı değerin sabit metinle karşılaştırılması; sabit metnin değişken / aynı sınıftaki metot üzerinden bu argümanlara ya da `"..Password=" + x`e gitmesi. Ad `..Header` / `..Param` / `..Name` gibi bitiyorsa değer şifrenin adıdır, bulgu yok | CWE-798 |
| `weakHash` | **Java, C#** (`code_patterns.py`). Zayıf özet algoritması seçiliyor: `MessageDigest.getInstance("MD5" / "SHA-1" / "SHA" / "MD2" / "MD4")` (sabit metin ya da dosyadaki sabit ad), `DigestUtils.md5Hex / sha1Hex ..`; C#: `MD5 / SHA1 .Create() / .HashData()`, `new MD5CryptoServiceProvider / SHA1Managed ..`, `HashAlgorithm.Create("MD5")` | CWE-328 |
| `weakCipher` | **Java, C#** (`code_patterns.py`). Zayıf şifreleme: `Cipher.getInstance("DES.." / "DESede.." / "RC4" / "RC2" / "../ECB/.." / kipsiz "AES")` (RSA/ECB hariç), `KeyGenerator / SecretKeyFactory.getInstance("DES" / "PBEWith..DES")`; C#: `DES / TripleDES / RC2 .Create()`, `new ..CryptoServiceProvider`, `Mode = CipherMode.ECB`, `EncryptEcb / DecryptEcb` | CWE-327 |
| `insecureRandom` | **Java, C#** (`code_patterns.py`). Güvenlik bağlamında tahmin edilebilir üreteç: `java.util.Random` / `Math.random()` / `ThreadLocalRandom`; C#: `System.Random` / `Random.Shared` (`nextX` / `Next..` satırı). Bağlam: değerin yazıldığı değişken, `nextBytes` dizisi ya da metodun adı token / password / salt / otp / session / key .. içeriyor; renk / ipucu / gecikme gibi kullanımlar bulgu değil; değer atamalarla izlenir, Cookie / oturum / yanıt başlığına yazılması da bulgu | CWE-330 |
| `hardcodedKey` | **Java, C#** (`code_patterns.py`). Sabit bayt dizisi / metin kripto anahtarı oluyor: `new SecretKeySpec(..)`; C#: `CreateEncryptor / CreateDecryptor(anahtar, ..)`, `x.Key = ..` (bayt dizisi), `new HMACSHA256 / AesGcm / SymmetricSecurityKey(..)`. Değişken / alan üzerinden izlenir; bulgu satırı anahtar argümanı | CWE-321 |
| `insecureCookie` | **Java, C#** (`code_patterns.py`). Yanıta eklenen çerezde Secure işareti yok ya da `false`: `response.addCookie`'ye verilen `new Cookie(..)` (`setSecure(true)` yok); C#: `Response.Cookies.Add / Set`, `SetCookie`, `AppendCookie`'ye verilen `new HttpCookie`, `Cookies.Append(.., options)`'a verilen `new CookieOptions` (`Secure = true` yok). Bulgu satırı nesnenin oluşturulduğu satır. Değer sabit değilse (`setSecure(request.isSecure())`) ya da çerez başka metoda verilmişse bulgu yok; seçeneksiz `Append(ad, değer)` kapsam dışı | CWE-614 |
| `deserialization` | **Java, C#** (kaynak → hedef). Dışarıdan gelen akış / metin nesneye çevriliyor: `ObjectInputStream` / `XMLDecoder` `.readObject()` (akışa `setObjectInputFilter` kurulmamışsa); C#: `BinaryFormatter` / `SoapFormatter` / `NetDataContractSerializer` / `LosFormatter` / `ObjectStateFormatter` `.Deserialize / ReadObject`, tür çözücüyle kurulmuş `JavaScriptSerializer` | CWE-502 |
| `xxe` | **Java, C#** (kaynak → hedef). Dışarıdan gelen XML, DTD / dış varlıklar kapatılmamış ayrıştırıcıyla okunuyor: aynı metotta kurulan `DocumentBuilderFactory` / `SAXParserFactory` / `XMLInputFactory`ten gelen `parse(..)` / `createXMLStreamReader(..)` (metotta `disallow-doctype-decl`, `external-general-entities = false`, `ACCESS_EXTERNAL_DTD = ""`, `SUPPORT_DTD = false` yoksa); C#: `XmlDocument.Load / LoadXml` (`XmlResolver = null` yoksa), `XmlReader.Create(girdi, ayarlar)` (`DtdProcessing.Parse`), `new XmlTextReader(girdi)` (`DtdProcessing.Prohibit` / `XmlResolver = null` yoksa) | CWE-611 |
| `ssrf` | **Java, C#** (kaynak → hedef). Dışarıdan gelen adres istek API'sine veriliyor: `URL.openConnection / openStream`, `HttpRequest.newBuilder(x)` / `.uri(x)`, `RestTemplate.getForObject ..`, `Jsoup.connect`; C#: `HttpClient.GetAsync / GetStringAsync / PostAsync ..`, `new HttpRequestMessage(m, x)`, `WebClient.DownloadString / DownloadData ..`, `WebRequest.Create`. Temizleyici: hostun izin listesi / sabitle karşılaştırılması (`izinli.contains(u.getHost())`, `uri.Host != "x"` sonrası çıkış), regex / izin listesi | CWE-918 |
| `openRedirect` | **Java, C#** (kaynak → hedef). Dışarıdan gelen adrese yönlendirme: `response.sendRedirect(x)`, `new RedirectView(x)`, Spring handler'ında `return "redirect:" + x`; C#: `Redirect / RedirectPermanent(x)` (controller), `Response.Redirect(x)`, `new RedirectResult(x)` (`LocalRedirect` hedef değil). Temizleyici: `Url.IsLocalUrl(x)`, host kontrolü, izin listesi; adres sabit yerel yolla (`"/orders/" + x`) ya da sabit `şema://host/` ile başlıyorsa bulgu yok | CWE-601 |
| `ldapInjection` | **Java, C#** (kaynak → hedef). Dışarıdan gelen değer LDAP arama filtresine kodlanmadan ekleniyor: `DirContext / LdapContext / LdapTemplate .search(taban, filtre, ..)`; C#: `searcher.Filter = x` (`DirectorySearcher`), `new DirectorySearcher(kök, filtre)`, `new SearchRequest(dn, filtre, ..)`. Temizleyici: kodlayıcılar (`LdapEncoder.filterEncode`, kendi kaçış metodu: bilinmeyen çağrı temiz), regex / izin listesi; `{0}` yer tutuculu filtre sabit metin olduğu için bulgu değil | CWE-90 |
| `xpathInjection` | **Java, C#** (kaynak → hedef). Dışarıdan gelen değer XPath ifadesine ekleniyor: `XPath.evaluate(ifade, ..)` / `compile(ifade)` (nesne türü `XPath`; `XPathExpression.evaluate(belge)` değil); C#: `SelectNodes / SelectSingleNode`, `XPathSelectElement(s) / XPathEvaluate`, `XPathNavigator.Select / Evaluate / Compile`, `XPathExpression.Compile`. Temizleyici: XML kaçışlaması (`escapeXml / 10 / 11`, `XmlEncode`), `encodeForXPath`, regex / izin listesi; `$değişken`li sabit ifade bulgu değil | CWE-643 |
| `logInjection` | **Java, C#** (kaynak → hedef). Dışarıdan gelen değer satır sonları temizlenmeden günlüğe yazılıyor: logger (`Logger` / `Log` türü ya da `log` / `logger` adı) `.info / warn / error ..` bütün argümanları (`{}` yer tutuculu argümanlar dahil); C#: `ILogger.LogInformation / LogWarning ..`, log4net / NLog `Info / Warn ..`, Serilog `Log.Information ..`. Temizleyici: CR / LF silen / değiştiren çağrı (`replaceAll("[\r\n]", "_")`, `Replace("\n", "")`, `ReplaceLineEndings`) — değişkende ya da satır içinde; kodlayıcılar (`Encode.forJava`) | CWE-117 |
| `trustBoundary` | **Java, C#** (kaynak → hedef). Dışarıdan gelen ad ya da değer denetlenmeden oturuma yazılıyor: `session.setAttribute / putValue(ad, değer)` (`HttpSession` ya da `getSession()`); C#: `Session.SetString / SetInt32 / Set / Add(ad, değer)`, `Session[ad] = değer`. Değerin dışarıdan geldiği görülmeli (tek başına parametre yetmez). Temizleyici: izin listesi, sabit tablodan seçim, sayıya çevirme, regex (`matches`, `matcher(x).matches()`, `IsMatch`, `Match(x).Success`) | CWE-501 |

**Java / C# kaynak → hedef kuralları** (`analysis/taint_engine.py` ortak motor; hedef ve
temizleyici tabloları `analysis/java_rules.py`, `analysis/csharp_rules.py` başında). Aşağıdaki
SQL anlatımı dört tür için de geçerli; türlere özel temizleyiciler (sadece CWE-78 / 22 / 79):
`if (!x.matches(..) / !liste.contains(x) / !Regex.IsMatch(x, ..)) { throw / return }`
korumaları, `koşul ? x : "sabit"` ve `if (x.equals("a") || ..) { y = x; }` bölgeleri,
CWE-22'de normalize edilmiş yol + `startsWith` koruması, `getFileName` / `Path.GetFileName`,
CWE-79'da HTML kodlayıcılar.

**Java `sqlInjection` kuralı** (`analysis/java_rules.py`, tree-sitter ile, regex değil):
- Kaynak: istek nesnesiyle kurulmuş, programda tanımsız sarmalayıcıdan okuma
  (`new Wrapper(request).getX(..)`; Java ve C#),
  metot parametreleri (sayı / boolean türündekiler hariç), `main(String[] args)`,
  `request.getParameter` vb., `@RequestParam` vb. ile işaretli parametreler.
- Metin oluşturma: `+`, `+=`, `String.format`, `concat`, `join`, `StringBuilder.append/insert`.
- Bulgu satırı = SQL API'sinin çağrıldığı satır (zincirli çağrıda metot adının satırı).
- Sorgu başka metotta birleştirilip genel bir çalıştırıcıya (`run(String sql)`) veriliyorsa
  bulgu yine çalıştırıcının SQL API satırında çıkar; `message` birleştirmenin yapıldığı metodu
  ve satırı söyler. Sadece sabit metinle çağrılan çalıştırıcıda bulgu çıkmaz.
- Güvenli sayılanlar: `PreparedStatement` + `?` + `setString` (sabit SQL), sabitlerin
  birleştirilmesi, `Integer.parseInt` vb. ile sayıya çevrilmiş ya da sayı türündeki değerler.
- `call_chain` / `input_reaches` Java'da da aynı anlamda: zincir gerçek girdiye (`args`,
  `getParameter`, `@RequestParam` ...) kadar aranır. Sadece metot parametresinden gelen ve
  çağıranı olmayan bulguda zincir `[]`, `input_reaches: null`.

**cppcheck (`tool: "cppcheck"`):** cppcheck'in kendi hata kimlikleri. Sık görülenler:
`arrayIndexOutOfBounds`, `bufferAccessOutOfBounds`, `memleak`, `deallocuse`, `doubleFree`,
`nullPointer`, `uninitvar`. Ayrıca güvenlikle ilgisi olmayan stil uyarıları da gelir
(ör. `constVariable`, `unusedAllocatedMemory`).

## CWE alanı (`cwe`)

Her bulguda bir `cwe` alanı var. Biçim her zaman `"CWE-<sayı>"` (ör. `"CWE-134"`) ya da `null`.

| Bulgu | `cwe` nereden geliyor | Boş (`null`) olduğu durum |
|---|---|---|
| `tool: "cppcheck"` | cppcheck XML çıktısındaki `cwe="..."` niteliği | cppcheck o uyarıya CWE vermemişse (veya `cwe="0"`) |
| `tool: "pattern"` | Yukarıdaki kural tablosu (kodda: `analysis/patterns.py` → `CWE_MAP`) | Yeni bir kurala eşleme eklenmemişse |

`scan.py` her çalıştığında kaç bulguda CWE olduğunu ve eksik kalan türleri yazar:
`CWE: 56/62 bulguda var. Eksik (6): cppcheck:returnImplicitInt`

**Şu ana kadar gözlenen değerler** (`examples/` + sistemdeki 22 gerçek C dosyası):

| cppcheck türü | `cwe` | Güvenlikle ilgili mi |
|---|---|---|
| `arrayIndexOutOfBounds`, `bufferAccessOutOfBounds` | CWE-788 | ✅ |
| `deallocuse` | CWE-416 | ✅ |
| `doubleFree` | CWE-415 | ✅ |
| `nullPointer`, `nullPointerOutOfMemory` | CWE-476 | ✅ |
| `memleak` | CWE-401 | ✅ (kaynak tüketimi) |
| `uninitvar` | CWE-457 | ✅ |
| `unassignedVariable` | CWE-665 | ⚠️ çoğu zaman `uninitvar` ile aynı yer |
| `varFuncNullUB` | CWE-475 | ⚠️ tanımsız davranış |
| `missingReturn` | CWE-758 | ⚠️ tanımsız davranış |
| `clarifyCalculation` | CWE-783 | ❌ okunabilirlik |
| `unusedAllocatedMemory` | CWE-563 | ❌ kod kalitesi |
| `constVariable`, `constParameter`, `variableScope`, `clarifyCondition`, `shadowVariable`, `bitwiseOnBoolean` ... | **CWE-398** | ❌ kod kalitesi |
| `returnImplicitInt` | **`null`** | ❌ (cppcheck CWE vermiyor) |

⚠️ **CWE-398'e dikkat:** Gerçek kodda cppcheck bulgularının çoğu (48'in 31'i) CWE-398 aldı.
Bu bir "kod kalitesi" genel kaydı; güvenlik açığı değildir. Bu yüzden CWE-398 / 563 / 783
olan bulgular artık `security_relevant: false` olarak işaretlenir ve modele gönderilmez (aşağıda).

## Güvenlikle ilgisiz bulgular (`security_relevant`)

cppcheck'in stil / kod kalitesi uyarıları **findings.json'da kalır** (ölçüm ve hata ayıklama
için) ama `security_relevant: false` olur ve **functions.json'a, yani modele gitmez.**

| Bulgu | `security_relevant` |
|---|---|
| cppcheck, `severity` = `style`, `performance` veya `portability` | `false` |
| cppcheck, `cwe` = CWE-398, CWE-563 veya CWE-783 | `false` |
| cppcheck, diğerleri (`error`, `warning`) | `true` |
| pattern (bizim kurallar) | her zaman `true` |

Kural kodda: `analysis/scan.py` → `NON_SECURITY_SEVERITIES`, `NON_SECURITY_CWES`.

Etkisi:

| | Önce (modele giden) | Sonra (modele giden) | Gerçek açık kaybı |
|---|---|---|---|
| `examples/` (o anki 3 dosya) | 28 bulgu | 25 bulgu | yok (22/22 VULN satırı hâlâ modelde) |
| Sistemdeki 22 gerçek C dosyası | 62 bulgu / 27 fonksiyon | **19 bulgu / 12 fonksiyon** | (etiketsiz kod, ölçülemez) |

⚠️ `portability` içinde sınırda olanlar var: `varFuncNullUB` (CWE-475, tanımsız davranış)
ve `returnImplicitInt` de modele gitmiyor. Bunlar gerçek açık çıkarsa kural değiştirilmeli.

**`cwe` bir öneridir, kesin değildir.** Araç "bu satır CWE-120'ye benziyor" der; model kodu
okuyup farklı karar verebilir (ör. aslında güvenli → `gercek_acik: false`).

## Bilmeniz gerekenler

- **Bulgu ≠ açık.** Bulgular "bakılması gereken yer"dir. Yanlış alarm olabilir; kararı model verir.
- **Aynı satır iki kez gelebilir** (hem cppcheck hem pattern bulmuş olabilir).
- `callers` sadece **bir seviye** yukarı bakar (doğrudan çağıranlar); daha yukarısı için
  `call_chain` (en fazla 4 seviye, sadece functions.json).
- Dışarıdan verinin bulguya gerçekten ulaşıp ulaşmadığı için `input_reaches` / `input_flow`
  (bkz. [Veri akışı](#veri-akışı-input_reaches--input_flow)); `input_sources` ve
  `call_chain[].input_sources` bunu garanti etmez.
- `input_sources` "bu fonksiyonda veya çağıranında dışarıdan veri alınıyor" der; o verinin
  **bu bulguya ulaştığını garanti etmez.**
- `code_context` içinde test etiketleri (`// VULN`, `// VULN CWE-129`, `// SAFE`)
  **temizlenir**, model görmez.
