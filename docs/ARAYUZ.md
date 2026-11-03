# Ortak arayüz: findings.json ve functions.json

Statik analiz (`analysis/scan.py`) iki dosya üretir. İkisi de **aynı bilgiyi** içerir,
sadece düzenleri farklıdır:

| Dosya | Düzen | Kim kullanır |
|---|---|---|
| `findings.json` | Her **bulgu** bir kayıt | Sevde (ölçüm), hata ayıklama |
| `functions.json` | Her **fonksiyon** bir kayıt, bulguları içinde | Ramazan (modele fonksiyon başına tek istek) |

> Bu format üç parçanın ortak dilidir. Alan eklemek / değiştirmek gerekirse önce grupça konuşalım.

---

## findings.json

Bir JSON **dizisi**. Her eleman bir bulgu:

| Alan | Tür | Açıklama |
|---|---|---|
| `file` | string | Dosya yolu, ör. `"examples/hard_vulnerable.c"` |
| `line` | sayı | Bulgunun satırı (1'den başlar) |
| `function` | string / `null` | İçinde olduğu fonksiyon. Fonksiyon dışındaysa `null` |
| `type` | string | Bulgu türü (aşağıdaki tablo) |
| `tool` | string | `"cppcheck"` veya `"pattern"` (bizim kurallar) |
| `message` | string | Aracın açıklaması |
| `cwe` | string / `null` | CWE kimliği, ör. `"CWE-134"`. Yoksa `null`. Nereden geldiği: [CWE alanı](#cwe-alanı-cwe) |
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
| `source` | `scanf`, `fgets`, `read`, `recv`, `getenv`, `argv`, `optarg` ... |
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

Bir JSON **dizisi**. Her eleman bir fonksiyon:

| Alan | Tür | Açıklama |
|---|---|---|
| `file` | string | Dosya yolu |
| `function` | string / `null` | Fonksiyon adı (`null` = fonksiyon dışı bulgular) |
| `start_line`, `end_line` | sayı / `null` | Fonksiyonun ilk ve son satırı |
| `code_context` | string / `null` | findings.json ile aynı |
| `callers` | dizi | findings.json ile aynı |
| `input_sources` | dizi | findings.json ile aynı |
| `findings` | dizi | Bu fonksiyondaki bulgular: `{line, type, tool, message, cwe}` |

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
  "findings": [
    { "line": 51, "type": "constVariable", "tool": "cppcheck",
      "message": "Variable 'scores' can be declared as const array", "cwe": "CWE-398" },
    { "line": 52, "type": "indexNoBoundCheck", "tool": "pattern",
      "message": "'scores[index]': indeks 'index' fonksiyon parametresinden geliyor; öncesinde sınır kontrolü (if ile karşılaştırma) yok.",
      "cwe": "CWE-129" }
  ]
}
```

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
Bu bir "kod kalitesi" genel kaydı; güvenlik açığı değildir. RAG ile bu kaydı modele vermek
yer kaplar ve modeli yanıltabilir. Ya bu bulgular modele hiç gönderilmemeli ya da CWE-398
için kayıt eklenmemeli (bkz. [KISI1_MODEL.md](KISI1_MODEL.md#rag-cwe-kataloğu-önerilerim)).

**`cwe` bir öneridir, kesin değildir.** Araç "bu satır CWE-120'ye benziyor" der; model kodu
okuyup farklı karar verebilir (ör. aslında güvenli → `gercek_acik: false`).

## Bilmeniz gerekenler

- **Bulgu ≠ açık.** Bulgular "bakılması gereken yer"dir. Yanlış alarm olabilir; kararı model verir.
- **Aynı satır iki kez gelebilir** (hem cppcheck hem pattern bulmuş olabilir).
- `callers` sadece **bir seviye** yukarı bakar (doğrudan çağıranlar).
- `input_sources` "bu fonksiyonda veya çağıranında dışarıdan veri alınıyor" der; o verinin
  **bu bulguya ulaştığını garanti etmez.**
- `code_context` içinde test etiketleri (`// VULN`, `// SAFE`) **temizlenir**, model görmez.
