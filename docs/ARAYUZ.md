# Ortak arayüz: findings.json ve functions.json

Statik analiz (`analysis/scan.py`) iki dosya üretir. İkisi de **aynı bilgiyi** içerir,
sadece düzenleri farklıdır:

| Dosya | Düzen | Kim kullanır |
|---|---|---|
| `findings.json` | Her **bulgu** bir kayıt | 3. kişi (ölçüm), hata ayıklama |
| `functions.json` | Her **fonksiyon** bir kayıt, bulguları içinde | 1. kişi (modele fonksiyon başına tek istek) |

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
| `findings` | dizi | Bu fonksiyondaki bulgular: `{line, type, tool, message}` |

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
      "message": "Variable 'scores' can be declared as const array" },
    { "line": 52, "type": "indexNoBoundCheck", "tool": "pattern",
      "message": "'scores[index]': indeks 'index' fonksiyon parametresinden geliyor; öncesinde sınır kontrolü (if ile karşılaştırma) yok." }
  ]
}
```

---

## Bulgu türleri (`type`)

**Bizim kurallar (`tool: "pattern"`):**

| type | Ne zaman | İlgili CWE |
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

## Bilmeniz gerekenler

- **Bulgu ≠ açık.** Bulgular "bakılması gereken yer"dir. Yanlış alarm olabilir; kararı model verir.
- **Aynı satır iki kez gelebilir** (hem cppcheck hem pattern bulmuş olabilir).
- `callers` sadece **bir seviye** yukarı bakar (doğrudan çağıranlar).
- `input_sources` "bu fonksiyonda veya çağıranında dışarıdan veri alınıyor" der; o verinin
  **bu bulguya ulaştığını garanti etmez.**
- `code_context` içinde test etiketleri (`// VULN`, `// SAFE`) **temizlenir**, model görmez.
