# Gerçek model testi (7 Kasım 2026)

Statik analiz → `agent/run.py` → gerçek model, uçtan uca. Sonuçların özeti ve yorumu:
[docs/DURUM.md](../DURUM.md) ("Gerçek model testi" bölümü).

| Dosya | Ne |
|---|---|
| `ind_functions.json` | `analysis/scan.py tests/independent/` çıktısı (modele giden girdi; 5 fonksiyon, 6 bulgu) |
| `ind_model_results.json` | `agent/run.py --limit 0` çıktısı, aynı set |
| `ex_functions.json` | `analysis/scan.py examples/` çıktısı (43 fonksiyon: 33 C + 10 Java, 46 bulgu) |
| `ex_model_results.json` | `agent/run.py --limit 0` çıktısı, aynı set |

**Ortam:** Windows 10, Ollama 0.40.15, `qwen2.5-coder:7b` (Q4_K_M, 4,4 GB; `VULN_AGENT_MODEL`
ayarlı değil → varsayılan), GTX 1650 Ti 4 GB (model GPU belleğine tam sığmıyor). Kod:
commit `7c5d5ed`. Prompt: `agent/llm.py` (o commit'teki hali, C'ye göre yazılmış).

**Tekrar ölçmek** (model çağrılmaz, kaydedilmiş sonuçlar etiketlerle karşılaştırılır;
proje kökünden):

```powershell
.\.venv\Scripts\python.exe analysis\compare_model.py docs\model_test\ex_functions.json docs\model_test\ex_model_results.json
.\.venv\Scripts\python.exe analysis\compare_model.py docs\model_test\ind_functions.json docs\model_test\ind_model_results.json
```

**Modeli yeniden çalıştırmak** (Ollama açık olmalı; examples/ ~20 dk):

```powershell
.\.venv\Scripts\python.exe analysis\scan.py examples\ -o ex_findings.json --functions-output ex_functions.json
.\.venv\Scripts\python.exe -m agent.run --input ex_functions.json --output ex_model_results.json --limit 0
```

## Prompt v2 (aynı gün, `agent/llm.py` + `agent/output_validator.py` düzeltmesi sonrası)

Aynı girdilerle (`*_functions.json`, değişmedi) yeniden çalıştırıldı. Önce/sonra özeti ve
yorum: [DURUM.md](../DURUM.md) ("Prompt düzeltmesi" bölümü).

| Dosya | Ne |
|---|---|
| `ind_model_results_v2.json` | `tests/independent/`, prompt v2 |
| `ex_model_results_v2.json` | `examples/`, prompt v2 — **ölçümde kullanılan** |
| `ex_model_results_v2_tam_kosu.json` | Aynı tam koşunun ham hali: `store_name` doğrulayıcıda reddedilmiş (`"CWE-120: Buffer Copy ..."`). Doğrulayıcıya CWE biçim normalleştirmesi eklendi, `store_name` tek başına yeniden çalıştırıldı ve `ex_model_results_v2.json`'da sadece o kayıt değiştirildi (normalleştirme önceden geçerli olan hiçbir cevabı değiştirmez) |
| `*_model_rapor_v1.txt`, `*_model_rapor_v2.txt` | `analysis/compare_model.py` çıktıları, önce (v1) / sonra (v2) |

## Discovery testi (statik analizden bağımsız, `agent/discovery.py`)

| Dosya | Ne |
|---|---|
| `ind_discovery.json` | `tests/independent/` 3 dosya (my_test.c, test2.c, test3.java): ham model cevapları + süre |
| `ex_discovery.json` | `examples/` 4 dosya (hard_vulnerable.c, flow_cases.c, java/SqlCases.java, java/UserRepository.java) |
| `ind_discovery_rapor.txt`, `ex_discovery_rapor.txt` | `analysis/discovery_test.py compare` çıktısı (bulgu bazında ayrıntı) |

Modele giden kod: dosyanın kendisi, **yorumlar boşlukla değiştirilmiş** (etiketler ve açıklayıcı
yorumlar cevabı söylemesin; satır numaraları değişmez), satır numarası eklenmeden
(`agent/run_discovery_demo.py` ile aynı kullanım). Eşleştirme kuralları:
`analysis/discovery_test.py` başındaki açıklama.

```powershell
# tekrar ölçmek (model çağrılmaz):
.\.venv\Scripts\python.exe analysis\discovery_test.py compare docs\model_test\ex_discovery.json --static docs\model_test\ex_functions.json
# modeli yeniden çalıştırmak:
.\.venv\Scripts\python.exe analysis\discovery_test.py run disc.json tests/independent/my_test.c tests/independent/test2.c tests/independent/test3.java
```

Not: model `temperature: 0` ile çalışıyor ama aynı sonucun her seferinde çıkması garanti değil
(Ollama / GPU sürümüne bağlı). Etiketler kaynak dosyalardan okunduğu için `examples/` ve
`tests/independent/` değişirse karşılaştırma eski sonuçlarla anlamını yitirir.

## Fonksiyon bazlı discovery (`python -m agent.discovery`, run.ps1 3. adım)

| Dosya | Ne |
|---|---|
| `ind_discovery_fn.json`, `ex_discovery_fn.json` | Fonksiyon başına ham model cevabı (`response`), ayıklanmış bulgular (`bulgular`), düşenler ve nedeni (`dusenler`), findings biçimi (`findings`), süre |
| `ind_findings.json`, `ex_findings.json` | Aynı anda alınmış statik `findings.json` (birleşik ölçüm için; hash'ler değişmedi) |
| `*_discovery_fn_rapor.txt` | `analysis/discovery_test.py compare-fn` çıktısı (discovery tek başına + birleşik) |

```powershell
# tekrar ölçmek (model çağrılmaz):
.\.venv\Scripts\python.exe analysis\discovery_test.py compare-fn docs\model_test\ex_discovery_fn.json --findings docs\model_test\ex_findings.json
# ayıklama kuralları değişirse kayıtlı cevaplardan yeniden üretmek (model çağrılmaz):
.\.venv\Scripts\python.exe -m agent.discovery --target examples --output yeni.json --reprocess docs\model_test\ex_discovery_fn.json
# modeli yeniden çalıştırmak (~11 dk):
.\.venv\Scripts\python.exe -m agent.discovery --target examples --output ex_discovery_fn.json
```
