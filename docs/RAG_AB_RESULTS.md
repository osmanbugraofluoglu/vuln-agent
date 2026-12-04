# Semantic RAG A/B Olcumleri — 2-3 Aralik 2026

## Yontem

Ayni proje ve `qwen2.5-coder:7b` modeli, `VULN_AGENT_DISCOVERY_RAG` ortam degiskeni 0 (kapali) / 1 (acik) ile karsilastirildi. `analysis/discovery_test.py compare-fn` degerlendirme araci kullanildi. Tek kosu yapildi; farklar olcum varyasyonundan etkilenebilir. Sonuclar kayitli JSON ciktilarindan aktarilmistir.

## tests/independent — TAM veri seti

| Olcut | RAG kapali | RAG acik |
|---|---:|---:|
| Analiz birimi | 518 | 518 |
| Referans gercek acik | 128 | 128 |
| Dogru tespit (TP) | 103 | 101 |
| Yanlis alarm (FP) | 106 | 115 |
| Kacirilan acik (FN) | 25 | 27 |
| Precision | %49.3 | %46.8 |
| Recall | %80.5 | %78.9 |
| Dogru CWE (TP icinde) | 61 | 66 |
| Toplam sure | 2792 sn | 3604 sn |
| Hata veren analiz birimi | 1 | 3 |

**Yorum:** RAG, doğru CWE sayisini artirdi; ancak bu tek kosuda toplam tespit ve yanlis alarm performansini iyilestirmedi. Toplam sure farki +812 sn (~%29.1). Bu farkin tamami embedding maliyeti degildir; Qwen prompt buyuklugu ve sistem yukunden de etkilenebilir.

## examples — SADECE ilk 30 analiz birimi

| Olcut | RAG kapali | RAG acik |
|---|---:|---:|
| Analiz birimi | 30 | 30 |
| Bulgu | 7 | 7 |
| Dogru bulgu | 5 | 5 |
| Yanlis alarm | 2 | 2 |
| Dogru CWE | 4 | 4 |
| Sure | 181 sn | 229-230 sn |
| Hata | 1 | 1 |

**Kritik metodolojik uyari:** `compare-fn` dosyadaki *tum* `examples` referans aciklarini sayiyor; `--limit 30` ile analiz edilmeyen fonksiyonlar da `kacirilan` listesine giriyor. Bu nedenle aracin gosterdigi `5/169` **recall olarak kullanilamaz**. Yalnizca islenen ilk 30 birim icin bulgu/yanlis alarm/sure karsilastirilabilir; orneklem dengeli olmayabilir.

## Sonraki V2 prompt deneyleri — A/B temel olcume dahil degil

- `tests/independent/csharp/BenchController.cs`: etiketli 0 acik; yeni prompt ile 34 birim, 10 yanlis alarm, 0 hata, 324 sn. Onceki RAG acik tam kosusunda ayni dosyada 21 yanlis alarm.
- `tests/independent/csharp/ExtendedWebCases.cs`: 16 birim, 7/7 acik, 2 yanlis alarm, 3/7 dogru CWE, 177 sn. Onceki tam kosuda ayni dosyada 6/7 acik, 2 yanlis alarm, 4/6 dogru CWE.

Bu V2 sonuclari tek kosuluk, kucuk orneklemli bulgulardir; tum veri seti iyilesmesi olarak sunulmamalidir.

## Performans / hata notlari

- 518 birimlik tam kosuda RAG kapali 1, acik 3 model/istek hatasi goruldu; basarisiz birimler ayri raporlanmalidir.
- Testlerden birinde HTTP 500, kisa `examples` testinde `JSONDecodeError: Unterminated string` hatasi gozlemlendi.
- `ollama ps` goruntusu Qwen modelinin %55 CPU / %45 GPU'ya dagitildigini, embedding modelinin ise %100 GPU'da oldugunu gostermisti. Bu rakamlar anlik islemci yuzdesi degil modelin CPU/GPU dagilimidir.
- Qwen cagrisinin timeout siniri uzun/bilesik fonksiyonlarda hala ayrica olculmelidir. Tam testlerdeki en uzun istek sureleri 26.4 sn (kapali) ve 29.4 sn (acik) olarak raporlanmistir; bu, daha uzun fonksiyonlarda timeout olmayacagi anlamina gelmez.
