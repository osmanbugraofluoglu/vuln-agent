# Qwen + RAG Geliştirme Durumu

**Durum:** Geliştirme aşamasında (WIP) — doğruluk testleri başarısız.

## Tamamlanan çalışmalar

- Ollama üzerinden yerel Qwen2.5-Coder entegrasyonu
- 984 CWE kaydıyla temel RAG entegrasyonu
- `functions.json` üzerinden toplu analiz
- JSON çıktı doğrulaması
- Güvenli ve güvensiz örneklerle değerlendirme

## Test Sonuçları

| Metrik | Sonuç |
|---|---|
| TP | 2 |
| FP | 2 |
| TN | 0 |
| FN | 0 |
| Precision | %50 |
| Recall | %100 |
| F1 | %66,7 |

## Bilinen Problemler

Model, `snprintf(buf, sizeof(buf), "%s", name)` ve `printf("%s", input)` örneklerinde yanlış pozitif üretmektedir.

Bu sonuçlar yalnızca dört örnekten oluşan küçük bir test kümesine aittir ve modelin genel performansını temsil etmez.

## Sonraki Çalışmalar

- Yanlış pozitiflerin nedenlerini araştırmak
- RAG içeriklerinin model kararlarına etkisini ölçmek
- Agent Controller geliştirmesini tamamlamak
- Daha geniş test kümesiyle performans değerlendirmesi yapmak