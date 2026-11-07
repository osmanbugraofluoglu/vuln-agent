# Qwen + RAG — Geliştirme ve Test Durumu

**Geliştirme dalı:** `feature/ramazan-agent-rag`  
**Durum:** Geliştirme devam ediyor (WIP)  
**Son güncelleme:** 7 Kasım 2026

## 1. Projenin Amacı

Osman'ın statik analiz sistemi tarafından üretilen `functions.json` verilerini, Ollama üzerinde çalışan Qwen2.5-Coder modeli ve CWE tabanlı RAG sistemiyle değerlendirmek.

Hedef, potansiyel güvenlik açıklarını kod bağlamı ve veri akışı bilgileriyle inceleyerek yapılandırılmış JSON raporları üretmek.

## 2. Tamamlanan Çalışmalar

- Windows ortamında Python sanal ortamı ve Ollama entegrasyonu gerçekleştirildi.
- Qwen2.5-Coder ile yerel güvenlik analizi çalıştırıldı.
- MITRE CWE veri setinden 984 kayıt hazırlandı.
- `agent/rag.py` ile CWE kimliğine dayalı bilgi getirme mekanizması oluşturuldu.
- `agent/llm.py` ile Qwen'e kaynak kod, statik analiz bulguları ve RAG bilgileri gönderildi.
- `agent/run.py` ile birden fazla fonksiyonu analiz etme ve JSON çıktısı üretme sağlandı.
- Model çıktılarında CWE biçimi ve gerekli alanlar kontrol edildi.
- Model yapılandırması `agent/config.py` dosyasına ayrıldı.
- Analiz edilemeyen kayıtların rapordan kaybolmaması sağlandı.

## 3. Model Test Sonuçları

Osman'ın sağladığı beş fonksiyonluk örnek JSON üzerinde Qwen şu CWE kimliklerini üretti:

| Fonksiyon | Model çıktısı |
|---|---|
| save_name | CWE-120 |
| log_message | CWE-134 |
| show_file | CWE-78 |
| make_array | CWE-190 |
| get_score | CWE-129 |

Beş fonksiyonun tamamı işlendi ve çıktılar beklenen CWE biçiminde üretildi.

Bu sonuçlar modelin tüm güvenlik kararlarının doğru olduğunu tek başına kanıtlamaz.

## 4. Yanlış Pozitif Değerlendirmesi

Dört örnekten oluşan ilk test kümesinde:

| Metrik | Sonuç |
|---|---|
| TP | 2 |
| FP | 2 |
| TN | 0 |
| FN | 0 |
| Precision | %50 |
| Recall | %100 |
| F1 | %66,7 |

Model, `snprintf(buf, sizeof(buf), "%s", name)` ve `printf("%s", input)` kullanımlarını yanlışlıkla güvenlik açığı olarak değerlendirdi.

**Önemli:** Bu testlerde güvenli kodlara bilerek şüpheli statik analiz bulguları verilmiştir. Dolayısıyla sonuçlar Osman'ın gerçek statik analiz sistemiyle birlikte çalışan uygulamanın genel başarısını temsil etmez.

Bu testler, modelin kendisine verilen aday bulgulara gereğinden fazla güvenebildiğini göstermektedir.

## 5. Gerçek Statik Analiz Entegrasyonu

Osman'ın `analysis/scan.py` dosyası Windows ortamında Cppcheck ve Tree-sitter kullanılarak çalıştırıldı.

İlk taramada toplam **41 aday bulgu** üretildi:

- Cppcheck: 12 bulgu
- Pattern analizi: 29 bulgu

Tarama sırasında karşılaşılan Windows UTF-8 karakter kodlama hatası giderildi.

Ayrıca dosya yolu biçimindeki farklılıkların (`/` ve `\`) fonksiyon eşleştirmesini etkilemesi üzerine yol normalizasyonu düzeltmesi yapıldı.

Son kontrolde analiz edilebilir fonksiyon seçimi sırasında kod bağlamı eksik grup sayısı 0 olarak raporlandı.

### Gerçek Qwen entegrasyon testi

Osman'ın ürettiği `functions_real.json` üzerinden `store_name` fonksiyonu Qwen ile analiz edildi.

**Sonuç:**

- Fonksiyon: `store_name`
- Bulgu: `CWE-120`
- Güvenlik riski: Buffer Overflow
- Karar: `gercek_acik: true`
- Analiz süresi: 47,35 saniye
- Çalışma hatası: Yok

İlk uzun süre ölçümünde bilgisayarın kapanması veya uyku durumuna geçmesi etkili olmuş olabilir. Tekrar testinde analiz normal sürede tamamlandı.

Bu çalışma, gerçek statik analiz çıktısının Qwen + RAG modülünde işlenebildiğini göstermektedir. Henüz 41 aday bulgunun tamamının model tarafından değerlendirildiği anlamına gelmemektedir.

## 6. Bilinen Eksikler ve Riskler

1. Modelin yanlış pozitif üretme problemi henüz çözülmedi.
2. Gerçek analiz çıktısındaki bütün fonksiyonlar üzerinde toplu doğruluk değerlendirmesi tamamlanmadı.
3. RAG şu anda ağırlıklı olarak CWE kimliği üzerinden kayıt getiriyor. Embedding tabanlı anlamsal arama henüz tamamlanmadı.
4. Modelin bağımsız olarak analiz aracı seçtiği Agentic AI döngüsü henüz tamamlanmadı.
5. Java ve C# dilleri için uçtan uca entegrasyon testleri yapılmadı.
6. Windows ortamında tamamen internetsiz kurulum ve çalıştırma henüz doğrulanmadı.

## 7. Sonraki Çalışmalar

Öncelik, mevcut Qwen + RAG entegrasyonunun güvenilirliğini artırmaktır.

Planlanan çalışmalar:

- Gerçek statik analiz çıktılarının tamamıyla değerlendirme
- Yanlış pozitiflerin azaltılması
- RAG'in model kararlarına katkısının ayrı ölçülmesi
- Modelin ek analiz araçlarından yararlanabileceği Agent Controller geliştirmesi
- Çok dilli analiz desteği
- İnternetsiz Windows teslim paketinin hazırlanması

## 8. Ekip İçin Not

Bu geliştirmeler `feature/ramazan-agent-rag` dalında tutulmaktadır.

`analysis/scan.py` dosyasında Windows uyumluluğuna yönelik değişiklikler yapılmıştır. Bu değişikliklerin Osman tarafından incelenmesi önerilir.

Model çıktısındaki güvenlik kararları henüz nihai doğrulanmış bulgular olarak kabul edilmemelidir.

**Mevcut durum:** Qwen + RAG altyapısı ve gerçek statik analiz entegrasyonunun ilk testi çalışmaktadır. Tespit doğruluğu ve tam Agentic AI yetenekleri geliştirme aşamasındadır.