# Lorica: Akış + HTTP Füzyonu

## Takım Özeti

> Aralık 2026 · Akış ve HTTP tabanlı tümleşik saldırı tespiti

<!-- pagebreak -->

## Ne yapıyor?

İki ayrı tespit sistemini tek bir kararda birleştiriyoruz:

1. **Akış tarafı:** CSE-CIC-IDS2018 üzerinde eğitilmiş beş ağ akışı modeli.
   DDoS, DoS, brute force, botnet ve infiltration için ayrı ikili
   sınıflandırıcılar.
2. **Metin tarafı:** `baseline-v6` HTTP değer modeli. HTTP isteklerinin
   başlık ve gövde değerlerini puanlıyor.

Amaç, tek başına akışın göremediği web saldırılarını ve tek başına HTTP'nin
göremediği ağ saldırılarını aynı sistemde yakalamak. Değerlendirme CIC-IDS2017
üzerinde, 2017'de yeniden eğitim yapılmadan.

## Nasıl çalışıyor?

### 1. Akış tarafı
Her akış için 77 sayısal özellik (süre, paket sayısı, bayt/sn, IAT, bayraklar
vb.) CSV'den alınır. Beş model her akışı 0–1 arası bir olasılıkla puanlar.
Topluluk olasılığı en yüksek modelin olasılığıdır; alarm, modellerden herhangi
biri 0.5'i geçerse verilir.

### 2. Metin tarafı
PCAP'ten Zeek ile HTTP istekleri çıkarılır. baseline-v6 her isteği (konum, ad, değer)
üçlülerine ayırır, alanları puanlar ve isteğin puanı en yüksek alan puanı olur.
İstek, puanı 1.2164 marj eşiğini geçerse alarm verir. Bir akışın metin puanı,
o akışa ait isteklerin en yükseğidir. HTTP isteği olmayan akışlarda metin puanı
sıfırdır; akış kararı korunur.

### 3. Füzyon
Raporlanan karar **OR-of-alarms**: akış alarmı veya metin alarmı varsa akış
işaretlenir. Olasılık düzeyinde gürültülü VEYA (noisy-OR) ikincil koldur, çünkü
metin olasılıkları hedef dağılımda kalibre edilemiyor.

### 4. Eşikler
Akış kararı ham olasılıkta **0.5** ile verilir. Bu, sınıflandırıcının doğal
karar sınırıdır; 2017 üzerinde ayarlanmamıştır. Metin eşiği baseline-v6'nın kendi
değeridir. Önemli uyarı: **model seçimi** 2017 taramasına göre yapıldı, bu
yüzden sonuçlar kör bir genelleme değil, bu model ailesi için üst sınırdır.

## Veri

Her gün tam gün popülasyonu üzerinde değerlendirilir. HTTP istekleri varsa
akışlara bağlanır.

| Gün | Akış | Saldırı | HTTP'li akış |
|---|---:|---:|---:|
| Pazartesi | 350.405 | 0 | 25.265 |
| Salı | 296.842 | 6.972 | 0 |
| Çarşamba | 459.363 | 177.067 | 0 |
| Perşembe | 259.882 | 6.875 | 21.435 |
| Cuma | 346.315 | 98.635 | 67.696 |

### Günlere göre saldırı dağılımı

| Gün | Saldırı sınıfları | Toplam |
|---|---|---:|
| Pazartesi | Yok (yalnızca benign) | 0 |
| Salı | FTP-Patator 3.972; SSH-Patator 2.961; denenmiş 39 | 6.972 |
| Çarşamba | Hulk 158.449; GoldenEye 7.567; Slowloris 3.592; Slowhttptest 1.730; denenmiş 5.718; Heartbleed 11 | 177.067 |
| Perşembe | Portscan 4.738; web brute force 73; XSS 18; SQL enjeksiyonu 13; denenmiş web 1.952; infiltration 36; denenmiş 45 | 6.875 |
| Cuma | DDoS 95.144; Portscan 1.572; Botnet 736; denenmiş botnet 1.183 | 98.635 |

## Sonuçlar (tam gün, ham 0.5)

| Saldırı | Sonuç |
|---|---|
| DDoS | %99,98 |
| DoS | %63,1 |
| SSH brute force | %96,7 |
| FTP brute force | %0,1 (veri kısıtı) |
| Port tarama | %89,8 (Perşembe), %99,2 (Cuma) |
| Botnet | %76,4 |
| Başarılı web saldırıları | %97,1 |
| Denenmiş web saldırıları | %3,8 |

### Günlük sonuçlar

| Gün | Akış recall / FPR | Akış F1 | Metin recall / FPR | Füzyon recall / FPR | Füzyon F1 |
|---|---:|---:|---:|---:|---:|
| Pazartesi | 0.000 / %2,31 | 0.000 | 0.000 / %0,04 | 0.000 / %2,35 | 0.000 |
| Salı | 0.416 / %2,27 | 0.352 | — | 0.416 / %2,27 | 0.352 |
| Çarşamba | 0.631 / %2,72 | 0.754 | — | 0.631 / %2,72 | 0.754 |
| Perşembe | 0.635 / %2,80 | 0.476 | 0.021 / %0,06 | 0.654 / %2,86 | 0.483 |
| Cuma | 0.996 / %2,55 | 0.967 | 0.000 / %0,07 | 0.996 / %2,62 | 0.966 |

Salı ve Çarşamba'da HTTP isteği yok; metin uygulanmaz, füzyon akış kararına eşittir.

Birleşik yanlış alarm oranı her gün **%2,3–2,8**. Bu, sistemin ana açık
problemidir; her uzman tüm trafiğe uygulandığı için sınıflar arası yanlış
alarmlar birikiyor. Protokol/port bazlı yönlendirme bir sonraki adım.

## Nasıl çalıştırılır?

```powershell
# 1) HTTP'li eşleştirilmiş gün (örnek: Perşembe)
python scripts/build_cic2017_fusion.py `
  --pcap data/raw/cic-ids-2017/Thursday-WorkingHours.pcap `
  --csv data/raw/cic-ids-2017/Infiltration-Webattacks-Thursday.csv `
  --day 2017-07-06 --out data/processed/fusion/cic-ids-2017-thursday

# 2) Tam gün akışlar; istek kimlikleri eşleştirilmiş günden eklenir
python scripts/build_cic2017_flows_only.py `
  --source-file Infiltration-Webattacks-Thursday.csv --day 2017-07-06 `
  --paired-dir data/processed/fusion/cic-ids-2017-thursday `
  --out data/processed/fusion/cic-ids-2017-thursday-full

# 3) Değerlendirme (ham puan, eşik 0.5)
python scripts/run_fusion_eval.py `
  --pair-dir data/processed/fusion/cic-ids-2017-thursday-full `
  --score-space raw --raw-threshold 0.5 `
  --flow-model `
    runs/20261212-integration-scorers/ddos-dtree-dedup-pos1374/model.joblib `
    runs/20261212-integration-scorers/dos-histgb-dedup-pos1840/model.joblib `
    runs/20261212-integration-scorers/brute_force-gb-dedup-pos942/model.joblib `
    runs/20261212-integration-scorers/botnet-histgb-dedup-pos1431/model.joblib `
    runs/20261212-integration-scorers/infiltration-histgb-dedup-pos147/model.joblib `
  --text-model data/processed/model/baseline-v6/model.joblib `
  --calib-self-folds 5 `
  --out reports/fusion/cic-ids-2017-thursday-full-raw05
```

Testler:

```powershell
python -m pytest tests/test_fusion.py tests/test_predict.py -q
```

## Bilinen sınırlar

- **FTP brute force öğrenilemiyor:** 2018 FTP trafiği tekilleştirme sonrası 46
  benzersiz vektöre iniyor; SSH için 94.197. Veri çeşitliliği eksik.
- **Denenmiş web saldırıları:** tamamlanmamış istekler; metin modeli %3,8
  yakalıyor. Perşembe'nin genel %65'i bu sınıf yüzünden düşük.
- **Model seçimi 2017'ye baktı:** sonuçlar üst sınırdır, kör test değildir.
- **FPR %2,3–2,8:** dağıtım için yüksek; yönlendirme/toplulaştırma gerekli.
- **Uçtan uca gecikme ölçülmedi:** toplu puanlama hızı var, PCAP→Zeek→akış
  kapanması dahil gerçek zamanlı ölçüm yok.
- **Akış öznitelikleri CSV'den:** PCAP'ten yeniden çıkarılmıyor.

## Dosyalar

- `README.md` — genel bakış ve sonuç tablosu
- `reports/fusion/integration-report-v3.md` — ayrıntılı değerlendirme
- `reports/fusion/rapor-tr-tez-v2.pdf` — tez formatında Türkçe rapor
- `reports/fusion/cic-ids-2017-*-raw05/` — günlük metrikler
- `runs/20261212-integration-scorers/` — kaydedilmiş akış modelleri
