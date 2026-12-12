# Akış + HTTP Füzyonu: CIC-IDS2017 Tam Gün Değerlendirmesi

> **Tarih:** 2026-12-13 · **Protokol:** Sıfır atış (zero-shot). Akış kararları
> modelin ham olasılığında 0.5 eşiğiyle verilir; metin kararları EFE'nin kendi
> marj eşiğini kullanır. 2017 verisi üzerinde hiçbir eşik ayarlanmamıştır.

<!-- pagebreak -->

## 1. Özet

Bu çalışma, CSE-CIC-IDS2018 üzerinde eğitilmiş beş ağ akışı sınıflandırıcısını
EFE'nin HTTP değer modeli `baseline-v6` ile birleştirir ve CIC-IDS2017'nin
düzeltilmiş etiketli tam gün verisinde değerlendirir. Akış tarafı tüm akışları
görür; metin tarafı yalnızca bir akışa ait HTTP isteklerini puanlar. HTTP
isteği olmayan akışlar akış kararlarını korur ve metin kanıtı üretmez.

Başlıca sonuçlar:

- DDoS: **%99.98** (95.123 / 95.144)
- DoS: **%63.1**, F1 0.754
- SSH brute force: **%96.7**
- FTP brute force: %0.1 (veri kısıtı)
- Port tarama: **%89.8** (Perşembe), **%99.2** (Cuma)
- Botnet: **%76.4**
- Sızma (infiltration): %77.8
- Başarılı web saldırıları: **%97.1**
- Denenmiş (attempted) web saldırıları: %3.8
- HTTP metin modeli yanlış pozitif oranı: %0.04–0.07

Sistemin birleşik yanlış alarm oranı her gün için **%2.3–2.8** arasındadır. Bu,
çalışmanın ana açık problemidir: her uzman model tüm trafiğe uygulanmakta,
protokol/port bazlı yönlendirme yapılmamaktadır.

## 2. Veri

Kaynak: düzeltilmiş distrinet CIC-IDS2017 sürümü (Engelen vd., WTMC 2021),
düzeltilmiş CICFlowMeter ile üretilmiştir. Akış öznitelikleri etiketli CSV
satırlarından gelir; PCAP yalnızca HTTP isteklerini çıkarmak için kullanılır.

| Gün | Tarih | Akış | Saldırı | HTTP'li akış |
|---|---|---:|---:|---:|
| Pazartesi | 2017-07-03 | 350.405 | 0 | 25.265 |
| Salı | 2017-07-04 | 296.842 | 6.972 | 0 |
| Çarşamba | 2017-07-05 | 459.363 | 177.067 | 0 |
| Perşembe | 2017-07-06 | 259.882 | 6.875 | 21.435 |
| Cuma | 2017-07-07 | 346.315 | 98.635 | 67.696 |

Her gün, ilgili CSV'deki **tüm akışlar** üzerinde değerlendirilir. Pazartesi,
Perşembe ve Cuma günlerinde HTTP istekleri mevcut olduğu yerde akışlara
bağlanır; HTTP'si olmayan akışlarda metin puanı 0'dır.

### Saldırı içeriği

| Gün | Saldırı sınıfları | Saldırı sayısı |
|---|---|---:|
| Pazartesi | yok (yalnızca benign) | 0 |
| Salı | FTP-Patator 3.972; SSH-Patator 2.961; denenmiş 39 | 6.972 |
| Çarşamba | Hulk 158.449; GoldenEye 7.567; Slowloris 3.592; Slowhttptest 1.730; denenmiş 5.718; Heartbleed 11 | 177.067 |
| Perşembe | Infiltration - Portscan 4.738; web brute force 73; XSS 18; SQL enjeksiyonu 13; denenmiş web 1.952; infiltration 36; denenmiş infiltration 45 | 6.875 |
| Cuma | DDoS 95.144; Portscan 1.572; Botnet 736; denenmiş botnet 1.183 | 98.635 |

İki farklı brute force sınıfı vardır: Salı günkü FTP/SSH-Patator ağ protokolü
saldırısıdır ve HTTP isteği üretmez; Perşembe günkü "Web Attack - Brute Force"
ise HTTP form brute force olup metin modeli tarafından görülebilir.

## 3. Modeller

| Tür | Artefakt | Pozitif | Negatif | Kayıtlı eşik |
|---|---|---:|---:|---:|
| DDoS | `ddos-dtree-dedup-pos1374` | 1.374 | 4.122 | 0.9991 |
| DoS | `dos-histgb-dedup-pos1840` | 1.840 | 5.520 | 0.6667 |
| Brute force | `brute_force-gb-dedup-pos942` | 942 | 2.826 | 1.0000 |
| Botnet | `botnet-histgb-dedup-pos1431` | 1.431 | 4.293 | 0.5000 |
| Infiltration | `infiltration-histgb-dedup-pos147` | 147 | 441 | 0.3279 |

Artefaktlar `runs/20261212-integration-scorers/` altındadır. 2018 kaynağının
tekilleştirilmiş sürümünde, sabit 1:3 pozitif:negatif oranıyla eğitilmişlerdir.
Kayıtlı eşikler 2018 doğrulama en iyi F1 değerleridir ve yalnızca referans için
gösterilmiştir. Değerlendirmede **ham model olasılığında 0.5** kullanılır.

Metin: EFE `baseline-v6`, başlık seçeneği C, `marj > 1.2164` olduğunda alarm.
İstek puanı, alanların en yüksek puanıdır. Paket, doğrusal bir SGD modelidir.

## 4. Yöntem

- **Akış puanı:** `predict_proba` ham çıktısı; eşik 0.5 (sınıflandırıcının doğal
  karar sınırı). 2018 izotonik kalibratörleri ve saklanan eşikler kullanılmaz.
- **Topluluk:** `p_flow = max(p_i)`; alarm, beş modelin alarmlarının birleşimi.
- **Metin:** akışın metin puanı, HTTP isteklerinin en yüksek puanıdır.
- **Füzyon:** karar, akış alarmı ile metin marj alarmının birleşimidir
  (OR-of-alarms). Noisy-OR ikincil kol olarak raporlanır.
- **Metrikler:** akış düzeyinde, günün tüm akışları üzerinden. FPR yalnızca
  benign akışlar üzerinden hesaplanır.
- **AUC:** günün tüm saldırı karışımına karşı hesaplanır; bu nedenle bir uzmanın
  kendi sınıfı dışındaki AUC'si model kalitesi göstergesi değildir.

### "Sıfır atış" ne anlama geliyor, ne anlama gelmiyor

Eşikler 2017 üzerinde ayarlanmamıştır. Ancak **model seçimi** 2017 hacim
taramasında 2017 puanına göre yapılmıştır. Bu nedenle sonuçlar, bu model ailesi
için CIC-IDS2017 üzerinde bir **üst sınır**dır; kör (blind) bir genelleme
tahmini değildir.

## 5. Sonuçlar

| Gün | Akış recall / FPR | Akış F1 | Metin recall / FPR | Füzyon recall / FPR | Füzyon F1 |
|---|---:|---:|---:|---:|---:|
| Pazartesi | 0.000 / %2.31 | 0.000 | 0.000 / %0.04 | 0.000 / %2.35 | 0.000 |
| Salı | 0.416 / %2.27 | 0.352 | — | 0.416 / %2.27 | 0.352 |
| Çarşamba | 0.631 / %2.72 | 0.754 | — | 0.631 / %2.72 | 0.754 |
| Perşembe | 0.635 / %2.80 | 0.476 | 0.021 / %0.06 | **0.654 / %2.86** | **0.483** |
| Cuma | **0.996 / %2.55** | **0.967** | 0.000 / %0.07 | 0.966 / %2.62 | 0.966 |

Salı ve Çarşamba günlerinde HTTP isteği yoktur; metin uygulanmaz ve füzyon akışa
eşittir.

## 6. Saldırı türüne göre tespit

| Gün | Etiket | Akış | Tespit | Recall |
|---|---|---:|---:|---:|
| Salı | SSH-Patator | 2.961 | 2.862 | %96.7 |
| Salı | FTP-Patator | 3.972 | 5 | %0.1 |
| Çarşamba | DoS Slowloris | 3.592 | 3.372 | %93.9 |
| Çarşamba | DoS GoldenEye | 7.567 | 6.826 | %90.2 |
| Çarşamba | DoS Slowhttptest | 1.730 | 1.525 | %88.2 |
| Çarşamba | DoS Hulk | 158.449 | 97.489 | %61.5 |
| Perşembe | Infiltration - Portscan | 4.738 | 4.255 | %89.8 |
| Perşembe | Infiltration | 36 | 28 | %77.8 |
| Perşembe | Web, başarılı | 104 | 101 | **%97.1** |
| Perşembe | Web, denenmiş | 1.952 | 74 | **%3.8** |
| Cuma | DDoS | 95.144 | 95.123 | %99.98 |
| Cuma | Portscan | 1.572 | 1.560 | %99.2 |
| Cuma | Botnet | 736 | 562 | %76.4 |

Perşembe gününün genel %65 değeri bir kompozisyon etkisidir, web tespitinin
başarısızlığı değildir. Denenmiş web saldırıları günün saldırılarının %28'i,
tüm kaçırmaların ise %79'udur. Bunlar tamamlanmamış isteklerdir ve genellikle
kullanılabilir kötücül bir değer taşımazlar. Başarılı web saldırıları %97.1
oranında yakalanır.

## 7. Bulgular

1. **Ham 0.5 eşiği belirleyici değişimdir.** 2018 izotonik kalibratörünü bırakıp
   sınıflandırıcının kendi sınırını kullanmak, 2017'ye dokunmadan DoS'u
   %13.6'dan %63.1'e, SSH brute force'u %0'dan %96.7'ye çıkarır.
2. **Tam gün değerlendirmesi botnet ve port taramayı geri getirir.** Botnet
   %76.4, port tarama %89.8–99.2 olur. Daha önceki sıfırlar HTTP taşıyan alt
   kümeden kaynaklanıyordu, modellerden değil.
3. **DDoS neredeyse kusursuz aktarılır:** %99.98.
4. **Web tespitini metin modeli sağlar.** Başarılı web saldırılarının %97.1'i
   yakalanır; füzyon görünümünde brute force %98.6, XSS %100, SQL enjeksiyonu
   %84.6.
5. **Ana sınırlama birleşik FPR'dir:** her gün %2.3–2.8. Protokol/port bazlı
   yönlendirme bir sonraki adımdır.

## 8. Literatürle uyum

Sonuçlar, aynı algoritma ailelerini CSE-CIC-IDS2018'de eğitip CIC-IDS2017'de
test eden D'hooge vd. (Sensors 2023) ile uyumludur:

- DDoS ve DoS her iki veri kümesinde de aynı saldırı araçlarını kullanır ve
  aktarılır.
- Brute force aynı Patator aracını kullanır; onların en iyi genelleşen modeli
  min-max ölçekleme ve tüm özniteliklerle %89 F1'e ulaşmıştır.
- Botnet her ikisinde de ARES'tir (2018'de ayrıca Zeus); recall düşer, precision
  korunur.
- Infiltration 2018'de Nmap, 2017'de Metasploit kullanır; port taramanın 2018
  karşılığı yoktur, bu nedenle tarama tespiti kısmen tesadüfidir.
- Web saldırıları akış düzeyinde ciddi biçimde bozulur; bu nedenle bu sınıfı
  HTTP modeli taşır.

## 9. Sınırlamalar ve geçerlilik tehditleri

- **Model seçimi 2017 üzerinde yapıldı.** Her uzman, hacim taramasında hedefte
  en iyi puanı aldığı için seçildi. Sonuçlar bir üst sınırdır, kör genelleme
  tahmini değildir.
- **Birleşik FPR %2.3–2.8.** Her uzman tüm trafiği gördüğü için sınıflar arası
  yanlış alarmlar birikir.
- **Akış öznitelikleri CSV'den gelir, PCAP'ten yeniden çıkarılmaz.** HTTP tarafı
  paket kaynaklıdır; akış tarafı veri kümesi kaynaklıdır.
- **Metin olasılıkları EFE doğrulama dağılımında kalibre değildir.** EFE'nin
  `val-scores.jsonl.gz` dosyası yoktur; bu nedenle başlıkta yerel marj ve
  OR-of-alarms kullanılır.
- **Denenmiş web saldırıları Perşembe kaçırmalarına hâkimdir** (2.377 kaçırmanın
  1.878'i). Tamamlanmamış isteklerdir, çoğu kullanılabilir yük taşımaz.
- **FTP brute force veri kısıtlıdır.** 2018 FTP trafiği tekilleştirme sonrası
  46 benzersiz öznitelik vektörüne indirgenir; SSH için bu sayı 94.197'dir.
- **Etiketler düzeltilmiş distrinet sürümüdür**, orijinal gürültülü CIC-IDS2017
  değildir; orijinal etiketleri kullanan makalelerle karşılaştırma yaklaşıktır.
- **Saldırı türü başına tek kayıt günü** vardır; günler arası varyans tahmini
  yoktur.

## 10. Tekrar üretim

```powershell
# HTTP'li eşleştirilmiş gün (örnek: Perşembe)
python scripts/build_cic2017_fusion.py `
  --pcap data/raw/cic-ids-2017/Thursday-WorkingHours.pcap `
  --csv data/raw/cic-ids-2017/Infiltration-Webattacks-Thursday.csv `
  --day 2017-07-06 --out data/processed/fusion/cic-ids-2017-thursday

# Tam gün akışlar; istek kimlikleri eşleştirilmiş günden eklenir
python scripts/build_cic2017_flows_only.py `
  --source-file Infiltration-Webattacks-Thursday.csv --day 2017-07-06 `
  --paired-dir data/processed/fusion/cic-ids-2017-thursday `
  --out data/processed/fusion/cic-ids-2017-thursday-full

# Bir günü puanla (ham puan, eşik 0.5)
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

## 11. Kaynaklar

- G. Engelen, V. Rimmer, W. Joosen. "Troubleshooting an Intrusion Detection
  Dataset: the CICIDS2017 Case Study." IEEE Security and Privacy Workshops
  (WTMC), 2021.
- L. D'hooge, M. Verkerken, T. Wauters, F. De Turck, B. Volckaert.
  "Investigating Generalized Performance of Data-Constrained Supervised Machine
  Learning Models on Novel, Related Samples in Intrusion Detection." Sensors
  23(4):1846, 2023.
