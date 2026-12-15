# Lorica

Lorica, HTTP isteklerinde ve ağ akışlarında saldırı arayan iki katmanlı bir saldırı tespit
sistemidir. Trakya Üniversitesi Mühendislik Fakültesi Bilgisayar Mühendisliği Bölümü'nde
BIL4107 Makine Öğrenmesi dersi için hazırladık. Proje danışmanımız Dr. Öğr. Üyesi Turgut DOĞAN'dır
(Edirne, Aralık 2026).

| Belge | Dosya |
|---|---|
| Proje raporu (PDF, 44 sayfa) | [Lorica-Proje-Raporu.pdf](Lorica-Proje-Raporu.pdf) |
| Proje raporu (Word) | [Lorica-Proje-Raporu.docx](Lorica-Proje-Raporu.docx) |
| Sunum (24 slayt) | [sunum/lorica-sunum.html](sunum/lorica-sunum.html) |

Sunum tek bir HTML dosyasıdır ve internet bağlantısı olmadan çalışır. GitHub bu dosyayı sayfa
olarak göstermez: dosyanın sayfasında "Download raw file" düğmesiyle indirip bir tarayıcıda
açabilirsiniz. Sağ ok ya da boşluk tuşu ilerletir, F tam ekran yapar, S konuşmacı notlarını açar.

`docs/` klasöründeki `REPORT.pdf`, `DURUM_RAPORU.pdf` ve `SUNUM_TR.pdf` projenin ara
aşamalarından kalan belgelerdir. Son rapor yukarıdaki dosyadır.

## Ekip

| Üye | Çalışması | Dal |
|---|---|---|
| Efe Sipahioğlu | Veri hattı, alan düzeyinde lojistik regresyon modeli (v1-v6), iki kural, değerlendirme kuralları, open-appsec karşılaştırması, karşılaştırma için byte CNN | `EFE` |
| Alp Tuna Uçar | 78 el yapımı özellikle gradyan artırma modeli, veri kümesi dışarıda bırakma (LODO) ile model seçimi, siteye göre profil | `TUNA` |
| Yiğit Eren Karabaş | CSE-CIC-IDS2018 ile eğitilen beş akış modeli, CIC-IDS2017 üzerinde akış ve HTTP birleşimi | `YİĞİT` |

Ortak çalışmalar (Tuna'nın modeli ile v6'nın birleşimi, üç çalışmanın CIC-IDS2017 üzerinde birlikte
değerlendirilmesi, Lorica Lab arayüzü) `EFE+YİĞİT+TUNA` dalında yapıldı. `main` dalı bu dalla
aynıdır.

## Sistem nasıl çalışır

HTTP katmanı bir isteği alanlarına ayırır: yol, sorgu parametreleri, gövde, çerezler ve başlıklar.
Her alanın değeri karakter 1-5-gramlarına bölünür ve bir lojistik regresyon modeli (v6) her alana
bir puan verir. İsteğin puanı en yüksek alan puanıdır, bu yüzden sistem saldırının hangi alanda
olduğunu da gösterir. Modelin metinden göremeyeceği iki durum için iki kural var: `/.env` gibi
dosya yoklamaları ve seri nesneler.

Akış katmanı isteğin metnine bakmaz. Her ağ akışının 77 sayısal özelliğini okur ve her saldırı
ailesi (DDoS, DoS, kaba kuvvet, botnet, sızma) için ayrı bir uzman model kullanır. İki katmandan
biri alarm verirse sistem alarm verir.

Normal eğitim trafiği open-appsec projesinin 692 gerçek sitesinden gelir. Model 531 sitede
eğitildi, eşik 80 doğrulama sitesinden seçildi, test ise hiç görülmemiş 81 sitede ve altı dış veri
kümesinde yapıldı. Test kümeleri hiçbir eşik ya da model seçiminde kullanılmadı.

## Ana sonuçlar

HTTP katmanı, ana sistem (v6 ve iki kural, Çizelge 5.1):

| Test kümesi | Tespit | Yanlış alarm |
|---|---|---|
| Hiç görülmemiş 81 site (enjekte test) | %99,2 | %1,65 (modelin kendisi %0,39) |
| ModSec-WP | %92,7 | %0,47 |
| ModSecurity kayıtları, 30 gün (yalnız saldırı) | %92,5 | yok |
| ECML/PKDD 2007 | %92,6 | %12,18 |
| ATRDF | %66,8 | %1,78 |
| SR-BH 2020 (X-WAD etiketleri) | %52,1 | %0,55 |
| CSIC 2010 | %28,7 | %0,03 |

CIC-IDS2017 üzerinde akış katmanı DDoS akışlarının %99,98'ini, SSH kaba kuvvet akışlarının
%96,7'sini buldu. HTTP katmanı XSS ve SQL enjeksiyonu akışlarının 31'inden 29'unu buldu. Bütün
sistemde normal akışların %1,25 ile %1,86'sı alarm aldı. Zayıf sonuçların nedenleri raporun 5.5 ve
6.2 bölümlerinde anlatılıyor.

## Lorica Lab

Lorica Lab, HTTP modeli için küçük bir web arayüzüdür. Bir HTTP isteği yazarsınız ya da hazır
örneklerden birini seçersiniz. Arayüz kararı, her alanın puanını ve puanı yükselten karakterleri
gösterir. Yalnızca bu bilgisayarda (127.0.0.1) açılır ve isteği hiçbir yere göndermez. Linux'ta
Python 3.14 ile denendi:

```bash
git clone https://github.com/EfeSipahi/Lorica.git
cd Lorica
python3 -m venv .venv
.venv/bin/python -m pip install -r requirements.txt -r requirements-ui.txt
ui/run_lab.sh
```

Sonra tarayıcıda http://localhost:8501 adresini açın. Ana model dosyası
(`data/processed/model/baseline-v6/model.joblib`, 3,9 MB) depodadır. Veri kümeleri lisansları
yüzünden depoda yoktur, bu yüzden "Veri" sayfasındaki örnek istekler için önce veriyi indirip
dönüştürmek gerekir (teknik README'ye bakın).

Otomatik testler: `PYTHONPATH=scripts .venv/bin/python -m unittest discover -s tests`

## Klasörler

| Klasör | İçinde ne var |
|---|---|
| `scripts/` | Veri dönüştürücüleri, istek ayırıcı, eğitim, değerlendirme, kurallar, CNN ve Tuna'nın özellikleri |
| `src/fusion/`, `src/flowclassifier/` | Yiğit'in akış puanlayıcısı, HTTP bağdaştırıcısı ve birleşim kodu |
| `data/processed/model/` | Ana model ve bütün sonuç manifestleri |
| `ui/` | Lorica Lab arayüzü ve başlatma betiği |
| `sunum/` | Sunum ve onu üreten kaynak dosyalar |
| `docs/` | Sonuç belgeleri, raporun kaynağı (`docs/rapor/`) ve teknik README |
| `tests/` | Otomatik testler |
| `archive/` | İlk deneme: 1.000 CSIC isteği ve dört model |

Kurulumun ayrıntıları, verinin yeniden üretilmesi, bütün betikler ve sonuç belgeleri
[docs/teknik-readme.md](docs/teknik-readme.md) dosyasında (İngilizce). Bütün son sayılar tek
dosyada: [docs/final-results.md](docs/final-results.md).
