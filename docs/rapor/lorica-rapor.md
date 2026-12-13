# 1. GİRİŞ VE PROJENİN TANITIMI

Lorica, web uygulamalarına gelen saldırıları tespit eden bir saldırı tespit sistemidir. Sistem bir HTTP isteğini alır, onu yol, parametre, çerez, başlık ve gövde gibi alanlara ayırır, her alanı bir modelle puanlar ve isteğin saldırı taşıyıp taşımadığına karar verir. Alarm verdiğinde hangi alanın alarma yol açtığını da söyler. Projenin ikinci katmanı ağ akışlarına bakar ve DDoS, DoS, kaba kuvvet (brute force), botnet ve sızma (infiltration) gibi saldırıları akış istatistiklerinden yakalar. Bu iki katman sonunda tek bir kararda birleşir.

Proje üç kişinin çalışmasından oluşur. Efe, HTTP katmanının ana modelini, veri hattını, değerlendirme kurallarını ve bir evrişimli sinir ağı (CNN) modelini geliştirdi. Tuna, HTTP değerleri için el yapımı özelliklere dayanan ikinci bir model ve siteye göre öğrenen bir profil denedi. Yiğit, akış katmanının beş modelini ve iki katmanı birleştiren değerlendirmeyi kurdu. Kod GitHub üzerinde tek bir depoda durur. Her üyenin çalışması kendi dalındadır (`EFE`, `TUNA`, `YİĞİT`) ve üç çalışma `EFE+YİĞİT+TUNA` dalında birleştirilmiştir.

## 1.1. Projenin Amacı

Amacımız, daha önce hiç görmediği bir web sitesinde de az yanlış alarmla çalışan bir saldırı tespit modeli kurmaktı. Bu hedefin iki parçası var. Birincisi tespittir: SQL enjeksiyonu, XSS, komut enjeksiyonu, dizin geçişi (path traversal), log4shell ve seri nesne (deserialization) saldırıları gibi istek içeriğinde iz bırakan saldırıları yakalamak. İkincisi yanlış alarmdır. Gerçek trafikte saldırıların payı çok küçüktür; bulduğumuz kaynaklarda istekler içinde yaklaşık %0,77 civarındadır. Bu yüzden %1 gibi küçük görünen bir yanlış alarm oranı bile alarmların çoğunun yanlış olması demektir. Bu nedenle bütün eşikleri doğrulama verisindeki normal isteklerin %1'i eşiği geçecek biçimde ayarladık ve her sonucu "tespit / yanlış alarm" çifti olarak verdik.

## 1.2. Projenin Kapsamı

Proje, kayıtlı trafik üzerinde çalışan çevrim dışı bir tespit sistemidir. Canlı bir güvenlik duvarı olarak kurulmadı ve hiçbir isteği engellemez. Kapsam şunları içerir: 13 açık veri kümesinin ortak bir biçime dönüştürülmesi, HTTP alanları için doğrusal model, CNN ve el yapımı özellik modeli, iki küçük kural, akış modelleri, iki katmanın birleşimi ve hepsini ölçen değerlendirme betikleri. Saldırı örnekleri yalnızca açık listelerden ve zararsız olacak şekilde ürettiğimiz örneklerden gelir. Proje tamamen savunma amaçlıdır.

## 1.3. Benzer Çalışmalar ve Yenilikçi Yön

Web saldırılarına karşı en yaygın çözüm imza tabanlı güvenlik duvarlarıdır. ModSecurity ve OWASP Core Rule Set (CRS) bilinen saldırı kalıplarını düzenli ifadelerle arar [1]. Bu yaklaşım açıklanabilir, ama yeni biçimlere karşı kırılgandır ve çok sayıda yanlış alarm üretebilir. open-appsec gibi makine öğrenmesi kullanan güvenlik duvarları ise genel bir modelin yanında her sitenin normal trafiğini öğrenir [2]. Akademik çalışmaların çoğu CSIC 2010 veya ECML/PKDD 2007 gibi tek bir veri kümesi üzerinde eğitim ve test yapar. Bu kümelerin her birinin kendine özgü bir "şekli" vardır ve model saldırı yerine bu şekli öğrenebilir.

Lorica'nın farkı üç noktadadır. Birincisi, puanlama isteğin tamamı yerine her alan için ayrı yapılır ve alarmın kaynağı olan alan gösterilir. Bu sayede bir alarmın gerçek bir saldırıdan mı yoksa veri kümesinin bir özelliğinden mi geldiğini okuyabildik. İkincisi, eğitimde 692 gerçek web sitesinin normal trafiğini kullandık ve test kümelerinin hiçbirine eşik, model ya da ayar seçtirmedik. Üçüncüsü, HTTP içeriğine bakan katmanı ağ akışlarına bakan katmanla birleştirdik.

## 1.4. Raporun Düzeni

Bölüm 2 problemi ve gereksinimleri, Bölüm 3 sistemin mimarisini, veri tasarımını ve modelleri anlatır. Bölüm 4 geliştirme sürecini ve sürümler arasındaki değişiklikleri, Bölüm 5 testleri ve sonuçları verir. Bölüm 6 sonuçları, sınırlılıkları ve gelecek çalışmaları değerlendirir. Şekil açıklamaları şekillerin altında, çizelge açıklamaları çizelgelerin üstündedir. Çizelge 1.1 ekipteki görev dağılımını gösterir.

Çizelge: Ekip ve görev dağılımı
| Üye | Dal | Katkı |
|---|---|---|
| Efe | `EFE` | Veri hattı, alan düzeyinde doğrusal model (v1-v6), iki kural, byte CNN, değerlendirme kuralları, open-appsec karşılaştırması |
| Tuna | `TUNA` | 78 el yapımı özellikle gradyan artırma modeli, veri kümesi dışarıda bırakma (leave-one-dataset-out) seçimi, siteye göre profil |
| Yiğit | `YİĞİT` | CSE-CIC-IDS2018 ile eğitilen beş akış modeli, CIC-IDS2017 üzerinde akış ve HTTP birleşimi |
| Ortak | `EFE+YİĞİT+TUNA` | Tuna'nın modeli ile v6'nın birleşimi (plan B), üç çalışmanın CIC-IDS2017 üzerinde birlikte değerlendirilmesi |

# 2. GEREKSİNİM ANALİZİ

## 2.1. Problem Tanımı

Bir web sitesine gelen isteklerin çok küçük bir kısmı saldırıdır. Saldırı bir parametrenin içinde, bir çerezde, bir başlıkta ya da isteğin yolunda olabilir. İlk denememizde tek bir veri kümesi üzerinde küçük bir lojistik regresyon eğittik. Model saldırıların %69,7'sini buldu, ama normal isteklerin %29'unda da alarm verdi. Bu oranla gerçek bir sitede neredeyse bütün alarmlar yanlış olurdu.

Problemin ikinci yüzü veridir. Açık HTTP veri kümeleri küçüktür, eskidir ya da tuhaf etiketlenmiştir. Örneğin SR-BH 2020 kümesinde saldırı isteklerinin çoğu normal bir WordPress çerezi taşır. Bir model bu çerezi saldırı işareti sanabilir ve test sonucu iyi görünür, ama bu tespit başka bir sitede işe yaramaz. Bu yüzden problemi yalnızca "yüksek doğruluk" olarak değil, "görülmemiş sitelerde de geçerli olan, kısa yollara dayanmayan tespit" olarak tanımladık.

## 2.2. İşlevsel ve İşlevsel Olmayan Gereksinimler

Çizelge 2.1, sistemden beklediklerimizi ve bunları nasıl ölçtüğümüzü gösterir. Ölçütlerin çoğu sayısal olduğu için her değişiklikten sonra aynı ölçütlerle karar verebildik.

Çizelge: İşlevsel ve işlevsel olmayan gereksinimler
| Gereksinim | Ölçüt |
|---|---|
| İstek düzeyinde karar ve alarmın kaynağı olan alan | Her alarm için alan konumu ve adı verilir |
| Düşük yanlış alarm | Eşik, doğrulama normallerinin %1'i geçecek şekilde ayarlanır |
| Görülmemiş sitelerde çalışma | 81 test sitesinden oluşan enjekte test kümesi, eğitimde hiç görülmemiş sitelerdir |
| Dürüst değerlendirme | Test kümeleri hiçbir eşiği, modeli ya da ayarı seçmez |
| Tekrarlanabilirlik | Her veri klasöründe sayılar ve özetler içeren manifest dosyası; 5 farklı tohumla eğitim |
| Kısa yolu fark etme | Takas (swap) kontrol isteklerinde yanlış alarm, normal isteklerdekinden belirgin biçimde yüksek olmamalı |
| Güvenli kullanım | Modeller yalnızca depodaki dosyalardan yüklenir; üretilen saldırı örnekleri çalıştırılamaz |

## 2.3. Kaynak Kısıtları ve Çözüm Yaklaşımları

Çalışmayı 10 GB belleği ve 6 GB'lık bir GTX 1660 Ti ekran kartı olan bir bilgisayarda yürüttük. Çizelge 2.2 karşılaştığımız kısıtları ve bulduğumuz çözümleri özetler.

Çizelge: Kısıtlar ve çözüm yaklaşımları
| Kısıt | Çözüm |
|---|---|
| 56,9 milyon alanlık eğitim verisi ve 10 GB bellek | Özellik önbelleği; ağır işler 8 GB bellek sınırıyla çalıştırıldı |
| 6 GB GPU belleği | CNN toplu işleri değer uzunluğuna göre gruplandı |
| Gerçek saldırı trafiğinin azlığı | Saldırı değerleri gerçek normal isteklerin tek bir alanına yerleştirildi (enjeksiyon) |
| Her veri kümesinin farklı biçimi | 13 kaynak tek bir JSON Lines biçimine dönüştürüldü |
| Bazı veri kümelerinin lisansı yok | Git'te yalnızca manifest dosyaları tutuldu, veri yeniden üretilebilir |
| Tek eğitim çalıştırmasının yanıltıcı olması | Her değişiklik 5 tohumla eğitildi ve karar kuralı çalıştırmadan önce yazıldı |

## 2.4. Teknoloji Gereksinimleri

Projeyi Python 3.14 ile yazdık. Doğrusal model ve Tuna'nın modeli scikit-learn [12], CNN modeli PyTorch [13] ile yazıldı. CNN, CUDA ile ekran kartında eğitildi. Sayısal işler için NumPy ve SciPy kullanıldı. Yiğit'in tarafında HTTP istekleri paket kayıtlarından Zeek ile çıkarıldı, büyük akış tabloları PyArrow ve DuckDB ile okundu. Karşılaştırma için open-appsec ajanını NGINX ile birlikte Docker üzerinde çalıştırdık. Testler unittest ve pytest ile yazıldı.

# 3. TASARIM

## 3.1. Genel Sistem Mimarisi

Sistem iki katmandan oluşur (Şekil 3.1). Akış katmanı her ağ akışının 77 sayısal özelliğine bakar: süre, paket sayıları, bayt hızları, paketler arası süreler ve bayraklar gibi. HTTP katmanı ise akışın içindeki HTTP isteklerinin metnine bakar. İki katmanın kararı VEYA ile birleşir: katmanlardan biri alarm verirse akış işaretlenir. HTTP isteği olmayan bir akışta yalnızca akış katmanının kararı geçerlidir.

![Lorica'nın genel sistem mimarisi](sekiller/sekil-3-1-mimari.png){width=12}

Bu ayrımın nedeni, iki tür saldırının farklı izler bırakmasıdır. DDoS veya port taraması gibi saldırılar trafik hacminde ve zamanlamasında görünür, ama tek bir isteğin metninde görünmez. SQL enjeksiyonu veya XSS ise bir parametrenin içindeki birkaç karakterdir ve akış istatistiklerinde neredeyse hiç iz bırakmaz.

## 3.2. Veri Tasarımı

HTTP katmanı için 13 açık veri kümesi kullandık. Normal eğitim trafiği, open-appsec WAF karşılaştırma projesinin 692 gerçek web sitesinde tarama yapılarak kaydedilmiş 1.040.242 isteğidir [2]. Siteleri eğitim, doğrulama ve test olarak üçe ayırdık (531 / 80 / 81). Böylece hiçbir site iki tarafta birden bulunmaz. Saldırı tarafında modsec-learn, HttpParams, GoTestWAF, SecLists ve PayloadsAllTheThings listelerinden yaklaşık 112.000 saldırı değeri topladık [5]-[9]. Bu değerleri altı test kümesiyle karşılaştırdık ve testte de geçen 1.723 değeri çıkardık. Bunların 1.467'si ModSec-WP kümesinden geliyordu. Bu kontrol olmasaydı test sonucunun bir kısmı tespit değil ezber olurdu.

![Veri hattı: ortak biçim, site ayrımı, enjeksiyon ve takas kontrolü](sekiller/sekil-3-2-veri-hatti.png){width=12}

Saldırı içeren eğitim isteklerini enjeksiyonla ürettik: gerçek bir normal isteği alıp alanlarından birine bir saldırı değeri koyduk (Şekil 3.2). Aynı yolla "takas" istekleri de ürettik. Bunlarda alana saldırı değeri yerine başka bir sitenin normal değeri konur. Model yalnızca "bir değer değiştirilmiş" bilgisini öğrenseydi takas isteklerinde de alarm verirdi. Takas isteklerindeki yanlış alarm oranı normal isteklerdekiyle aynı düzeyde kaldı, yani model saldırı metnini öğrendi. Çizelge 3.1, eğitimde hiç kullanılmayan altı test kümesini gösterir.

Çizelge: Test kümeleri
| Test kümesi | İstek | Normal | Saldırı | Not |
|---|---|---|---|---|
| CSIC 2010 [3] | 97.065 | 72.000 | 25.065 | Saldırıların çoğu yanlış değer (ör. telefon numarasında harf) |
| SR-BH 2020 [4] | 907.813 | 525.193 | 382.620 | Ana sonuç X-WAD etiket düzeltmeleriyle verilir |
| ECML/PKDD 2007 [14] | 50.116 | 35.006 | 15.110 | Normal değerleri sembol dolu rastgele dizgiler |
| ModSec-WP [15] | 27.686 | 9.125 | 18.561 | WordPress denetim kayıtları |
| ATRDF [16] | 459.049 | 391.747 | 67.302 | Başlıklarda log4shell, çerezlerde seri nesneler |
| ModSecurity kayıtları (30 gün) [15] | 61.036 | 0 | 61.036 | Yalnızca saldırı; 50.613'ü dosya yoklaması |

Akış katmanı için Yiğit, modelleri CSE-CIC-IDS2018 üzerinde eğitti ve CIC-IDS2017 üzerinde yeniden eğitim yapmadan test etti [10], [11]. CIC-IDS2017 için etiketleri düzeltilmiş sürümü kullandı [11]. Bu kümede HTTP trafiği yalnızca Pazartesi, Perşembe ve Cuma günlerinde vardır ve web saldırıları yalnızca Perşembe günündedir.

## 3.3. Model Tasarımı

### 3.3.1. Alan düzeyinde doğrusal model (v6)

Ana model, her alan değerinin karakter 1-5-gramları üzerinde çalışan bir lojistik regresyondur. İstek önce alanlara ayrılır. Her değer normalleştirilir: URL ve HTML kodlamaları çözülür, satır sonları görünür bir işarete çevrilir ve 3 karakterden kısa değerler puanlanmaz. Ardından değerin karakter n-gramları özetleme (hashing) ile sabit uzunlukta bir vektöre çevrilir ve model her alan için bir puan üretir. İsteğin puanı en yüksek alan puanıdır (Şekil 3.3). Model stokastik gradyan inişiyle eğitilir (log kaybı, alfa 1e-6, 3 geçiş). Sık görülen bir normal değer kopya sayısının karekökü kadar ağırlık alır ve hiçbir saldırı türü saldırı ağırlığının %25'inden fazlasını alamaz. v6 eğitiminde yaklaşık 1,6 milyon normal ve 208 bin saldırı alan değeri vardır.

![Bir isteğin puanlanması: ana sistem (v6 ve iki kural)](sekiller/sekil-3-3-istek-puanlama.png){width=11}

Doğrusal modeli seçmemizin iki nedeni var. Hızlıdır: bir tohumun eğitimi işlemcide dakikalar sürer. Ayrıca açıklanabilirdir: her n-gramın ağırlığı görülebildiği için bir alarmı hangi karakterlerin yükselttiğini gösterebiliriz. Zayıf yanı, her n-gramı tek başına değerlendirmesi ve sıra ile bağlamı görmemesidir.

### 3.3.2. İki kural

Bazı saldırılar bir değer modelinin göremeyeceği yerdedir. `/.env` ya da `/.git/HEAD` gibi dosya yoklamalarında istekte hiçbir saldırı metni yoktur, saldırı istenen yolun kendisidir. Bunun için hassas yolları tanıyan küçük bir yol kuralı yazdık. İkinci kural seri nesneleri tanır. Pickle işlem kodlarını, Java akış başlığını, PHP ve .NET nesne sözdizimini okur ve tehlikeli bir sınıf ya da çağrı görürse alarm verir. Kural hiçbir nesneyi çalıştırmaz, yalnızca yapısını okur. Ana sistem "v6 VEYA yol kuralı VEYA seri nesne kuralı" şeklindedir.

### 3.3.3. Byte düzeyinde evrişimli sinir ağı (CNN)

Doğrusal modelin bağlamı görememesi nedeniyle ikinci model olarak byte düzeyinde bir evrişimli sinir ağı tasarladık (Şekil 3.4). Giriş, normalleştirilmiş alan değerinin en çok 2048 baytıdır. Her bayt 48 boyutlu bir gömme vektörüne çevrilir. Genişliği 3, 5 ve 7 olan üç paralel tek boyutlu evrişim katmanı (her biri 256 filtre, ReLU) farklı uzunluktaki kalıpları arar. Maskeli global max pooling, dolgu baytlarını dışarıda bırakarak her filtrenin en güçlü yanıtını alır. Bu sayede bir değerin puanı aynı toplu işteki diğer değerlere bağlı olmaz. Ortaya çıkan 768 boyutlu vektör, alanın konum gömmesi (16 boyut), çözme geçişleri ve uzunluk özelliğiyle birleştirilir. Ardından 256 nöronlu bir yoğun katman (ReLU, dropout 0,2) ve tek bir çıktı nöronu gelir. Çıktı, doğrusal modeldeki gibi bir logit puanıdır. Böylece istek puanı, eşik yöntemi ve değerlendirme iki model için aynı kalır.

![Byte düzeyinde CNN mimarisi](sekiller/sekil-3-4-cnn.png){width=11}

Ağın 399.841 parametresi vardır. AdamW eniyileyicisiyle eğitildi (öğrenme oranı 0,002, ağırlık azaltma 0,01, 500 adım ısınma, gradyan kırpma 1,0). En çok 5 dönem (epoch) eğitildi ve doğrulama sonucu iki dönem üst üste iyileşmezse eğitim durduruldu. Dönem seçimini yalnızca doğrulama kümesi yaptı. Son modelde 4. dönem seçildi ve eğitim GTX 1660 Ti üzerinde yaklaşık 12 dakika sürdü.

### 3.3.4. Tuna'nın el yapımı özellik modeli ve ortak model

Tuna'nın modeli her değer için 78 el yapımı özellik hesaplar: saldırı karakterlerinin sayıları, `--` ve `../` gibi işaretler, entropi, kodlama çözme derinliği ve anahtar kelime aileleri gibi. Bu özellikler üzerinde histogram tabanlı bir gradyan artırma sınıflandırıcısı eğitilir. Bu modeli kendi dalından aldık ve Tuna'nın ayarlarıyla v6'nın eğitim verisi üzerinde yeniden eğittik. Böylece iki model aynı veriyi gördü. Ortak modelde bir alanın puanı, v6 puanı ile Tuna'nın model puanının (log-odds) ortalamasıdır. Bu birleşim Tuna'nın kendi dalında denediği yöntemdir.

### 3.3.5. Yiğit'in akış modelleri

Akış katmanında her saldırı ailesi için ayrı bir ikili sınıflandırıcı vardır: DDoS için karar ağacı, DoS, botnet ve sızma için histogram tabanlı gradyan artırma, kaba kuvvet için gradyan artırma. Her model bir akışa 0 ile 1 arasında bir olasılık verir. Modellerden biri 0,5'i geçerse akış katmanı alarm verir. Bu eşik sınıflandırıcının kendi karar sınırıdır ve CIC-IDS2017 üzerinde ayarlanmadı. Çizelge 3.2 projedeki modelleri özetler.

Çizelge: Projedeki modeller
| Model | Üye | Girdi | Yöntem | Rolü |
|---|---|---|---|---|
| v6 ve iki kural | Efe | HTTP alan değeri | Lojistik regresyon, karakter n-gram | Ana HTTP sistemi |
| Byte CNN | Efe | HTTP alan değeri | Evrişimli sinir ağı | İkinci model |
| El yapımı özellik modeli | Tuna | HTTP alan değeri | 78 özellik, gradyan artırma | Karşılaştırma |
| Ortak model | Ekip | HTTP alan değeri | v6 ve Tuna puanlarının ortalaması | Grubun ortak deneyi |
| Beş akış modeli | Yiğit | 77 akış özelliği | Karar ağacı ve gradyan artırma | Akış katmanı |

## 3.4. Değerlendirme Tasarımı

Değerlendirmede en çok dikkat ettiğimiz nokta, test kümelerinin hiçbir seçim yapmamasıydı. Bütün eşikler doğrulama sitelerinin normal isteklerinden gelir. Eşik yönteminde her farklı değer bir kez sayılır, böylece `Accept: */*` gibi çok sık görülen tek bir değer eşiği tek başına belirleyemez. Görülmemiş 81 sitenin enjekte edilmiş istekleri yalnızca bir koruma ölçütüdür: yeni bir değişiklik burada yanlış alarmı belirgin biçimde artırırsa tutulmaz.

Tek bir eğitim çalıştırmasının yanıltıcı olabileceğini erken öğrendik. v3'ü yanlışlıkla iki kez eğittiğimizde doğrulama sonucu neredeyse aynı kaldı (%98,45 ve %98,61), ama ModSec-WP tespiti %82,5'ten %91,9'a çıktı. O günden sonra her değişikliği 5 tohumla (2026-2030) eğittik. Bir etkiye ancak 5 tohumun en az 4'ü aynı yönde ise ve ortalama fark tohumlar arasındaki normal oynamadan büyükse "belirgin" dedik. Karar kuralını her çalıştırmadan önce betiğe yazdık, böylece sonuç görüldükten sonra kural değiştirilemedi.

# 4. GELİŞTİRME

## 4.1. Proje Dizin Yapısı

Depo, betikler, veri manifestleri, belgeler ve testler olarak düzenlenmiştir (Çizelge 4.1). Büyük veri dosyaları git'e konmaz. Git'te yalnızca manifest dosyaları ve paylaşım için ana modelin dosyası (`baseline-v6/model.joblib`, 3,9 MB) bulunur.

Çizelge: Ana dizinler ve görevleri
| Dizin | Görevi |
|---|---|
| `scripts/` | Veri dönüştürücüleri, istek ayırıcı, eğitim, değerlendirme, kurallar, CNN ve Tuna'nın özellikleri |
| `src/fusion/`, `src/flowclassifier/` | Yiğit'in akış puanlayıcısı, HTTP bağdaştırıcısı ve birleşim kodu |
| `data/raw/`, `data/processed/` | Ham ve işlenmiş veri; git'te yalnızca `manifest.json` dosyaları |
| `data/processed/model/` | Modeller ve sonuç manifestleri |
| `reports/fusion-lorica/` | CIC-IDS2017 üzerinde üç çalışmanın birlikte sonuçları |
| `docs/` | Ders raporu, sonuç belgeleri ve bu rapor |
| `tests/` | 361 otomatik test |

## 4.2. Veri Hattı ve Eğitim

Her veri kümesi için bir dönüştürücü yazdık. Dönüştürücü ham veriyi okur, ortak biçime çevirir ve çıktı klasörüne sayıları ve dosya özetlerini içeren bir `manifest.json` yazar. Böylece herkes veriyi yeniden üretip aynı sonucu aldığını kontrol edebilir. İndirilen veri güvenilmeyen girdi sayıldı: Python her zaman yalıtılmış kipte (`-I`) çalıştırıldı ve modeller yalnızca depodaki dosyalardan yüklendi.

Eğitim verisi 56,9 milyon alandan oluşur. 5 tohumlu çalıştırmaları karşılanabilir kılmak için özellik önbelleği kurduk: bir değerin n-gram vektörü bir kez hesaplanır ve sonraki çalıştırmalar onu diskten okur. CNN eğitiminde toplu işleri değer uzunluğuna göre grupladık, böylece dolgu az kaldı ve 6 GB GPU belleği yetti.

## 4.3. Geliştirme Süreci

Ana model altı sürümden geçti. Her sürümde bir sorunu bulduk, düzelttik ve 5 tohumla ölçtük. Çizelge 4.2 önemli adımları gösterir.

Çizelge: Sürümlerin gelişimi
| Sürüm | Değişiklik | Sonuç |
|---|---|---|
| v1 | Alan düzeyinde ilk model | Çok sık görülen `/` çerez değeri eşiği belirledi |
| v2 | 3 karakterden kısa değerler puanlanmaz, `+` boşluk sayılır | SR-BH %8,9'dan %33,2'ye, ECML %65,2'den %85,5'e |
| v3 | Her farklı değer eşikte bir kez sayılır; bütün başlıklar puanlanır; yol kuralı | ModSec-WP %91,9; ATRDF başlıklarındaki log4shell görünür oldu |
| v4 | Normal `http://` adresleri ve standart başlık değerleri eklendi (B1) | SR-BH'deki WordPress çerezi kısa yolu kapandı |
| v5 | Daha çeşitli normal değerler (B5) | Kesme işareti veya ters bölü içeren normal değerlerde yanlış alarm %46,6'dan %1,8'e |
| v6 | Satır sonları görünür; 11.986 yeni saldırı değeri (B6) | ATRDF +6,1, CSIC +3,8, ModSecurity kayıtları +13,2 puan |

Bu süreçte en öğretici olay v4 öncesinde yaşandı. v3, SR-BH saldırılarının %72'sini buluyordu. Alarmın kaynağı olan alanları okuduğumuzda, değeri `http://www.example.com` gibi bir adres olan normal bir WordPress yorum çerezinin, bulunan 373.896 saldırının 195.600'ünde en yüksek puanlı alan olduğunu gördük. Eğitim verisinde neredeyse hiç normal `http://` adresi yoktu ve model "çerezde http:// varsa saldırıdır" kısa yolunu öğrenmişti. Normal adresleri ekleyince SR-BH tespiti %72,1'den %42,3'e, yanlış alarm ise %3,90'dan %0,31'e düştü. Düşük sayı dürüst olanıydı. ROC AUC bu sorunu hiç göstermemişti. Sorunu gösteren, alan düzeyinde çalışan modelin alarmın kaynağını söyleyebilmesiydi.

Bazı fikirler işe yaramadı ve onları tutmadık. Her konum için ayrı eşik (B2) ECML yanlış alarmını %10,9'dan %73,7'ye çıkardı. Uzun değerleri parçalara bölmek (B3) kazanç getirmedi. Seri nesne örnekleriyle eğitim de başarısız oldu: model nesne biçimini değil, ATRDF saldırılarının neredeyse hepsinde geçen `builtins.eval` sınıf adını öğrendi. Bu yüzden bu örnekleri çıkardık ve yerine Bölüm 3.3.2'deki yapısal kuralı yazdık. v6'nın bir bedeli de oldu: doğrulama yanlış alarmı her tohumda arttı (ortalama %0,92'den %2,01'e). Yazılı kural v6'yı tuttu ve bu uyarıyı bütün belgelere ekledik.

## 4.4. Üç Çalışmanın Birleştirilmesi

Her üye kendi dalında çalıştı. Birleştirme için ayrı bir dal açtık ve hiçbir üyenin dalını değiştirmedik. Önce Tuna'nın 78 özelliğini koda taşıdık ve modelini v6 eğitim verisiyle yeniden eğittik (plan B). Taşınan özelliklerin v6 ile aynı metni gördüğünü 13 testle denetledik. Ardından Yiğit'in değerlendirme betiğine HTTP tarafı için bir seçenek ekledik (`--text-mode`). Bu seçenekle HTTP tarafında v6, v6 ve kurallar, yalnızca Tuna'nın modeli ya da ortak model ve kurallar çalıştırılabilir. Seçenek verilmediğinde betik eskisi gibi çalışır. Bunu doğrulamak için Yiğit'in sonuçlarını yeniden ürettik ve üç günde de sıfır fark bulduk.

## 4.5. Kurulum ve Çalıştırma

Proje bir Python sanal ortamında çalışır. Paket sürümleri genel, GPU ve akış tarafı için ayrı gereksinim dosyalarında sabittir. Veri indirme betiği 13 veri kümesini indirir ve her dosyanın özetini denetler. Dönüştürücüler, eğitim betikleri ve CIC-IDS2017 değerlendirmesi Python'un yalıtılmış kipinde çalıştırılır ve her betiğin başında komutları ve seçenekleri anlatılmıştır.

# 5. TEST VE DOĞRULAMA

## 5.1. Test Stratejisi

Doğrulamayı iki düzeyde yaptık. Birinci düzey otomatik testlerdir. Birleşik dalda 361 test vardır ve hepsi geçer. Bu testler istek ayırıcıyı, normalleştirmeyi, eşik yöntemini, kuralları, CNN veri hazırlığını, Tuna'nın özelliklerini, akış puanlayıcısını ve birleşim kodunu denetler. İkinci düzey yeniden üretimdir. Ortak model çalıştırmasında v6 puanları kayıtlı 5 tohumlu sonuçlarla birebir aynı çıktı. Yiğit'in CIC-IDS2017 sonuçları da yeni kodla birebir yeniden üretildi. Aşağıdaki bütün sonuçlarda eşikler doğrulama verisinden gelir.

## 5.2. Ana Sistemin Sonuçları

Çizelge 5.1, ana sistemi ve CNN modelini altı test kümesinde gösterir. Her hücre "tespit / yanlış alarm" çiftidir ve oranlar istek başınadır.

Çizelge: Ana sistem ve CNN (tohum 2026, iki kuralla birlikte)
| Küme | Ana sistem (v6 ve kurallar) | CNN ve kurallar |
|---|---|---|
| Enjekte test (81 yeni site) | %99,2 / %1,65 | %99,7 / %1,53 |
| CSIC 2010 | %28,7 / %0,03 | %23,5 / %0,05 |
| SR-BH 2020 (X-WAD) | %52,1 / %0,55 | %59,2 / %0,80 |
| ECML/PKDD 2007 | %92,6 / %12,18 | %93,4 / %17,49 |
| ModSec-WP | %92,7 / %0,47 | %87,6 / %3,50 |
| ATRDF | %66,8 / %1,78 | %73,5 / %0,00 |
| ModSecurity kayıtları (yalnız saldırı) | %92,5 | %92,2 |

Enjekte testteki %1,65'lik yanlış alarmın 1,27 puanı tek bir test sitesinden gelir: bu site bir çerezde gerçek bir Java nesnesi gönderir ve seri nesne kuralı bunu yakalar. Modelin kendi yanlış alarmı bu kümede %0,39'dur. CNN, ATRDF ve SR-BH'de daha fazla saldırı buldu, ama ModSec-WP ve ECML'de belirgin biçimde daha fazla yanlış alarm verdi. Seçimden önce yazdığımız kurala göre CNN, enjekte testteki yanlış alarmı doğrusal modelden açıkça yüksek olduğu için ikinci model olarak kaldı.

Aynı örnekleri open-appsec'ten de geçirdik (Çizelge 5.2). open-appsec'in varsayılan engelleme düzeyiyle sonuçları, her kümeden alınan 5.000 saldırı ve 5.000 normal istek üzerindedir.

Çizelge: open-appsec ile karşılaştırma (aynı örnekler)
| Küme | open-appsec | Ana sistem |
|---|---|---|
| CSIC 2010 | %20,8 / %2,62 | %29,2 / %0,02 |
| SR-BH 2020 (X-WAD) | %63,2 / %1,10 | %53,4 / %0,43 |
| ECML/PKDD 2007 | %20,2 / %0,32 | %92,5 / %12,59 |
| ModSec-WP | %86,7 / %4,44 | %92,6 / %0,52 |
| ATRDF | %63,9 / %12,74 | %62,8 / %1,98 |

Ana sistem dört kümede open-appsec'ten daha az yanlış alarm verdi. ECML'de ise daha çok saldırı buldu, ama yanlış alarmı da çok daha yüksek. ECML'nin normal değerleri sembol dolu rastgele dizgilerdir ve modelimiz bunları saldırıya benzetir. SR-BH'de open-appsec daha çok saldırı buldu.

## 5.3. Üç HTTP Modelinin Karşılaştırılması

Çizelge 5.3, aynı eğitim verisi, aynı eşik yöntemi ve aynı iki kuralla eğitilen üç HTTP modelini karşılaştırır. Değerler 5 tohumun ortalamasıdır. Bu nedenle Çizelge 5.1'deki tek tohumlu değerlerden biraz farklıdır.

Çizelge: Üç HTTP modeli (5 tohum ortalaması, iki kuralla)
| Küme | v6 | Tuna'nın modeli | Ortak model |
|---|---|---|---|
| Enjekte test, yalnız model | %99,09 / %0,41 | %96,82 / %1,48 | %99,70 / %1,57 |
| SR-BH 2020 (X-WAD) | %50,28 / %0,47 | %61,09 / %0,98 | %65,91 / %1,15 |
| ECML/PKDD 2007 | %92,15 / %13,15 | %82,60 / %6,74 | %97,45 / %21,67 |
| ModSec-WP | %92,82 / %0,37 | %82,07 / %0,74 | %85,90 / %4,25 |
| ATRDF | %66,28 / %1,37 | %72,29 / %0,00 | %79,31 / %0,00 |
| CSIC 2010 | %28,07 / %0,03 | %25,03 / %0,00 | %26,81 / %0,00 |

Ortak model SR-BH, ATRDF ve ECML'de belirgin biçimde daha fazla saldırı buldu ve beş kümenin dördünde saldırıları daha iyi sıraladı (ROC AUC). Ancak görülmemiş sitelerde daha fazla yanlış alarm verdi: enjekte testte yanlış alarm 5 tohumun hepsinde %0,41'den %1,57'ye çıktı. Önceden yazdığımız kural bu yüzden ortak modeli önerilen sistem olarak tutmadı. Tuna'nın modeli tek başına SR-BH ve ATRDF'de v6'dan iyi, ECML'de yarı yarıya daha sakin, ama ModSec-WP'de 10,8 puan geride. Üç modelin hiçbiri her kümede kazanmıyor.

Gerçek trafikte bu farkın anlamını bir örnekle gösterelim. Enjekte test oranlarıyla 10.000 yeni istekte, v6 yaklaşık 41 yanlış alarm verir ve alarmlarının yaklaşık üçte ikisi gerçek saldırıdır. Ortak model bir saldırı daha fazla bulur ama yaklaşık 156 yanlış alarm verir ve alarmlarının ancak üçte biri gerçektir.

## 5.4. CIC-IDS2017 Üzerinde Bütün Sistem

Son olarak üç çalışmayı CIC-IDS2017'nin HTTP trafiği olan üç gününde birlikte çalıştırdık. Akış tarafında Yiğit'in beş modeli vardır. HTTP tarafında dört seçenek denedik: yalnız v6 (Yiğit'in özgün denemesi), v6 ve kurallar, yalnız Tuna'nın modeli ve ortak model ile kurallar. Akış modellerinin kendi sonuçları şöyledir: DDoS akışlarının %99,98'i, SSH kaba kuvvetin %96,7'si, port taramasının %89,8 ile %99,2'si, botnetin %76,4'ü ve DoS akışlarının %63,1'i bulundu. FTP kaba kuvvet ise neredeyse hiç bulunamadı (%0,1). Çizelge 5.4, HTTP tarafının normal HTTP akışlarındaki yanlış alarmlarını gösterir.

Çizelge: HTTP tarafının yanlış alarmları (HTTP içeren normal akışlar)
| HTTP tarafı | Pazartesi (25.265) | Perşembe (21.165) | Cuma (22.147) |
|---|---|---|---|
| v6 (Efe ve Yiğit) | 152 (%0,60) | 150 (%0,71) | 168 (%0,76) |
| v6 ve kurallar | 152 (%0,60) | 154 (%0,73) | 168 (%0,76) |
| Tuna'nın modeli (Tuna ve Yiğit) | 52 (%0,21) | 99 (%0,47) | 63 (%0,28) |
| Ortak model ve kurallar (üçü birlikte) | 150 (%0,59) | 207 (%0,98) | 170 (%0,77) |

Tuna'nın modeli üç günde de en az yanlış alarmı verdi. Ortak model Pazartesi ve Cuma günü v6 ile aynı düzeyde kaldı, Perşembe günü ise daha fazla alarm verdi. Bu, enjekte testte gördüğümüz durumun aynısıdır. Kurallar yalnızca dört istekte alarm verdi ve dördü de veri kümesinin normal saydığı `/.git/HEAD` istekleriydi. Çizelge 5.5, Perşembe günündeki web saldırılarını gösterir.

Çizelge: Perşembe günündeki web saldırıları (HTTP tarafının bulduğu akışlar)
| HTTP tarafı | XSS (18) | SQL enjeksiyonu (13) | Kaba kuvvet (72) | Denenmiş saldırılar (86) |
|---|---|---|---|---|
| v6, kurallı ya da kuralsız | 18 | 11 | 72 | 40 |
| Tuna'nın modeli | 18 | 11 | 0 | 0 |
| Ortak model ve kurallar | 18 | 11 | 0 | 0 |

İçinde saldırı metni olan XSS ve SQL enjeksiyonunda üç model aynı sonucu verdi: 31 akışın 29'u. Akış modelleri başarılı web saldırılarının hiçbirini bulmadı, yani bu saldırılarda bütün işi HTTP tarafı yaptı. Bütün sistemde normal akışların %2,3 ile %2,9'u alarm aldı. Bu alarmların neredeyse tamamı akış modellerinden gelir ve HTTP modelinin seçimi bu oranı en çok 0,04 puan değiştirdi.

## 5.5. Bulguların Değerlendirilmesi

Kaba kuvvet satırındaki fark uyarı gerektiriyor. v6 bu akışları bir tek değer yüzünden işaretliyor: giriş formundaki `username=admin` değeri 1,75 puan alıyor ve eşiğin (1,22) biraz üstünde kalıyor. Parolalar eşiğin altında. Üç günün hiçbir normal isteğinde `admin` kullanıcı adı yok. Bu yüzden bu veri kümesinde bu değer saldırı gibi görünüyor. Gerçek bir sitede ise her normal yönetici girişi aynı alarmı verir. Kaba kuvvet saldırısı birçok isteğe yayılan bir örüntüdür ve tek tek istekleri okuyan bir modelden bunu görmesi beklenmemelidir. Yiğit'in raporundaki "başarılı web saldırılarının %97,1'i" sonucu büyük ölçüde bu değere dayanır. Raporda HTTP tarafı için adil ölçüyü XSS ve SQL enjeksiyonu olarak, kaba kuvveti ise ayrı ve bu açıklamayla vermek gerekir.

Çalışmanın genelinden çıkardığımız iki ders daha var. Birincisi, veri yöntemden daha önemli çıktı. Tuna'nın yöntemi kendi dalında 156 siteyle eğitildiğinde ECML'de normal isteklerin %55,5'inde alarm veriyordu. Aynı yöntem bizim 692 siteli ve daha çeşitli normal değerler içeren verimizle eğitildiğinde bu oran %4,26'ya düştü. İkincisi, yalnız doğrulama verisine bakmak yanlış modeli seçtirirdi. Ortak model doğrulamada hem daha çok saldırı buldu hem daha az yanlış alarm verdi. Sorunu yalnızca 81 görülmemiş site gösterdi. WordPress çerezi ve `admin` kullanıcı adı örnekleri de aynı şeyi söylüyor: yüksek bir test sonucu, alarmın kaynağı okunmadan güvenilir sayılmamalı.

# 6. SONUÇ

## 6.1. Genel Sonuç

Bu projede HTTP isteklerini alan alan puanlayan, alarmın kaynağını gösteren ve görülmemiş sitelerde de düşük yanlış alarmla çalışan bir saldırı tespit sistemi kurduk. Ana sistem v6 doğrusal modeli ile iki küçük kuraldan oluşur. Görülmemiş 81 sitede modelin yanlış alarmı %0,39 iken saldırıların %99,2'sini buldu. ModSec-WP'de %92,7, ModSecurity kayıtlarında %92,5 tespit verdi ve beş kümenin dördünde open-appsec'ten daha az yanlış alarm üretti. Byte düzeyindeki CNN bazı kümelerde daha çok saldırı buldu ama yeni sitelerde daha çok yanlış alarm verdiği için ikinci model olarak kaldı. Tuna'nın modeli ve ortak model, yalnızca n-gramlara bakan bir modelin kaçırdığı saldırıları bulabildiğini gösterdi. Yiğit'in akış katmanı ise HTTP katmanının göremediği DDoS, port taraması ve botnet gibi saldırıları yakaladı. Üç çalışma artık tek bir dalda birlikte çalışıyor ve aynı ölçütlerle karşılaştırılabiliyor.

## 6.2. Sınırlılıklar

ECML/PKDD 2007'deki yanlış alarm oranı (%12,18) engelleme yapan bir sistem için fazla yüksektir. CSIC 2010'daki saldırıların çoğu saldırı sözdizimi içermeyen yanlış değerlerdir ve değerin kendisine bakan bir model bunları göremez (%28,7). v6'daki yeni saldırı türleri test kümelerindeki kaçırılan örneklerden esinlendi, bu yüzden v6'nın test kazançları biraz iyimserdir. Yiğit'in akış modelleri 2017 verisi üzerindeki bir taramayla seçildiği için akış sonuçları kör bir genelleme değil, bu model ailesi için bir üst sınırdır. Bütün sistemin %2,3 ile %2,9 arasındaki yanlış alarm oranı esas olarak akış modellerinden gelir. Son olarak, verimizde her site için yalnızca bir tarayıcı oturumu vardır. Bu yüzden siteye göre öğrenen profil gibi fikirleri gerçek kullanıcı trafiğiyle ölçemedik.

## 6.3. Gelecek Çalışmalar

İlk adım, ortak model için her siteye ayrı bir eşik denemek olurdu. Ortak model saldırıları daha iyi sıralıyor ve sorunu yalnızca tek bir eşiğin her siteye uymaması. İkinci adım, SQL'e benzeyen kelimeler içeren normal eğitim değerleri eklemek ve v6'nın getirdiği yanlış alarmları geri kazanmaktır. CSIC türü yanlış değerler için parametre başına öğrenen bir model, siteye göre profilin gerçek çok kullanıcılı trafikle ölçülmesi ve akış modellerinin protokol ve porta göre yönlendirilmesi de sıradaki işler arasındadır. Kaba kuvvet gibi çok istekli saldırılar için de tek tek isteklere değil, bir kaynaktan gelen istek dizisine bakan bir bileşen gerekir.

# KAYNAKLAR

[1] OWASP, "OWASP ModSecurity Core Rule Set." Available: https://coreruleset.org/. [Erişim tarihi: 13-Aralık-2026].

[2] open-appsec, "WAF Comparison Project," GitHub. Available: https://github.com/openappsec/waf-comparison-project. [Erişim tarihi: 13-Aralık-2026].

[3] C. Torrano-Giménez, A. Pérez-Villegas, and G. Álvarez, "HTTP dataset CSIC 2010." Mirror: https://github.com/msudol/Web-Application-Attack-Datasets. [Erişim tarihi: 13-Aralık-2026].

[4] "SR-BH 2020 dataset," Harvard Dataverse. Available: https://doi.org/10.7910/DVN/OGOIXX; X-WAD etiket düzeltmeleri: https://github.com/mattebit/x-wad. [Erişim tarihi: 13-Aralık-2026].

[5] PRALab, "modsec-learn dataset," GitHub. Available: https://github.com/pralab/modsec-learn-dataset. [Erişim tarihi: 13-Aralık-2026].

[6] Morzeux, "HttpParamsDataset," GitHub. Available: https://github.com/Morzeux/HttpParamsDataset. [Erişim tarihi: 13-Aralık-2026].

[7] Wallarm, "GoTestWAF," GitHub. Available: https://github.com/wallarm/gotestwaf. [Erişim tarihi: 13-Aralık-2026].

[8] D. Miessler, "SecLists," GitHub. Available: https://github.com/danielmiessler/SecLists. [Erişim tarihi: 13-Aralık-2026].

[9] Swissky, "PayloadsAllTheThings," GitHub. Available: https://github.com/swisskyrepo/PayloadsAllTheThings. [Erişim tarihi: 13-Aralık-2026].

[10] I. Sharafaldin, A. H. Lashkari, and A. A. Ghorbani, "Toward generating a new intrusion detection dataset and intrusion traffic characterization," in Proc. ICISSP, 2018, pp. 108-116.

[11] G. Engelen, V. Rimmer, and W. Joosen, "Troubleshooting an intrusion detection dataset: the CICIDS2017 case study," in Proc. IEEE Security and Privacy Workshops (WTMC), 2021, pp. 7-12.

[12] F. Pedregosa et al., "Scikit-learn: Machine learning in Python," Journal of Machine Learning Research, vol. 12, pp. 2825-2830, 2011.

[13] A. Paszke et al., "PyTorch: An imperative style, high-performance deep learning library," in Advances in Neural Information Processing Systems, 2019.

[14] ECML/PKDD 2007 Discovery Challenge. Available: https://www.lirmm.fr/pkdd2007-challenge/. [Erişim tarihi: 13-Aralık-2026].

[15] ModSec-WP, WordPress denetim kayıtları, Zenodo. Available: https://zenodo.org/records/21872151; 30 günlük ModSecurity kayıtları: https://zenodo.org/records/17178461. [Erişim tarihi: 13-Aralık-2026].

[16] Cisco ve Ariel Üniversitesi, "API security challenge (ATRDF)," GitHub. Available: https://github.com/ArielCyber/Cisco_Ariel_Uni_API_security_challenge. [Erişim tarihi: 13-Aralık-2026].
