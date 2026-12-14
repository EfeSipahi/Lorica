# 1. GİRİŞ VE PROJENİN TANITIMI

Lorica, web uygulamalarına gelen saldırıları tespit eden bir saldırı tespit sistemidir. Sistem bir HTTP isteğini alır, onu yol, parametre, çerez, başlık ve gövde gibi alanlara ayırır, her alanı bir lojistik regresyon modeliyle puanlar ve isteğin saldırı taşıyıp taşımadığına karar verir. Alarm verdiğinde hangi alanın alarma yol açtığını da söyler. Projenin ikinci katmanı ağ akışlarına bakar ve DDoS, DoS, kaba kuvvet (brute force), botnet ve sızma (infiltration) gibi saldırıları akış istatistiklerinden yakalar. Bu iki katman sonunda tek bir kararda birleşir.

Proje üç kişinin çalışmasından oluşur. Efe, HTTP katmanının ana modeli olan lojistik regresyonu, veri hattını ve değerlendirme kurallarını geliştirdi. Karşılaştırma için küçük bir evrişimli sinir ağı (CNN) da denedi. Tuna, HTTP değerleri için el yapımı özelliklere dayanan ikinci bir model ve siteye göre öğrenen bir profil denedi. Yiğit, akış katmanının beş modelini ve iki katmanı birleştiren değerlendirmeyi kurdu. Kod GitHub üzerinde tek bir depoda durur. Her üyenin çalışması kendi dalındadır (`EFE`, `TUNA`, `YİĞİT`) ve üç çalışmayı `EFE+YİĞİT+TUNA` dalında birleştirdik.

## 1.1. Projenin Amacı

Amacımız, daha önce hiç görmediği bir web sitesinde de az yanlış alarmla çalışan bir saldırı tespit modeli kurmaktı. Bu hedefin iki parçası var. Birincisi tespittir: SQL enjeksiyonu, XSS, komut enjeksiyonu, dizin geçişi (path traversal), log4shell ve seri nesne (deserialization) saldırıları gibi istek içeriğinde iz bırakan saldırıları yakalamak. İkincisi yanlış alarmdır. Gerçek trafikte saldırıların payı çok küçüktür; bulduğumuz kaynaklarda istekler içinde yaklaşık %0,77 civarındadır. Bu yüzden %1 gibi küçük görünen bir yanlış alarm oranı bile alarmların çoğunun yanlış olması demektir. Bu nedenle bütün eşikleri doğrulama verisindeki normal isteklerin %1'i eşiği geçecek biçimde ayarladık ve her sonucu "tespit / yanlış alarm" çifti olarak verdik. Projenin ana işi bir makine öğrenmesi problemidir: etiketli alan değerlerinden bir sınıflandırıcı öğreniyor ve onu hiç görmediği sitelerde ölçüyoruz.

## 1.2. Projenin Kapsamı

Proje, kayıtlı trafik üzerinde çalışan çevrim dışı bir tespit sistemidir. Onu canlı bir güvenlik duvarı olarak kurmadık; sistem hiçbir isteği engellemez. Kapsam şunları içerir: 13 açık veri kümesinin ortak bir biçime dönüştürülmesi, HTTP alanları için lojistik regresyon modeli ve el yapımı özellik modeli, karşılaştırma için bir CNN denemesi, iki küçük kural, akış modelleri, iki katmanın birleşimi, hepsini ölçen değerlendirme betikleri ve sonuçları gösteren bir web arayüzü. Saldırı örnekleri yalnızca açık listelerden ve zararsız olacak şekilde ürettiğimiz örneklerden gelir. Proje tamamen savunma amaçlıdır.

## 1.3. Benzer Çalışmalar ve Yenilikçi Yön

Web saldırılarına karşı en yaygın çözüm imza tabanlı güvenlik duvarlarıdır. ModSecurity ve OWASP Core Rule Set (CRS) bilinen saldırı kalıplarını düzenli ifadelerle arar [1]. Bu yaklaşım açıklanabilir, ama yeni biçimlere karşı kırılgandır ve çok sayıda yanlış alarm üretebilir. open-appsec gibi makine öğrenmesi kullanan güvenlik duvarları ise genel bir modelin yanında her sitenin normal trafiğini öğrenir [2]. Akademik çalışmaların çoğu CSIC 2010 veya ECML/PKDD 2007 gibi tek bir veri kümesi üzerinde eğitim ve test yapar. Bu kümelerin her birinin kendine özgü bir "şekli" vardır ve model saldırı yerine bu şekli öğrenebilir.

Lorica'nın farkı üç noktadadır. Birincisi, puanlama isteğin tamamı yerine her alan için ayrı yapılır ve alarmın kaynağı olan alan gösterilir. Bu sayede bir alarmın gerçek bir saldırıdan mı yoksa veri kümesinin bir özelliğinden mi geldiğini okuyabildik. İkincisi, eğitimde 692 gerçek web sitesinin normal trafiğini kullandık ve test kümelerinin hiçbirine eşik, model ya da ayar seçtirmedik. Üçüncüsü, HTTP içeriğine bakan katmanı ağ akışlarına bakan katmanla birleştirdik.

## 1.4. Raporun Düzeni

Bölüm 2 problemi ve gereksinimleri, Bölüm 3 sistemin mimarisini, veri tasarımını, lojistik regresyon modelini ve web arayüzünün tasarımını anlatır. Bölüm 4 üç üyenin modellerini nasıl geliştirdiğini, denenip bırakılan fikirleri ve arayüzü, Bölüm 5 testleri ve sonuçları verir. Bölüm 6 sonuçları, sınırlılıkları ve gelecek çalışmaları değerlendirir. Şekil açıklamaları şekillerin altında, çizelge açıklamaları çizelgelerin üstündedir. Çizelge 1.1 ekipteki görev dağılımını gösterir.

Çizelge: Ekip ve görev dağılımı
| Üye | Dal | Katkı |
|---|---|---|
| Efe | `EFE` | Veri hattı, alan düzeyinde lojistik regresyon modeli (v1-v6), iki kural, değerlendirme kuralları, open-appsec karşılaştırması, karşılaştırma için byte CNN |
| Tuna | `TUNA` | 78 el yapımı özellikle gradyan artırma modeli, veri kümesi dışarıda bırakma (leave-one-dataset-out) seçimi, siteye göre profil |
| Yiğit | `YİĞİT` | CSE-CIC-IDS2018 ile eğitilen beş akış modeli, CIC-IDS2017 üzerinde akış ve HTTP birleşimi |
| Ortak | `EFE+YİĞİT+TUNA` | Tuna'nın modeli ile v6'nın birleşimi (plan B), üç çalışmanın CIC-IDS2017 üzerinde birlikte değerlendirilmesi, Lorica Lab web arayüzü |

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
| Gerçek saldırı trafiğinin azlığı | Saldırı değerleri gerçek normal isteklerin tek bir alanına yerleştirildi (enjeksiyon) |
| Her veri kümesinin farklı biçimi | 13 kaynak tek bir JSON Lines biçimine dönüştürüldü |
| Bazı veri kümelerinin lisansı yok | Git'te yalnızca manifest dosyaları tutuldu, veri yeniden üretilebilir |
| Tek eğitim çalıştırmasının yanıltıcı olması | Her değişiklik 5 tohumla eğitildi ve karar kuralı çalıştırmadan önce yazıldı |

## 2.4. Teknoloji Gereksinimleri

Projeyi Python 3.14 ile yazdık. Lojistik regresyon modelini ve Tuna'nın modelini scikit-learn [12] ile yazdık. Karşılaştırma için denediğimiz CNN'de PyTorch [13] kullandık. Sayısal işler için NumPy ve SciPy kullandık. Yiğit HTTP isteklerini paket kayıtlarından Zeek ile çıkardı, büyük akış tablolarını PyArrow ve DuckDB ile okudu. Karşılaştırma için open-appsec ajanını NGINX ile birlikte Docker üzerinde çalıştırdık. Testleri unittest ve pytest ile yazdık. Web arayüzünü Streamlit [17] ile, arayüzdeki grafikleri Altair [18] ile yazdık.

# 3. TASARIM

## 3.1. Genel Sistem Mimarisi

Sistem iki katmandan oluşur (Şekil 3.1). Akış katmanı her ağ akışının 77 sayısal özelliğine bakar: süre, paket sayıları, bayt hızları, paketler arası süreler ve bayraklar gibi. HTTP katmanı ise akışın içindeki HTTP isteklerinin metnine bakar. İki katmanın kararı VEYA ile birleşir: katmanlardan biri alarm verirse akış işaretlenir. HTTP isteği olmayan bir akışta yalnızca akış katmanının kararı geçerlidir.

![Lorica'nın genel sistem mimarisi](sekiller/sekil-3-1-mimari.png){width=12}

Bu ayrımın nedeni, iki tür saldırının farklı izler bırakmasıdır. DDoS veya port taraması gibi saldırılar trafik hacminde ve zamanlamasında görünür, ama tek bir isteğin metninde görünmez. SQL enjeksiyonu veya XSS ise bir parametrenin içindeki birkaç karakterdir ve akış istatistiklerinde neredeyse hiç iz bırakmaz.

## 3.2. Veri Tasarımı

Projede iki tür veri var. HTTP katmanı isteklerin metnini okur. Akış katmanı ise her ağ akışı için önceden hesaplanmış sayısal özelliklerden oluşan tabloları kullanır. HTTP tarafı için 13, akış tarafı için 4 açık veri kümesi indirdik. HTTP tarafında 12, akış tarafında 3 kümeyi kullandık. Kullanmadığımız iki kümeyi neden dışarıda bıraktığımızı aşağıda yazdık. Bölüm 3.2.1 HTTP katmanının verisini, Bölüm 3.2.2 akış katmanının verisini anlatır.

### 3.2.1. HTTP katmanının veri kümeleri

Çizelge 3.1, HTTP katmanı için indirdiğimiz bütün kümeleri gösterir. Her küme üç rolden birini üstlenir: gerçek normal trafik, saldırı değeri kaynağı ya da test kümesi. Test kümelerinin hiçbirini eğitimde, eşik seçiminde veya model seçiminde kullanmadık.

Çizelge: HTTP katmanı için indirilen bütün veri kümeleri {cols=2.6,2.2,4.8,3.4,2.6}
| Veri kümesi | Yayımlayan, yıl | İçerik | Rolü | Kullanılan miktar |
|---|---|---|---|---|
| open-appsec WAF Comparison Project [2] | open-appsec | 692 gerçek sitede gezinme, üyelik, arama ve sepet işlemleri sırasında kaydedilmiş istekler; ayrıca 73.924 saldırı isteği | Normal eğitim trafiği; saldırı isteklerinden yalnızca değerler | 1.040.242 normal istek; 36.962 saldırı değeri |
| modsec-learn [5] | PRALab | Kaggle SQLi kümesinden ve sqlmap'ten SQL enjeksiyonu sorguları | Saldırı değeri | 19.623 değer |
| HttpParams [6] | Morzeux | Etiketli parametre değerleri | Saldırı değeri (normal tarafı CSIC'ten kopyalandığı için yalnızca saldırı satırları) | 31.067 satırın 11.763'ü |
| GoTestWAF [7] | Wallarm | WAF test senaryoları; SSTI ve SSRF gibi yeni türler; saldırıya benzeyen zararsız metinler | Saldırı değeri ve zor normal örnek | 208 değer |
| SecLists, Fuzzing klasörü [8] | D. Miessler | SQLi, LFI ve XSS listeleri ile 17 tek liste | Saldırı değeri | 60.624 değer |
| PayloadsAllTheThings [9] | Swissky | 28 saldırı türü klasörü ve Intruder listeleri | Saldırı değeri | 36.395 değer |
| CSIC 2010 [3] | İspanya Ulusal Araştırma Konseyi, 2010 | Bir e-ticaret uygulamasına üretilmiş istekler | Test | 97.065 istek |
| SR-BH 2020 ve X-WAD düzeltmeleri [4] | 2020; düzeltmeler X-WAD | Bir WordPress sitesine 12 gün boyunca gelen gerçek İnternet trafiği, ModSecurity uyarılarıyla etiketli | Test (ana sonuç X-WAD etiketleriyle) | 907.813 istek |
| ECML/PKDD 2007 [14] | Discovery Challenge, 2007 | XML biçiminde istekler; saldırının bulunduğu yer işaretli | Test | 50.116 istek |
| ModSec-WP [15] | Zenodo, 2026 | Bir WordPress sunucusunun ModSecurity denetim kayıtları | Test | 27.686 istek |
| ATRDF [16] | Cisco ve Ariel Üniversitesi | Yerel bir JSON API'ye gönderilmiş yapay istekler | Test (API saldırıları) | 459.049 istek |
| 30 günlük ModSecurity kayıtları [15] | Zenodo, 2025 | Gerçek bir sunucunun 27 Temmuz-25 Ağustos 2025 arasındaki kayıtları | Test (yalnızca saldırı) | 151.845 işlemin 61.036'sı |
| Fwaf [20] | 2017 | Normal ve saldırı sorgu dizgileri | Kullanılmadı: güvenilirliği düşük | - |

Kümelerin lisansları farklıdır. open-appsec Apache-2.0 ve MIT, HttpParams, GoTestWAF, SecLists ve PayloadsAllTheThings MIT lisanslıdır. SR-BH CC0, X-WAD düzeltmeleri Apache-2.0, ModSec-WP ve 30 günlük kayıtlar CC-BY-4.0 lisanslıdır. ATRDF yalnızca yerel kullanım içindir. modsec-learn, CSIC 2010, ECML/PKDD 2007 ve Fwaf için bir lisans belirtilmemiştir. Bu yüzden git deposunda verinin kendisi değil, yalnızca dönüştürülmüş verinin manifest dosyaları bulunur.

Normal eğitim trafiğinin tamamı open-appsec kümesinden gelir [2]. Bu kayıtlar gerçek sitelerde gezinilirken, üye olunurken, arama yapılırken ve sepete ürün eklenirken Chrome tarayıcısıyla alınmıştır. İsteklerin 741.100'ü GET, 295.304'ü POST isteğidir. 186.528 isteğin gövdesi JSON, 24.432 isteğinki form verisidir. İstekleri alanlara ayıran kodumuz 1.040.242 istekten 56.876.593 alan çıkarır. İstek başına ortalama 55 alan düşer, çünkü gezinme trafiğinde çok sayıda çerez vardır. Siteleri anahtarlı bir BLAKE2b özetiyle %80 / %10 / %10 oranında eğitim, doğrulama ve test olarak üçe ayırdık (531 / 80 / 81 site). Böylece hiçbir site iki tarafta birden bulunmaz.

open-appsec'in saldırı isteklerini olduğu gibi kullanmadık. Her saldırı isteği yalnızca iki başlığı olan bir `GET /?p=<saldırı>` isteğidir. Normal istekler ise 10-20 gerçek tarayıcı başlığı taşır. Bu ikisiyle eğitilen bir model saldırıyı değil başlık sayısını öğrenirdi. Bu yüzden saldırı isteklerinden yalnızca `p` parametresinin değerini aldık.

Saldırı değerleri Çizelge 3.1'in ilk altı satırındaki kaynaklardan gelir [5]-[9]. Bu kaynaklardan 165.575 değer okuduk. Aynı değerler birleşince 119.786 farklı değer kaldı ve etiketi çelişen 4 değeri attık. Sonra her değeri altı test kümesinin alanlarıyla karşılaştırdık ve testte de geçen 1.723 değeri çıkardık. Bunların 1.467'si ModSec-WP kümesinden geliyordu. Bu kontrol olmasaydı test sonucunun bir kısmı tespit değil ezber olurdu. Kalan değerlerin 111.349'u saldırı, 230'u saldırıya benzeyen zararsız değerdir. Zararsız olanlar eğitimde normal sınıfa girer. Etiketi belirsiz kalan 6.484 değeri kullanmadık. En kalabalık türler yol geçişi (44.800 değer), SQL enjeksiyonu (32.669), XSS (24.465) ve komut enjeksiyonudur (9.624). Log4shell, SSTI, XXE, CRLF ve LDAP enjeksiyonu gibi türlerde ise yalnızca birkaç düzine ile birkaç yüz arasında değer var. Saldırı değerleri de %80 / %10 / %10 oranında bölünür. Bölme, değerin iskeletine göre yapılır: değer küçük harfe çevrilir, rakam dizileri 0 olur ve boşluklar teke iner. Böylece aynı saldırının yalnızca bir sayısı değişmiş bir kopyası hem eğitimde hem testte bulunamaz.

Bazı türler için açık kaynaklarda yeterli örnek yoktu ve bu değerleri kendimiz ürettik. Üretilen saldırı değerleri çalışmaz örneklerdir: yalnızca ayrılmış alan adlarını ve belgeleme adreslerini kullanırlar, komutları da `id`, `whoami` ve `sleep` gibi zararsız komutlardır. B4 adımında 5.000 komut enjeksiyonu ve 2.000 log4shell değeri, B6 adımında CRLF enjeksiyonu, sözcüklü SQL enjeksiyonu, dış adrese bağlanan komutlar ve SSTI olmak üzere 11.986 değer ürettik. B4'te üretilen 1.500 seri nesne örneğini eğitime almadık (Bölüm 4.3). Normal tarafta B5 adımında 66.480 değer ürettik: eski ve nadir User-Agent dizgileri, Pragma ve Cache-Control yönergeleri, aksanlı adlar ve adresler, kesme işareti ya da ters bölü içeren kısa değerler. Bu türleri test kümelerindeki yanlış alarmları inceleyerek seçtik. Bu yüzden v5 ve v6'nın test kümelerindeki kazancı biraz iyimserdir. Üretilen her değeri de test kümelerinin alanlarıyla karşılaştırdık ve aynı metne ya da aynı iskelete sahip olanları attık.

![Veri hattı: ortak biçim, site ayrımı, enjeksiyon ve takas kontrolü](sekiller/sekil-3-2-veri-hatti.png){width=12}

Saldırı örneklerini enjeksiyonla ürettik: gerçek bir normal isteği alıp alanlarından birine bir saldırı değeri koyduk (Şekil 3.2). Aynı yolla "takas" istekleri de ürettik. Bunlarda alana saldırı değeri yerine başka bir sitenin normal değeri konur. Model yalnızca "bir değer değiştirilmiş" bilgisini öğrenseydi takas isteklerinde de alarm verirdi. Takas isteklerindeki yanlış alarm oranı normal isteklerdekiyle aynı düzeyde kaldı, yani model saldırı metnini öğrendi. Enjekte doğrulama kümesi 80 doğrulama sitesinden, enjekte test kümesi 81 test sitesinden gelir ve her biri 30.000 istektir: 15.000 normal, 7.500 saldırı ve 7.500 takas isteği. Çizelge 3.2, v6'nın eğitim verisini kaynaklarına göre gösterir.

Çizelge: v6 eğitim verisinin bileşimi (alan sayısı)
| Kaynak | Sınıf | Alan | Açıklama |
|---|---|---|---|
| open-appsec, 531 eğitim sitesi | Normal | 1.280.556 | 794.077 istekten çıkan 21,9 milyon alanın farklı olanları |
| Takas değerleri | Normal | 88.885 | Başka bir sitenin normal değeri |
| URL değerleri ve base64 çözülmüş alanlar (v3) | Normal | 79.189 | Eğitim sitelerinin değerlerinden türetildi |
| http:// adresleri ve standart başlık değerleri (B1) | Normal | 99.962 | Bölüm 4.3'teki kısa yolu kapatmak için |
| Üretilmiş normal değerler (B5) | Normal | 52.862 | User-Agent, başlıklar, aksanlı metin, tırnaklı değerler |
| Saldırıya benzeyen zararsız değerler | Normal | 230 | Saldırı kaynaklarında etiketi 0 olanlar |
| Altı kaynaktan saldırı değerleri | Saldırı | 177.770 | 88.885 değer, her biri iki alan olarak |
| Üretilmiş komut ve log4shell değerleri (B4) | Saldırı | 11.196 | 5.598 değer |
| Üretilmiş CRLF, SQL, komut ve SSTI değerleri (B6) | Saldırı | 19.176 | 9.588 değer |
| Toplam | | 1.809.826 | 1.601.684 normal, 208.142 saldırı |

Çizelge 3.3, eğitimde hiç kullanılmayan altı test kümesini gösterir. Kümelerin çoğunda yalnızca isteğin etiketi vardır ve saldırının hangi alanda olduğu bilinmez. Bu yüzden test sonuçlarını istek düzeyinde veriyoruz.

Çizelge: Test kümeleri
| Test kümesi | İstek | Normal | Saldırı | Alan | Not |
|---|---|---|---|---|---|
| CSIC 2010 [3] | 97.065 | 72.000 | 25.065 | 1.401.775 | Saldırıların çoğu yanlış değer (ör. telefon numarasında harf) |
| SR-BH 2020 [4] | 907.813 | 525.193 | 382.620 | 6.515.476 | X-WAD, normal etiketli 126.003 satırı saldırı yapar; ana sonuç bu etiketlerle |
| ECML/PKDD 2007 [14] | 50.116 | 35.006 | 15.110 | 2.627.862 | Normal değerler sembol dolu rastgele dizgiler |
| ModSec-WP [15] | 27.686 | 9.125 | 18.561 | 136.776 | 108.883 kural iletisi isteklere göre birleştirildi |
| ATRDF [16] | 459.049 | 391.747 | 67.302 | 6.511.295 | Başlıklarda log4shell, çerezlerde seri nesneler |
| ModSecurity kayıtları (30 gün) [15] | 61.036 | 0 | 61.036 | 435.974 | Yalnızca saldırı; 50.613'ü dosya yoklaması |

30 günlük kayıtlarda 151.845 işlemden yalnızca CRS kurallarının bir enjeksiyon etiketiyle işaretlediği 61.036'sını saldırı olarak tuttuk. Saldırısı kaydın saklamadığı bir gövdede olan 1.541 istek değerlendirmeye girmedi. Bu kümede normal istek olmadığı için yalnızca tespit oranı ölçülür.

### 3.2.2. Akış katmanının veri kümeleri

Akış katmanının verisi bir istek metni değil, bir tablodur. CICFlowMeter aracı ağdan kaydedilen paketleri, kaynak ve hedef adresi, kaynak ve hedef portu ve protokolü aynı olan çift yönlü akışlara toplar ve her akış için bir satır yazar. Satırda süre, iki yöndeki paket ve bayt sayıları, paket boyu istatistikleri, paketler arası süreler ve TCP bayrak sayıları gibi 76 istatistik ile akışın etiketi bulunur. Yiğit'in kullandığı kümelerin hepsi bu aracın şemasıyla yayımlanmıştır. Bu yüzden 76 istatistik ve taşıma protokolünden oluşan 77 özellik her kümede vardır. Çizelge 3.4 indirdiğimiz dört kümeyi gösterir.

Çizelge: Akış katmanı için indirilen bütün veri kümeleri {cols=2.4,2.6,4.6,2.6,2.8}
| Veri kümesi | Yayımlayan, kayıt tarihi | İçerik | Rolü | Boyut |
|---|---|---|---|---|
| CIC-IDS2017, düzeltilmiş sürüm [10], [11] | CIC, 3-7 Temmuz 2017; düzeltme DistriNet (KU Leuven), 2021 | Laboratuvar ağında 5 günlük trafik; DoS, DDoS, FTP ve SSH kaba kuvvet, web saldırıları, sızma, port taraması, botnet, Heartbleed | 1. adımda eğitim ve test; sonraki adımlarda ve birleşik sistemde yalnızca test | 2.099.976 akış; tekilleştirmeden sonra 1.712.807 (289.549 saldırı, %16,9) |
| CSE-CIC-IDS2018 [21], [22] | CSE ve CIC, 14 Şubat-2 Mart 2018 | AWS üzerinde kurulan bir ağda 10 günlük trafik; 2017 ile büyük ölçüde aynı saldırı aileleri | Beş akış uzmanının eğitim kaynağı | 10 CSV dosyası, yaklaşık 37 GB, yaklaşık 63 milyon akış |
| CIC-UNSW-NB15 [23], [24] | UNSW Canberra, 2015; akışları CICFlowMeter ile yeniden çıkarılmış sürüm | Başka bir laboratuvarda 22 Ocak ve 17-18 Şubat 2015 trafiği; Exploits, Fuzzers, DoS, Reconnaissance, Generic, Shellcode, Backdoor, Analysis ve Worms aileleri | 1. ve 2. adımda ortamlar arası deney | 3.540.241 akış; tekilleştirmeden sonra 1.903.290 (80.047 saldırı, %4,2) |
| CIC-DDoS2019 [25] | CIC, 2019 | Neredeyse tamamı DDoS olan trafik | Kullanılmadı | Yaklaşık 70 milyon akış |

Yiğit, CIC-IDS2017 için Engelen ve arkadaşlarının düzelttiği sürümü kullandı [11]. Bu ekip özgün kümedeki akış çıkarma hatalarını düzeltilmiş bir CICFlowMeter ile giderdi ve akışları yeniden etiketledi. Saldırı aracının çalıştığı ama saldırının gerçekleşmediği akışlar bu sürümde "Attempted" (denenmiş) etiketi taşır. Yiğit'in deneylerinde denenmiş akışlar da saldırı sayılır. Çizelge 3.5, kümenin günlerini gösterir. Pazartesi günü yalnızca normal trafik vardır, bu yüzden bu gün yalnızca yanlış alarmı ölçer. Salı günü FTP ve SSH kaba kuvvet, Çarşamba günü DoS saldırıları vardır. Web saldırıları yalnızca Perşembe günündedir.

Çizelge: CIC-IDS2017 günleri (tekilleştirilmiş akışlar)
| Gün | Akış | Saldırı | Saldırı türleri | HTTP içeren akış | HTTP isteği |
|---|---|---|---|---|---|
| Pazartesi, 3 Temmuz | 350.405 | 0 | Yok, yalnızca normal trafik | 25.265 | 50.380 |
| Salı, 4 Temmuz | 296.842 | 6.972 | FTP-Patator 3.972, SSH-Patator 2.961, denenmiş 39 | - | - |
| Çarşamba, 5 Temmuz | 459.363 | 177.067 | DoS Hulk 158.449, GoldenEye 7.567, Slowloris 3.592, Slowhttptest 1.730, Heartbleed 11, denenmiş 5.718 | - | - |
| Perşembe, 6 Temmuz | 259.882 | 6.875 | Sızma ve port taraması 4.738, web kaba kuvvet 73, XSS 18, SQL enjeksiyonu 13, denenmiş web saldırısı 1.952, sızma 81 | 21.435 | 53.339 |
| Cuma, 7 Temmuz | 346.315 | 98.635 | DDoS 95.144, port taraması 1.572, botnet 736, denenmiş botnet 1.183 | 67.696 | 145.137 |
| Toplam | 1.712.807 | 289.549 | | 114.396 | 248.856 |

Akış tablosunda isteklerin metni yoktur. Bütün sistemi denemek için Yiğit, Pazartesi, Perşembe ve Cuma günlerinin paket kayıtlarını (PCAP) Zeek ile işledi [26]. Zeek her HTTP isteğinin yöntemini, hedefini, başlıklarını ve gövdesini yazar. Yiğit bu istekleri iki adres, iki port, protokol ve zaman üzerinden CSV dosyasındaki akışlarla eşleştirdi ve HTTP modellerinin okuduğu ortak biçime çevirdi. Akış özellikleri her zaman kümenin CSV dosyasından gelir. Paket kaydı yalnızca HTTP isteklerini çıkarmak için kullanılır. Salı ve Çarşamba günlerini yalnızca akış modelleriyle değerlendirdi. Bölüm 5.4'teki sonuçlar bu eşleştirilmiş veriden gelir.

CSE-CIC-IDS2018, CIC-IDS2017'yi hazırlayan laboratuvarın bir yıl sonra aynı araçla ve büyük ölçüde aynı saldırı araçlarıyla kaydettiği kümedir [21]. Yiğit, akışları düzeltilmiş CICFlowMeter ile yeniden üretilmiş sürümü kullandı [22]. Kümede her gün bir ya da iki saldırı ailesine ayrılmıştır. Yiğit her saldırı türünün modelini yalnızca o türün günlerinden eğitti. Pozitifler o türün saldırı akışları, negatifler aynı günlerin normal akışlarıdır. Aynı günlerdeki öteki saldırı ailelerini attı. Çizelge 3.6 her türün kaynak verisini gösterir.

Çizelge: CSE-CIC-IDS2018: saldırı türlerine göre eğitim kaynağı
| Tür | 2018 günleri | Ham akış | Tekilleştirilmiş akış | Saldırı | Normal |
|---|---|---|---|---|---|
| Kaba kuvvet (FTP, SSH) | 14 Şubat | 5.898.350 | 4.249.723 | 94.243 | 4.155.480 |
| DoS (GoldenEye, Slowloris, Hulk, Slowhttptest) | 15-16 Şubat | 12.800.368 | 9.642.899 | 1.839.623 | 7.803.276 |
| DDoS (LOIC HTTP ve UDP, HOIC) | 20-21 Şubat | 13.017.295 | 9.909.542 | 1.374.371 | 8.535.171 |
| Web saldırıları | 22-23 Şubat | 12.047.634 | 8.924.483 | 438 | 8.924.045 |
| Sızma | 28 Şubat, 1 Mart | 13.120.127 | 10.011.919 | 14.685 | 9.997.234 |
| Botnet | 2 Mart | 6.311.390 | 5.093.181 | 143.129 | 4.950.052 |

Tekilleştirme bazı ailelerde çok şey sildi. FTP kaba kuvvet akışları yalnızca 46 farklı özellik vektörüne indi, SSH kaba kuvvet ise 94.197 vektör korudu. Web saldırılarından yalnızca 438 akış kaldığı için web modeli kararlı değildir ve Yiğit onu son sisteme almadı. Yiğit son beş uzmanı bu kaynaktan küçük örneklerle eğitti: her türde bir pozitife üç negatif düşer (Bölüm 4.5).

Yiğit CIC-UNSW-NB15'i yalnızca ilk iki adımda kullandı. Özgün UNSW-NB15 kümesi UNSW Canberra'nın siber laboratuvarında kaydedilmiştir [23]. Onun kullandığı sürümde akışlar CICFlowMeter ile yeniden çıkarılmıştır [24], bu yüzden sütunları CIC-IDS2017 ile aynıdır. Aynı sütunlar aynı ölçüm anlamına gelmiyor. Bölüm 4.5, iki kümenin özellik dağılımlarının ne kadar farklı olduğunu gösterir. CIC-DDoS2019'u da indirdi ama kullanmadı [25]. Yaklaşık 70 milyon akışının neredeyse hepsi DDoS olduğu için normal trafiğe ve öteki saldırı ailelerine katkısı çok küçük olurdu.

Yiğit akış verisini her deneyden önce aynı yoldan geçirdi. Önce IP adreslerini, portları, zaman damgasını ve akış kimliğini özelliklerden çıkardı. Bu sütunları yalnızca bölme ve HTTP eşleştirmesi için tuttu, çünkü model saldırganın adresini değil davranışını öğrenmelidir. Etiketleri iki sınıfa indirdi: "BENIGN" normaldir, denenmiş olanlar dahil öteki her etiket saldırıdır. Sonra aynı 77 özellik vektörüne sahip satırları tek satıra indirdi ve etiketi çelişen grupları attı (CIC-IDS2017'de 757, UNSW'de 708 grup). CIC-IDS2017 satırlarının %18,4'ü, UNSW satırlarının %46,2'si kopyaydı. Sonsuz değerleri eksik saydı ve eksik değerleri −999 ile doldurdu, çünkü −1 bazı özelliklerde gerçek bir değerdir. 2018'den 2017'ye aktarımda, 2017 satırlarından özellik özeti 2018 kaynağında da geçenleri çıkardı. Örneğin 4 milyon akışlık bir 2018 örneklemi ile 2017 arasında 2.217 ortak özet vardı. Bunlar çıkarılmasaydı hedef verinin küçük bir parçası eğitimde de bulunurdu. Büyük tabloları DuckDB ile okudu ve Parquet dosyalarına yazdı.

## 3.3. Model Tasarımı

### 3.3.1. Problemin kurulması

HTTP katmanındaki problem denetimli bir ikili sınıflandırma problemidir. Bir örnek, isteğin bir alanıdır: alanın konumu (yol, sorgu, gövde, çerez ya da başlık), adı ve değeri. Alanda bir saldırı değeri varsa etiket 1, yoksa 0'dır. Eğitim isteklerini enjeksiyonla ürettiğimiz için saldırının hangi alanda olduğunu biliyoruz, yani alan etiketleri kesindir. Test kümelerinde ise etiket yalnızca isteğin bütünü için vardır. Bir istek, alanlarından en az biri saldırı ise saldırıdır. Bu yüzden isteğin puanı alan puanlarının en büyüğüdür:

$$ Z(istek) = max { z(alan) : istekteki puanlanan alanlar } (3.1)

v6 eğitiminde yaklaşık 1,6 milyon normal ve 208 bin saldırı alan değeri vardır. Model 531 eğitim sitesinin verisini görür. Eşik 80 doğrulama sitesinden seçilir. Test, hiç görülmemiş 81 sitede ve altı dış veri kümesinde yapılır. Şekil 3.3 bir isteğin baştan sona puanlanmasını gösterir.

![Bir isteğin puanlanması: ana sistem (v6 ve iki kural)](sekiller/sekil-3-3-istek-puanlama.png){width=11}

### 3.3.2. Özellik çıkarımı

Her değer önce normalleştirilir: URL ve HTML kodlamaları çözülür, `+` boşluk sayılır, satır sonları görünür bir işarete çevrilir ve 3 karakterden kısa değerler puanlanmaz. Sonra değerin bütün karakter 1-5-gramları sayılır. Örneğin `admin` değerinde 5 tek karakter, 4 ikili, 3 üçlü, 2 dörtlü ve 1 beşli olmak üzere 15 n-gram vardır.

Olası n-gramların sayısı çok büyük olduğu için bir sözlük tutmadık ve özetleme hilesini (hashing trick) kullandık [19]. Her n-gram MurmurHash3 özet fonksiyonuyla 1.048.576 (2 üzeri 20) sütundan birine düşer. Bu yöntem sözlük için bellek harcamaz ve eğitimde hiç görülmemiş bir n-gramı da bir sütuna yerleştirir. İki n-gramın aynı sütuna düşmesi mümkündür, ama bu genişlikte bir vektörde nadirdir. Sayım vektörü L2 normuna bölünür, böylece uzun bir değer yalnızca uzun olduğu için yüksek puan almaz. Vektörün sonuna üç tür ek özellik eklenir: alanın konumu (one-hot), değeri çözmek için gereken çözme turu sayısı ve değerin uzunluğu. Sonuçta her değer çok seyrek bir vektördür. Bir milyondan fazla sütunun en çok birkaç yüzü sıfırdan farklıdır.

### 3.3.3. Lojistik regresyon ve eğitim

Değerin vektörü x ise model önce doğrusal bir puan (logit) hesaplar, sonra bunu sigmoid fonksiyonuyla olasılığa çevirir:

$$ z = w · x + b,   p = σ(z) = 1 / (1 + exp(−z)) (3.2)

Raporda ve arayüzde "puan" dediğimiz değer z'dir, yani saldırı olasılığının log-odds değeri. Eğitim, ağırlıklandırılmış log kaybını L2 düzenlileştirmesiyle birlikte en aza indirir:

$$ L(w, b) = (1/n) Σ s · [ −y log p − (1 − y) log(1 − p) ] + (α/2) ‖w‖² (3.3)

Toplam bütün eğitim alanları üzerindedir. y alanın etiketi, s alanın örnek ağırlığıdır ve α = 1e-6'dır. Bu kayıp dışbükeydir (konveks), yani tek bir en iyi çözümü vardır. Tohumlar arasındaki fark yalnızca verinin karıştırılma sırasından gelir.

Modeli stokastik gradyan inişiyle eğittik (scikit-learn SGDClassifier [12]). Veri her geçişte karıştırılır ve küçük parçalar halinde modele verilir. Model 3 geçiş eğitilir ve son geçişteki model tutulur. Bu yöntemle bütün verinin belleğe aynı anda alınması gerekmez ve bir tohumun eğitimi işlemcide dakikalar sürer.

Örnek ağırlıkları üç kuraldan gelir. Normal trafikte aynı değer çok kez tekrarlanır. Her farklı değeri bir kez tuttuk ve c kez görülen bir değere √c ağırlık verdik. Böylece sık değerler önemini korur, ama birkaç çok yaygın değer eğitimi ele geçiremez. Saldırı tarafında hiçbir saldırı türü toplam saldırı ağırlığının %25'inden fazlasını alamaz. Bu sınır olmasa en kalabalık tür modeli kendine çekerdi. Son olarak iki sınıfın toplam ağırlığı eşitlenir. Eğitimde bir saldırı değerine yaklaşık sekiz normal değer düşer ve bu dengeleme olmasa model saldırı sınıfını küçük görürdü.

Hiperparametreleri v3'te bir ızgara aramasıyla seçtik. Üç α değerini (1e-6, 2e-6, 5e-6) ve iki normal ağırlığı (1 + ln c ve √c) aynı veri parçalarıyla birlikte eğittik ve doğrulama sonucuna göre α = 1e-6 ile √c'yi seçtik. v4'ten sonra bu ayarlar sabit kaldı.

Lojistik regresyonu ana model yapmamızın üç nedeni var. Hızlıdır, bu yüzden her değişikliği 5 tohumla ölçebildik. Seyrek ve çok boyutlu metin özellikleriyle iyi çalışır. Açıklanabilirdir: her n-gramın ağırlığı görülebildiği için bir alarmı hangi karakterlerin yükselttiği tam olarak hesaplanabilir (Bölüm 3.5). Zayıf yanı, her n-gramı tek başına değerlendirmesi ve karakterlerin sırasını en çok beş karakterlik bir pencerede görmesidir.

### 3.3.4. Eşik seçimi

Model bir puan verir, ama karar için bir eşik gerekir. Sınıfları eğitimde dengelediğimiz için olasılığın 0,5 olduğu nokta gerçek trafikte bir anlam taşımaz. Bu yüzden eşiği doğrudan yanlış alarm hedefinden seçtik: doğrulama sitelerindeki normal isteklerin %1'i eşiğin üstünde kalır. Bu hesapta her farklı değer bir kez sayılır, böylece `Accept: */*` gibi çok sık görülen tek bir değer eşiği tek başına belirleyemez. v6'nın eşiği (tohum 2026) z = 1,2164'tür ve yaklaşık 0,77 saldırı olasılığına karşılık gelir.

### 3.3.5. İki kural

Bazı saldırılar bir değer modelinin göremeyeceği yerdedir. `/.env` ya da `/.git/HEAD` gibi dosya yoklamalarında istekte hiçbir saldırı metni yoktur, saldırı istenen yolun kendisidir. Bunun için hassas yolları tanıyan küçük bir yol kuralı yazdık. İkinci kural seri nesneleri tanır. Pickle işlem kodlarını, Java akış başlığını, PHP ve .NET nesne sözdizimini okur ve tehlikeli bir sınıf ya da çağrı görürse alarm verir. Kural hiçbir nesneyi çalıştırmaz, yalnızca yapısını okur. Ana sistem "v6 VEYA yol kuralı VEYA seri nesne kuralı" şeklindedir.

### 3.3.6. Tuna'nın el yapımı özellik modeli ve ortak model

Tuna'nın modeli lojistik regresyondan farklı bir yol izler. Değerin metnini doğrudan öğrenmek yerine değerden, insanın seçtiği sayısal özellikleri çıkarır. Her alan değeri için 78 özellik hesaplanır: değerin uzunlukları ve çözme turu sayısı, alanın konumu, 30 saldırı karakterinin ve `--`, `/*`, `../`, `${` gibi 14 çok karakterli işaretin sayıları, kontrol karakterleri, harf, rakam ve sembol payları, entropi, en uzun sembol dizisi, sözcük sayıları, biçim işaretleri (yalnız rakam, onaltılık, base64, UUID, e-posta, tarih, URL, yol) ve altı küçük anahtar kelime ailesi (SQL, HTML ve JavaScript, kabuk, dosya yolları, JNDI ve şablon, LDAP ve XPath).

Bu özellikler üzerinde histogram tabanlı bir gradyan artırma sınıflandırıcısı (HistGradientBoosting [12]) eğitilir. Gradyan artırma karar ağaçlarını sırayla ekler. Her yeni ağaç, o ana kadarki modelin log kaybının gradyanına uyarlanır, yani öncekilerin hatalarını düzeltir. Histogram yöntemi her özelliği en çok 255 kutuya ayırır ve bölme noktası aramayı hızlandırır. Ağaç modeli, özellikler arasındaki etkileşimleri (örneğin "kısa değer ve çok sembol") kendisi öğrenir. Lojistik regresyon bunu ancak n-gram katkılarının toplamıyla yapabilir.

Bu modeli Tuna'nın dalından aldık ve v6'nın eğitim verisi üzerinde yeniden eğittik (öğrenme oranı 0,1, en çok 127 yaprak, L2 1,0, erken durdurma). Böylece iki model aynı veriyi gördü. Ortak modelde bir alanın puanı, v6 puanı ile Tuna'nın model puanının (log-odds) ortalamasıdır. Bu birleşim, Tuna'nın kendi dalında en iyi bulduğu yöntemdir (Bölüm 4.4).

### 3.3.7. Karşılaştırma denemesi: byte düzeyinde CNN

Lojistik regresyonun sırayı görmemesinin ne kadar kayıp olduğunu görmek için aynı veriyle küçük bir evrişimli sinir ağı (CNN) da eğittik. Ağ değerin baytlarını okur, genişliği 3, 5 ve 7 olan evrişim filtreleriyle kalıp arar ve lojistik regresyondaki gibi bir logit puanı üretir. Böylece eşik yöntemi ve değerlendirme iki model için aynı kaldı. Ağın yaklaşık 400 bin parametresi var ve eğitimi ekran kartında 12 dakika sürdü. CNN bu projede yalnızca bir karşılaştırma denemesidir. Sonucunu Bölüm 5.2'de kısaca veriyoruz.

### 3.3.8. Yiğit'in akış modelleri

Akış katmanının girdisi, CICFlowMeter'ın her akış için hesapladığı 76 istatistik ve taşıma protokolüdür, toplam 77 özellik. Bunlar süre, iki yöndeki paket ve bayt sayıları, paket boyu istatistikleri, paketler arası süreler, bayrak sayıları ve başlangıç pencere boyutları gibi değerlerdir. IP adresleri, portlar ve zaman damgaları özellik olarak kullanılmaz, çünkü model saldırganın adresini değil davranışını öğrenmelidir.

Katmanda her saldırı ailesi için ayrı bir ikili sınıflandırıcı (uzman model) vardır: DDoS için karar ağacı, DoS, botnet ve sızma için HistGradientBoosting, kaba kuvvet için gradyan artırma. Her uzman yalnızca kendi ailesinin akışlarını aynı günlerin normal akışlarından ayırmayı öğrenir. Her model bir akışa 0 ile 1 arasında bir olasılık verir ve modellerden biri 0,5'i geçerse akış katmanı alarm verir. Bu eşik sınıflandırıcının kendi karar sınırıdır ve Yiğit onu CIC-IDS2017 üzerinde ayarlamadı. Raporlanan karar alarmların birleşimidir (VEYA). Yiğit ikinci bir yol olarak olasılıkları gürültülü VEYA (noisy-OR) ile de birleştirdi:

$$ p(birleşik) = 1 − (1 − p(akış)) · (1 − p(metin)) (3.4)

Burada p(akış) uzmanların verdiği en büyük olasılık, p(metin) ise akıştaki HTTP isteklerinin en büyük olasılığıdır. Formül iki kaynağın bağımsız kanıt verdiğini varsayar. Metin olasılıkları CIC-IDS2017'de kalibre edilmediği için ana sonuç alarm birleşimidir. Uzmanların nasıl seçildiği Bölüm 4.5'te anlatılır. Çizelge 3.7 projedeki modelleri özetler.

Çizelge: Projedeki modeller
| Model | Üye | Girdi | Yöntem | Rolü |
|---|---|---|---|---|
| v6 ve iki kural | Efe | HTTP alan değeri | Lojistik regresyon, karakter n-gram | Ana HTTP sistemi |
| Byte CNN | Efe | HTTP alan değeri | Evrişimli sinir ağı | Karşılaştırma denemesi |
| El yapımı özellik modeli | Tuna | HTTP alan değeri | 78 özellik, gradyan artırma | Karşılaştırma |
| Ortak model | Ekip | HTTP alan değeri | v6 ve Tuna puanlarının ortalaması | Grubun ortak deneyi |
| Beş akış modeli | Yiğit | 77 akış özelliği | Karar ağacı ve gradyan artırma | Akış katmanı |

## 3.4. Değerlendirme Tasarımı

Sonuçları iki oranla veriyoruz. Saldırı sınıfı pozitif sayılır. DP doğru pozitif (bulunan saldırı), YN yanlış negatif (kaçırılan saldırı), YP yanlış pozitif (yanlış alarm) ve DN doğru negatif sayısıdır:

$$ Tespit oranı = DP / (DP + YN),   Yanlış alarm oranı = YP / (YP + DN) (3.5)

Tespit oranı duyarlılık (recall) ile aynıdır. Doğruluk (accuracy) kullanmadık, çünkü saldırının az olduğu bir kümede hiç alarm vermeyen bir model bile yüksek doğruluk alır. Saldırıları ne kadar iyi sıraladığını eşikten bağımsız ölçmek için ROC eğrisinin altındaki alanı (ROC AUC) da hesapladık. Bir alarmın gerçek olma olasılığı ise kesinliktir (precision):

$$ Kesinlik = DP / (DP + YP) (3.6)

Kesinlik saldırıların payına çok bağlıdır. Saldırıların payı %0,77 iken tespit oranı %99 ve yanlış alarm oranı %1 olan bir modelin kesinliği yalnızca %43'tür. Yanlış alarm oranı %0,39'a inince kesinlik %66'ya çıkar. Bu yüzden yanlış alarm oranındaki küçük farklar bizim için tespit oranındaki farklar kadar önemlidir.

Değerlendirmede en çok dikkat ettiğimiz nokta, test kümelerinin hiçbir seçim yapmamasıydı. Bütün eşikler doğrulama sitelerinin normal isteklerinden gelir. Görülmemiş 81 sitenin enjekte edilmiş istekleri yalnızca bir koruma ölçütüdür: yeni bir değişiklik burada yanlış alarmı belirgin biçimde artırırsa tutulmaz.

Tek bir eğitim çalıştırmasının yanıltıcı olabileceğini erken öğrendik. v3'ü yanlışlıkla iki kez eğittiğimizde doğrulama sonucu neredeyse aynı kaldı (%98,45 ve %98,61), ama ModSec-WP tespiti %82,5'ten %91,9'a çıktı. O günden sonra her değişikliği 5 tohumla (2026-2030) eğittik. Bir etkiye ancak 5 tohumun en az 4'ü aynı yönde ise ve ortalama fark tohumlar arasındaki normal oynamadan büyükse "belirgin" dedik. Karar kuralını her çalıştırmadan önce betiğe yazdık, böylece sonucu gördükten sonra kuralı değiştiremedik.

## 3.5. Arayüz Tasarımı

Modelin nasıl karar verdiğini göstermek için Lorica Lab adında küçük bir web arayüzü tasarladık. Arayüzün üç sayfası var. "İstek Dene" sayfasında kullanıcı ham bir HTTP isteği yazar ya da hazır örneklerden birini seçer. Sayfa isteği alanlara ayırır, her alanın puanını gösterir ve ana sistemin kararını SALDIRI ya da NORMAL olarak verir. "Veri" sayfası veri kümelerini tanıtır ve test kümelerinden rastgele bir normal ya da saldırı isteği alıp aynı biçimde puanlar. "Sonuçlar" sayfası bu raporun çizelgelerini ve grafiklerini etkileşimli olarak gösterir.

Arayüz, değerlendirmede kullandığımız puanlama kodunu doğrudan çağırır. Bu yüzden arayüzdeki puanlar çizelgelerdeki puanlarla aynı hesaptan gelir. Karar da raporla aynıdır: v6 puanı eşiği geçerse ya da iki kuraldan biri eşleşirse istek saldırı sayılır. Tuna'nın modeli ve ortak model yalnızca karşılaştırma sütunu olarak görünür.

Arayüzün en önemli parçası açıklamadır. Lojistik regresyon doğrusal olduğu için bir değerin puanı katkıların toplamı olarak tam yazılabilir:

$$ z = Σ w(g) · c(g) / ‖c‖ + (ek özelliklerin katkısı) + b (3.7)

Burada g değerdeki bir n-gram, c(g) o n-gramın değerde kaç kez geçtiği, ‖c‖ sayım vektörünün uzunluğu ve w(g) modelin o n-grama verdiği ağırlıktır. Arayüz her n-gramın katkısını hesaplar ve katkıyı n-gramın kapsadığı karakterlere paylaştırır. Puanı saldırıya doğru iten karakterler turuncu, normale doğru itenler mavi boyanır. Katkıların toplamının modelin kendi puanına eşit olduğunu (0,0001 farkla) bir test denetler. Açıklama modelin kendi hesabıdır ve bir yaklaşım kullanmaz. CNN gibi doğrusal olmayan bir modelde aynı açıklamayı ancak yaklaşık yöntemlerle verebilirdik.

Arayüz yalnızca bu bilgisayardan (127.0.0.1) açılır. Yazılan isteği hiçbir sunucuya göndermez, yalnızca metni puanlar. Kullanıcının yazdığı metin sayfaya basılmadan önce HTML kaçışından geçer.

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
| `ui/` | Lorica Lab web arayüzü ve başlatma betiği |
| `docs/` | Ders raporu, sonuç belgeleri ve bu rapor |
| `tests/` | 368 otomatik test |

## 4.2. Veri Hattı ve Eğitim

Her veri kümesi için bir dönüştürücü yazdık. Dönüştürücü ham veriyi okur, ortak biçime çevirir ve çıktı klasörüne sayıları ve dosya özetlerini içeren bir `manifest.json` yazar. Böylece herkes veriyi yeniden üretip aynı sonucu aldığını kontrol edebilir. İndirilen veriyi güvenilmeyen girdi saydık: Python'u her zaman yalıtılmış kipte (`-I`) çalıştırdık ve modelleri yalnızca depodaki dosyalardan yükledik.

Eğitim verisi 56,9 milyon alandan oluşur. 5 tohumlu çalıştırmaları karşılanabilir kılmak için özellik önbelleği kurduk: bir değerin n-gram vektörü bir kez hesaplanır ve sonraki çalıştırmalar onu diskten okur.

## 4.3. Ana Modelin Geliştirilmesi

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

Şekil 4.1, altı test kümesindeki tespit oranının sürümlere göre değişimini gösterir. Bu grafikte yalnızca modelin ve yol kuralının sonucu vardır, seri nesne kuralı dahil değildir. ModSecurity kayıtlarındaki v3 sıçraması yol kuralından, SR-BH'deki v3 tepesi ve v4 düşüşü aşağıda anlattığımız kısa yoldan gelir.

![Sürümlere göre test kümelerindeki tespit oranı (tohum 2026, yol kuralıyla)](sekiller/sekil-4-1-surumler.png){width=13}

Bu süreçte en öğretici olay v4 öncesinde yaşandı. v3, SR-BH saldırılarının %72'sini buluyordu. Alarmın kaynağı olan alanları okuduğumuzda, değeri `http://www.example.com` gibi bir adres olan normal bir WordPress yorum çerezinin, bulunan 373.896 saldırının 195.600'ünde en yüksek puanlı alan olduğunu gördük. Eğitim verisinde neredeyse hiç normal `http://` adresi yoktu ve model "çerezde http:// varsa saldırıdır" kısa yolunu öğrenmişti. Normal adresleri ekleyince SR-BH tespiti %72,1'den %42,3'e, yanlış alarm ise %3,90'dan %0,31'e düştü. Düşük sayı dürüst olanıydı. ROC AUC bu sorunu hiç göstermemişti. Sorunu gösteren, alan düzeyinde çalışan modelin alarmın kaynağını söyleyebilmesiydi.

v3'te birçok değişikliği birlikte yaptığımız için hangisinin işe yaradığını bir ablasyon çalışmasıyla ölçtük. Her çalıştırmada v3'ün bir değişikliğini kapattık ve aynı 5 tohumla yeniden eğittik. Etki, v3'ün sonucundan kapalı çalıştırmanın sonucu çıkarılarak hesaplanır (Çizelge 4.3).

Çizelge: v3 değişikliklerinin ablasyonu (5 tohum ortalaması)
| v3 değişikliği | Karar | Belirgin etki |
|---|---|---|
| Takas değerleri | Yardımcı | ModSec-WP tespiti +7,34 puan |
| Saldırı türü sınırı (%25) | Yardımcı | ModSec-WP tespiti +4,18 puan |
| α = 1e-6 | Yardımcı ve zararlı | ModSec-WP tespiti +3,13 puan; ECML'de daha düşük AUC |
| Farklı değer eşiği | Yardımcı | Üç test kümesinde daha az yanlış alarm |
| `http://` adres değerleri | Biraz yardımcı | ModSec-WP ve ATRDF'de daha az yanlış alarm |
| Yol kuralı | Yardımcı, bedeliyle | ModSecurity kayıtları +64,93, CSIC +4,95 puan; ECML yanlış alarmı +2,30 puan |
| base64 çözme | Biraz zararlı | SR-BH (X-WAD) AUC −0,0136 |
| Çözme turları, uzunluk, √c ağırlığı | Tek başına ölçülebilir etki yok | – |

Hiçbir tek değişiklik ECML'deki yüksek yanlış alarmı açıklamadı. Takas değerleri, √c ağırlığı ve α = 1e-6 birlikte kapatıldığında ise etki tek tek etkilerin toplamından çok büyük çıktı: doğrulama tespiti %98,37'den %91,20'ye, ECML yanlış alarmı %11,11'den %1,38'e indi. Bu üç değişiklik birbirinin yerini tutuyor. Biri açık kaldığında doğrulama eşiği düşük kalıyor, bu yüzden tek tek kapatıldıklarında etkileri küçük görünüyor. ECML yanlış alarmını bu ayarlarla değil, v4 ve v5'teki veri düzeltmeleriyle düşürmeye karar verdik.

Bazı fikirler işe yaramadı ve onları tutmadık. Her konum için ayrı eşik (B2) ECML yanlış alarmını %10,9'dan %73,7'ye çıkardı. Uzun değerleri parçalara bölmek (B3) kazanç getirmedi. Seri nesne örnekleriyle eğitim de başarısız oldu: model nesne biçimini değil, ATRDF saldırılarının neredeyse hepsinde geçen `builtins.eval` sınıf adını öğrendi. Bu yüzden bu örnekleri çıkardık ve yerine Bölüm 3.3.5'teki yapısal kuralı yazdık. v6'nın bir bedeli de oldu: doğrulama yanlış alarmı her tohumda arttı (ortalama %0,92'den %2,01'e). Yazılı kural v6'yı tuttu ve bu uyarıyı bütün belgelere ekledik.

## 4.4. Tuna'nın Modelinin Geliştirilmesi

Tuna kendi dalında farklı bir sırayla çalıştı. Grubun ilk planı bütün veri kümelerini modelden önce hazırlamaktı. Tuna ise önce az veriyle uçtan uca çalışan bir model kurdu, sonra veri ekledi ve modeli geliştirdi. İşi sekiz aşamalı bir yol haritasına bağladı ve her aşamayı önceden yazdığı bir "bitti" ölçütüyle kapattı.

Tuna'nın ana ölçütü bizimkinden farklıdır. Her test kümesinin eşiği o kümenin kendi normal isteklerinde %1 yanlış alarma göre ayarlanır ve tespit bu eşikte ölçülür. Bu ölçüt modelleri adil biçimde karşılaştırır, ama gerçek bir sistemin tek bir eşiği olduğu için eşiğin bir kümeden ötekine taşınıp taşınmadığını göstermez. Tuna bu yüzden doğrulama eşiğini değiştirmeden uyguladığı sonuçları da ayrıca raporladı. Bu bölümdeki sayıları Tuna'nın ölçütüyle veriyoruz. Bunlar Bölüm 5'teki sayılarla doğrudan karşılaştırılamaz.

Tuna ilk dört aşamada değer çıkarıcıyı, ilk veriyi (open-appsec projesinin yaklaşık 150 sitesi ve beş saldırı kaynağı), enjeksiyon ve takas isteklerini ve temel modeli kurdu. Enjeksiyon için Tuna bir yapay iz denetimi (artifact probe) ekledi. Yalnızca içerik dışı özellikleri (değer uzunluğu, konum, kodlama biçimi, eklenen alan) gören bir model, takas isteklerini normal isteklerden ayıramamalıydı. Ölçüt ROC AUC'nin 0,6'nın altında kalmasıydı ve sonuç 0,499 çıktı. Temel model, bizimkine benzer bir karakter 1-5-gram lojistik regresyonudur.

Aşama 5'te Tuna modeli altı test kümesinin hepsinde ölçtü. Model, parametre değerindeki klasik enjeksiyonları iyi buldu (ModSec-WP'de %96,1), ama saldırı karakteri taşımayan saldırılarda neredeyse kördü. CSIC'teki 25.065 saldırının yalnızca 6.660'ı saldırı karakteri içerir ve model CSIC'te %16,4'te kaldı. Tuna burada bir tanı deneyi yaptı: CSIC'in normal eğitim trafiğini eğitime ekledi. Tespit yalnızca 2 puan arttı ve ROC AUC düştü. Buradan CSIC sorununun tanımadık normal trafikten değil, modelin saldırı olarak göremediği saldırılardan geldiği sonucunu çıkardı.

Aşama 7'de Tuna saldırı verisini genişletti. SecLists ve PayloadsAllTheThings listelerinden 61.793 değer ekledi ve bunların 40.379'u yeniydi. Elle okuduğu örneklerden sonra dört dosyayı çıkardı. Bu aşamadaki önemli bulgu kısa değerlerdi. Tek karakterlik bir değerin tek bir özelliği vardır ve puanı o karakterin ağırlığına eşittir. ECML'in normal trafiğinde sık görülen tek başına `)` değeri yaklaşık 12 puan alıyor ve ECML eşiğini belirliyordu. 3 karakterden kısa değerleri puanlamamak ECML tespitini %42,4'ten %75,3'e çıkardı. Biz de aynı kuralı v2'de kendi yolumuzla bulmuştuk (Çizelge 4.2).

Aşama 6'da el yapımı özellikler ve gradyan artırma geldi. Tuna 8 ayarlık bir ızgara (öğrenme oranı 0,05 ve 0,1; 31 ve 127 yaprak; L2 0 ve 1) denedi. Erken durdurmayı eğitim verisinin %10'unda yaptı ve seçimi doğrulamada %0,1 yanlış alarmdaki tespite göre yaptı. Üç modeli karşılaştırdı (Çizelge 4.4). M1 yalnızca el yapımı özellikleri kullanır. M2 bunlara lojistik regresyon puanını da ekler (yığınlama, stacking). Üçüncüsü, M1'in yolda daha çok saldırı görerek eğitilmiş bir sürümüdür ve kazanç getirmedi.

Çizelge: Tuna'nın aşama 6 modelleri (kümenin kendi eşiğinde, %1 yanlış alarmda tespit)
| Küme | Aşama 7 (n-gram) | M1 (el yapımı) | M2 (yığınlama) |
|---|---|---|---|
| Enjekte test | %98,1 | %98,8 | %99,4 |
| Takas farkı, puan (sınır 2) | 0,23 | 1,40 | 5,65 (geçmedi) |
| ModSec-WP | %95,7 | %96,0 | %93,9 |
| ECML/PKDD 2007 | %75,3 | %67,6 | %73,3 |
| ATRDF | %41,4 | %55,4 | %40,1 |
| CSIC 2010 | %18,4 | %28,4 | %22,7 |

M1 dış trafikte en iyi modeldi: CSIC'te 10, ATRDF'de 14 puan kazandı. ATRDF'deki uzaktan komut çalıştırma saldırılarında tespit %74'ten %100'e, günlük sahteciliğinde %0'dan %65'e çıktı, çünkü kontrol karakterleri artık bir özellikti. ECML'de ise kaybetti, çünkü ECML'in sembol dolu normal değerleri el yapımı özelliklere saldırı gibi görünür. M2 enjekte kümede en iyisiydi ama takas denetimini geçemedi. Yığınlanan lojistik regresyon puanı üzerinden enjeksiyon düzenimizi öğrenmişti ve Tuna bu yüzden M2'yi reddetti. M1'in bir sorunu daha vardı: doğrulamada seçilen eşik değiştirilmeden uygulandığında ECML'de normal isteklerin %55,5'inde, ModSec-WP'de %17,8'inde alarm veriyordu.

Aşama 6b'de Tuna seçim yöntemini değiştirdi. Enjekte doğrulama kümesine göre seçim, kendi enjeksiyon düzenimize uyan modeli ödüllendiriyordu. M2'nin başına gelen buydu. Tuna bunun yerine veri kümesi dışarıda bırakma (leave-one-dataset-out) yöntemini kullandı. ECML, CSIC ve ATRDF'yi eğitim, seçim ve test parçalarına (%60 / %20 / %20) böldü. Her katlamada bir kümeyi dışarıda bıraktı ve modeli, dışarıda kalan kümenin seçim parçasındaki tespite göre seçti. Kazanan, lojistik regresyon (alfa 1e-6) ile gradyan artırma modelinin (öğrenme oranı 0,1, 31 yaprak, L2 1) puan ortalaması oldu. Her birleşim her tek modelden iyiydi. Görmediği test parçalarında birleşim ECML'de %84,3, CSIC'te %26,8, ATRDF'de %52,0 buldu. Bu, aynı bölmede yeniden eğitilen aşama 7 tarifine göre 9, 6 ve 12 puanlık bir kazançtır. Çizelge 4.4'teki aşama 7 sayıları başka bir bölmeden geldiği için bu farklarla doğrudan karşılaştırılamaz. İki model birbirinin kaçırdığını buluyordu: n-gram modeli ECML'deki LDAP ve XPath saldırılarını, el yapımı özellikler ATRDF'deki komut çalıştırmayı ve günlük sahteciliğini buldu.

Aşama 6c'de Tuna daha çeşitli normal değerler (536 site daha ve 27.633 üretilmiş "zor ama zararsız" değer) denedi, ama hiç eğitilmemiş kümelerde kazanç görmediği için onları benimsemedi.

Aşama 6d'de Tuna eşik sorununu siteye göre bir profille çözmeyi denedi. Model önce bir sitenin normal trafiğini etiketsiz izler. Her parametre için normal puanların 99. yüzdeliğini (q), değerlerin kaba biçimlerini (harfler a, rakamlar 0 olarak), görülen sembolleri ve uzunluk dağılımını tutar. Sonra bir değerin puanı şöyle hesaplanır:

$$ puan = model puanı − q + β · yenilik (4.1)

Yenilik, yeni bir biçimin, yeni sembollerin ve olağan dışı bir uzunluğun toplamıdır. Bu yöntemle tek bir genel eşik her kümede en çok %1,9 yanlış alarm verdi, β = 2 ile bu oran %0,8'e indi. Profilsiz modelde aynı oran ECML'de %74,4'tü. Yenilik terimi CSIC'te kümenin kendi eşiğindeki tespiti %26,8'den %61,0'a çıkardı, çünkü CSIC saldırılarının çoğu enjeksiyon değil, parametreye uymayan değerdir. Bedeli de açıktı. Takas denetimi tasarım gereği başarısız olur, çünkü parametreye yeni gelen zararsız bir değer de alarm alır. Büyük siteler uzun bir öğrenme dönemi ister: 1.000 istekle öğrenen bir profil ATRDF ve SR-BH'de %13-16 yanlış alarm verdi.

Tuna son olarak 6b ve 6d'yi hiç görülmemiş sitelerin kayıtlı trafiğinde sınadı. Bunun için open-appsec projesinin, 6b modelinin ve 6d'nin 4,17 genel eşiğinin hiç görmediği 535 sitesini kullandı (yaklaşık 400 bin istek, hepsi normal trafik). Bu siteler open-appsec'in 692 sitesinin bir parçasıdır ve çoğu v6'nın eğitim sitelerindendir. Bu yüzden ölçüm yalnızca Tuna'nın modelleri için geçerlidir. Her sitenin trafiğinin ilk yarısını öğrenmeye, ikinci yarısını puanlamaya ayırdı. 6d ilk yarının 100, 1.000 ya da bütün istekleriyle öğrendi. 6b ise ya doğrulama eşiğini ya da sitenin ilk yarısında %1 yanlış alarma göre seçilen kendi eşiğini kullandı. Bütün satırları aynı ikinci yarıda puanladı. Bölümün öteki sayılarından farklı olarak burada hiçbir eşiği puanlanan isteklerden seçmedi, yani bu ölçüm gerçek bir sistemin karşılaşacağı duruma daha yakındır. Bu siteler de birer tarayıcı oturumundan oluşur (Bölüm 6.2). Bu sitelerde saldırı olmadığı için ölçüm yalnızca yanlış alarmı gösterir (Çizelge 4.5).

Çizelge: Hiç görülmemiş 535 sitede yanlış alarm (yalnız normal trafik)
| Model ve eşik | Bütün istekler | Ortanca site | %5'i aşan site |
|---|---|---|---|
| 6b, doğrulama eşiği | %3,8 | %0,24 | 51 |
| 6b, sitenin kendi %1 eşiği | %1,8 | %0,93 | 39 |
| 6d, 100 istekle öğrenme | %15,3 | %4,0 | 242 |
| 6d, 1.000 istekle öğrenme | %6,1 | %1,3 | 133 |
| 6d, ilk yarının tamamıyla öğrenme | %4,5 | %1,2 | 125 |

535 sitenin 422'sinde ilk yarı 1.000 istekten kısadır. Bu sitelerde 6d bütün ilk yarıyla öğrenir, bu yüzden 1.000 istekli satır son satıra yakındır.

Sonuç 6d için olumsuz oldu. En uzun öğrenme döneminde bile 6d isteklerin %4,5'inde alarm verdi ve 125 sitede %5'i aştı. Siteye göre eşikli 6b ise %1,8'de kaldı. Hiç kullanılmamış altı büyük sitede de siteye göre eşikli 6b her sitede %1'in altında kalırken 6d tiktok'ta %7,3'e, forever21'de %85'e çıktı. Alarmların çoğu, öğrenme döneminde görülmemiş sayfalara ait Referer adreslerinden, JSON analitik alanlarından ve yollardan geliyordu. Öğrenmede puanı hep düşük kalan bir parametrenin q değeri de düşüktür. Bu yüzden puanı biraz daha yüksek ve biçimi yeni olan zararsız bir değer, kaydırma ve yenilik terimiyle genel eşiği geçiyordu. Tuna bunu test kümelerinde görmemişti, çünkü o kümelerde parametreler kararlıdır. Tuna'nın dalının son önerisi bu nedenle 6d değil, siteye göre eşikli 6b'dir. 6d'nin kaydırma kuralı, örneğin kaydırmayı sınırlayarak ya da adres değerli parametreleri yenilik teriminden çıkararak yeniden tasarlanmadan kullanılmamalıdır.

Tuna modellerini kesinlikle de ölçtü. İsteklerin %1'inin saldırı olduğu bir trafikte, kümenin kendi %1 yanlış alarm noktasında kesinlik yalnızca 0,13–0,57'dir, yani alarmların yarısı ya da daha fazlası yanlıştır. Aşama 7'nin CSIC sonucu bu aralığın dışındadır: orada birçok normal istek eşikle aynı puanı aldığı için "%1" eşiği aslında hiç yanlış alarm vermez ve kesinlik 1,0 çıkar. %0,1 yanlış alarm noktasında kesinlik SR-BH dışındaki kümelerde 0,70–1,00'e çıkar (SR-BH'de 0,21–0,53). Bu, Bölüm 3.4'teki sonuçla aynıdır: insanlara alarm gönderen bir sistem için %0,1 daha kullanışlı bir işletim noktasıdır.

Birleşik dalda biz Tuna'nın 78 özelliğini ve gradyan artırma modelini kodumuza taşıdık ve v6'nın eğitim verisi üzerinde yeniden eğittik (Bölüm 4.6). Böylece iki model aynı veriyi gördü ve onları aynı eşik yöntemiyle karşılaştırabildik. Profili taşımadık, çünkü verimizde her site için yalnızca bir tarayıcı oturumu vardır ve profili gerçek kullanıcı trafiğiyle ölçemezdik. Çizelge 4.5'teki sonuç da bu kararı destekler.

## 4.5. Yiğit'in Akış Modellerinin Geliştirilmesi

Yiğit'in sorusu baştan beri şuydu: bir ağ ortamında eğitilen bir akış modeli, etiketini hiç görmediği başka bir ortamda güvenilir midir? Çalışma bu soruyu beş adımda yanıtladı ve her adım bir sonrakinin tasarımını değiştirdi.

İlk adımda Yiğit CIC-IDS2017 ve CIC-UNSW-NB15'i aynı CICFlowMeter şemasıyla birleştirdi ve 150 ağaçlı bir rastgele orman (random forest) eğitti. Ayarlar en çok 25 derinlik, yaprak başına en az 50 örnek ve dengeli sınıf ağırlığıydı (balanced_subsample). Eğitimden önce tekilleştirme yaptı: aynı 77 özellik vektörüne sahip satırları tek satıra indirdi ve etiketi çelişen grupları attı. Tekilleştirme CIC-IDS2017'den 387.169, UNSW'den 1.636.951 satırı çıkardı. Bu yapılmasaydı neredeyse aynı satırlar hem eğitimde hem testte bulunur ve bütün sonuçlar iyimser çıkardı. Ön işlemede sonsuz değerleri eksik saydı ve eksik değerleri −999 ile doldurdu, çünkü −1 bazı özelliklerde gerçek bir değerdir. Olasılıkları doğrulama kümesinde isotonic regresyonla kalibre etti ve eşiği doğrulamada en iyi F1'e göre seçti.

Aynı dağılım içinde sonuç güçlüydü (Çizelge 4.6). Ama model bir veri kümesinde eğitilip ötekinde test edildiğinde (LODO) ROC AUC 0,5'in altına düştü. Model hedef ortamdaki saldırıları rastgeleden kötü sıralıyordu.

Çizelge: Yiğit'in ilk rastgele orman deneyleri
| Protokol | Eğitim → test | ROC AUC | F1 | Yanlış alarm |
|---|---|---|---|---|
| Kronolojik | her dosyanın ilk %70'i → son %15'i | 0,997 | 0,900 | %1,40 |
| Günler arası | 2017 Pzt-Çar, UNSW 22 Ocak → 2017 Cuma, UNSW 18 Şubat | 0,965 | 0,834 | %6,49 |
| LODO | UNSW → CIC-IDS2017 Cuma | 0,492 | 0,000 | %2,02 |
| LODO | CIC-IDS2017 → UNSW 18 Şubat | 0,400 | 0,085 | %63,34 |

İkinci adım bu çöküşün nedenini aradı. Etiket kullanmadan yalnızca 77 özelliğe bakan bir model, bir akışın hangi veri kümesinden geldiğini ROC AUC 1,0000 ile ayırdı (adversarial validation). Yani iki ortamın ölçümleri baştan farklıydı: örneğin geri yöndeki başlık uzunluğunun medyanı bir kümede 16, ötekinde 640'tı. 77 özelliğin 24'ünün saldırıyla ilişkisi iki kümede ters yöndeydi. CIC-IDS2017'de DoS ve DDoS saldırıları normal trafikten büyük paketler üretir, UNSW'de Exploits ve Fuzzers saldırıları küçük paketler. Model "büyük paket saldırıdır" kuralını öğrenmişti ve bu kural UNSW'de ters çalıştı. Lojistik regresyon ve yalnızca normal akışlarla eğitilen tek sınıflı bir model (EFC) de aynı yerde başarısız oldu. Yani sorun ağaç modeline değil, veriye özgüydü.

Üçüncü adımda Yiğit soruyu daha adil bir çifte taşıdı: aynı laboratuvarda, aynı araçla, bir yıl arayla kaydedilmiş CSE-CIC-IDS2018'den CIC-IDS2017'ye. Bu kez her saldırı türü için ayrı bir model eğitti. Pozitifler o türün 2018 akışları, negatifler aynı günlerin normal akışlarıydı. 2017 satırlarından, 2018 kaynağıyla aynı özellik özetini taşıyanları çıkardı. İlk sonuçlar karışıktı. DoS (ROC AUC 0,937) ve sızma (0,980) modelleri iyi sıraladı, ama DDoS ve kaba kuvvet modelleri tam 0,5'te, yani rastgele düzeyde kaldı.

Dördüncü adım bunun nedenini buldu: eğitim hacmi. Aynı DDoS modeli 250.000 yerine 5.000 pozitifle eğitildiğinde ROC AUC 0,500'den 0,979'a çıktı. Büyük modeller 2018 ortamının ayrıntılarını ezberliyordu. Yiğit bunu kontrollü bir taramayla ölçtü. Pozitif ve negatif oranını 1:3'te sabit tuttu, yalnızca pozitif sayısını (1.000 ile 250.000 arası) değiştirdi ve üç model ailesi denedi (Çizelge 4.7).

Çizelge: Eğitim hacmi taraması: 2017'deki DDoS akışları için ROC AUC
| Pozitif sayısı | Rastgele orman | HistGradientBoosting | Lojistik regresyon |
|---|---|---|---|
| 1.000 | 0,9933 | 0,7443 | 0,9860 |
| 5.000 | 0,9787 | 0,9998 | 0,9316 |
| 25.000 | 0,9806 | 0,9998 | 0,9813 |
| 75.000 | 0,4998 | 0,9993 | 0,9765 |
| 250.000 | 0,4998 | 0,9996 | 0,8609 |

Taramadan çıkan sonuç, genel bir "çok veri zararlıdır" kuralının olmadığıdır. Etki türe ve modele göre değişir. Rastgele orman hacme en duyarlı aileydi: 25.000'den 75.000 pozitife geçince DDoS'ta ve kaba kuvvette rastgele düzeye düştü. Lojistik regresyon en kararlı sıralayıcıydı. Tekilleştirme ağaç modelleri için zorunluydu: tekilleştirilmemiş veriyle rastgele orman ve HistGradientBoosting kaba kuvvette her hacimde rastgele kaldı. Yiğit iyi sıralamanın iyi bir eşik anlamına gelmediğini de gördü. 250.000 pozitifli HistGradientBoosting modeli DDoS'ta 0,9996 AUC aldı, ama 2018'de seçilen eşikte F1'i 0,321'di. Web saldırılarını ise hiçbir model veri yüzünden öğrenemedi, çünkü 2018'de yalnızca 438 web saldırısı akışı var. FTP kaba kuvveti de, tekilleştirmeden sonra yalnızca 46 farklı vektöre indiği için öğrenemedi.

Yiğit taramadan her saldırı ailesi için bir uzman seçti: DDoS için karar ağacı (1.374 pozitif), DoS için HistGradientBoosting (1.840), kaba kuvvet için gradyan artırma (942), botnet için HistGradientBoosting (1.431) ve sızma için HistGradientBoosting (147). Hepsini tekilleştirilmiş 2018 verisiyle ve 1:3 oranıyla eğitti. Çizelge 4.8 uzmanların model kartlarını, Çizelge 4.9 model/hacim seçimini ve 2018 eşiğinin 2017'deki karşılığını verir. Bu seçim 2017 hacim taramasına dayandığı için akış sonuçları bu model ailesi için bir üst sınırdır (Bölüm 6.2).

Çizelge: Uzman model kartları
| Tür | 2018 günü | Model | Poz / Neg | Stored eşik | 2017 AUC |
|---|---|---|---|---|---|
| DDoS | 20–21 Şubat | Karar ağacı | 1.374 / 4.122 | 0,9991 | 0,9997 |
| DoS | 15–16 Şubat | HistGB | 1.840 / 5.520 | 0,6667 | 0,9751 |
| Brute force | 14 Şubat | GB | 942 / 2.826 | 1,0000 | 0,9518 |
| Botnet | 2 Mart | HistGB | 1.431 / 4.293 | 0,5000 | 0,7552 |
| Infiltration | 28 Şubat–1 Mart | HistGB | 147 / 441 | 0,3279 | 0,9646 |

Çizelge: Model/hacim seçimi ve eşik transferi
| Tür | Bütçe | Model | 2017 AUC | 2018 eşik F1 | Teşhis |
|---|---|---|---|---|---|
| DDoS | %0,1 | Karar ağacı | 0,9997 | 0,998 | Transfer oluyor |
| DoS | %0,1 | HistGB | 0,9751 | 0,231 | Eşik çok yüksek |
| Brute force | %1 | GB | 0,9518 | 0,000 | Hiç alarm yok |
| Botnet | %1 | HistGB | 0,7552 | 0,350 | Kısmi transfer |
| Infiltration | %1 | HistGB | 0,9646 | 0,179 | Muhafazakâr |

Son adım birleşimdi. İlk denemede 2018'de uyarlanan isotonic kalibrasyonu ve 2018'in en iyi F1 eşiklerini kullandı. Bu olasılık ölçeği 2017'de işe yaramadı ve DoS tespiti %13,6'da, SSH kaba kuvvet tespiti %0'da kaldı. Kalibrasyonu bırakıp sınıflandırıcının kendi 0,5 sınırına dönmek, 2017'de hiçbir şey ayarlamadan DoS'u %63,1'e ve SSH kaba kuvveti %96,7'ye çıkardı. İkinci düzeltme değerlendirme kümesindeydi. Yalnızca HTTP içeren akışlara bakıldığında botnet ve port taraması sıfır görünüyordu, çünkü bu saldırıların akışlarında HTTP yoktu. Günün bütün akışları değerlendirilince ham 0,5 baseline'da botnet %76,4, port taraması %89,8 ile %99,2 oldu. Nihai işletim noktası infiltration için 0,997, yalnız DDoS/DoS/botnet için kaynak başına 60 saniyede en az üç alarmdır. Bu noktada günlük FPR %1,21–1,80 aralığına iner; botnet %2,2, port taraması %83,9–96,4, DoS %60,7 olur.

## 4.6. Üç Çalışmanın Birleştirilmesi

Her üye kendi dalında çalıştı. Birleştirme için ayrı bir dal açtık ve hiçbir üyenin dalını değiştirmedik. Önce Tuna'nın 78 özelliğini koda taşıdık ve modelini v6 eğitim verisiyle yeniden eğittik (plan B). Taşınan özelliklerin v6 ile aynı metni gördüğünü 13 testle denetledik. Ardından Yiğit'in değerlendirme betiğine HTTP tarafı için bir seçenek ekledik (`--text-mode`). Bu seçenekle HTTP tarafında v6, v6 ve kurallar, yalnızca Tuna'nın modeli ya da ortak model ve kurallar çalıştırılabilir. Seçenek verilmediğinde betik eskisi gibi çalışır. Bunu doğrulamak için Yiğit'in sonuçlarını yeniden ürettik ve üç günde de sıfır fark bulduk.

## 4.7. Kurulum ve Çalıştırma

Proje bir Python sanal ortamında çalışır. Paket sürümleri genel, GPU ve akış tarafı için ayrı gereksinim dosyalarında sabittir. Veri indirme betiği 13 veri kümesini indirir ve her dosyanın özetini denetler. Dönüştürücüler, eğitim betikleri ve CIC-IDS2017 değerlendirmesi Python'un yalıtılmış kipinde çalıştırılır ve her betiğin başında komutları ve seçenekleri anlatılmıştır. Arayüzün paketi `requirements-ui.txt` dosyasındadır.

## 4.8. Lorica Lab Web Arayüzü

Arayüzü Streamlit ile yazdık (`ui/lorica_lab.py`). Puanlama ve açıklama kodu ayrı bir modülde durur (`ui/lab_core.py`) ve 7 otomatik testle denetlenir. Arayüz `ui/run_lab.sh` komutuyla başlar ve tarayıcıda `http://localhost:8501` adresinden açılır. Modeller ilk açılışta bir kez yüklenir, sonra her istek bir saniyeden kısa sürede puanlanır.

Şekil 4.2, "İstek Dene" sayfasını SQL enjeksiyonu örneğiyle gösterir. Sorgudaki `id` alanı 12,47 puan alır ve eşiği (1,216) çok aşar. Aynı isteğin diğer alanları eksi puan alır, yani alarmın kaynağı tek bir alandır. Sağ alttaki karşılaştırma sütunları Tuna'nın modelinin ve ortak modelin de aynı alanı işaretlediğini gösterir.

![Lorica Lab, "İstek Dene" sayfası: SQL enjeksiyonu örneği](sekiller/sekil-ui-istek.png){width=15}

Şekil 4.3, Bölüm 5.5'te anlattığımız `username=admin` örneğinin açıklamasıdır. Değerin puanı 1,75'tir ve eşiğin biraz üstündedir. n-gram katkıları +5,23, ek özellikler −0,26 ve sabit terim −3,22'dir. Bu üç sayının toplamı modelin puanına eşittir. En büyük katkıyı `dmi`, `dm` ve `dmin` gibi n-gramlar verir, yani alarm değerin anlamından değil bu harf dizisinden gelir. Aynı istekte Tuna'nın modeli ve ortak model eşiğin altında kalır.

![Bir yanlış alarmın açıklaması: username=admin değerinin n-gram katkıları](sekiller/sekil-ui-aciklama.png){width=8.5}

Şekil 4.4, "Veri" sayfasının alt bölümünü gösterir. Sayfanın üstünde test kümeleri ve CIC-IDS2017 günleri çizelge olarak durur. Altta seçilen kümeden rastgele bir istek alınır, ham hali gösterilir ve modelle puanlanır. Şekildeki istek, CIC-IDS2017 Perşembe gününden kaba kuvvet etiketli bir giriş isteğidir. Ana sistem onu yine `username=admin` alanı yüzünden işaretler.

![Lorica Lab, "Veri" sayfası: CIC-IDS2017'den rastgele bir saldırı isteği](sekiller/sekil-ui-veri.png){width=11.5}

Şekil 4.5, "Sonuçlar" sayfasının CIC-IDS2017 sekmesidir. Gruplanmış çubuk grafik dört HTTP seçeneğinin üç gündeki yanlış alarm oranını karşılaştırır ve her çubuğun üstüne gelince değeri gösterir. Grafiğin altında aynı değerler çizelge olarak durur. Renkler, renk körlüğü denetiminden geçmiş sabit bir paletten gelir ve her model her grafikte aynı renktedir. Diğer sekmeler ana sistemin sonuçlarını, v1-v6 sürüm grafiğini, open-appsec karşılaştırmasını ve üç HTTP modelini gösterir.

![Lorica Lab, "Sonuçlar" sayfası: CIC-IDS2017 yanlış alarmları](sekiller/sekil-ui-sonuc.png){width=14}

# 5. TEST VE DOĞRULAMA

## 5.1. Test Stratejisi

Doğrulamayı iki düzeyde yaptık. Birinci düzey otomatik testlerdir. Birleşik dalda 368 test vardır ve hepsi geçer. Bu testler istek ayırıcıyı, normalleştirmeyi, eşik yöntemini, kuralları, CNN veri hazırlığını, Tuna'nın özelliklerini, akış puanlayıcısını, birleşim kodunu ve arayüzün açıklama hesabını denetler. İkinci düzey yeniden üretimdir. Ortak model çalıştırmasında v6 puanları kayıtlı 5 tohumlu sonuçlarla birebir aynı çıktı. Yiğit'in CIC-IDS2017 sonuçlarını da yeni kodla birebir yeniden ürettik. Aşağıdaki bütün sonuçlarda eşikler doğrulama verisinden gelir.

## 5.2. Ana Sistemin Sonuçları

Çizelge 5.1, ana sistemi doğrulama kümesinde ve altı test kümesinde gösterir. Oranlar istek başınadır.

Çizelge: Ana sistem: v6 ve iki kural (tohum 2026)
| Küme | Tespit | Yanlış alarm |
|---|---|---|
| Doğrulama (80 site) | %98,8 | %1,85 |
| Enjekte test (81 yeni site) | %99,2 | %1,65 |
| CSIC 2010 | %28,7 | %0,03 |
| SR-BH 2020 (X-WAD) | %52,1 | %0,55 |
| ECML/PKDD 2007 | %92,6 | %12,18 |
| ModSec-WP | %92,7 | %0,47 |
| ATRDF | %66,8 | %1,78 |
| ModSecurity kayıtları (yalnız saldırı) | %92,5 | – |

Enjekte testteki %1,65'lik yanlış alarmın 1,27 puanı tek bir test sitesinden gelir: bu site bir çerezde gerçek bir Java nesnesi gönderir ve seri nesne kuralı bunu yakalar. Modelin kendi yanlış alarmı bu kümede %0,39'dur. ATRDF'de tespitin 20,7 puanı seri nesne kuralından gelir: model ve yol kuralı tek başına %46,1 bulur.

Karşılaştırma için denediğimiz CNN, aynı kurallarla enjekte testte %99,7 / %1,53, SR-BH'de %59,2 / %0,80 ve ATRDF'de %73,5 / %0,00 verdi. ModSec-WP'de ise yanlış alarmı %3,50'ye, ECML'de %17,49'a çıktı. Seçimden önce yazdığımız enjekte test koruma ölçütünü geçemediği için CNN ana model olmadı.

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

Son olarak üç çalışmayı CIC-IDS2017'nin HTTP isteklerini çıkardığımız üç gününde birlikte çalıştırdık. Akış tarafında Yiğit'in beş modeli vardır. HTTP tarafında dört seçenek denedik: yalnız v6, v6 ve kurallar, yalnız Tuna'nın modeli ve ortak model ile kurallar. Ham 0,5 baseline'da akış modelleri DDoS akışlarının %99,98'ini, SSH kaba kuvvetin %96,7'sini, port taramasının %89,8 ile %99,2'sini, botnetin %76,4'ünü ve DoS akışlarının %63,1'ini buldu; FTP kaba kuvvet %0,1'de kaldı. Nihai işletim noktasında (infiltration 0,997 + yalnız DDoS/DoS/botnet agregasyonu) DDoS %99,98, DoS %60,7, SSH %96,7, port tarama %83,9–96,4, botnet %2,2, infiltration %41,7 ve günlük FPR %1,21–1,80 düzeyindedir. Çizelge 5.4 HTTP tarafının yanlış alarmlarını, Çizelge 5.6–5.8 ise nihai akış ve füzyon sonuçlarını verir.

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

İçinde saldırı metni olan XSS ve SQL enjeksiyonunda üç model aynı sonucu verdi: 31 akışın 29'u (%93,5). Akış modelleri başarılı web saldırılarının 9/104'ünü (%8,7) yakaladı; asıl işi HTTP tarafı yaptı. Nihai işletim noktasında akış dalında normal akışların %1,21–1,80'i, füzyonda %1,25–1,86'sı alarm aldı. Bu alarmların neredeyse tamamı akış modellerinden gelir ve HTTP modelinin seçimi bu oranı en çok 0,04 puan değiştirdi. Çizelge 5.6 gün bazında, Çizelge 5.7 sınıf bazında nihai sonuçları; Çizelge 5.8 üç işletim noktasını; Çizelge 5.9 ise iki katmanın tamamlayıcılığını gösterir.

Çizelge: Nihai işletim noktasında gün bazında sonuçlar
| Gün | Akış | Saldırı | Flow R / FPR | Fusion R / FPR | Fusion F1 |
|---|---|---|---|---|---|
| Pazartesi | 350.405 | 0 | 0,0 / %1,21 | 0,0 / %1,25 | 0,000 |
| Salı | 296.842 | 6.972 | 41,4 / %1,38 | 41,4 / %1,38 | 0,416 |
| Çarşamba | 459.363 | 177.067 | 60,7 / %1,34 | 60,7 / %1,34 | 0,745 |
| Perşembe | 259.882 | 6.875 | 58,7 / %1,80 | 60,7 / %1,86 | 0,530 |
| Cuma | 346.315 | 98.635 | 99,0 / %1,52 | 99,0 / %1,58 | 0,976 |

Çizelge: Nihai işletim noktasında sınıf bazında tespit
| Gün | Sınıf | Akış | Tespit |
|---|---|---|---|
| Salı | SSH-Patator | 2.961 | %96,7 |
| Salı | FTP-Patator | 3.972 | %0,0 |
| Çarşamba | DoS Hulk | 158.449 | %61,5 |
| Çarşamba | DoS GoldenEye | 7.567 | %90,1 |
| Çarşamba | DoS Slowloris | 3.592 | %38,6 |
| Çarşamba | DoS Slowhttptest | 1.730 | %53,4 |
| Perşembe | Infiltration - Portscan | 4.738 | %83,9 |
| Perşembe | Infiltration | 36 | %41,7 |
| Perşembe | Web brute force | 73 | %98,6 |
| Perşembe | XSS | 18 | %100,0 |
| Perşembe | SQL enjeksiyonu | 13 | %84,6 |
| Cuma | DDoS | 95.144 | %99,98 |
| Cuma | Portscan | 1.572 | %96,4 |
| Cuma | Botnet | 736 | %2,2 |
| Cuma | Botnet - Attempted | 1.183 | %85,7 |

Çizelge: İşletim noktalarına göre akış sonuçları
| Konfigürasyon | Flow FPR | Cuma recall | Perşembe recall | Not |
|---|---|---|---|---|
| 0,5 · tüm uzmanlar | %2,27–2,80 | %99,6 | %63,5 | Ham baseline |
| + infiltration 0,997 | %1,40–2,12 | %99,1 | — | Eşik düzeltmesi |
| + k=3/60 sn (DDoS/DoS/botnet) | %1,21–1,80 | %99,0 | %58,7 | Nihai |

Çizelge: Katmanların tamamlayıcılığı
| Gün / saldırı | Örnek | Akış katmanı | HTTP / füzyon |
|---|---|---|---|
| Perşembe / başarılı web | 104 | 9 (%8,7) | 101 (%97,1) |
| Perşembe / XSS + SQLi | 31 | 0 (%0,0) | 29 (%93,5) |
| Perşembe / web brute | 73 | 0 (%0,0) | 72 (%98,6)* |
| Cuma / DDoS | 95.144 | 95.122 (%99,98) | 0 (HTTP sessiz) |
| Salı–Çarşamba | 6.972 / 177.067 | %41,4 / %60,7 | HTTP yok |

* Web brute force tespiti büyük ölçüde giriş formundaki `username=admin` değerine dayanır. Bu değer üç günün hiçbir normal isteğinde yoktur; gerçek bir sitede her yönetici girişi aynı alarmı verebilir. Bu nedenle web brute force ayrı ve bu açıklamayla raporlanmalıdır. XSS ve SQL enjeksiyonu için düzeltilmiş başarılı web ölçüsü 29/31 = %93,5'tir.

## 5.5. Bulguların Değerlendirilmesi

Kaba kuvvet satırındaki fark uyarı gerektiriyor. v6 bu akışları bir tek değer yüzünden işaretliyor: giriş formundaki `username=admin` değeri 1,75 puan alıyor ve eşiğin (1,22) biraz üstünde kalıyor. Parolalar eşiğin altında. Üç günün hiçbir normal isteğinde `admin` kullanıcı adı yok. Bu yüzden bu veri kümesinde bu değer saldırı gibi görünüyor. Gerçek bir sitede ise her normal yönetici girişi aynı alarmı verir. Kaba kuvvet saldırısı çok sayıda isteğe yayılan bir örüntüdür ve tek tek istekleri okuyan bir modelden bunu görmesi beklenmemelidir. Önceki raporda kullanılan "başarılı web saldırılarının %97,1'i" sonucu büyük ölçüde bu değere dayanır. HTTP tarafı için adil ölçü XSS ve SQL enjeksiyonudur: 29/31 = %93,5. Kaba kuvvet ise ayrı ve bu açıklamayla verilmelidir.

Çalışmanın genelinden çıkardığımız iki ders daha var. Birincisi, veri yöntemden daha önemli çıktı. Tuna'nın yöntemi kendi dalında 156 siteyle eğitildiğinde ECML'de normal isteklerin %55,5'inde alarm veriyordu. Aynı yöntem bizim 692 siteli ve daha çeşitli normal değerler içeren verimizle eğitildiğinde bu oran %4,26'ya düştü. İkincisi, yalnız doğrulama verisine bakmak yanlış modeli seçtirirdi. Ortak model doğrulamada hem daha çok saldırı buldu hem daha az yanlış alarm verdi. Sorunu yalnızca 81 görülmemiş site gösterdi. WordPress çerezi ve `admin` kullanıcı adı örnekleri de aynı şeyi söylüyor: yüksek bir test sonucu, alarmın kaynağı okunmadan güvenilir sayılmamalı.

# 6. SONUÇ

## 6.1. Genel Sonuç

Bu projede HTTP isteklerini alan alan puanlayan, alarmın kaynağını gösteren ve görülmemiş sitelerde de düşük yanlış alarmla çalışan bir saldırı tespit sistemi kurduk. Ana sistem v6 lojistik regresyon modeli ile iki küçük kuraldan oluşur. Görülmemiş 81 sitede modelin yanlış alarmı %0,39 iken saldırıların %99,2'sini buldu. ModSec-WP'de %92,7, ModSecurity kayıtlarında %92,5 tespit verdi ve beş kümenin dördünde open-appsec'ten daha az yanlış alarm üretti. Karşılaştırma için denediğimiz byte düzeyindeki CNN bazı kümelerde daha çok saldırı buldu, ama yeni sitelerde koruma ölçütünü geçemedi. Lojistik regresyonun doğrusal yapısı, Lorica Lab arayüzünde her kararı veren karakterleri modelin kendi hesabıyla göstermemizi sağladı. Tuna'nın modeli ve ortak model, yalnızca n-gramlara bakan bir modelin kaçırdığı saldırıları bulabildiğini gösterdi. Yiğit'in akış katmanı ham birleşimde DDoS'un %99,98'ini, SSH'ın %96,7'sini ve port taramanın %89,8–99,2'sini yakaladı; nihai agregasyonda port tarama %83,9–96,4 ve botnet %2,2'ye inse de bu katman, HTTP'nin göremediği ağ saldırılarını kapsar. Üç çalışma artık tek bir dalda birlikte çalışıyor ve aynı ölçütlerle karşılaştırılabiliyor.

## 6.2. Sınırlılıklar

ECML/PKDD 2007'deki yanlış alarm oranı (%12,18) engelleme yapan bir sistem için fazla yüksektir. CSIC 2010'daki saldırıların çoğu saldırı sözdizimi içermeyen yanlış değerlerdir ve değerin kendisine bakan bir model bunları göremez (%28,7). v6'daki yeni saldırı türleri test kümelerindeki kaçırılan örneklerden esinlendi, bu yüzden v6'nın test kazançları biraz iyimserdir. Yiğit'in akış modelleri 2017 verisi üzerindeki bir taramayla seçildiği için akış sonuçları kör bir genelleme değil, bu model ailesi için bir üst sınırdır. Ham baseline'da bütün sistemin yanlış alarm oranı %2,3–2,9'dur; infiltration 0,997 ve yalnız DDoS/DoS/botnet agregasyonu bunu %1,21–1,80'e indirir. Agregasyonun bedeli seyrek saldırılarda görülür: Slowloris %38,6, Slowhttptest %53,4 ve botnet %2,2. Akış öznitelikleri CSV'den gelir; Yiğit PCAP'i yalnızca HTTP isteklerini çıkarmak için kullandı. Akış tarafında tek seed (42) vardır ve uçtan uca gerçek zamanlı gecikmeyi ölçmedik. Son olarak, verimizde her site için yalnızca bir tarayıcı oturumu vardır; siteye göre öğrenen profili gerçek kullanıcı trafiğiyle ölçemedik.

## 6.3. Gelecek Çalışmalar

İlk adım, ortak model için her siteye ayrı bir eşik denemek olurdu. Ortak model saldırıları daha iyi sıralıyor ve sorunu yalnızca tek bir eşiğin her siteye uymaması. Aynı birleşimin Tuna'nın kendi verisiyle eğitilen sürümünde (6b) bu düzen hiç görülmemiş 535 sitede %1,8 yanlış alarm verdi (Bölüm 4.4). İkinci adım, SQL'e benzeyen kelimeler içeren normal eğitim değerleri eklemek ve v6'nın getirdiği yanlış alarmları geri kazanmaktır. CSIC türü yanlış değerler için parametre başına öğrenen bir model, siteye göre profilin gerçek çok kullanıcılı trafikle ölçülmesi ve akış modellerinin protokol ve porta göre yönlendirilmesi de sıradaki işler arasındadır. Kaba kuvvet gibi çok istekli saldırılar için de tek tek isteklere değil, bir kaynaktan gelen istek dizisine bakan bir bileşen gerekir.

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

[17] Snowflake Inc., "Streamlit," sürüm 1.68. Available: https://streamlit.io/. [Erişim tarihi: 13-Aralık-2026].

[18] J. VanderPlas et al., "Altair: Interactive statistical visualizations for Python," Journal of Open Source Software, vol. 3, no. 32, p. 1057, 2018.

[19] K. Weinberger, A. Dasgupta, J. Langford, A. Smola, and J. Attenberg, "Feature hashing for large scale multitask learning," in Proc. 26th International Conference on Machine Learning (ICML), 2009, pp. 1113-1120.

[20] faizann24, "Fwaf: Machine learning driven web application firewall," GitHub. Available: https://github.com/faizann24/Fwaf-Machine-Learning-driven-Web-Application-Firewall. [Erişim tarihi: 14-Aralık-2026].

[21] Communications Security Establishment ve Canadian Institute for Cybersecurity, "CSE-CIC-IDS2018 on AWS," 2018. Available: https://www.unb.ca/cic/datasets/ids-2018.html. [Erişim tarihi: 14-Aralık-2026].

[22] L. Liu, G. Engelen, T. Lynar, D. Essam, and W. Joosen, "Error prevalence in NIDS datasets: A case study on CIC-IDS-2017 and CSE-CIC-IDS-2018," in Proc. IEEE Conference on Communications and Network Security (CNS), 2022, pp. 254-262.

[23] N. Moustafa and J. Slay, "UNSW-NB15: a comprehensive data set for network intrusion detection systems (UNSW-NB15 network data set)," in Proc. Military Communications and Information Systems Conference (MilCIS), 2015, pp. 1-6.

[24] "CIC-UNSW-NB15 augmented dataset," Kaggle. Available: https://www.kaggle.com/datasets/yasserhessein/cic-unsw-nb15-augmented-dataset. [Erişim tarihi: 14-Aralık-2026].

[25] I. Sharafaldin, A. H. Lashkari, S. Hakak, and A. A. Ghorbani, "Developing realistic distributed denial of service (DDoS) attack dataset and taxonomy," in Proc. International Carnahan Conference on Security Technology (ICCST), 2019, pp. 1-8.

[26] The Zeek Project, "Zeek network security monitor." Available: https://zeek.org/. [Erişim tarihi: 14-Aralık-2026].
