# Lorica v6 Modeli: Lojistik Regresyon Nasıl Çalışıyor?

Bu rehber Lorica'nın ana modeli `baseline-v6`'nın içini anlatır. Amacı, Efe'nin modeli nasıl kurduğunu, her parametrenin ne yaptığını ve ağırlıkların ne anlama geldiğini hocaya kendi sözleriyle anlatabilmesidir. Bütün sayılar depodaki `data/processed/model/baseline-v6/model.joblib` dosyasından, `baseline-v6` ve `baseline-v3` manifestlerinden ve eğitim verisinden okundu. Bölüm 8'deki örneklerin hepsini elle hesapladık ve modelin kendi `decision_function` sonucuyla karşılaştırdık. Beş örneğin beşinde de sonuç virgülden sonraki dördüncü haneye kadar aynı çıktı.

Terimlerin İngilizcesini parantez içinde verdik, çünkü kodda ve scikit-learn belgelerinde bu adlar geçiyor.

## 1. Bir isteğin yolculuğu

Model bir HTTP isteğine tek parça olarak bakmaz. İsteği önce alanlara (field) böler, her alanı ayrı puanlar ve isteğin puanı olarak en yüksek alan puanını alır.

```
HTTP isteği
  -> ayırıcı (scripts/common_format.py): alanlar = (konum, ad, değer)
  -> kenar boşlukları atılınca 3 karakterden kısa kalan değerler atlanır
  -> normalleştirme: küçük harf, en fazla 2 ek çözme turu, "+" -> boşluk, ...
  -> öznitelikler: 1.048.591 sütunlu seyrek vektör x
  -> alan puanı z = b + w·x
  -> istek puanı = alan puanlarının en büyüğü
  -> model alarmı: istek puanı > 1,2164
  -> ana sistem: model VEYA hassas yol kuralı VEYA seri nesne kuralı
```

Kodda bu adımlar şu dosyalardadır: alan ayırma `scripts/common_format.py`, normalleştirme ve öznitelikler `scripts/model_features.py`, eğitim ve eşik `scripts/train_model.py`, test kümelerinde puanlama `scripts/evaluate_model.py`, kurallar `scripts/path_rules.py` ve `scripts/deser_rules.py`, eğitim verisinin kurulması `scripts/build_training_set.py`.

## 2. Alanlar

Ayırıcı her isteği alanlara böler. Bir alanın üç parçası var: konum (location), ad (name) ve değer (value). Model yalnızca konumu ve değeri görür. Parametre adı modele hiç girmez, çünkü adlar siteden siteye değişir ve modelin hiç görmediği sitelerde de çalışması gerekir.

| Konum | Neyden bir alan çıkar | Ayırıcının yaptığı çözme |
|---|---|---|
| `path` | Yolun tamamı (`/` işaretinden bölünmez) | Bir kez yüzde çözme |
| `query`, `body-form` | Her parametre | Bir kez form çözme |
| `body-json` | Her JSON yaprak değeri | JSON ayrıştırma |
| `body-raw` | Diğer gövdeler (multipart, XML, düz metin) | Yok |
| `cookie` | Her çerez çifti | Bir kez yüzde çözme |
| `header` | `Cookie` ve `Referer` dışındaki her başlık | Yok |
| `referer-host`, `referer-path`, `referer-query`, `referer` | Referer URL'sinin parçaları ya da Referer'ın tamamı | URL gibi |

Toplam 11 konum var. v6 "C seçeneği" ile çalışır, yani bütün başlıkları puanlar. A seçeneği başlıklardan yalnızca `User-Agent`'ı, B seçeneği ise sabit tarayıcı başlıkları (`Host`, `Accept`, `sec-fetch-*` ve benzerleri) dışındakileri puanlar. C'yi seçtik, çünkü ATRDF kümesi log4shell yüklerini `Sec-Fetch-Dest` ve `Accept-Encoding` gibi sabit başlıkların içine koyuyor.

Baştaki ve sondaki boşluklar atıldıktan sonra 3 karakterden kısa kalan değerler ne eğitimde kullanılır ne de puanlanır (`min_chars = 3`). v1'de tek karakterlik `/` çerez değeri yüksek puan almış ve eşiği o belirlemişti. Bu kadar kısa bir değer saldırı taşıyamaz.

Bir değerin içinde base64 parçası varsa (16 karakter ya da daha uzun, en uzun 3 parça) model onu çözer. Çözülen metinde en az 8 okunabilir karakter varsa bu metin aynı alanın ikinci değeri olarak puanlanır ve alanın puanı ikisinin büyüğü olur. Böylece base64 içine saklanmış bir komutu da görür.

## 3. Normalleştirme (sürüm 3)

`model_features.normalize_passes()` her değeri şu sırayla değiştirir:

1. En fazla iki ek çözme turu yapar. Bir turda metinde `%27` ya da `%u0027` gibi bir yüzde kodu varsa yüzde çözme, `&lt;` ya da `&#39;` gibi bir HTML varlığı varsa HTML çözme uygulanır. Metin değişmezse döngü durur. Metni değiştiren tur sayısı (0, 1 ya da 2) saklanır, çünkü bu sayı modele öznitelik olarak girer.
2. Bütün harfleri küçük harfe çevirir.
3. `+` işaretini boşluğa çevirir (sürüm 2'den beri).
4. Boşluk dizilerini tek karaktere indirir. Dizide satır sonu (`\r` ya da `\n`) varsa tek bir `\n`, yoksa tek bir boşluk kalır (sürüm 3).
5. Metin 2.048 karakterden uzunsa ilk 1.536 ve son 512 karakteri tutar.

Her adımın ölçülmüş bir nedeni var. Küçük harf `UNION` ile `union`'ı aynı yapar. Ayrıca HttpParams kümesindeki bütün değerler küçük harfli olduğu için, küçük harfe çevirmeden model "küçük harf = saldırı" gibi bir kısayol öğrenebilirdi. `+` dönüşümü gelmeden önce SR-BH kümesinde yol içindeki `+UNION+ALL+select+NULL+--+` saldırılarının yaklaşık %5'ini buluyorduk, dönüşümden sonra %89'unu bulduk. Satır sonu işareti v6 ile geldi. Önceki sürümler satır sonunu boşluğa çevirdiği için CRLF enjeksiyonu (başlığa satır sonu ekleyip sahte bir başlık yazmak) modele görünmüyordu.

Örnek: `%27%20OR%20%271%27%3D%271` değeri bir ek turda `' OR '1'='1` olur, küçük harfle `' or '1'='1` olur ve tur sayısı 1 kaydedilir.

## 4. Öznitelikler: vektör nasıl oluşuyor

### 4.1. Karakter n-gramları

Normalleştirilmiş metnin 1, 2, 3, 4 ve 5 karakterlik bütün parçaları çıkarılır. `or 1` metni için bunlar `o`, `r`, ` `, `1`, `or`, `r `, ` 1`, `or `, `r 1` ve `or 1`'dir. L karakterlik bir metinde (L en az 4 ise) 5L − 10 n-gram vardır. `istanbul hava durumu` (20 karakter) 90 n-gram, `1' or '1'='1` (12 karakter) 50 n-gram verir.

Kelime yerine karakter kullandık, çünkü saldırının izi çoğu zaman sembollerdedir: `'`, `--`, `../`, `${`, `<`. Karakter n-gramları için sözcük ayırıcıya (tokenizer) gerek yoktur ve `uni/**/on` gibi bölünmüş yazımlarda da parçalar yakalanır. 1–5 aralığını baştan seçtik ve sonra değiştirmedik, başka aralıkları denemedik. Bu aralık `/etc/`, `echo `, ` or `, `jndi:` gibi saldırı parçalarını tek bir n-gram olarak yakalamaya yetiyor.

### 4.2. Hashing trick

n-gramlar için sözlük tutulmaz. Her n-gram MurmurHash3 özet fonksiyonuyla bir sayıya çevrilir ve bu sayının 2^20'ye (1.048.576) bölümünden kalan, sütun numarası olur. Bunu scikit-learn'ün `HashingVectorizer` sınıfı yapar:

```python
HashingVectorizer(analyzer="char", ngram_range=(1, 5), n_features=2**20,
                  alternate_sign=False, norm="l2", lowercase=False, dtype=np.float32)
```

`alternate_sign=False` ile her n-gram sütununa +1 ekler (işaretli hashing kapalı). `lowercase=False` çünkü küçük harfe çevirmeyi normalleştirme zaten yaptı.

Bu yöntemin üç faydası var. Bellek sabittir: eğitim verisinde kaç farklı n-gram olursa olsun matrisin 2^20 n-gram sütunu vardır. Eğitimde hiç görülmemiş bir n-gram da bir sütuna düşer, yani sözlük dışı kelime (out-of-vocabulary) sorunu olmaz. Her satırın öznitelikleri diğer satırlardan bağımsız hesaplanır, bu yüzden veri parça parça işlenebilir.

Bedeli çakışmadır (collision): farklı n-gramlar aynı sütuna düşebilir. Eğitim verisinin 15'te birlik bir örneğinde bile 8.471.868 farklı n-gram var, yani bir sütunu ortalama sekizden fazla n-gram paylaşıyor. Bu pratikte az zarar verir, çünkü bir sütunun ağırlığını o sütundaki sık n-gramlar belirler, nadir olanlar ağırlığı pek değiştirmez. Bir örnek: `t.ini` (Windows'ta `win.ini` dosyasını okuma) ile `jndi:` (log4shell) aynı sütuna düşüyor. İkisi de saldırı parçası olduğu için sütunun +8,08'lik ağırlığı ikisine de uyuyor.

### 4.3. Terim frekansı ve L2 normu

Bir sütunun ilk değeri, o sütuna düşen n-gramların sayısıdır (c_j). Sonra satır kendi L2 normuna bölünür:

```
x_j = c_j / sqrt(Σ_k c_k²)
```

`istanbul hava durumu` için sayıların L2 normu 10,4881'dir. Boşluk karakteri iki kez geçtiği için onun sütununun değeri 2 / 10,4881 = 0,1907 olur. IDF yoktur, çünkü `HashingVectorizer` belge frekansı tutmaz.

L2 normu, değerin uzunluğu ne olursa olsun vektörün boyunu 1 yapar. Bunun bir yan etkisi var: uzun bir değerde her n-gramın payı küçülür. Bir saldırı parçası çok uzun bir normal metnin içine gömülürse katkısı azalır. Uzunluk sütunu bunu bir ölçüde dengeler (Bölüm 4.4).

Bu L2 normu ile modelin L2 cezası (Bölüm 5.2) farklı şeylerdir. Birincisi girdi vektörünü ölçekler, ikincisi ağırlıkları küçük tutar. Hoca ikisini karıştırmak isteyebilir.

### 4.4. Ek sütunlar

n-gram sütunlarından sonra 15 sütun daha gelir:

| Sütunlar | Sayı | Değer |
|---|---|---|
| Konum (one-hot) | 11 | Alanın konumunun sütunu 1, diğerleri 0 |
| Ek çözme turu (one-hot) | 3 | 0, 1 ya da 2 turdan birinin sütunu 1 |
| Uzunluk | 1 | ln(1 + ham uzunluk) / 8 |

Toplam sütun sayısı 1.048.576 + 11 + 3 + 1 = 1.048.591'dir. Ek çözme ve uzunluk sütunları v3 ile geldi (öznitelik sürümü 2). Uzunluk, normalleştirmeden önceki değerin karakter sayısıdır.

## 5. Model: lojistik regresyon

### 5.1. Puan ve olasılık

Model her alan için doğrusal bir puan hesaplar:

```
z = b + Σ_j w_j · x_j
p = σ(z) = 1 / (1 + e^(−z))
```

w ağırlık vektörüdür (1.048.591 sayı), b sabit terimdir (bias, intercept). z, log-odds (logit) değeridir: z = ln(p / (1 − p)). z sıfırdan büyükse model alanı saldırıya daha yakın görür. Kodda `model.decision_function(X)` z'yi, `model.predict_proba(X)` p'yi verir. Lorica eşiği z üzerine koyar.

Modelin öğrendiği her şey bu 1.048.592 sayının içindedir. Bir n-gramın ağırlığı pozitifse o n-gram puanı saldırı yönüne, negatifse normal yönüne iter. Her alanın puanı, içindeki n-gramların katkılarının toplamıdır. Bu yüzden her kararı tek tek parçalarına ayırıp gösterebiliyoruz (Bölüm 8).

### 5.2. Kayıp fonksiyonu ve düzenlileştirme

Eğitim, ağırlıklı log kaybı (log loss, ikili çapraz entropi) ile L2 cezasının toplamını küçültmeye çalışır:

```
E(w, b) = (1/n) Σ_i s_i · L(y_i, z_i)  +  α · ½ · ||w||²
L(y, z) = −[ y · ln σ(z) + (1 − y) · ln(1 − σ(z)) ]      (y = 1 saldırı, y = 0 normal)
```

s_i örnek ağırlığıdır (Bölüm 6). α = 10⁻⁶ L2 cezasının gücüdür. Ceza ağırlıkları sıfıra doğru çeker ve modelin nadir n-gramlara aşırı güvenmesini engeller. Sabit terim b cezalandırılmaz.

α çok küçük, yani düzenlileştirme zayıf. Bu değeri v3 ızgarası (grid) seçti. α için 10⁻⁶, 2·10⁻⁶ ve 5·10⁻⁶ denendi. İki ağırlık türünde ve altı turun hepsinde, yani 12 karşılaştırmanın 12'sinde de en küçük α en iyi tespiti verdi (Bölüm 11.2). Ablasyonda α = 10⁻⁶, C seçeneğinde ModSec-WP tespitini 3,13 puan artırdı ama B seçeneğinde ECML'nin AUC değerini düşürdü.

### 5.3. Stokastik gradyan inişi (SGD)

Modeli scikit-learn'ün `SGDClassifier` sınıfıyla eğittik. Her örnekte şu güncelleme yapılır:

```
p_i = σ(z_i)
w ← w − η_t · [ α · w + s_i · (p_i − y_i) · x_i ]
b ← b − η_t · s_i · (p_i − y_i)
```

(p_i − y_i) modelin hatasıdır. Model saldırı (y = 1) olan bir alana düşük p veriyorsa o alandaki n-gramların ağırlıkları artar. Normal (y = 0) bir alana yüksek p veriyorsa azalır. α · w terimi her adımda bütün ağırlıkları biraz küçültür (weight decay). Seyrek girdide scikit-learn sabit terimin adımını ayrıca küçültür. Bu, formülü değiştirmeyen bir uygulama ayrıntısıdır.

Öğrenme oranı "optimal" çizelgesidir:

```
η_t = 1 / (α · (t + t₀))
```

t o ana kadarki güncelleme sayısıdır. t₀'ı scikit-learn, Léon Bottou'nun önerdiği bir kuralla seçer. Adımlar başta büyük, sonra küçüktür. Modelde `t_ = 5.420.569` kayıtlı: 3 tur × 1.806.856 eğitim satırı + 1. Son adımlarda öğrenme oranı en fazla 1 / (10⁻⁶ × 5.420.569) ≈ 0,18'dir.

Eğitim döngüsü (`scripts/train_model.py`, kısaltılmış):

```python
model = SGDClassifier(loss="log_loss", alpha=1e-6, random_state=2026)
for epoch in range(3):
    rng.shuffle(order)                       # her turda yeni sıra
    for i in range(0, len(order), 50_000):   # 50.000 satırlık parçalar
        idx = order[i:i + 50_000]
        X = transform(pairs[idx])            # n-gram ve ek sütunlar
        model.partial_fit(X, y[idx], classes=[0, 1], sample_weight=s[idx])
```

`partial_fit` her çağrıda verilen parçanın üzerinden bir kez geçer. Bu yüzden 1,8 milyon satırlık matris hiçbir zaman bütünüyle bellekte durmaz. Her parça hesaplanır, öğrenilir ve atılır. v6'nın eğitimi ve doğrulamada puanlanması toplam 1.487 saniye (yaklaşık 25 dakika) sürdü.

Kaydedilen modelin parametreleri (`model.get_params()`):

| Parametre | Değer | Anlamı |
|---|---|---|
| `loss` | `log_loss` | Lojistik regresyon |
| `penalty` | `l2` | Ağırlıklara L2 cezası |
| `alpha` | `1e-06` | Cezanın gücü, ayrıca öğrenme oranı formülünde |
| `learning_rate` | `optimal` | η = 1 / (α (t + t₀)) |
| `fit_intercept` | `True` | Sabit terim b öğrenilir |
| `average` | `False` | Ağırlıkların ortalaması alınmaz, son değerler kullanılır |
| `class_weight` | `None` | Sınıf dengesi örnek ağırlıklarıyla yapılır (Bölüm 6) |
| `random_state` | `2026` | Tohum (seed) |
| `early_stopping` | `False` | Erken durdurma yok, tur sayısını ızgara seçti |

`max_iter`, `tol` ve `n_iter_no_change` modelde varsayılan değerleriyle duruyor ama `partial_fit` bunları kullanmaz.

## 6. Örnek ağırlıkları ve sınıf dengesi

Eğitim kümesinde 1.806.856 satır var: 1.598.714 normal ve 208.142 saldırı alanı. 3 karakterden kısa olan 2.970 satır atlandı. Saldırılar satırların yalnızca %11,5'i. Her satırın ağırlığı üç adımda hesaplanır.

Birinci adım normal alanlar içindir. open-appsec trafiğinde aynı (konum, değer) çifti çok kez geçiyor. Eğitim kümesinde her çift bir kez yer alır ve kaç kez görüldüğü `count` alanında saklanır. Normal bir satırın ilk ağırlığı √count'tur. 1.598.714 normal satırın toplam kopya sayısı 19.107.277, en sık görülen değerin kopya sayısı 770.679'dur. Kopya sayısını olduğu gibi kullansaydık bu tek değer yüz binlerce satır kadar ağırlık alırdı. Her satıra 1 verseydik (v1 böyleydi), binlerce istekte geçen `/` çerezi tek bir satır kadar sayılırdı ve eşiği o belirlerdi. Karekök ikisinin arasında kalır. v2 1 + ln(count) kullanıyordu, v3 ızgarası karekökü seçti.

İkinci adım saldırı türü sınırıdır (type cap). Hiçbir saldırı türü saldırı ağırlığının %25'inden fazlasını alamaz. v6'da yol geçişi (path traversal) saldırı satırlarının %34,0'ı, SQL enjeksiyonu %25,05'i. Bu iki türün payı %25'e iner, artan ağırlık diğer türlere payları oranında dağıtılır:

| Tür | Satır | Pay | Çarpan |
|---|---|---|---|
| path-traversal | 70.836 | %34,0 | 0,7346 |
| sqli | 52.136 | %25,05 | 0,9981 |
| xss | 37.372 | %18,0 | 1,2219 |
| cmdi | 23.516 | %11,3 | 1,2219 |
| Diğer 11 tür | 24.282 | %11,7 | 1,2219 |

Ablasyonda bu sınır, C seçeneğinde ModSec-WP tespitini 4,18 puan artırdı.

Üçüncü adım sınıf dengesidir. Her sınıfın toplam ağırlığı satır sayısının yarısına, yani 903.428'e eşitlenir. Normal satırların √count toplamı 2.464.131 olduğu için bir normal satır 903.428 / 2.464.131 = 0,3666 × √count ağırlık alır. Saldırı satırları 903.428 / 208.142 = 4,3404 × tür çarpanı ağırlık alır. `class_weight` bu yüzden kullanılmadı, denge örnek ağırlıklarının içindedir.

| Satır | Son ağırlık |
|---|---|
| Bir kez görülen normal değer | 0,367 |
| 100 kez görülen normal değer | 3,67 |
| 770.679 kez görülen normal değer | 321,9 |
| XSS saldırısı | 5,30 |
| SQL enjeksiyonu | 4,33 |
| Yol geçişi | 3,19 |

## 7. Öğrenilen ağırlıklar

### 7.1. Genel tablo

Sabit terim b = −3,2161. 1.048.576 n-gram sütununun hepsinin ağırlığı sıfırdan farklı. L2 cezası ağırlıkları tam sıfıra indirmez ve eğitim sırasında her sütuna en az bir n-gram düşmüş. 230.123 ağırlık pozitif, 818.453 ağırlık negatif.

Dağılım çok dar. Ortanca −0,0068 ve ağırlıkların %98'i −0,25 ile +0,38 arasında. Mutlak değeri 1'den büyük 3.932, 2'den büyük 1.074, 5'ten büyük yalnızca 116 ağırlık var. En küçük ağırlık −14,42, en büyüğü +16,28. Yani kararları birkaç bin n-gram belirliyor, kalan bir milyon sütun küçük düzeltmeler yapıyor. Bütün ağırlık vektörünün L2 normu 169,97.

### 7.2. En güçlü saldırı n-gramları

Hashing sözlük tutmadığı için bir sütunun hangi n-grama ait olduğunu modelden okuyamayız. Bunu tersinden bulduk: eğitim alanlarının 15'te birini (13.866 saldırı, 106.587 normal alan) aldık, bütün n-gramlarını aynı hash fonksiyonuyla sütunlara çevirdik ve en büyük ağırlıklı sütunlara düşen en sık n-gramı seçtik. Son iki sütun, n-gramın bu örnekteki saldırı ve normal alanların yüzde kaçında geçtiğini gösterir.

| n-gram | Ağırlık | Saldırı alanlarında | Normal alanlarda | Ne anlama geliyor |
|---|---|---|---|---|
| `${` | +16,28 | %5,44 | %0,12 | log4shell (`${jndi:`), şablon enjeksiyonu |
| `)` | +13,81 | %51,25 | %3,76 | Fonksiyon çağrısı, SQL, XSS |
| `'` | +13,62 | %19,88 | %1,41 | SQL dizgisinden çıkış |
| `/.` | +13,37 | %9,93 | %0,13 | `/../` yol geçişi |
| `etc` | +13,29 | %19,31 | %0,50 | `/etc/passwd` |
| `<` | +13,05 | %19,50 | %0,96 | HTML etiketi, XSS |
| `\n` | +12,71 | %4,20 | %1,30 | CRLF enjeksiyonu (v6 ile görünür oldu) |
| `\` | +12,35 | %10,53 | %1,18 | Windows yolu, kaçış karakteri |
| `%` | +10,43 | %6,92 | %1,02 | Çözme turlarından sonra kalan yüzde işareti |
| `--` | +9,70 | %11,46 | %1,89 | SQL yorumu |
| `or ` | +8,99 | %8,14 | %0,35 | `' or 1=1` |
| `` ` `` | +8,77 | %2,79 | %0,87 | Kabukta komut yerine koyma |
| `t.ini` / `jndi:` | +8,08 | %3,96 | %0,003 | `win.ini` okuma ve log4shell (çakışma) |
| `echo` | +7,65 | %8,32 | %0,02 | Komut enjeksiyonu |
| `$(` | +7,44 | %8,55 | %0,06 | Kabukta alt komut |
| `</` | +7,17 | %16,31 | %0,11 | Kapanış etiketi |
| `/**/` | +5,77 | %6,48 | %0,001 | SQL'de boşluk yerine yorum |

### 7.3. En güçlü normal n-gramları

Normal n-gramlarını anlamak için örnekteki normal değerlere de baktık. Ne anlama geliyor sütunu bu değerlerden çıktı.

| n-gram | Ağırlık | Saldırı alanlarında | Normal alanlarda | Normal trafikte nerede geçiyor |
|---|---|---|---|---|
| `~` | −14,42 | %0,43 | %3,55 | Kimlik ve izleme değerleri, `/~assets/` gibi yollar |
| `!` | −13,19 | %0,66 | %1,46 | Resim yolları (`..._!!0-item_pic.jpg`), çerezler |
| `, ` | −12,86 | %1,13 | %5,00 | Tarih başlıkları, `sec-ch-ua` listeleri |
| `^` | −9,89 | %0,61 | %1,07 | Resim boyutlandırma parametreleri, çerezler |
| `*/*` | −8,62 | %0,17 | %0,32 | `Accept: */*` başlığı |
| `.j` | −8,01 | %0,30 | %8,25 | `.js` ve `.jpg` dosyaları |
| `":` | −7,67 | %0,01 | %4,21 | JSON metni |
| ` (` | −6,17 | %11,31 | %2,37 | User-Agent: `mozilla/5.0 (x11; linux ...)` |
| `.com` | −4,09 | %1,30 | %10,13 | Alan adları |
| `172` | −4,45 | %0,21 | %14,07 | Milisaniye zaman damgaları (`1728...`) |
| `י` | −4,42 | %0,00 | %0,52 | İbranice metin |
| `{\n` | −4,83 | %0,00 | %0,11 | JSON içindeki GraphQL sorguları |

Bu tablonun iki dersi var.

Birincisi, ağırlık bir sıklık oranı değildir. ` (` saldırı alanlarında normal alanlardan daha sık geçiyor (%11,31'e karşı %2,37), ama ağırlığı negatif. Lojistik regresyon bütün n-gramların ağırlığını birlikte öğrenir. Saldırılardaki parantez zaten `)` (+13,81) ve başka n-gramlarla puan alıyor. Model ` (` sütununu, User-Agent başlıklarındaki `mozilla/5.0 (` biçimini yanlış alarmdan kurtarmak için kullanıyor. Bir ağırlığı tek başına değil, diğer n-gramlarla birlikte okumak gerekir.

İkincisi, model verinin kendine özgü izlerini de öğrenir. `172` sütununun negatif olmasının nedeni, open-appsec trafiğinin Ekim 2024'te kaydedilmesi ve o tarihteki milisaniye zaman damgalarının `1728...` ile başlamasıdır. Bu bir saldırı bilgisi değil, kayıt tarihinin izidir. `172.16.0.1` gibi bir iç ağ adresi içeren bir saldırı değeri bu yüzden biraz daha normal görünür. Aynı şekilde İbranice metin normal tarafa itiliyor, çünkü normal trafikte İbranice siteler var, saldırı listelerinde yok.

### 7.4. Konum ve ek sütun ağırlıkları

| Sütun | Ağırlık | Eğitimde normal / saldırı satırı |
|---|---|---|
| `path` | +1,235 | 245.180 / 19.174 |
| `referer-query` | +1,225 | 16.845 / 7.936 |
| `body-form` | +1,103 | 119.668 / 32.255 |
| `query` | +0,938 | 498.864 / 90.902 |
| `cookie` | +0,591 | 169.300 / 13.464 |
| `body-json` | +0,243 | 292.658 / 31.201 |
| `header` | −0,011 | 221.342 / 13.080 |
| `referer-host` | −1,744 | 1.913 / 0 |
| `body-raw` | −3,269 | 21.871 / 130 |
| `referer-path` | −3,549 | 11.073 / 0 |
| `referer` | 0,000 | 0 / 0 |

Konum ağırlıkları bir ön bilgi (prior) gibi çalışır. Aynı metin `query` içinde, `referer-path` içinde olduğundan 4,49 puan daha şüphelidir. Ağırlıklar eğitim verisindeki dağılımı izler. `referer-path` ve `referer-host` konumlarında hiç saldırı satırı yok, `body-raw` konumunda yalnızca 130 tane var, bu yüzden bu konumlar negatif. `referer` konumunun ağırlığı tam 0, çünkü eğitimde bu konumda hiç satır yok. SGD hiç görmediği bir sütunun ağırlığını değiştirmez.

Ek çözme turu sütunları: 0 tur −1,973, 1 tur −0,458, 2 tur −0,807. Çözülmesi gereken bir değer, hiç çözme gerektirmeyen bir değerden 1,2 ile 1,5 puan daha şüphelidir. Saldırganlar filtreleri atlatmak için değeri kodlar, normal trafikte iki kez kodlanmış değer azdır.

Uzunluk sütununun ağırlığı +2,718'dir ve ln(1 + uzunluk) / 8 ile çarpılır. 5 karakterlik bir değere +0,61, 20 karakterliğe +1,03, 200 karakterliğe +1,80, 2.000 karakterliğe +2,58 ekler. Uzun değerlerde L2 normu her n-gramın payını küçülttüğü için bu sütun bir ölçüde denge kurar.

Bu sayılar birlikte bir eşik çizer. `query` içinde çözme gerektirmeyen bir değerin sabit kısmı b + konum + tur-0 = −3,2161 + 0,9384 − 1,9732 = −4,2509'dur. 20 karakterlik böyle bir değer için uzunluk +1,0344 ekler. Değerin alarm vermesi için n-gram katkılarının toplamı 1,2164 + 4,2509 − 1,0344 = 4,43'ten büyük olmalıdır.

## 8. Elle hesaplanmış örnekler

Her örnekte alanın puanı beş parçanın toplamıdır: n-gram katkıları (x_j · w_j), konum ağırlığı, çözme turu ağırlığı, uzunluk terimi ve sabit terim. Tablolar en büyük mutlak katkıları gösterir.

### 8.1. Normal değer: `query = istanbul hava durumu`

90 n-gram, 84'ü farklı, L2 normu 10,4881.

| n-gram | Sayı | x | w | x · w |
|---|---|---|---|---|
| ` ` | 2 | 0,1907 | +5,067 | +0,966 |
| `a` | 3 | 0,2860 | −1,607 | −0,460 |
| `u` | 4 | 0,3814 | −0,872 | −0,333 |
| `a ` | 1 | 0,0953 | −3,370 | −0,321 |
| `va` | 1 | 0,0953 | +3,357 | +0,320 |
| `v` | 1 | 0,0953 | −2,776 | −0,265 |
| `b` | 1 | 0,0953 | −2,667 | −0,254 |
| `av` | 1 | 0,0953 | +2,560 | +0,244 |
| `s` | 1 | 0,0953 | −2,557 | −0,244 |
| `l ` | 1 | 0,0953 | +2,385 | +0,227 |

n-gram katkılarının toplamı −0,2964 (pozitifler +3,4484, negatifler −3,7447).

```
z = −0,2964 (n-gram) + 0,9384 (query) − 1,9732 (0 tur) + 1,0344 (uzunluk) − 3,2161 (b) = −3,5128
p = σ(−3,5128) = 0,029        alarm yok
```

Boşluğun ağırlığı +5,07, çünkü SQL ve komut saldırılarının çoğunda boşluk var. `va` ve `av` de pozitif, büyük olasılıkla saldırı listelerindeki `javascript` ve `eval` yüzünden. Bu pozitif katkılar tek harflerin negatif katkılarıyla dengeleniyor ve toplam sıfıra yakın kalıyor. Puanı asıl aşağı çeken sabit kısım.

### 8.2. SQL enjeksiyonu: `query = 1' or '1'='1`

50 n-gram, 42'si farklı, L2 normu 8,6023.

| n-gram | Sayı | x | w | x · w |
|---|---|---|---|---|
| `'` | 4 | 0,4650 | +13,619 | +6,333 |
| ` ` | 2 | 0,2325 | +5,067 | +1,178 |
| `or ` | 1 | 0,1162 | +8,989 | +1,045 |
| ` or` | 1 | 0,1162 | +7,544 | +0,877 |
| ` or ` | 1 | 0,1162 | +7,027 | +0,817 |
| ` o` | 1 | 0,1162 | +6,070 | +0,706 |
| `1` | 3 | 0,3487 | −1,962 | −0,684 |
| `=` | 1 | 0,1162 | +5,406 | +0,628 |
| `1'` | 2 | 0,2325 | +2,587 | +0,602 |
| `r ` | 1 | 0,1162 | +4,594 | +0,534 |

n-gram toplamı +14,1902 (pozitifler +15,1199, negatifler −0,9297).

```
z = 14,1902 + 0,9384 − 1,9732 + 0,8715 − 3,2161 = 10,8108
p = σ(10,8108) = 0,99998      alarm (10,8108 > 1,2164)
```

Dört tırnak işareti tek başına +6,33 getiriyor, toplam katkının neredeyse yarısı. ` or ` ve parçaları +3,4 ekliyor.

### 8.3. Yol geçişi: `path = /../../etc/passwd`

75 n-gram, 62'si farklı. En büyük katkılar `/.` (+2,516), `/` (+2,274), `..` (+1,469), `.` (+1,377), `etc` (+1,250), `/etc` (+1,208), `/etc/` (+1,190), `etc/` (+1,152). n-gram toplamı +24,4256.

```
z = 24,4256 + 1,2350 (path) − 1,9732 + 0,9821 − 3,2161 = 21,4534      alarm
```

Burada `/etc/` parçasından çıkan altı n-gram (`etc`, `/etc`, `/etc/`, `etc/`, `tc/`, `/et`) aynı bilgiyi tekrar tekrar sayıyor. Doğrusal model bu tekrarı cezalandırmaz, bu yüzden açık bir saldırı eşiğin çok üstüne çıkar.

### 8.4. Kodlanmış SQL enjeksiyonu: `query = %27%20OR%20%271%27%3D%271`

Bir ek çözme turundan sonra metin `' or '1'='1` olur. n-gram toplamı +15,1158.

```
z = 15,1158 + 0,9384 − 0,4575 (1 tur) + 1,1070 − 3,2161 = 13,4877      alarm
```

Büyük harf ve yüzde kodlaması modeli atlatamadı. Tur-1 sütunu tur-0'a göre 1,5 puan ekledi.

### 8.5. Yanlış alarm: `body-form = admin`

15 n-gram, L2 normu 3,8730. En büyük katkılar `dmi` (+1,116), `dm` (+0,980), `dmin` (+0,887), `adm` (+0,860), `admin` (+0,802), `admi` (+0,767), en büyük negatifler `m` (−0,462), `n` (−0,459), `a` (−0,415). n-gram toplamı +5,2299.

```
z = 5,2299 + 1,1032 (body-form) − 1,9732 + 0,6088 − 3,2161 = 1,7526
p = 0,852      alarm (1,7526 > 1,2164)
```

Bu bir yanlış alarmdır. Örnekte `admin` saldırı alanlarının %0,63'ünde (13.866'da 88), normal alanların %0,045'inde (106.587'de 48) geçiyor, yani saldırı tarafında 14 kat daha sık. Saldırı listeleri `admin'--` gibi değerlerle dolu. Model anlamı bilmez, yalnızca n-gram istatistiğini bilir. CIC-IDS2017'deki web kaba kuvvet akışlarını v6'nın yakalamasının nedeni de buydu: giriş formundaki `username=admin` değeri 1,75 puan alıp eşiği geçiyordu. Bu yüzden ortak raporda kaba kuvvet sonucunu ayrı ve bu açıklamayla verdik.

## 9. İstek puanı ve eşik

### 9.1. En büyük alan puanı

İsteğin puanı, puanlanan alanlarının en büyük puanıdır. Bir saldırı için tek bir alan yeter. Ortalama alsaydık, yirmi normal başlığı olan bir istekteki tek saldırı alanı ortalamada kaybolurdu. En büyük puan ayrıca alarmı hangi alanın verdiğini de söyler. Bir istekte aynı (konum, değer) çifti birden çok kez geçerse bir kez puanlanır.

### 9.2. Eşik nasıl seçildi

Eşik yalnızca doğrulama kümesinden gelir, test kümeleri hiçbir eşiği ya da ayarı belirlemez. Doğrulamada 15.000 dokunulmamış normal istek, 7.500 saldırı isteği ve 7.500 takas (swap) isteği var.

v6 "distinct" yöntemini kullanır. 15.000 normal isteğin her birinin en yüksek puanlı alanının (konum, normalleştirilmiş değer) anahtarı bulunur. Bu isteklerde 3.508 farklı anahtar var. Her anahtar bir kez, en yüksek puanıyla sayılır. Eşik, bu 3.508 anahtarın en fazla %1'inin, yani ⌊3.508 × 0,01⌋ = 35 anahtarın üstünde kaldığı en yüksek değerdir: 1,2164.

Bu yöntemi v3'te getirdik. v2'deki "request" yönteminde eşiği tek bir yaygın değer belirliyordu: `Accept: */*` başlığı (`/*` ve `*/` SQL yorumuna benziyor) ya da tek bir sitenin onay çerezi. "distinct" yönteminde yaygın bir değer, kaç istekte geçerse geçsin bir kez sayılır.

Bedeli şu: hedef %1 anahtar üzerinden olduğu için istek düzeyindeki yanlış alarm oranı tam %1 olmaz. Eşiğin üstünde kalan 35 anahtardan bazıları çok istekte geçiyor. En yaygın yanlış alarm, 151 istekte geçen uzun bir çerez değeri. İkincisi 27 istekte geçen `(min-width: 1024px) and (max-aspect-ratio: 1/1)` çerezi: parantezler, ` and ` ve `:` ona SQL görüntüsü veriyor.

| Yöntem (v6, C seçeneği) | Eşik | Tespit | Yanlış alarm | Takas yanlış alarmı |
|---|---|---|---|---|
| distinct (kullanılan) | 1,2164 | %98,80 | %1,85 | %1,64 |
| request | 1,3582 | %98,75 | %0,73 | %0,56 |

İki yöntem neredeyse aynı tespiti veriyor. AUC her iki durumda da 0,9984'tür, çünkü AUC eşiğe bağlı değildir.

Takas istekleri bir denetimdir. Bu isteklerde bir alan, başka bir sitenin normal bir değeriyle değiştirilir. Model saldırıyı değil de "değer bu siteye ait değil" bilgisini öğrenseydi takas isteklerinde çok yanlış alarm verirdi. Takas yanlış alarmı (%1,64) dokunulmamış isteklerinkinden (%1,85) yüksek değil, yani model enjeksiyonun izini değil saldırının kendisini öğrenmiş.

### 9.3. Eşiğin olasılık karşılığı

σ(1,2164) = 0,771. Yani alarm için modelin p > 0,77 vermesi gerekir. Bu p gerçek bir olasılık değildir. Örnek ağırlıkları iki sınıfı eşit tuttuğu için model saldırının ön olasılığını %50 varsayıyor. Gerçek trafikte saldırı çok daha azdır. Bu yüzden 0,5'e değil, doğrulamada ölçülen yanlış alarm hedefine göre bir z eşiği koyuyoruz. Olasılığı kalibre etmedik, çünkü kararı yalnızca sıralama ve eşik belirliyor.

### 9.4. Doğrulama sonuçları

C seçeneğinde, 1,2164 eşiğinde:

| Saldırı türü | İstek | Tespit |
|---|---|---|
| path-traversal | 3.047 | %98,98 |
| sqli | 2.226 | %98,70 |
| xss | 1.509 | %99,40 |
| cmdi | 664 | %98,95 |
| Diğer 7 tür | 54 | %74,1 (40 istek) |

Bu küçük gruplarda sonuç daha düşük: ldapi 7'de 4, xxe 6'da 4, open-redirect 8'de 6, "other" 16'da 9. Bu türler için eğitimde de az örnek var (ör. ldapi 12, xxe 214 satır).

Eğitim verisinin ilk 200.000 satırında z > 0 kuralının doğruluğu %99,83'tür. Model eğitim verisinde, görmediği doğrulama sitelerinde olduğundan belirgin biçimde daha iyi değil.

## 10. İki kural

Ana sistem "model VEYA kurallar" şeklinde çalışır. Kurallar modelin yapısı gereği göremediği iki durumu kapatır.

Hassas yol kuralı (`scripts/path_rules.py`) yalnızca `path` alanına, modelle aynı çözme ve küçük harfle bakar. `.env`, `.git/`, `.htaccess`, `id_rsa`, `wp-config.php`, yedek dosyalar ve veritabanı dökümleri gibi tarayıcıların hiç istemediği dosyaları arar. Bu isteklerde saldırı metni yoktur, istenen dosyanın adı saldırının kendisidir, bu yüzden değer modeli onları bulamaz. Listeyi v3 test sonuçlarından önce genel bilgiden (OWASP Web Security Testing Guide, tarayıcı kelime listeleri) yazdık. Eğitim ve doğrulama isteklerinin hiçbirine uymuyor. v3'te ModSecurity kayıtlarının %80,2'sini kural tek başına buldu, model ile birlikte %90,8'ini.

Seri nesne kuralı (`scripts/deser_rules.py`) bir alanda seri hale getirilmiş bir nesne olup olmadığına bakar. Sınıf adlarını değil biçimin yapısını okur: Python pickle (global arama ve çağrı işlem kodu), Java nesne akışı (`aced0005`, base64'te `rO0AB`), PHP nesnesi (`O:<n>:"<sınıf>"`), .NET BinaryFormatter ve node-serialize. Ayrıştırma durağandır, hiçbir nesne açılmaz. Enjekte testte bir sitenin çerezindeki gerçek bir Java nesnesi yüzünden normal isteklerin %1,27'sinde alarm verir. Bu çerez yalnızca test kümesinde göründüğü için kuralı ona göre değiştirmedik.

## 11. v1'den v6'ya

### 11.1. Veriyi nasıl böldük

Normal trafik open-appsec'in 692 sitesinden gelir. Siteler anahtarlı bir BLAKE2b hash ile %80/%10/%10 bölündü: 531 eğitim, 80 doğrulama ve 81 enjekte test sitesi. Hiçbir site iki tarafta birden yok, bu yüzden enjekte test modelin hiç görmediği sitelerdeki performansı ölçer.

Saldırı değerleri de %80/%10/%10 bölündü, ama değerin kendisine göre değil "iskeletine" (skeleton) göre: küçük harf, her rakam dizisi `0`, her boşluk dizisi tek boşluk. `id=1 or 1=1` ile `id=2 or 2=2` aynı iskelete sahiptir ve aynı tarafa düşer. Böylece bir saldırının küçük bir değişkeni eğitimde, kendisi testte olamaz.

Saldırı istekleri enjeksiyonla üretilir. Bir saldırı değeri gerçek bir normal isteğin bir alanının yerine geçer ya da yeni bir alan olarak eklenir. Hangi saldırının hangi konuma gideceğini bir tablo belirler, örneğin SQL enjeksiyonu çoğunlukla `query`'ye, log4shell çoğunlukla başlıklara gider. Eğitimde her saldırı değeri iki kez kullanılır.

### 11.2. v3 ızgarası

v3'te ayarları bir ızgarayla seçtik: normal ağırlık için {ln, karekök}, α için {10⁻⁶, 2·10⁻⁶, 5·10⁻⁶} ve her biri için 1'den 6'ya kadar tur, toplam 36 ayar. Bütün modeller aynı parçalarla eğitildi. Seçim kuralı şuydu: takas ve dokunulmamış isteklerde yanlış alarmı en fazla %2 olan ayarlar arasından, C seçeneğinde %1 yanlış alarmdaki tespiti (ve eşitlikte AUC'yi) en yüksek olan seçilir. 3. turdaki sonuçlar:

| Normal ağırlık | α | %1 yanlış alarmda tespit | AUC |
|---|---|---|---|
| ln | 10⁻⁶ | %98,95 | 0,9985 |
| ln | 2·10⁻⁶ | %98,73 | 0,9981 |
| ln | 5·10⁻⁶ | %97,49 | 0,9970 |
| karekök | 10⁻⁶ | %98,99 | 0,9987 |
| karekök | 2·10⁻⁶ | %98,79 | 0,9983 |
| karekök | 5·10⁻⁶ | %98,19 | 0,9973 |

Kazanan karekök, 10⁻⁶ ve 3 turdu (%98,99, AUC 0,9987). v4, v5 ve v6 aynı ayarı yeni bir ızgara kurmadan kullandı. Turlar arasında sonuçlar düzgün artmıyor. Örneğin karekök ve 10⁻⁶ ayarında yanlış alarm 3. turda %0,45 iken 4. turda %1,68'e çıkıyor. Bu, SGD'nin gürültüsüdür ve tur sayısını da doğrulamanın seçmesinin nedeni budur.

### 11.3. Sürümler

| Sürüm | Ne değişti |
|---|---|
| v1 | Başlangıç: n-gram ve konum, her normal satırın ağırlığı 1, α = 2·10⁻⁶, "request" eşiği |
| v2 | 3 karakterden kısa değerler atlandı, `+` boşluk oldu, bütün başlıkların normal değerleri eğitime girdi, normal ağırlık 1 + ln(count) |
| v3 | Dokuz değişiklik: "distinct" eşiği, C seçeneği, hassas yol kuralı, normal URL değerleri ve takas değerleri, %25 tür sınırı, çözme turu ve uzunluk sütunları, base64 çözme, ızgara (karekök, 10⁻⁶) |
| v4 | B1: eğitim URL'lerinin `http://` biçimleri (50.000) ve standart başlıkların normal değerleri (49.962). B4: zararsız cmdi (7.998) ve log4shell (3.198) örnekleri |
| v5 | B5: 52.862 çeşitli normal değer (eski User-Agent'lar, `Pragma` ve `Cache-Control`, aksanlı metin, kesme işareti ve ters bölü içeren kısa değerler) |
| v6 | B6: normalleştirme sürüm 3 (satır sonu işareti) ve 11.986 üretilmiş saldırı değeri (CRLF 3.000, kelimeli SQL enjeksiyonu 3.990, bant dışı komut 3.000, şablon enjeksiyonu 1.996) |

Her değişikliği aynı kuralla kabul ettik ya da reddettik. Her sürümü 5 tohumla (2026–2030) eğittik. Bir etki, 5 tohumun en az 4'ünde aynı yöndeyse ve ortalaması temel sürümün tohum yayılımından büyükse "net" sayıldı. İki adımı bu kurala göre almadık. B2 her konuma ayrı bir eşik koyuyordu ve ECML'deki yanlış alarmları %10,9'dan %73,7'ye çıkardı. B3 uzun değerleri yaklaşık 100 karakterlik parçalara bölerek puanlıyordu ve ModSec-WP tespitini 8–9 puan düşürdü.

5 tohumun ortalaması, C seçeneği, tespit / yanlış alarm (%):

| Küme | v2 | v3 | v5 | v6 |
|---|---|---|---|---|
| Enjekte test | 96,60 / 0,11 | 98,77 / 0,24 | 99,06 / 0,28 | 99,09 / 0,41 |
| ModSec-WP | 78,69 / 0,05 | 91,58 / 0,34 | 91,57 / 0,40 | 92,82 / 0,36 |
| ECML/PKDD 2007 | 86,30 / 3,99 | 92,43 / 11,11 | 92,27 / 11,72 | 91,91 / 10,84 |
| ATRDF | 32,98 / 0,00 | 35,27 / 0,00 | 39,50 / 0,04 | 45,60 / 1,37 |
| CSIC 2010 | 15,01 / 0,00 | 18,68 / 0,02 | 19,36 / 0,04 | 23,11 / 0,03 |

SR-BH kümesini bu tabloya koymadık. v3'ün SR-BH sonucu (%72,09) fazla yüksekti: tespitlerin yaklaşık yarısı, birçok saldırı isteğinin taşıdığı normal bir WordPress çerezinden geliyordu. AUC bunu göstermedi, çünkü çerez saldırı isteklerinde daha sıktı ve AUC'yi yükseltti. Sorunu B1'de alarmların en yüksek puanlı alanlarını okurken bulduk. v4'te dürüst sonuç %43,6 oldu, v5'te %43,51, v6'da %49,77.

### 11.4. Son sistem

`baseline-v6`, tohum 2026, iki kuralla birlikte, tespit / yanlış alarm (%):

| Küme | Ana sistem |
|---|---|
| Doğrulama | 98,8 / 1,85 |
| Enjekte test (görülmemiş 81 site) | 99,2 / 1,65 (model tek başına 0,39) |
| CSIC 2010 | 28,7 / 0,03 |
| SR-BH 2020, X-WAD | 52,1 / 0,55 |
| ECML/PKDD 2007 | 92,6 / 12,18 |
| ModSec-WP | 92,7 / 0,47 |
| ATRDF | 66,8 / 1,78 |
| ModSecurity kayıtları (yalnız saldırı) | 92,5 |

Bütün son sayılar `docs/final-results.md` dosyasındadır ve manifestlerden üretilir.

## 12. Hocanın sorabileceği sorular

### Neden lojistik regresyon? Neden bir sinir ağı değil?

Üç nedenle. Birincisi, her karar açıklanabilir: alanın puanı n-gram katkılarının toplamı olduğu için bir alarmı hangi karakterlerin verdiğini modelin kendi hesabıyla gösterebiliyoruz (Bölüm 8). Bir güvenlik ürününde yanlış alarmı açıklamak önemlidir. İkincisi, hızlı ve küçük: bir alanı puanlamak seyrek bir vektörle bir iç çarpımdır, model dosyası 3,9 MB. Üçüncüsü, aynı veriyle bir byte düzeyinde CNN de eğittik. CNN bazı test kümelerinde daha çok saldırı buldu, ama görülmemiş sitelerde yanlış alarm ölçütünü geçemedi. Bu yüzden ana model lojistik regresyon kaldı.

### Modelin kaç parametresi var?

1.048.591 ağırlık ve 1 sabit terim, toplam 1.048.592. Bunların 1.048.576'sı n-gram sütunlarının, 11'i konumların, 3'ü çözme turlarının, 1'i uzunluğun ağırlığıdır.

### Hiperparametreler neler ve nasıl seçildi?

Normal ağırlık türü (karekök), α (10⁻⁶) ve tur sayısı (3) v3 ızgarasında doğrulamayla seçildi (Bölüm 11.2). Tür sınırı (%25), en kısa değer (3 karakter), n-gram aralığı (1–5), hash boyutu (2^20) ve parça boyutu (50.000) baştan seçildi ve ızgaraya girmedi. Tür sınırının ve α'nın etkisini ablasyonla ölçtük.

### Hashing trick nedir? Çakışma sorun olmuyor mu?

n-gramı bir sözlükte aramak yerine özet fonksiyonuyla doğrudan bir sütuna çeviriyoruz. Bellek sabit kalıyor ve yeni n-gramlar da bir sütuna düşüyor. Çakışma oluyor: 15'te birlik örnekte 8,5 milyon farklı n-gram 1 milyon sütuna düşüyor. Ama bir sütunun ağırlığını içindeki sık n-gramlar belirlediği için zarar küçük. Örneğin `t.ini` ile `jndi:` aynı sütunu paylaşıyor ve ikisi de saldırı parçası.

### Neden karakter n-gramı, neden kelime değil?

Saldırıların izi sembollerde (`'`, `--`, `../`, `${`). Kelime ayırıcı bu sembolleri ya atar ya da bölemez. Karakter n-gramları dile ve ayırıcıya bağlı değil ve `uni/**/on` gibi bölünmüş yazımlarda da parçaları yakalıyor.

### L2 normalizasyonu ile L2 düzenlileştirmesi aynı şey mi?

Hayır. L2 normalizasyonu her girdi vektörünü kendi uzunluğuna böler, böylece uzun ve kısa değerler aynı ölçekte olur. L2 düzenlileştirmesi ise kayıp fonksiyonuna α · ½ · ||w||² ekler ve ağırlıkları küçük tutar.

### Sınıf dengesizliğini nasıl çözdünüz?

Örnek ağırlıklarıyla. Saldırılar satırların %11,5'i. Her sınıfın toplam ağırlığını eşitledik, bu yüzden bir saldırı satırı ortalamada bir normal satırdan yaklaşık 7,7 kat ağır (1.598.714 / 208.142). Ayrıca normal değerleri kaç kez görüldüklerinin kareköküyle ağırlıklandırdık ve hiçbir saldırı türünün ağırlığın %25'inden fazlasını almasına izin vermedik.

### Neden eşik 0,5 değil?

0,5 olasılığı z = 0 demektir ve bu, iki sınıfın eşit sıklıkta olduğu varsayımına dayanır. Gerçek trafikte saldırı çok daha az. Biz eşiği hedeflediğimiz yanlış alarm oranına göre seçtik: doğrulamadaki farklı normal değerlerin %1'i eşiğin üstünde kalacak. Bu z = 1,2164, yani p ≈ 0,77 verdi.

### Hedef %1 iken doğrulamada neden %1,85 yanlış alarm var?

Çünkü %1 hedefi isteklerin değil, farklı normal değerlerin %1'i. Eşiğin üstünde kalan 35 değerin bazıları çok istekte geçiyor (bir çerez 151 istekte). "request" yöntemi isteklerin %1'ini hedefleseydi yanlış alarm %0,73 olurdu, ama o zaman eşiği tek bir yaygın değer belirlerdi.

### Aşırı öğrenme (overfitting) var mı? Nasıl anladınız?

Eğitimde doğruluk %99,83, doğrulamada AUC 0,9984, görülmemiş 81 sitedeki enjekte testte tespit %99,2 ve modelin yanlış alarmı %0,39. Eğitimle görülmemiş siteler arasında büyük bir fark yok. Siteleri ve saldırı iskeletlerini ayrı böldüğümüz için bir saldırının küçük değişkeni de iki tarafa düşmüyor. Asıl sorun aşırı öğrenme değil, veri kayması: başka kaynaklardan gelen test kümelerinde (CSIC, SR-BH) sonuçlar daha düşük.

### CSIC 2010'da tespit neden yalnızca %28,7?

CSIC'deki saldırıların çoğu saldırı sözdizimi içermiyor. Telefon numarası alanına harf yazmak gibi, değer o alan için yanlış ama kendi başına zararsız görünüyor. Değere bakan bir model, alanın ne beklediğini bilmeden bunları göremez.

### Neden SGD? scikit-learn'ün `LogisticRegression` sınıfı olmaz mıydı?

İkisi de L2 cezalı log kaybını küçültür. 1,8 milyon satır ve 1 milyon sütunla `partial_fit` veriyi parça parça işlememizi sağlıyor. Öznitelikler her parça için hesaplanıp atılıyor, matrisin tamamı bellekte durmuyor. Izgaradaki 6 modeli aynı parçalarla aynı anda eğitebildik. Fazla tur da kazanç getirmedi: seçilen ayarda %1 yanlış alarmdaki tespit 1. turdan 6. tura kadar %98,1 ile %99,0 arasında gidip geldi.

### Neden alan puanlarının ortalaması değil de en büyüğü?

Bir saldırı için tek bir alan yeter. Ortalama, çok alanlı bir istekteki tek saldırıyı sulandırırdı. En büyük puan ayrıca alarmı hangi alanın verdiğini de gösterir.

### Parametre adlarını neden kullanmıyorsunuz?

Adlar siteye özgü. Model 531 sitede eğitildi ve görmediği sitelerde çalışmalı. Adı kullansaydı belirli sitelerin parametre adlarını ezberleyebilirdi.

### Model kandırılabilir mi?

Büyük harf ve iki kata kadar kodlama işe yaramaz (Bölüm 8.4). Doğrusal n-gram modellerinin bilinen bir zayıflığı var: saldırı parçasını çok uzun bir normal metnin içine gömmek, L2 normu yüzünden her n-gramın payını küçültür. Uzunluk sütunu bunu bir ölçüde dengeliyor. Bu tür bir atlatmayı sistemli olarak ölçmedik.

### Ağırlıklar size ne öğretti?

Model beklediğimiz saldırı parçalarını öğrendi: `${`, `'`, `/etc/`, `<`, `--`, `echo`. Ama verinin izlerini de öğrendi: `172` negatif, çünkü normal trafik Ekim 2024'te kaydedildi ve zaman damgaları `1728...` ile başlıyor. `admin` pozitif, çünkü saldırı listelerinde sık geçiyor. Bu yüzden yüksek bir test sonucunu, alarmın kaynağını okumadan güvenilir saymıyoruz.

## 13. Komutlar

Bütün komutlar deponun kökünden çalışır. Model ve veri klasörleri zaten var, bu yüzden üretim komutları `--force` olmadan durur. `--force` mevcut klasörü siler ve yeniden üretir.

```bash
# eğitim verisi ve model (v6'yı üreten komutlar)
.venv/bin/python -I scripts/build_training_set.py --version v6
.venv/bin/python -I scripts/train_model.py --version v6

# test kümelerinde puanlama ve son sonuç tablosu
.venv/bin/python -I scripts/evaluate_model.py --model baseline-v6
.venv/bin/python -I scripts/final_results.py --check
```

Bir alanın puanını parçalarına ayırmak için (Bölüm 8'deki tabloları bu kod üretir):

```bash
.venv/bin/python -I - "query" "1' or '1'='1" <<'EOF'
import sys
import joblib
sys.path.insert(0, "scripts")
import model_features as mf
from sklearn.feature_extraction import FeatureHasher

loc, value = sys.argv[1], sys.argv[2]
b = joblib.load("data/processed/model/baseline-v6/model.joblib")
m = b["model"]
w = m.coef_.ravel()
X = mf.transform([(loc, value)], version=b["norm_version"], feature_version=b["feature_version"])
z = m.decision_function(X)[0]
print(f"z = {z:.4f}   eşik = {b['thresholds']['C']:.4f}   alarm = {z > b['thresholds']['C']}")

fh = FeatureHasher(n_features=mf.N_HASH, input_type="string", alternate_sign=False)
text = mf.normalize(value, b["norm_version"])
names = {}
for g in set(mf._COUNTER.build_analyzer()(text)):
    names.setdefault(int(fh.transform([[g]]).indices[0]), []).append(g)
extra = mf.LOCATIONS + ["geçiş-0", "geçiş-1", "geçiş-2", "uzunluk"]
X = X.tocsr()
rows = sorted(zip(X.indices, X.data), key=lambda t: -abs(t[1] * w[t[0]]))
for j, x in rows[:10]:
    label = "/".join(names.get(j, [])) if j < mf.N_HASH else extra[j - mf.N_HASH]
    print(f"{label!r:14} x={x:.4f}  w={w[j]:8.3f}  katkı={x * w[j]:7.3f}")
print(f"sabit terim (bias) = {m.intercept_[0]:.4f}")
EOF
```

Çıktının ilk satırı `z = 10.8108   eşik = 1.2164   alarm = True` olmalı. Aynı hesabı tarayıcıda görmek için `EFE+YİĞİT+TUNA` dalındaki Lorica Lab arayüzü (`ui/lorica_lab.py`) her kararı karakter katkılarıyla gösterir.
