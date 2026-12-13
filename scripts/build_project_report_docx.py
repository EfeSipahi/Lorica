"""Build the BLM411/421 project report as a Word document."""
from __future__ import annotations

from pathlib import Path

from docx import Document
from docx.enum.table import WD_TABLE_ALIGNMENT
from docx.enum.text import WD_ALIGN_PARAGRAPH, WD_BREAK
from docx.oxml import OxmlElement
from docx.oxml.ns import qn
from docx.shared import Cm, Pt, RGBColor

ROOT = Path(__file__).resolve().parents[1]
OUTPUT = ROOT / "reports" / "fusion" / "proje_raporu.docx"
ARCH = ROOT / "reports" / "fusion" / "architecture.png"
FPR = ROOT / "reports" / "fusion" / "fpr-operating-point.png"

doc = Document()

# Page setup
section = doc.sections[0]
section.page_height = Cm(29.7)
section.page_width = Cm(21.0)
section.left_margin = Cm(3.0)
section.right_margin = Cm(2.5)
section.top_margin = Cm(2.5)
section.bottom_margin = Cm(2.5)

# Normal style
normal = doc.styles["Normal"]
normal.font.name = "Times New Roman"
normal.font.size = Pt(12)
normal.element.rPr.rFonts.set(qn("w:eastAsia"), "Times New Roman")
normal.paragraph_format.line_spacing = 1.5
normal.paragraph_format.space_after = Pt(6)
normal.paragraph_format.alignment = WD_ALIGN_PARAGRAPH.JUSTIFY

for name, size in (("Heading 1", 14), ("Heading 2", 12), ("Heading 3", 12)):
    style = doc.styles[name]
    style.font.name = "Times New Roman"
    style.font.size = Pt(size)
    style.font.bold = True
    style.font.color.rgb = RGBColor(0, 0, 0)
    style.element.rPr.rFonts.set(qn("w:eastAsia"), "Times New Roman")
    style.paragraph_format.space_before = Pt(12)
    style.paragraph_format.space_after = Pt(6)
    style.paragraph_format.keep_with_next = True


def p(text: str = "", *, align=None, bold=False, italic=False, size=None, space_after=None):
    para = doc.add_paragraph()
    run = para.add_run(text)
    run.bold = bold
    run.italic = italic
    if size:
        run.font.size = Pt(size)
    if align is not None:
        para.alignment = align
    if space_after is not None:
        para.paragraph_format.space_after = Pt(space_after)
    return para


def h1(text: str):
    return doc.add_heading(text, level=1)


def h2(text: str):
    return doc.add_heading(text, level=2)


def bullet(text: str):
    return doc.add_paragraph(text, style="List Bullet")


def table_caption(text: str):
    para = doc.add_paragraph()
    run = para.add_run(text)
    run.bold = True
    run.font.size = Pt(10)
    para.paragraph_format.space_before = Pt(8)
    para.paragraph_format.space_after = Pt(2)
    para.paragraph_format.keep_with_next = True


def figure(path: Path, caption: str, width_cm: float = 15.0):
    para = doc.add_paragraph()
    para.alignment = WD_ALIGN_PARAGRAPH.CENTER
    para.add_run().add_picture(str(path), width=Cm(width_cm))
    cap = doc.add_paragraph()
    run = cap.add_run(caption)
    run.font.size = Pt(10)
    cap.alignment = WD_ALIGN_PARAGRAPH.CENTER
    cap.paragraph_format.space_after = Pt(8)


def add_table(headers, rows, widths=None, font_size=9):
    table = doc.add_table(rows=1, cols=len(headers))
    table.style = "Table Grid"
    table.alignment = WD_TABLE_ALIGNMENT.CENTER
    table.autofit = False
    hdr = table.rows[0].cells
    for i, text in enumerate(headers):
        hdr[i].text = ""
        para = hdr[i].paragraphs[0]
        run = para.add_run(text)
        run.bold = True
        run.font.size = Pt(font_size)
        para.paragraph_format.line_spacing = 1.0
        para.paragraph_format.space_after = Pt(0)
    for row in rows:
        cells = table.add_row().cells
        for i, text in enumerate(row):
            cells[i].text = ""
            para = cells[i].paragraphs[0]
            run = para.add_run(str(text))
            run.font.size = Pt(font_size)
            para.paragraph_format.line_spacing = 1.0
            para.paragraph_format.space_after = Pt(0)
    if widths:
        for row in table.rows:
            for i, width in enumerate(widths):
                row.cells[i].width = Cm(width)
    doc.add_paragraph().paragraph_format.space_after = Pt(2)
    return table


def code_block(lines):
    para = doc.add_paragraph()
    para.paragraph_format.line_spacing = 1.0
    para.paragraph_format.space_after = Pt(8)
    para.paragraph_format.left_indent = Cm(0.3)
    shading = OxmlElement("w:shd")
    shading.set(qn("w:fill"), "F2F2F2")
    para._p.get_or_add_pPr().append(shading)
    run = para.add_run("\n".join(lines))
    run.font.name = "Consolas"
    run.font.size = Pt(8.5)
    run._element.rPr.rFonts.set(qn("w:eastAsia"), "Consolas")


def add_toc():
    para = doc.add_paragraph()
    run = para.add_run()
    fld_begin = OxmlElement("w:fldChar")
    fld_begin.set(qn("w:fldCharType"), "begin")
    instr = OxmlElement("w:instrText")
    instr.set(qn("xml:space"), "preserve")
    instr.text = 'TOC \\o "1-3" \\h \\z \\u'
    fld_sep = OxmlElement("w:fldChar")
    fld_sep.set(qn("w:fldCharType"), "separate")
    text = OxmlElement("w:t")
    text.text = "İçindekiler tablosunu güncellemek için sağ tıklayıp “Alanı Güncelle”yi seçin."
    fld_end = OxmlElement("w:fldChar")
    fld_end.set(qn("w:fldCharType"), "end")
    run._r.append(fld_begin)
    run._r.append(instr)
    run._r.append(fld_sep)
    run._r.append(text)
    run._r.append(fld_end)


def add_page_number_footer():
    footer = section.footer
    para = footer.paragraphs[0]
    para.alignment = WD_ALIGN_PARAGRAPH.CENTER
    run = para.add_run()
    fld_begin = OxmlElement("w:fldChar")
    fld_begin.set(qn("w:fldCharType"), "begin")
    instr = OxmlElement("w:instrText")
    instr.set(qn("xml:space"), "preserve")
    instr.text = " PAGE "
    fld_end = OxmlElement("w:fldChar")
    fld_end.set(qn("w:fldCharType"), "end")
    run._r.append(fld_begin)
    run._r.append(instr)
    run._r.append(fld_end)


add_page_number_footer()

# ---------------- Cover ----------------
p("TRAKYA ÜNİVERSİTESİ", align=WD_ALIGN_PARAGRAPH.CENTER, bold=True)
p("MÜHENDİSLİK FAKÜLTESİ", align=WD_ALIGN_PARAGRAPH.CENTER, bold=True)
p("BİLGİSAYAR MÜHENDİSLİĞİ BÖLÜMÜ", align=WD_ALIGN_PARAGRAPH.CENTER, bold=True)
p("BLM411 PROJE I", align=WD_ALIGN_PARAGRAPH.CENTER, bold=True)
for _ in range(3):
    p("")
p("PROJE RAPORU", align=WD_ALIGN_PARAGRAPH.CENTER, bold=True, size=16)
p("")
p("PROJE ADI:", align=WD_ALIGN_PARAGRAPH.CENTER, bold=True)
p("Akış ve HTTP Tabanlı Füzyon ile Ağ Saldırı Tespiti", align=WD_ALIGN_PARAGRAPH.CENTER)
for _ in range(2):
    p("")
p("PROJE EKİBİ:", align=WD_ALIGN_PARAGRAPH.CENTER, bold=True)
for _ in range(4):
    p("[Öğrenci No] – [Ad SOYAD]", align=WD_ALIGN_PARAGRAPH.CENTER)
p("")
p("PROJE DANIŞMANI:", align=WD_ALIGN_PARAGRAPH.CENTER, bold=True)
p("[Unvan Ad SOYAD]", align=WD_ALIGN_PARAGRAPH.CENTER)
for _ in range(4):
    p("")
p("Edirne – 2026", align=WD_ALIGN_PARAGRAPH.CENTER)
doc.add_page_break()

# ---------------- TOC ----------------
p("İÇİNDEKİLER", align=WD_ALIGN_PARAGRAPH.CENTER, bold=True, size=14)
add_toc()
doc.add_page_break()

# ---------------- 1 ----------------
h1("1. GİRİŞ & PROJENİN TANITIMI")
p(
    "Ağ tabanlı saldırı tespit sistemleri, paket veya akış düzeyinde toplanan "
    "trafikten kötücül davranışı ayırmayı amaçlar. Son yirmi yılda denetimli "
    "makine öğrenmesi yöntemleri bu alanda yoğun biçimde kullanılmıştır. Ancak "
    "yöntemlerin çoğu, eğitim ve test kümelerinin aynı dağılımdan geldiği "
    "varsayımına dayanır; gerçek dağıtımda trafik kaynağı, saldırı araçları ve ağ "
    "mimarisi zamanla değişir. Bu nedenle bir modelin kendi test kümesindeki "
    "başarısı, yeni bir ağdaki başarısını garanti etmez [3]."
)
p(
    "Bu proje, iki farklı temsil düzeyini birleştiren bir tespit sistemi "
    "geliştirmektedir. Akış tarafında, CSE-CIC-IDS2018 üzerinde eğitilmiş beş ağ "
    "akışı sınıflandırıcısı CIC-IDS2017 üzerinde yeniden eğitim yapılmadan "
    "uygulanır. Metin tarafında, HTTP isteklerinin başlık ve gövde değerlerini "
    "puanlayan EFE değer modeli kullanılır. İki taraf, tamamlanmış bir akış ve o "
    "akışa ait istekler üzerinden tek bir karara füzyonlanır."
)

h2("1.1 Amaç ve Kapsam")
p(
    "Projenin amacı, ağ katmanındaki hacimsel ve tarama davranışını yakalayan "
    "akış modelleri ile uygulama katmanındaki HTTP değerlerini okuyan metin "
    "modelini ortak bir olay sözleşmesi altında birleştirmek ve bu birleşimi "
    "CIC-IDS2017'nin beş gününde tam gün popülasyonu üzerinde değerlendirmektir. "
    "Kapsam; DDoS, DoS, brute force, botnet, infiltration, port tarama ve web "
    "saldırıları ile sınırlıdır."
)
p(
    "Değerlendirmede hiçbir eşik 2017 üzerinde ayarlanmamıştır. Akış kararları "
    "ham olasılıkta 0.5 sınırıyla, infiltration modeli ise 2018 doğrulamasından "
    "türetilen 0.997 eşiğiyle verilir. Ancak model seçimi 2017 hacim taramasına "
    "dayandığı için sonuçlar kör bir genelleme tahmini değil, bu model ailesi "
    "için bir üst sınırdır. Bu sınırlama rapor boyunca açıkça belirtilmektedir."
)

h2("1.2 Problem Tanımı")
p(
    "Tek modlu bir tespit sistemi, saldırının yalnızca bir katmanındaki kanıtı "
    "görebilir. Akış düzeyindeki 77 toplulaştırılmış öznitelik, hacimsel "
    "saldırıları ve tarama davranışını iyi temsil ederken HTTP gövdesinde taşınan "
    "uygulama katmanı saldırılarını göremez. Buna karşılık HTTP değer modeli, "
    "istek içeriğini okuyabildiği için web saldırılarında güçlüdür, fakat ağ "
    "katmanındaki sel veya tarama davranışını görmez. İki temsilin "
    "birleştirilmesi, kapsama alanını genişletmelidir."
)
p(
    "İkinci problem, aktarımdır. 2018 üzerinde eğitilen modellerin 2017 "
    "dağılımında güvenilir kalması beklenemez; sınıf dengesizliği, kalibrasyon ve "
    "kavram kayması bu riski büyütür [4], [5], [10], [12]. Proje, yalnızca başarı "
    "oranlarını değil, hangi sınıfların neden tespit edilemediğini de ölçmeyi "
    "hedefler."
)

h2("1.3 Benzer Çalışmalar ve Yenilikçi Yön")
p(
    "CIC-IDS2017 ve CSE-CIC-IDS2018, CICFlowMeter ile üretilmiş akış düzeyinde "
    "etiketli veri kümeleridir [1]. Düzeltilmiş distrinet sürümü, akış "
    "sonlandırma, active/idle zaman damgası ve bayrak sayaçlarındaki hataları "
    "giderir; ayrıca denenmiş ve başarılı saldırıları ayırır [2]."
)
p(
    "Literatürde makine öğrenmesi tabanlı NIDS çalışmaları genellikle küme içi "
    "başarıyı raporlar. Sommer ve Paxson, bu başarının gerçek dağıtıma "
    "taşınacağı varsayımını eleştirmiştir [3]. Arp ve arkadaşları, güvenlik "
    "alanındaki değerlendirme hatalarını sistematikleştirmiş [4]; Apruzzese ve "
    "arkadaşları makine öğrenmesinin güvenlikteki rolünü tartışmıştır [5]. Veri "
    "kümesi seçimi ve karşılaştırılabilirlik için kapsamlı taramalar mevcuttur "
    "[6], [7]."
)
p(
    "Bu projenin yenilikçi yönü yeni bir sınıflandırıcı önermek değildir. Katkısı, "
    "iki bağımsız model ailesini ortak bir değerlendirme altında birleştirmek ve "
    "aktarım başarısızlıklarının nedenlerini deneysel olarak ayırmaktır: "
    "kalibrasyon taşınması, değerlendirme popülasyonu ve veri çeşitliliği."
)

h2("1.4 Katkılar")
bullet("Beş akış uzmanı ile EFE HTTP değer modelini tek bir akış düzeyi kararında birleştiren, yeniden üretilebilir bir değerlendirme hattı.")
bullet("Tam gün popülasyonunun, yalnızca HTTP taşıyan alt küme yerine kullanılmasının sonuçlar üzerindeki etkisinin gösterilmesi.")
bullet("2018 izotonik kalibratörlerinin 2017 puanlarını sıkıştırdığının ve ham 0.5 eşiğinin DoS ile SSH brute force tespitini geri kazandırdığının gösterilmesi.")
bullet("Başarısızlıkların veri kısıtı (FTP), popülasyon etkisi (botnet, port tarama) ve tamamlanmamış istekler (denenmiş web saldırıları) olarak ayrıştırılması.")
bullet("Yoğun sınıflarda kaynak bazlı alarm agregasyonu ile yanlış alarm oranının %2,3–2,8'den %1,1–1,7'ye düşürülmesi.")

# ---------------- 2 ----------------
h1("2. GEREKSİNİM ANALİZİ")
h2("2.1 Platform ve İşletim Sistemi")
p(
    "Sistem, sunucu veya masaüstü bir makinede çalışan çevrimdışı bir "
    "değerlendirme hattı olarak tasarlanmıştır. Python 3.13+ ile Windows ve Linux "
    "üzerinde çalışır; Docker yalnızca Zeek ile HTTP çıkarımı için gerekir. "
    "Gerçek zamanlı bir ağ sensörü değildir; tamamlanmış akışlar ve kaydedilmiş "
    "PCAP'ler üzerinde çalışır."
)
h2("2.2 Kaynak Kısıtları ve Çözümler")
p(
    "En büyük kısıt veri hacmidir: CIC-IDS2017'nin tam gün dosyaları yüz binlerce "
    "akış içerir ve 2018 kaynağı milyonlarca satırdır. Bellek tüketimini sınırlamak "
    "için kaynak veriler parquet biçiminde önbelleğe alınır, günler tek tek "
    "işlenir ve metin puanları diske önbelleklenir. İkinci kısıt hesaplama "
    "süresidir; GradientBoosting ve AdaBoost gibi modeller büyük hacimlerde "
    "yavaşlar, bu nedenle hacim taraması ve değerlendirme ayrı adımlara bölünmüştür."
)
p(
    "Üçüncü kısıt depolama alanıdır. CIC-IDS2017 PCAP'leri onlarca gigabayt "
    "tutar; bu nedenle akış öznitelikleri CSV'den alınır, PCAP yalnızca HTTP "
    "isteklerini çıkarmak için kullanılır. Bu tercih, uçtan uca paket işleme "
    "iddiasını sınırlar ve raporun geçerlilik tehditleri bölümünde belirtilir."
)
h2("2.3 Çözülen Sorunlar ve Hedef Kitle")
p(
    "Proje, iki tespit katmanını birleştirerek tek modlu sistemlerin kör "
    "noktalarını azaltır. Hedef kitle; ağ güvenliği analistleri, SOC ekipleri ve "
    "saldırı tespiti üzerine çalışan araştırmacılardır. Sistem, bir üretim "
    "ürününden çok deneysel bir değerlendirme platformu olarak konumlanır."
)
h2("2.4 Kullanılan Teknolojiler")
table_caption("Çizelge 2.1. Projede kullanılan temel teknolojiler")
add_table(
    ["Katman", "Teknoloji", "Gerekçe"],
    [
        ["Dil", "Python 3.13", "Zengin makine öğrenmesi ve veri ekosistemi"],
        ["Akış modelleri", "scikit-learn, XGBoost", "Ağaç tabanlı modeller, hızlı çıkarım"],
        ["Veri işleme", "pandas, NumPy, DuckDB", "Parquet/CSV üzerinde hızlı filtreleme"],
        ["HTTP çıkarımı", "Zeek (Docker)", "PCAP'ten istek alanlarını güvenilir biçimde çıkarma"],
        ["Metin modeli", "EFE baseline-v6 (SGD)", "Değer düzeyinde doğrusal sınıflandırma"],
        ["Raporlama", "ReportLab, python-docx", "PDF ve Word çıktısı"],
        ["Sürüm kontrolü", "Git", "Değişikliklerin izlenmesi"],
    ],
    widths=[3.2, 5.0, 7.0],
)
h2("2.5 Destek Araçları")
p(
    "Geliştirme sırasında Git ve GitHub, sanal ortam yönetimi için venv, "
    "deneylerin izlenmesi için Markdown/JSON raporları kullanılmıştır. Zeek "
    "Docker imajı yalnızca HTTP çıkarımında devreye girer; projenin geri kalanı "
    "saf Python'dur."
)

# ---------------- 3 ----------------
h1("3. TASARIM")
h2("3.1 Sistem Mimarisi")
p(
    "Sistem iki paralel hattan oluşur. Üst hat, etiketli CSV'den gelen 77 akış "
    "özniteliğini beş akış modeline verir ve en yüksek olasılığı seçer. Alt hat, "
    "PCAP'ten Zeek ile çıkarılan HTTP isteklerini EFE değer modeline verir. İki "
    "hat, akış düzeyinde OR kuralıyla birleşir (Şekil 3.1)."
)
figure(ARCH, "Şekil 3.1. Akış ve HTTP füzyon mimarisi")
h2("3.2 Veri Modeli")
p(
    "Her gün için iki dosya üretilir. flows.jsonl.gz, akış başına 77 öznitelik, "
    "etiket ve request_ids listesi içerir. requests.jsonl.gz, HTTP isteklerini "
    "ortak formatta saklar. Eşleştirme, beşli grup ve zaman damgası üzerinden "
    "yapılır; HTTP isteği olmayan akışlar boş request_ids ile korunur."
)
p(
    "Olay sözleşmesi, füzyon katmanının dış dünyaya verdiği çıktıyı tanımlar: "
    "flow_attack_probability, flow_label, flow_threshold, text_score, "
    "text_attack_probability, fused_attack_probability ve fused_label."
)
h2("3.3 Akış Sınıflandırıcıları")
p(
    "Beş model, CSE-CIC-IDS2018 kaynağının tekilleştirilmiş sürümünde ve sabit "
    "1:3 pozitif:negatif oranıyla eğitilmiştir (Çizelge 3.1). Her model yalnızca "
    "kendi sınıfına karşı ikili sınıflandırıcıdır."
)
table_caption("Çizelge 3.1. Akış artefaktları ve eğitim büyüklükleri")
add_table(
    ["Tür", "Model", "Pozitif", "Negatif", "Eşik"],
    [
        ["DDoS", "Karar ağacı", "1.374", "4.122", "0.5"],
        ["DoS", "HistGradientBoosting", "1.840", "5.520", "0.5"],
        ["Brute force", "GradientBoosting", "942", "2.826", "0.5"],
        ["Botnet", "HistGradientBoosting", "1.431", "4.293", "0.5"],
        ["Infiltration", "HistGradientBoosting", "147", "441", "0.997"],
    ],
    widths=[3.0, 5.5, 2.5, 2.5, 2.0],
)
h2("3.4 HTTP Metin Modeli")
p(
    "EFE baseline-v6, bir HTTP isteğini (konum, ad, değer) üçlülerine ayırır ve "
    "her alanı doğrusal bir modelle puanlar. İstek puanı, alanların en yüksek "
    "puanıdır. Karar, doğrulama kümesinde %1 yanlış alarm verecek biçimde "
    "seçilmiş 1.2164 marj eşiğiyle verilir. Bir akışın metin puanı, isteklerinin "
    "en yüksek puanıdır."
)
h2("3.5 Füzyon ve Alarm Agregasyonu")
p(
    "Akış tarafında topluluk olasılığı beş modelin en yüksek olasılığı, alarm ise "
    "alarmların birleşimidir. Füzyon kararı, akış alarmı ile metin alarmının "
    "birleşimidir. Ardından yalnızca DDoS, DoS ve brute force alarmları için "
    "kaynak IP ve 60 saniyelik pencere bazında en az üç alarm şartı uygulanır. "
    "Botnet ve infiltration, kaynak başına seyrek akış ürettiği için agregasyona "
    "dahil edilmez."
)
code_block(
    [
        "alarm = union(flow_alarms)",
        "for model in [ddos, dos, brute]:",
        "    counts = groupby(source_ip, 60s_window).alarms.transform('sum')",
        "    model_alarm = model_alarm & (counts >= 3)",
        "fused = flow_alarm | text_alarm",
    ]
)
h2("3.6 Değerlendirme Tasarımı")
p(
    "Her gün tam gün popülasyonu üzerinde değerlendirilir. Metrikler akış "
    "düzeyinde hesaplanır; FPR yalnızca benign akışlar üzerinden ölçülür. Eşikler "
    "2017'de ayarlanmaz. Model seçimi 2017 taramasına dayandığı için sonuçlar üst "
    "sınır olarak yorumlanır."
)

# ---------------- 4 ----------------
h1("4. GELİŞTİRME")
h2("4.1 Öznitelik Hazırlama")
p(
    "Akış öznitelikleri, ham CICFlowMeter sütun adlarından kanonik 77 sütuna "
    "dönüştürülür; sonsuz değerler NaN'a, ardından sabit -999 sentinel değerine "
    "çevrilir. Sentinel, scikit-learn sürümlerine bağlı NaN davranışını ortadan "
    "kaldırır."
)
code_block(
    [
        "X = prepare_features(frame, sentinel=-999.0)",
        "p = model.predict_proba(X)[:, 1]",
    ]
)
h2("4.2 Ham Puanlama ve Eşikler")
p(
    "Değerlendirmede artefaktın sakladığı kalibre edilmiş eşik yerine ham "
    "olasılık kullanılır. Eşikler artefakt türüne göre bir JSON dosyasından "
    "okunur; infiltration için 0.997, diğerleri için 0.5 uygulanır."
)
code_block(
    [
        "thresholds = json.load(open('reports/fusion/thresholds-operating.json'))",
        "artifact = joblib.load(path)",
        "p = artifact['model'].predict_proba(X)[:, 1]",
        "alarm = p >= thresholds[artifact['type']]",
    ]
)
h2("4.3 Alarm Agregasyonu")
p(
    "Agregasyon, kaynak IP ve 60 saniyelik zaman kovası bazında yapılır. Yalnızca "
    "yoğun sınıflar (DDoS, DoS, brute force) bu kurala tabidir; seyrek sınıflar "
    "korunur."
)
code_block(
    [
        "src = flow_id.split('-')[0]",
        "bucket = timestamp.floor('60s')",
        "counts = df.groupby([src, bucket])['alarm'].transform('sum')",
        "alarm = alarm & (counts >= 3)",
    ]
)
h2("4.4 Füzyon")
p(
    "Füzyon, akış alarmı ile metin alarmının birleşimidir. Olasılık düzeyinde "
    "gürültülü VEYA (noisy-OR) ikincil kol olarak hesaplanır, ancak metin "
    "olasılıkları hedef dağılımda kalibre edilemediği için birincil karar değildir."
)
code_block(
    [
        "fused_label = flow_alarm | text_alarm",
        "p_fused = 1 - (1 - p_flow) * (1 - p_text)  # ikincil",
    ]
)
h2("4.5 Kurulum ve Çalıştırma")
p("Sistemin çalıştırılması için şu adımlar izlenir:")
for step in (
    "Python 3.13 sanal ortamı oluşturulur ve requirements.txt kurulur.",
    "EFE baseline-v6 ağırlıkları origin/EFE dalından data/processed/model/baseline-v6/ altına alınır.",
    "Günün eşleştirilmiş verisi build_cic2017_fusion.py ile üretilir.",
    "Tam gün akışlar build_cic2017_flows_only.py --paired-dir ile oluşturulur.",
    "run_fusion_eval.py, --score-space raw, --flow-thresholds ve --aggregate-types ile çalıştırılır.",
    "Çıktı olarak metrics.json ve summary.md yazılır.",
):
    bullet(step)
code_block(
    [
        "python scripts/build_cic2017_fusion.py --pcap ... --csv ... --day 2017-07-06 --out ...",
        "python scripts/build_cic2017_flows_only.py --source-file ... --paired-dir ... --out ...-full",
        "python scripts/run_fusion_eval.py --pair-dir ...-full --score-space raw \\",
        "  --flow-thresholds reports/fusion/thresholds-operating.json \\",
        "  --aggregate-k 3 --aggregate-window 60 --aggregate-types ddos dos brute_force \\",
        "  --text-model data/processed/model/baseline-v6/model.joblib --out reports/fusion/...",
    ]
)
h2("4.6 Karşılaşılan Sorunlar ve Çözümleri")
p(
    "Geliştirme sırasında dört önemli sorunla karşılaşılmıştır. Birincisi, "
    "eşleştirme dosyasının yalnızca HTTP taşıyan akışları içermesiydi; bu, botnet "
    "ve port tarama sonuçlarını olduğundan kötü gösterdi. Tam gün akışlar "
    "üretilerek düzeltildi. İkincisi, 2018 kalibratörlerinin 2017 puanlarını "
    "sıkıştırmasıydı; ham olasılık ve kaynak türevi eşikler kullanıldı. Üçüncüsü, "
    "JSON eşik dosyasındaki BOM işaretiydi; utf-8-sig ile okundu. Dördüncüsü, "
    "agregasyonun seyrek sınıfları silmesiydi; agregasyon yalnızca yoğun "
    "sınıflarla sınırlandı."
)

# ---------------- 5 ----------------
h1("5. TEST VE DOĞRULAMA")
h2("5.1 Veri Kümesi ve Protokol")
p(
    "Değerlendirme, düzeltilmiş distrinet CIC-IDS2017 sürümünde beş gün üzerinde "
    "yapılmıştır (Çizelge 5.1). Her gün tam gün popülasyonu kullanılır; HTTP "
    "istekleri varsa akışlara bağlanır."
)
table_caption("Çizelge 5.1. Değerlendirilen günler")
add_table(
    ["Gün", "Tarih", "Akış", "Saldırı", "HTTP'li akış"],
    [
        ["Pazartesi", "2017-07-03", "350.405", "0", "25.265"],
        ["Salı", "2017-07-04", "296.842", "6.972", "0"],
        ["Çarşamba", "2017-07-05", "459.363", "177.067", "0"],
        ["Perşembe", "2017-07-06", "259.882", "6.875", "21.435"],
        ["Cuma", "2017-07-07", "346.315", "98.635", "67.696"],
    ],
    widths=[2.6, 2.6, 2.6, 2.6, 2.8],
)
h2("5.2 Gün Bazında Sonuçlar")
p(
    "Nihai işletim noktası; infiltration için 0.997 eşiği ve DDoS/DoS/brute "
    "force için kaynak bazlı agregasyondur. Çizelge 5.2, gün bazında akış, metin "
    "ve füzyon sonuçlarını verir."
)
table_caption("Çizelge 5.2. Gün bazında akış, metin ve füzyon sonuçları")
add_table(
    ["Gün", "Akış R / FPR", "Akış F1", "Metin R / FPR", "Füzyon R / FPR", "Füzyon F1"],
    [
        ["Pazartesi", "0.000 / %1,14", "0.000", "0.000 / %0,04", "0.000 / %1,18", "0.000"],
        ["Salı", "0.414 / %1,26", "0.427", "—", "0.414 / %1,26", "0.427"],
        ["Çarşamba", "0.607 / %1,28", "0.746", "—", "0.607 / %1,28", "0.746"],
        ["Perşembe", "0.587 / %1,70", "0.530", "0.021 / %0,06", "0.606 / %1,76", "0.538"],
        ["Cuma", "0.990 / %1,43", "0.978", "0.000 / %0,07", "0.991 / %1,50", "0.977"],
    ],
    widths=[2.2, 3.0, 1.8, 3.0, 3.0, 1.8],
)
h2("5.3 Sınıf Bazında Sonuçlar")
p(
    "Çizelge 5.3, sınıf düzeyinde recall, kesinlik ve F1 değerlerini verir. "
    "Kesinlik, birine karşı geri kalan (one-vs-rest) tanımıyla hesaplanmıştır; "
    "baskın sınıf diğer sınıfların kesinliğini aşağı çeker."
)
table_caption("Çizelge 5.3. Sınıf bazında tespit sonuçları")
add_table(
    ["Gün", "Sınıf", "Akış", "Recall", "Kesinlik", "F1"],
    [
        ["Salı", "SSH-Patator", "2.961", "%96,7", "%43,8", "0,60"],
        ["Salı", "FTP-Patator", "3.972", "%0,0", "%0,0", "0,00"],
        ["Çarşamba", "DoS Hulk", "158.449", "%61,5", "%87,8", "0,72"],
        ["Çarşamba", "DoS GoldenEye", "7.567", "%90,1", "%6,1", "0,11"],
        ["Çarşamba", "DoS Slowloris", "3.592", "%38,6", "%1,2", "0,02"],
        ["Çarşamba", "DoS Slowhttptest", "1.730", "%53,4", "%0,8", "0,02"],
        ["Perşembe", "Portscan", "4.738", "%83,9", "%46,1", "0,59"],
        ["Perşembe", "Web brute force", "73", "%98,6", "%0,8", "0,02"],
        ["Perşembe", "XSS", "18", "%100,0", "%0,2", "0,00"],
        ["Perşembe", "SQL enjeksiyonu", "13", "%84,6", "%0,1", "0,00"],
        ["Cuma", "DDoS", "95.144", "%100,0", "%93,8", "0,97"],
        ["Cuma", "Portscan", "1.572", "%96,4", "%1,5", "0,03"],
        ["Cuma", "Botnet", "736", "%7,6", "%0,1", "0,00"],
    ],
    widths=[2.2, 4.2, 2.4, 1.9, 2.0, 1.5],
)
h2("5.4 Karışıklık Matrisleri")
table_caption("Çizelge 5.4. Gün bazında karışıklık matrisi (akış topluluğu)")
add_table(
    ["Gün", "TP", "FP", "FN", "TN", "Recall", "FPR"],
    [
        ["Pazartesi", "0", "3.983", "0", "346.422", "—", "%1,14"],
        ["Salı", "2.886", "3.653", "4.086", "286.217", "%41,4", "%1,26"],
        ["Çarşamba", "107.454", "3.612", "69.613", "278.684", "%60,7", "%1,28"],
        ["Perşembe", "4.032", "4.311", "2.843", "248.696", "%58,7", "%1,70"],
        ["Cuma", "97.692", "3.548", "943", "244.132", "%99,0", "%1,43"],
    ],
    widths=[2.3, 2.2, 2.2, 2.2, 2.4, 1.8, 1.8],
)
h2("5.5 Yanlış Alarm Analizi")
p(
    "Çizelge 5.5, üç işletim noktasını karşılaştırır: tüm eşikler 0.5, yalnızca "
    "infiltration 0.997, ve buna ek olarak yoğun sınıflarda kaynak bazlı "
    "agregasyon. Agregasyon, yanlış alarm oranını yaklaşık yarıya indirirken "
    "DDoS, SSH ve Hulk tespitini korur; Slowloris ve Slowhttptest ise seyrek "
    "akış ürettikleri için geriler."
)
table_caption("Çizelge 5.5. İşletim noktalarına göre FPR")
add_table(
    ["Gün", "Tümü 0.5", "Infiltration 0.997", "+ Yoğun agregasyon"],
    [
        ["Pazartesi", "%2,31", "%1,40", "%1,14"],
        ["Salı", "%2,27", "%1,61", "%1,26"],
        ["Çarşamba", "%2,72", "%1,65", "%1,28"],
        ["Perşembe", "%2,80", "%2,12", "%1,70"],
        ["Cuma", "%2,55", "%1,78", "%1,43"],
    ],
    widths=[3.0, 4.0, 4.5, 4.0],
)
figure(FPR, "Şekil 5.1. İşletim noktalarına göre yanlış alarm oranı ve recall")
h2("5.6 Tartışma")
p(
    "Sonuçlar üç bulguyu destekler. Birincisi, iki temsil düzeyi birbirini "
    "tamamlar: Perşembe günü akış modelleri web saldırılarının hiçbirini tespit "
    "etmezken metin modeli başarılı web saldırılarının %97,1'ini yakalar; Cuma "
    "günü akış modeli DDoS'un %99'unu yakalarken metin modeli doğru biçimde "
    "sessiz kalır."
)
p(
    "İkincisi, aktarım kaybının önemli bir kısmı model kapasitesi değil "
    "kalibrasyon ve popülasyon sorunudur. 2018 izotonik eşikleri DoS'u %13,6, SSH "
    "brute force'u %0 düzeyine indirirken ham 0.5 eşiği bunları %60,7 ve %96,7'ye "
    "çıkarır. HTTP taşıyan alt küme botnet'i %4,4 gösterirken tam gün popülasyonu "
    "%76,4'e çıkarır."
)
p(
    "Üçüncüsü, bazı sınıflar veri kısıtı nedeniyle öğrenilemez. FTP brute force, "
    "2018 kaynağında tekilleştirme sonrası yalnızca 46 benzersiz vektör sunar; SSH "
    "için bu sayı 94.197'dir. Denenmiş web saldırıları ise tamamlanmamış "
    "isteklerdir ve çoğu, puanlanabilecek kötücül bir değer taşımaz."
)
h2("5.7 Donanım ve Yazılım Ortamı")
p(
    "Testler [İşlemci modeli], [RAM] GB RAM ve Windows 11 üzerinde, Python 3.13 "
    "sanal ortamında gerçekleştirilmiştir. Toplu puanlama hızı 50.000 akış "
    "üzerinde ölçülmüştür: DDoS karar ağacı yaklaşık 6,0 milyon akış/sn, "
    "GradientBoosting 495 bin akış/sn, HistGB modelleri 110–213 bin akış/sn. "
    "Metin tarafında 3.250–8.390 istek/sn ölçülmüştür. Bu değerler yalnızca model "
    "çıkarımını kapsar; uçtan uca PCAP→Zeek→akış kapanması gecikmesi ölçülmemiştir."
)

# ---------------- 6 ----------------
h1("6. SONUÇ")
h2("6.1 Elde Edilenler")
p(
    "Bu proje, 2018 üzerinde eğitilmiş beş akış uzmanını EFE HTTP değer modeliyle "
    "birleştirmiş ve CIC-IDS2017'nin tam gün popülasyonunda değerlendirmiştir. "
    "Nihai işletim noktasında DDoS %100, DoS %60,7, SSH brute force %96,7, port "
    "tarama %83,9–96,4, başarılı web saldırıları %97,1 düzeyinde tespit "
    "edilmektedir. Birleşik yanlış alarm oranı %1,1–1,7 aralığındadır."
)
h2("6.2 Sınırlamalar")
bullet("Model seçimi 2017 üzerinde yapıldığı için sonuçlar kör bir genelleme değil, üst sınırdır.")
bullet("Akış öznitelikleri CSV'den gelir; PCAP'ten yeniden çıkarılmamıştır.")
bullet("Metin olasılıkları EFE doğrulama dağılımında kalibre değildir.")
bullet("FTP brute force ve tam gün dışı HTTP alt kümeleri veri kısıtı nedeniyle sınırlıdır.")
bullet("Yoğun sınıf agregasyonu Slowloris ve Slowhttptest tespitini düşürür.")
bullet("Uçtan uca gerçek zamanlı gecikme ölçülmemiştir.")
h2("6.3 Gelecek Çalışmalar")
bullet("Protokol/port ve akış şekli bazlı yönlendirme ile yanlış alarm oranının daha da düşürülmesi.")
bullet("Eşiklerin kaynak doğrulamasında ve ham puan uzayında seçilmesi.")
bullet("FTP brute force için çeşitliliği yüksek yeni kayıtlar veya kaynak başına bağlantı hızı gibi toplulaştırılmış öznitelikler.")
bullet("Model seçiminin 2017'den bağımsız yapıldığı, ön kayıtlı bir protokolle kör test.")
bullet("CIC-DoS2017 ve CIC-DDoS2019 gibi hiç kullanılmamış hedef kümelerde değerlendirme.")

# ---------------- References ----------------
h1("KAYNAKLAR")
refs = [
    "[1] I. Sharafaldin, A. H. Lashkari, A. A. Ghorbani, “Toward Generating a New Intrusion Detection Dataset and Intrusion Traffic Characterization,” ICISSP, 2018.",
    "[2] G. Engelen, V. Rimmer, W. Joosen, “Troubleshooting an Intrusion Detection Dataset: the CICIDS2017 Case Study,” IEEE Security and Privacy Workshops (WTMC), 2021.",
    "[3] R. Sommer, V. Paxson, “Outside the Closed World: On Using Machine Learning for Network Intrusion Detection,” IEEE Symposium on Security and Privacy, 2010.",
    "[4] D. Arp, E. Quiring, F. Pendlebury, A. Warnecke, F. Pierazzi, C. Wressnegger, L. Cavallaro, K. Rieck, “Dos and Don'ts of Machine Learning in Computer Security,” USENIX Security Symposium, 2022.",
    "[5] G. Apruzzese, P. Laskov, E. M. de Almeida, A. T. Laskov, “The Role of Machine Learning in Cybersecurity,” ACM Digital Threats: Research and Practice, 2023.",
    "[6] M. Ring, S. Wunderlich, D. Scheuring, D. Landes, A. Hotho, “A Survey of Network-based Intrusion Detection Data Sets,” Computers and Security, 2019.",
    "[7] A. Khraisat, I. Gondal, P. Vamplew, J. Kamruzzaman, “Survey of Intrusion Detection Systems: Techniques, Datasets and Challenges,” Cybersecurity, 2019.",
    "[8] A. Niculescu-Mizil, R. Caruana, “Predicting Good Probabilities with Supervised Learning,” ICML, 2005.",
    "[9] C. Guo, G. Pleiss, Y. Sun, K. Q. Weinberger, “On Calibration of Modern Neural Networks,” ICML, 2017.",
    "[10] H. He, E. A. Garcia, “Learning from Imbalanced Data,” IEEE Transactions on Knowledge and Data Engineering, 2009.",
    "[11] N. V. Chawla, K. W. Bowyer, L. O. Hall, W. P. Kegelmeyer, “SMOTE: Synthetic Minority Over-sampling Technique,” Journal of Artificial Intelligence Research, 2002.",
    "[12] J. Gama, I. Žliobaitė, A. Bifet, M. Pechenizkiy, A. Bouchachia, “A Survey on Concept Drift Adaptation,” ACM Computing Surveys, 2014.",
]
for ref in refs:
    para = doc.add_paragraph()
    para.paragraph_format.left_indent = Cm(0.8)
    para.paragraph_format.first_line_indent = Cm(-0.8)
    para.paragraph_format.line_spacing = 1.0
    run = para.add_run(ref)
    run.font.size = Pt(10)

doc.core_properties.title = "Akış ve HTTP Tabanlı Füzyon ile Ağ Saldırı Tespiti"
doc.core_properties.author = "Lorica"
OUTPUT.parent.mkdir(parents=True, exist_ok=True)
doc.save(OUTPUT)
print(f"[docx] {OUTPUT}")
