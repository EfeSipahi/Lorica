"""Build the Lorica project report modelled on the BLM411 sample report."""
from __future__ import annotations

from pathlib import Path

from docx import Document
from docx.enum.table import WD_TABLE_ALIGNMENT
from docx.enum.text import WD_ALIGN_PARAGRAPH
from docx.oxml import OxmlElement
from docx.oxml.ns import qn
from docx.shared import Cm, Pt, RGBColor

ROOT = Path(__file__).resolve().parents[1]
OUTPUT = ROOT / "reports" / "fusion" / "lorica_proje_raporu.docx"
ARCH = ROOT / "reports" / "fusion" / "architecture.png"
FPR = ROOT / "reports" / "fusion" / "yigit-ek-fpr.png"

doc = Document()

# --------------------------------------------------------------------------
# Page and style setup
# --------------------------------------------------------------------------
section = doc.sections[0]
section.page_height = Cm(29.7)
section.page_width = Cm(21.0)
section.left_margin = Cm(3.0)
section.right_margin = Cm(2.5)
section.top_margin = Cm(2.5)
section.bottom_margin = Cm(2.5)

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

# --------------------------------------------------------------------------
# Cover
# --------------------------------------------------------------------------
p("TRAKYA ÜNİVERSİTESİ", align=WD_ALIGN_PARAGRAPH.CENTER, bold=True)
p("MÜHENDİSLİK FAKÜLTESİ", align=WD_ALIGN_PARAGRAPH.CENTER, bold=True)
p("BİLGİSAYAR MÜHENDİSLİĞİ BÖLÜMÜ", align=WD_ALIGN_PARAGRAPH.CENTER, bold=True)
p("BLM411 PROJE I", align=WD_ALIGN_PARAGRAPH.CENTER, bold=True)
for _ in range(3):
    p("")
p("PROJE RAPORU", align=WD_ALIGN_PARAGRAPH.CENTER, bold=True, size=16)
p("")
p("PROJE ADI:", align=WD_ALIGN_PARAGRAPH.CENTER, bold=True)
p(
    "Lorica: Saldırı Türüne Özel Akış Modelleri ve HTTP Füzyonu ile "
    "Ağ Saldırı Tespiti",
    align=WD_ALIGN_PARAGRAPH.CENTER,
)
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

# --------------------------------------------------------------------------
# TOC
# --------------------------------------------------------------------------
p("İÇİNDEKİLER", align=WD_ALIGN_PARAGRAPH.CENTER, bold=True, size=14)
add_toc()
doc.add_page_break()

# --------------------------------------------------------------------------
# 1
# --------------------------------------------------------------------------
h1("1. GİRİŞ & PROJENİN TANITIMI")
p(
    "Ağ tabanlı saldırı tespit sistemleri, paket veya akış düzeyinde toplanan "
    "trafikten kötücül davranışı ayırmayı amaçlar. Son yirmi yılda denetimli "
    "makine öğrenmesi yöntemleri bu alanda yoğun biçimde kullanılmıştır. Ancak "
    "yöntemlerin çoğu, eğitim ve test kümelerinin aynı dağılımdan geldiği "
    "varsayımına dayanır; gerçek dağıtımda trafik kaynağı, saldırı araçları ve "
    "ağ mimarisi zamanla değişir. Bu nedenle bir modelin kendi test kümesindeki "
    "başarısı, yeni bir ağdaki başarısını garanti etmez [3]."
)
p(
    "Lorica, iki farklı temsil düzeyini birleştiren bir tespit sistemi "
    "geliştirmektedir. Akış tarafında, CSE-CIC-IDS2018 üzerinde eğitilmiş beş "
    "saldırı türü uzmanı CIC-IDS2017 üzerinde yeniden eğitim yapılmadan "
    "uygulanır. Metin tarafında, HTTP isteklerinin başlık ve gövde değerlerini "
    "puanlayan EFE değer modeli kullanılır. İki taraf, tamamlanmış bir akış ve o "
    "akışa ait istekler üzerinden tek bir karara füzyonlanır."
)
p(
    "Projenin ayırt edici yönü, tek bir genel akış sınıflandırıcısı yerine her "
    "saldırı ailesi için ayrı bir ikili model eğitmesidir. DDoS hacimsel bir "
    "olaydır; port tarama kısa ve çok sayıda bağlantı üretir; brute force "
    "oturumun süresi ve deneme sayısıyla ayrışır; botnet ise düşük hacimli ve "
    "periyodik haberleşme gösterir. Bu ailelerin tek bir karar sınırında "
    "toplanması, baskın sınıfın diğerlerini gölgelemesine yol açar. Beş ayrı "
    "uzman, bu sorunu model düzeyinde azaltır."
)
p(
    "Raporun omurgasını, yalnızca sonuç tabloları değil, bu sonuçların hangi "
    "veri popülasyonunda ve hangi işletim noktasında elde edildiği oluşturur. "
    "CIC-IDS2017'nin yalnızca HTTP taşıyan alt kümesi ile tam gün popülasyonu "
    "arasındaki fark, botnet ve port tarama sonuçlarını kökten değiştirmektedir. "
    "Bu nedenle değerlendirme, beş günün tüm akışları üzerinde yapılmıştır."
)

h2("1.1. Projenin Amacı")
p(
    "Projenin amacı, ağ katmanındaki hacimsel ve tarama davranışını yakalayan "
    "saldırı türüne özel akış modellerini, uygulama katmanındaki HTTP "
    "değerlerini okuyan metin modeliyle ortak bir olay sözleşmesi altında "
    "birleştirmek ve bu birleşimi CIC-IDS2017'nin beş gününde tam gün "
    "popülasyonu üzerinde değerlendirmektir."
)
p(
    "Bu amaç üç alt hedefe ayrılır. Birincisi, her saldırı ailesi için ayrı bir "
    "ikili sınıflandırıcının 2018 kaynağından üretilmesi ve 2017 üzerinde "
    "yeniden eğitim yapılmadan uygulanmasıdır. İkincisi, akış kararı ile HTTP "
    "kararının akış düzeyinde birleştirilmesidir. Üçüncüsü, birleşik kararın "
    "yanlış alarm oranını ölçülebilir ve denetlenebilir biçimde raporlanmasıdır."
)
p(
    "Değerlendirmede hiçbir eşik 2017 üzerinde ayarlanmamıştır. Akış kararları "
    "ham olasılıkta 0,5 sınırıyla, infiltration modeli ise 2018 "
    "doğrulamasından türetilen 0,997 eşiğiyle verilir. Ancak model seçimi 2017 "
    "hacim taramasına dayandığı için sonuçlar kör bir genelleme tahmini değil, "
    "bu model ailesi için bir üst sınırdır. Bu sınırlama rapor boyunca açıkça "
    "belirtilmektedir."
)

h2("1.2. Projenin Kapsamı")
p("Lorica projesi aşağıdaki ana bileşenleri kapsar:")
for item in (
    "CIC-IDS2017'nin düzeltilmiş distrinet sürümünde beş günün tam gün popülasyonu.",
    "CSE-CIC-IDS2018 kaynağından türetilen beş saldırı türü uzmanı.",
    "77 akış özniteliği üzerinde ham olasılık ve tür bazlı eşik uygulaması.",
    "PCAP'ten Zeek ile HTTP isteği çıkarımı ve EFE baseline-v6 değer modeli.",
    "Akış ve metin alarmlarının OR kuralıyla füzyonu.",
    "DDoS, DoS ve botnet için kaynak IP ve 60 saniyelik pencere bazlı alarm agregasyonu.",
    "Gün, sınıf ve işletim noktası bazında yeniden üretilebilir değerlendirme raporları.",
    "Model artefaktları, eşik dosyaları ve karışıklık matrisleri.",
):
    bullet(item)
p(
    "Kapsam dışında kalan konu, uçtan uca gerçek zamanlı bir ağ sensörü "
    "geliştirmektir. Sistem, tamamlanmış akışlar ve kaydedilmiş PCAP'ler "
    "üzerinde çalışan çevrimdışı bir değerlendirme hattıdır. Paket yakalama, "
    "akış kapatma ve gerçek zamanlı kuyruk yönetimi bu raporun dışındadır."
)

h2("1.3. Benzer Çalışmalar ve Yenilikçi Yön")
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
    "kalibrasyon taşınması, değerlendirme popülasyonu ve veri çeşitliliği. "
    "Ayrıca her saldırı ailesi için ayrı uzman eğitmenin, tek bir genel modele "
    "göre hangi sınıflarda ne kazandırdığı ölçülmüştür."
)
p(
    "İkinci yenilik, HTTP katmanının ayrı bir kanıt kaynağı olarak ele "
    "alınmasıdır. Akış öznitelikleri isteğin içeriğini görmez; metin modeli ise "
    "ağ şeklini görmez. Bu iki kör noktanın aynı olay üzerinde birleştirilmesi, "
    "yalnızca doğruluk değil kapsama da sağlar."
)

h2("1.4. Raporun Düzeni")
p(
    "Bu raporda önce problem ve gereksinimler açıklanmış, ardından sistemin "
    "mimarisi, veri hattı, model tasarımı ve karar akışı anlatılmıştır. "
    "Geliştirme bölümünde proje dizinindeki gerçek modüller temel alınarak "
    "uygulama ayrıntıları verilmiştir. Test ve doğrulama bölümünde mevcut "
    "testler, deneysel sonuçlar ve doğrulama bulguları sunulmuştur. Sonuç "
    "bölümünde ise projenin kazanımları, sınırlılıkları ve gelecek geliştirme "
    "önerileri değerlendirilmiştir."
)
p(
    "Şekil ve çizelgeler kılavuza uygun olarak bölüm numarasıyla verilmiştir. "
    "Şekil açıklamaları şekillerin altında, çizelge açıklamaları çizelgelerin "
    "üstünde yer almaktadır."
)

# --------------------------------------------------------------------------
# 2
# --------------------------------------------------------------------------
h1("2. GEREKSİNİM ANALİZİ")
p(
    "Bu bölümde Lorica'nın çözmeyi amaçladığı problem, hedef kullanıcı kitlesi, "
    "teknolojik gereksinimleri ve geliştirme sürecindeki kısıtları "
    "açıklanmaktadır. Proje bir makine öğrenmesi ve veri mühendisliği projesi "
    "olduğu için gereksinimler hem karar kalitesi hem de değerlendirme "
    "güvenilirliği açısından ele alınmıştır."
)

h2("2.1. Problem Tanımı")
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
p("Proje, bu problemi şu alt problemlere ayırır:")
for item in (
    "Saldırı ailelerini tek bir karar sınırında birleştirmeden ayrı ayrı modellemek.",
    "2018 kaynağındaki sınıf dengesizliğini sabit bir pozitif:negatif oranıyla denetlemek.",
    "2017 üzerinde eşik ayarlamadan ham olasılıkla karar verebilmek.",
    "HTTP isteği olan ve olmayan akışları aynı olay sözleşmesinde temsil etmek.",
    "Yanlış alarm oranını ölçmek ve kaynak bazlı agregasyonla denetlemek.",
    "Sonuçları gün, sınıf ve işletim noktası bazında yeniden üretilebilir kılmak.",
):
    bullet(item)

h2("2.2. Hedef Kitle ve Kullanıcı Rolleri")
p(
    "Lorica'nın hedef kitlesi, ağ trafiği üzerinde saldırı tespiti geliştiren "
    "araştırmacılar, güvenlik analistleri ve model değerlendirmesi yapan "
    "öğrencilerdir. Sistem bir son kullanıcı ürünü değil, deneyleri tekrar "
    "üretilebilir biçimde çalıştıran bir değerlendirme platformudur."
)
table_caption("Çizelge 2.1. Hedef kullanıcı rolleri")
add_table(
    ["Kullanıcı rolü", "Beklenen kullanım", "Temel ihtiyaç"],
    [
        ["Araştırmacı", "Yeni veri kümesi ve eşik denemeleri", "Tekrar üretilebilir deney hattı"],
        ["Güvenlik analisti", "Günlük trafikte sınıf bazlı tespit", "Düşük yanlış alarm, açıklanabilir çıktı"],
        ["Model geliştirici", "Uzman eğitimi ve artefakt yönetimi", "Standart öznitelik şeması"],
        ["Öğrenci / jüri", "Sonuçların ve sınırlamaların incelenmesi", "Açık raporlama ve karışıklık matrisi"],
    ],
    widths=[3.5, 6.0, 6.0],
)

h2("2.3. Platform ve İşletim Sistemi Gereksinimleri")
p(
    "Proje Python tabanlıdır ve Windows ile Linux üzerinde çalışır. Geliştirme "
    "Windows 11 ve Python 3.13 sanal ortamında yapılmıştır. Docker yalnızca Zeek "
    "ile HTTP çıkarımı için gerekir; akış modelleri ve değerlendirme betikleri "
    "saf Python'dur. Sistem gerçek zamanlı bir sensör olmadığı için özel ağ "
    "donanımı gerektirmez."
)
table_caption("Çizelge 2.2. Platform gereksinimleri")
add_table(
    ["Gereksinim", "Açıklama", "Gerekçe"],
    [
        ["Python 3.13+", "Sanal ortam ve bağımlılıklar", "Model eğitimi ve değerlendirme"],
        ["Windows / Linux", "Çapraz platform betikler", "Geliştirme ve sunucu ortamı"],
        ["Docker + Zeek", "PCAP'ten HTTP isteği çıkarımı", "Metin modeli girdisi"],
        ["16 GB+ RAM (önerilen)", "Tam gün dosyaları ve parquet önbelleği", "Bellek tüketimini sınırlama"],
        ["Disk alanı", "PCAP, CSV, model ve rapor çıktıları", "Onlarca GB veri"],
        ["İnternet (ilk kurulum)", "Paket ve model artefaktları", "Bağımlılık kurulumu"],
    ],
    widths=[3.7, 6.3, 5.5],
)

h2("2.4. Teknoloji Gereksinimleri")
p(
    "Proje, veri işleme, modelleme ve raporlama katmanlarında farklı "
    "teknolojiler kullanmaktadır. Python ana programlama dilidir. scikit-learn "
    "ağaç tabanlı modelleri ve kalibrasyonu sağlar. pandas, NumPy ve DuckDB "
    "büyük CSV/Parquet dosyaları üzerinde filtreleme ve dönüşüm yapar. Zeek, "
    "PCAP'ten HTTP alanlarını çıkarır. Raporlama python-docx ve ReportLab ile "
    "üretilir."
)
table_caption("Çizelge 2.3. Kullanılan teknolojiler ve görevleri")
add_table(
    ["Teknoloji", "Görev", "Gerekçe", "Dikkat noktası"],
    [
        ["Python 3.13", "Ana uygulama ve betikler", "Geniş veri/ML ekosistemi", "Sürüm uyumu"],
        ["scikit-learn", "Uzman modeller ve kalibrasyon", "Ağaç tabanlı hızlı modeller", "Sürümler arası NaN davranışı"],
        ["pandas / NumPy", "Veri dönüşümü ve metrikler", "Olgun veri işleme", "Büyük dosyada bellek"],
        ["DuckDB", "Parquet üzerinde sorgu", "Hızlı filtreleme", "Şema tutarlılığı"],
        ["Zeek (Docker)", "HTTP isteği çıkarımı", "Güvenilir protokol ayrıştırma", "İmaj ve ağ erişimi"],
        ["EFE baseline-v6", "HTTP değer puanlama", "Alan düzeyinde doğrusal model", "Ayrı dalda geliştirilmiş"],
        ["python-docx / ReportLab", "Rapor ve sunum çıktısı", "Otomatik dokümantasyon", "Türkçe karakter"],
    ],
    widths=[3.4, 4.4, 4.4, 3.3],
)

h2("2.5. Kaynak Kısıtları ve Çözüm Yaklaşımları")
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
    "iddiasını sınırlar ve raporun sınırlılıklar bölümünde belirtilir."
)
table_caption("Çizelge 2.4. Kısıtlar ve çözüm yaklaşımları")
add_table(
    ["Kısıt", "Etki", "Projedeki çözüm"],
    [
        ["Veri hacmi", "Bellek ve işlem süresi", "Parquet önbelleği, gün bazlı işleme"],
        ["PCAP boyutu", "Depolama ve tekrar işleme", "Akışlar CSV'den, PCAP yalnızca HTTP için"],
        ["Sınıf dengesizliği", "Model baskın sınıfa kayar", "Sabit 1:3 pozitif:negatif örnekleme"],
        ["Hedef etiketsizliği", "Eşik 2017'de ayarlanamaz", "Ham 0,5 ve 2018 türevi 0,997"],
        ["Seyrek sınıflar", "Agregasyon alarmları siler", "Agregasyon yalnızca yoğun sınıflarda"],
        ["Kalibrasyon kayması", "2018 eşikleri 2017'de çöker", "Ham olasılık uzayında karar"],
    ],
    widths=[3.6, 5.6, 6.3],
)

h2("2.6. İşlevsel ve İşlevsel Olmayan Gereksinimler")
p(
    "İşlevsel gereksinimler, kullanıcının sistem üzerinden doğrudan yapabildiği "
    "işlemleri tanımlar. İşlevsel olmayan gereksinimler ise sistemin nasıl "
    "çalışması gerektiğini açıklar: doğruluk, tekrar üretilebilirlik, "
    "açıklanabilirlik ve hata görünürlüğü."
)
table_caption("Çizelge 2.5. İşlevsel gereksinimler")
add_table(
    ["No", "Gereksinim", "Açıklama", "Doğrulama biçimi"],
    [
        ["F1", "Tam gün değerlendirme", "Bir günün tüm akışları puanlanabilmeli", "run_fusion_eval çıktısı"],
        ["F2", "Tür bazlı uzman", "Beş ayrı model bağımsız yüklenebilmeli", "runs/ artefaktları"],
        ["F3", "Ham eşik", "Eşikler JSON'dan okunup uygulanabilmeli", "thresholds-operating.json"],
        ["F4", "HTTP eşleştirme", "İstekler akışlara exact anahtarla bağlanmalı", "pair dizini ve request_ids"],
        ["F5", "Füzyon", "Akış ve metin alarmları birleştirilmeli", "test_fusion.py"],
        ["F6", "Agregasyon", "Kaynak ve zaman penceresi bazlı sayaç", "run_fusion_eval --aggregate"],
        ["F7", "Raporlama", "metrics.json ve summary.md üretilmeli", "reports/fusion/"],
        ["F8", "Sınıf bazlı çıktı", "Etiket bazında alarm oranı raporlanmalı", "summary.md tabloları"],
    ],
    widths=[1.2, 3.6, 6.4, 4.3],
)
table_caption("Çizelge 2.6. İşlevsel olmayan gereksinimler")
add_table(
    ["Gereksinim", "Beklenen nitelik", "Doğrulama biçimi"],
    [
        ["Tekrar üretilebilirlik", "Aynı seed ve aynı girdiyle aynı çıktı", "seed 42, sabit bölme"],
        ["Şeffaflık", "Her kararın eşiği ve kaynağı izlenebilir", "run.json ve summary.md"],
        ["Ölçeklenebilirlik", "Günler bağımsız işlenebilmeli", "gün bazlı çalıştırma"],
        ["Veri bütünlüğü", "77 öznitelik ve etiket tutarlı olmalı", "test_schema.py"],
        ["Hata görünürlüğü", "Eksik model/veri anlaşılır hata vermeli", "test_fusion.py"],
        ["Taşınabilirlik", "Windows ve Linux'ta çalışmalı", "göreli yollar, venv"],
    ],
    widths=[3.6, 6.4, 5.5],
)

h2("2.7. Sistem Bağlamı ve Dış Bağımlılıklar")
p(
    "Lorica tek başına bir model dosyası değildir; veri kümeleri, HTTP çıkarım "
    "aracı ve metin modeliyle birlikte çalışan bir üretim hattıdır. CIC-IDS2017 "
    "ve CSE-CIC-IDS2018 ham verileri dışarıdan sağlanır. Zeek, PCAP'leri HTTP "
    "isteklerine dönüştürür. EFE baseline-v6 modeli ayrı bir çalışma hattında "
    "eğitilmiş artefakt olarak tüketilir."
)
p(
    "Bu bağlamda en kritik bağımlılık, akış öznitelik şemasının iki veri kümesi "
    "arasında aynı sırayla korunmasıdır. Model artefaktı, eğitimde kullanılan "
    "sütun sırasını saklar; hedef veri bu sıraya göre hizalanmazsa puanlar "
    "sessizce bozulur. Bu nedenle şema doğrulaması boru hattının ilk adımıdır."
)

# --------------------------------------------------------------------------
# 3
# --------------------------------------------------------------------------
h1("3. TASARIM")
p(
    "Bu bölümde Lorica sisteminin tasarımı açıklanmaktadır. Tasarım; veri hattı, "
    "uzman modeller, karar akışı, füzyon ve raporlama katmanları üzerinden ele "
    "alınmıştır."
)

h2("3.1. Genel Sistem Mimarisi")
p(
    "Sistem iki paralel hattan oluşur. Üst hat, etiketli CSV'den gelen 77 akış "
    "özniteliğini beş akış modeline verir ve en yüksek olasılığı seçer. Alt hat, "
    "PCAP'ten Zeek ile çıkarılan HTTP isteklerini EFE değer modeline verir. İki "
    "hat, akış düzeyinde OR kuralıyla birleşir (Şekil 3.1)."
)
figure(ARCH, "Şekil 3.1. Akış ve HTTP füzyon mimarisi")
p(
    "Mimarinin önemli bir özelliği, HTTP isteği olmayan akışların da "
    "değerlendirilmesidir. Bu akışlarda metin kanalı sıfır katkı verir ve karar "
    "yalnızca akış uzmanlarına dayanır. Böylece metin modeli bulunmayan günlerde "
    "veya protokollerde sistem tamamen kör kalmaz."
)
p(
    "İkinci özellik, her akışın tek bir olay kaydı olarak temsil edilmesidir. "
    "Karar, akış kimliği üzerinden verilir; HTTP istekleri bu kimliğe bağlı alt "
    "kayıtlardır. Bu tasarım, aynı akışa ait birden fazla isteğin tek bir skora "
    "indirgenmesini ve gerektiğinde istek düzeyinde açıklama yapılmasını sağlar."
)

h2("3.2. Veri Tasarımı")
p(
    "Değerlendirme, düzeltilmiş distrinet CIC-IDS2017 sürümünde beş gün üzerinde "
    "yapılmıştır. Her gün tam gün popülasyonu kullanılır; HTTP istekleri varsa "
    "akışlara bağlanır. Çizelge 3.1, gün bazında akış ve saldırı sayılarını "
    "verir."
)
table_caption("Çizelge 3.1. Değerlendirilen günler ve popülasyonlar")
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
p(
    "Her gün için iki dosya üretilir. flows.jsonl.gz, akış başına 77 öznitelik, "
    "etiket ve request_ids listesi içerir. requests.jsonl.gz, HTTP isteklerini "
    "ortak formatta saklar. Eşleştirme, beşli grup ve zaman damgası üzerinden "
    "yapılır; HTTP isteği olmayan akışlar boş request_ids ile korunur."
)
table_caption("Çizelge 3.2. Ortak veri dosyaları ve alanları")
add_table(
    ["Dosya", "Alan", "Görev"],
    [
        ["flows.jsonl.gz", "flow_id", "Akışın benzersiz kimliği"],
        ["flows.jsonl.gz", "features[77]", "Kanonik akış öznitelikleri"],
        ["flows.jsonl.gz", "label", "BENIGN veya saldırı ailesi"],
        ["flows.jsonl.gz", "request_ids", "Akışa bağlı HTTP istekleri"],
        ["requests.jsonl.gz", "request_id", "İsteğin benzersiz kimliği"],
        ["requests.jsonl.gz", "method / path / headers / body", "EFE değer modeli girdisi"],
        ["requests.jsonl.gz", "timestamp", "Akışla eşleştirme anahtarı"],
    ],
    widths=[4.0, 6.0, 5.5],
)

h2("3.3. Model Tasarımı")
p(
    "Beş model, CSE-CIC-IDS2018 kaynağının tekilleştirilmiş sürümünde ve sabit "
    "1:3 pozitif:negatif oranıyla eğitilmiştir (Çizelge 3.3). Her model yalnızca "
    "kendi sınıfına karşı ikili sınıflandırıcıdır. Model ailesi, sınıfın "
    "istatistiğine göre seçilmiştir: DDoS için düşük derinlikli karar ağacı, "
    "DoS ve infiltration için HistGradientBoosting, brute force için "
    "GradientBoosting."
)
table_caption("Çizelge 3.3. Saldırı türü uzmanları ve eğitim büyüklükleri")
add_table(
    ["Tür", "Model", "Pozitif", "Negatif", "İşletim eşiği"],
    [
        ["DDoS", "Karar ağacı", "1.374", "4.122", "0,500"],
        ["DoS", "HistGradientBoosting", "1.840", "5.520", "0,500"],
        ["Brute force", "GradientBoosting", "942", "2.826", "0,500"],
        ["Botnet", "HistGradientBoosting", "1.431", "4.293", "0,500"],
        ["Infiltration", "HistGradientBoosting", "147", "441", "0,997"],
    ],
    widths=[3.0, 5.5, 2.5, 2.5, 2.7],
)
p(
    "Saldırı türüne özel modellemenin gerekçesi, sınıfların farklı öznitelik "
    "imzalarına sahip olmasıdır. DDoS'ta paket ve bayt hacmi, port taramada kısa "
    "süreli çok sayıda bağlantı, brute force'ta oturum süresi ve deneme sayısı, "
    "botnet'te periyodik küçük paketler belirleyicidir. Tek bir genel model bu "
    "sinyalleri aynı kayıp fonksiyonunda birleştirirken baskın sınıf diğerlerini "
    "gölgeleyebilir."
)
p(
    "Buna karşılık uzmanlaşmanın bedeli, her modelin tüm trafiğe uygulanmasıdır. "
    "Bir uzman kendi sınıfı dışındaki trafikte de alarm üretebilir. Bu nedenle "
    "topluluk kararı, olasılıkların maksimumu ve alarmların birleşimi olarak "
    "tanımlanmış; yanlış alarm yükü ayrıca agregasyonla denetlenmiştir."
)
p(
    "Uzmanların 2017 dağılımına taşınması ayrıca ölçülmüştür. Çizelge 3.4, her "
    "saldırı ailesinin 2018'de eğitilip 2017'deki karşılığına uygulandığında "
    "elde edilen eşleşen AUC değerini verir. DoS ve infiltration iyi sıralanırken "
    "brute force, DDoS ve web ailelerinin 0,5 civarında kalması, aktarımın "
    "sınıfa bağlı olduğunu gösterir."
)
table_caption("Çizelge 3.4. 2018 → 2017 tür bazında transfer (eşleşen AUC)")
add_table(
    ["Tür", "2018 günü", "2017 karşılığı", "Eşleşen AUC"],
    [
        ["Brute force", "14 Şubat", "FTP / SSH-Patator", "0,4997"],
        ["DoS", "15–16 Şubat", "Hulk, GoldenEye, Slowloris", "0,9369"],
        ["DDoS", "20–21 Şubat", "DDoS", "0,4998"],
        ["Web", "22–23 Şubat", "Brute force, XSS, SQLi", "0,5000"],
        ["Infiltration", "28 Şubat–1 Mart", "Infiltration / Portscan", "0,9795"],
        ["Botnet", "2 Mart", "Botnet", "0,7559"],
    ],
    widths=[3.2, 3.6, 5.2, 3.5],
)

h2("3.4. Çalışma Zamanı ve Karar Akışı")
p(
    "Çalışma zamanı üç aşamalıdır. Birinci aşamada her uzman, akış öznitelik "
    "vektörü için ham olasılık üretir. İkinci aşamada tür bazlı eşik uygulanır ve "
    "alarm kümesi oluşturulur. Üçüncü aşamada HTTP isteği varsa metin skoru "
    "hesaplanır ve OR kuralıyla nihai karar verilir."
)
code_block(
    [
        "flow_probs = {t: artifact[t].model.predict_proba(X)[:, 1] for t in TYPES}",
        "flow_alarm = any(flow_probs[t] >= threshold[t] for t in TYPES)",
        "text_score = max(score_request(r) for r in flow.requests) if flow.requests else 0",
        "fused_alarm = flow_alarm or (text_score > 1.2164)",
    ]
)
p(
    "Karar akışında eşiklerin kaynağı kritik önemdedir. Artefakt içinde saklanan "
    "kalibre edilmiş eşikler 2018 dağılımına aittir; 2017 puanlarında bu eşikler "
    "aşırı muhafazakâr davranır. Bu nedenle nihai değerlendirmede ham olasılık "
    "uzayında 0,5 kullanılır. Infiltration için 0,997 eşiği, 2018 doğrulamasında "
    "yanlış alarmı denetlemek amacıyla seçilmiştir."
)

h2("3.5. Eğitim ve Dışa Aktarım Tasarımı")
p(
    "Her uzman için eğitim çıktısı tek bir model dosyası değildir. Artefakt; "
    "modeli, öznitelik sırasını, eğitim meta verisini ve eşikleri birlikte "
    "taşır. Bu tasarım, puanlamanın eğitimle aynı sütun düzeninde yapılmasını "
    "garanti eder ve yanlış hizalama hatalarını erken yakalar."
)
p(
    "Eğitimde sınıf dengesizliği, pozitiflerin tümü korunarak negatiflerin üç "
    "katı örneklenmesiyle azaltılır. Bu oran, hem yeterli negatif çeşitliliği "
    "sağlar hem de pozitiflerin seyrek olduğu sınıflarda eğitimi "
    "hızlandırır. Eğitim ve doğrulama ayrımı grup bazlı yapılır; aynı akışın "
    "kopyalarının iki tarafa düşmesi engellenir."
)

h2("3.6. API ve Veri Arayüzü Tasarımı")
p(
    "Sistem bir web servisi olarak değil, komut satırından çalışan bir "
    "değerlendirme hattı olarak tasarlanmıştır. Buna karşın çıktıları makine "
    "okunabilir JSON ve insan okunabilir Markdown olarak üretir. Olay sözleşmesi, "
    "füzyon katmanının dış dünyaya verdiği çıktıyı tanımlar."
)
table_caption("Çizelge 3.5. Olay sözleşmesi alanları")
add_table(
    ["Alan", "Tür", "Açıklama"],
    [
        ["flow_id", "string", "Akış kimliği"],
        ["flow_attack_probability", "float", "Uzmanların maksimum olasılığı"],
        ["flow_label", "bool", "Akış alarmı"],
        ["flow_threshold", "float", "Uygulanan eşik"],
        ["text_score", "float", "İsteklerin maksimum marj puanı"],
        ["text_attack_probability", "float", "Kalibre metin olasılığı (ikincil)"],
        ["fused_attack_probability", "float", "Noisy-OR olasılığı (ikincil)"],
        ["fused_label", "bool", "Nihai OR kararı"],
    ],
    widths=[5.6, 2.2, 7.5],
)

h2("3.7. Füzyon ve Alarm Agregasyon Tasarımı")
p(
    "Akış tarafında topluluk olasılığı beş modelin en yüksek olasılığı, alarm ise "
    "alarmların birleşimidir. Füzyon kararı, akış alarmı ile metin alarmının "
    "birleşimidir. Ardından yalnızca DDoS, DoS ve botnet alarmları için "
    "kaynak IP ve 60 saniyelik pencere bazında en az üç alarm şartı uygulanır. "
    "Brute force, infiltration ve port tarama, kaynak başına seyrek akış "
    "ürettiği için agregasyona dahil edilmez."
)
code_block(
    [
        "alarm = union(flow_alarms)",
        "for model in [ddos, dos, botnet]:",
        "    counts = groupby(source_ip, 60s_window).alarms.transform('sum')",
        "    model_alarm = model_alarm & (counts >= 3)",
        "fused = flow_alarm | text_alarm",
    ]
)
p(
    "Agregasyonun gerekçesi, yoğun sınıflarda tek akışlık yanlış alarmların "
    "kaynak düzeyinde tekrarlamasıdır. Bir DDoS, DoS veya botnet aracı aynı "
    "kaynaktan saniyede çok sayıda akış üretir; bu nedenle üç alarm şartı gerçek "
    "saldırıyı silmez. Buna karşılık Slowloris gibi düşük hızlı saldırılar seyrek "
    "akış ürettiği için aynı kural onları olumsuz etkiler. Bu ödünleşim sonuçlar "
    "bölümünde sayısallaştırılmıştır."
)

# --------------------------------------------------------------------------
# 4
# --------------------------------------------------------------------------
h1("4. GELİŞTİRME")
p(
    "Bu bölümde projenin uygulama ayrıntıları açıklanmaktadır. Açıklamalar mevcut "
    "proje dizinindeki gerçek dosya ve modüllere dayanmaktadır."
)

h2("4.1. Proje Dizin Yapısı")
p(
    "Kaynak kodlar src/flowclassifier ve src/fusion altında toplanmıştır. "
    "Deney betikleri scripts, testler tests, üretilen raporlar reports/fusion "
    "altındadır. Eğitilmiş uzman artefaktları runs/ altında tarihli dizinlerde "
    "saklanır."
)
table_caption("Çizelge 4.1. Ana dizinler ve görevleri")
add_table(
    ["Dizin / Dosya", "Görev"],
    [
        ["src/flowclassifier", "Şema, öznitelik hazırlama, eğitim ve transfer"],
        ["src/fusion", "CIC-IDS2017 eşleştirme, füzyon puanlayıcı, metin puanlayıcı"],
        ["scripts/build_cic2017_fusion.py", "PCAP ve CSV'den eşleştirilmiş gün üretimi"],
        ["scripts/build_cic2017_flows_only.py", "Tam gün akış dosyası üretimi"],
        ["scripts/run_fusion_eval.py", "Eşik, füzyon ve agregasyon değerlendirmesi"],
        ["scripts/run_transfer_suite.py", "2018 → 2017 tür bazlı transfer deneyleri"],
        ["tests/", "Şema, füzyon, karar politikası ve transfer testleri"],
        ["reports/fusion/", "metrics.json, summary.md ve rapor çıktıları"],
        ["runs/", "Model, eşik ve çalışma meta verisi"],
    ],
    widths=[7.0, 8.5],
)

h2("4.2. Veri Hazırlama ve Öznitelik Çıkarımı")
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
p(
    "Öznitelik sırası, model artefaktında saklanan sırayla birebir eşleşmelidir. "
    "Bu nedenle canonicalize_frame fonksiyonu eksik sütunları hata olarak "
    "bildirir, fazla sütunları korur ancak model girdisine dahil etmez."
)

h2("4.3. Saldırı Türüne Özel Kaynak Üretimi")
p(
    "Her uzman için 2018 kaynağından yalnızca ilgili saldırı ailesi ve benign "
    "trafik seçilir. Seçim sırasında tam kopyalar atılır, çelişkili etiketli "
    "gruplar silinir ve pozitifler ile negatifler sabit 1:3 oranına getirilir. "
    "Bu işlem, aynı akışın eğitim ve doğrulama arasında sızmasını engeller."
)
p(
    "Infiltration gibi seyrek sınıflarda pozitif sayısı 147'ye kadar düşer. Bu "
    "durumda model kapasitesi değil, veri çeşitliliği sınırlayıcı olur. Raporda "
    "bu sınıfın sonuçları yorumlanırken örnek sayısı açıkça belirtilmiştir."
)

h2("4.4. Model Eğitimi")
p(
    "Model eğitimi src/flowclassifier/train.py ve transfer modülleriyle "
    "yürütülür. Eğitim yapılandırması; kaynak yolu, model ailesi, ağaç sayısı, "
    "seed ve eşik stratejisini içerir. Çizelge 4.2, nihai uzmanların ortak "
    "eğitim ayarlarını verir."
)
table_caption("Çizelge 4.2. Uzman eğitim yapılandırması")
add_table(
    ["Parametre", "Değer"],
    [
        ["Kaynak veri kümesi", "CSE-CIC-IDS2018 (tekilleştirilmiş)"],
        ["Öznitelik sayısı", "77"],
        ["Pozitif:negatif oranı", "1:3"],
        ["Seed", "42"],
        ["Eksik değer", "-999 sentinel"],
        ["Model ailesi", "dtree / histgb / gb (türe göre)"],
        ["Puan uzayı", "Ham predict_proba"],
        ["İşletim eşiği", "0,5 (infiltration 0,997)"],
        ["Kalibrasyon", "İzotonik artefaktta saklı, nihai kararda kullanılmaz"],
    ],
    widths=[6.0, 9.0],
)
p(
    "Eğitimde kullanılan ağaç sayısı ve derinlik, model ailesine göre değişir. "
    "DDoS için düşük derinlikli tek karar ağacı yeterli olurken, DoS ve "
    "infiltration için daha fazla ağaç ve öğrenme oranı ayarı gerekir. Bu "
    "seçimler 2018 doğrulamasında yapılmış, 2017'ye taşınmıştır."
)

h2("4.5. Toplu Çıkarım ve Eşik Uygulaması")
p(
    "Değerlendirmede artefaktın sakladığı kalibre edilmiş eşik yerine ham "
    "olasılık kullanılır. Eşikler artefakt türüne göre bir JSON dosyasından "
    "okunur; infiltration için 0,997, diğerleri için 0,5 uygulanır."
)
code_block(
    [
        "thresholds = json.load(open('reports/fusion/thresholds-operating.json'))",
        "artifact = joblib.load(path)",
        "p = artifact['model'].predict_proba(X)[:, 1]",
        "alarm = p >= thresholds[artifact['type']]",
    ]
)
p(
    "Toplu çıkarım, gün dosyaları parquet önbelleği üzerinden parça parça "
    "okunarak yapılır. Bu yaklaşım, tam gün dosyasının tamamını belleğe "
    "yüklemadan puanlama sağlar. Her parça için yalnızca akış kimliği, etiket, "
    "kaynak bilgisi ve olasılıklar saklanır."
)

h2("4.6. HTTP İstek Çıkarımı ve Metin Modeli")
p(
    "HTTP istekleri, PCAP dosyalarından Zeek ile çıkarılır. Her istek için "
    "yöntem, yol, başlıklar ve gövde alanları ortak bir kayda yazılır. EFE "
    "baseline-v6, isteği (konum, ad, değer) üçlülerine ayırır ve her alanı "
    "doğrusal bir modelle puanlar. İstek puanı, alanların en yüksek puanıdır."
)
p(
    "Karar, doğrulama kümesinde %1 yanlış alarm verecek biçimde seçilmiş 1,2164 "
    "marj eşiğiyle verilir. Bir akışın metin puanı, isteklerinin en yüksek "
    "puanıdır. HTTP isteği olmayan akışlarda metin puanı sıfırdır ve füzyon "
    "yalnızca akış kanalına dayanır."
)

h2("4.7. Kurulum ve Çalıştırma Yönergeleri")
p("Sistemin çalıştırılması için şu adımlar izlenir:")
for step in (
    "Python 3.13 sanal ortamı oluşturulur ve requirements.txt kurulur.",
    "EFE baseline-v6 ağırlıkları ayrı dalda geliştirilen artefakt dizininden alınır.",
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
        "  --aggregate-k 3 --aggregate-window 60 --aggregate-types ddos dos botnet \\",
        "  --text-model data/processed/model/baseline-v6/model.joblib --out reports/fusion/...",
    ]
)
p(
    "Kurulum sırasında dikkat edilmesi gereken en önemli nokta, model "
    "artefaktlarının öznitelik sırasıyla birlikte taşınmasıdır. Ayrıca Zeek "
    "imajının PCAP dizinine erişimi doğrulanmalıdır."
)

h2("4.8. Model Artefaktları ve Dosya Yönetimi")
p(
    "Her uzman çalışması kendi dizininde saklanır. Dizin adı; tür, model ailesi, "
    "tekilleştirme kipi ve pozitif sayısını içerir. Bu adlandırma, hangi "
    "artefaktın hangi veriyle eğitildiğini dosya adından okunabilir kılar."
)
table_caption("Çizelge 4.3. Artefakt türleri")
add_table(
    ["Artefakt", "Uzantı", "Amaç"],
    [
        ["Model", ".joblib", "Eğitilmiş sınıflandırıcı ve öznitelik sırası"],
        ["Çalışma meta verisi", ".json", "Tür, model ailesi, pozitif/negatif, seed"],
        ["Eşikler", ".json", "Varsayılan ve işletim eşikleri"],
        ["Metrikler", ".json", "TP/FP/FN/TN, AUC, F1 ve FPR"],
        ["Özet", ".md", "İnsan okunabilir gün raporu"],
    ],
    widths=[4.5, 2.8, 9.0],
)

h2("4.9. Geliştirme Süreci ve Git Geçmişi")
p(
    "Proje, üç çalışma hattının ortak bir değerlendirme hattında birleşmesiyle "
    "geliştirilmiştir: akış sınıflandırma, HTTP değer modeli ve füzyon. Akış "
    "hattı veri hazırlama, uzman eğitimi ve transfer deneylerini; HTTP hattı "
    "Zeek çıkarımı ve EFE puanlamasını; füzyon hattı ise eşleştirme, karar ve "
    "raporlamayı kapsar."
)
p(
    "Geliştirme boyunca her deney, çıktı dizini ve özet dosyasıyla "
    "kaydedilmiştir. Bu yaklaşım, aynı betiğin farklı eşiklerle tekrar "
    "çalıştırılmasını ve sonuçların geriye dönük karşılaştırılmasını "
    "kolaylaştırır. Sürüm kontrolünde deney çıktıları ile kaynak kod ayrı "
    "tutulmuş; büyük veri dosyaları depoya eklenmemiştir."
)

h2("4.10. Önemli Kod Davranışları")
p(
    "Kodda dikkat çeken ilk davranış, veri doğrulamasının erken yapılmasıdır. "
    "Şema yüklenirken eksik öznitelik varsa puanlama başlamadan hata üretilir. "
    "Bu, sessiz sütun kaymasını engeller."
)
p(
    "İkinci davranış, eşiklerin ayrı bir dosyadan okunmasıdır. Böylece aynı "
    "model artefaktı farklı işletim noktalarında yeniden eğitilmeden "
    "değerlendirilebilir. Üçüncü davranış, agregasyonun yalnızca yoğun sınıflara "
    "uygulanmasıdır; bu, seyrek sınıfların alarmlarının silinmesini engeller."
)
p(
    "Dördüncü davranış, JSON dosyalarının utf-8-sig ile okunmasıdır. Windows'ta "
    "üretilen eşik dosyalarında BOM işareti bulunabildiği için standart utf-8 "
    "okuma hata verebilir. Bu ayrıntı, tekrar üretilebilirliği doğrudan etkiler."
)

# --------------------------------------------------------------------------
# 5
# --------------------------------------------------------------------------
h1("5. TEST VE DOĞRULAMA")
p(
    "Bu bölümde Lorica'nın test yaklaşımı, mevcut test dosyaları ve deneysel "
    "sonuçları açıklanmaktadır. Proje yalnızca çalışan bir betik üretmekle "
    "kalmamış, veri ve karar sözleşmelerini testlerle doğrulamıştır."
)

h2("5.1. Test Stratejisi")
p("Test stratejisi beş ana başlıkta ele alınabilir:")
for item in (
    "Öznitelik şemasının ve etiket dönüşümünün doğrulanması.",
    "Füzyon olay sözleşmesinin ve metinsiz akış davranışının doğrulanması.",
    "Eşik ve karar politikasının yanlış alarm bütçesiyle sınanması.",
    "Transfer ve kaynak üretiminin sızıntısız çalışmasının kontrol edilmesi.",
    "Rapor çıktısının beklenen bölümleri içermesinin doğrulanması.",
):
    bullet(item)

h2("5.2. Birim ve Sözleşme Testleri")
p(
    "tests/test_schema.py, 77 özniteliğin tam olduğunu, ham sütun eşlemesini ve "
    "ikili etiket dönüşümünü doğrular. tests/test_fusion.py, olay sözleşmesini, "
    "noisy-OR hesabını, metin isteği olmayan akışın akış kararına geri "
    "düşmesini ve eksik EFE modelinin anlaşılır hata vermesini kontrol eder."
)
p(
    "tests/test_decision_policy.py, port ve boyut segmentasyonunu, yanlış alarm "
    "bütçesine göre eşik seçimini ve global eşiğin segment bazlı yeniden "
    "dağıtıma karşı kaybını sınar. tests/test_transfer.py ve "
    "tests/test_cross_dataset.py ise kaynak üretiminde tekilleştirmeyi, "
    "paylaşılan özniteliklerin atılmasını ve parça parça puanlamanın tam "
    "puanlamayla aynı sonucu vermesini doğrular."
)
table_caption("Çizelge 5.1. Test dosyaları ve doğruladıkları davranışlar")
add_table(
    ["Test dosyası", "Doğrulanan davranış"],
    [
        ["test_schema.py", "77 öznitelik, ham sütun eşlemesi, ikili etiket"],
        ["test_fusion.py", "Olay sözleşmesi, noisy-OR, metinsiz akış, eksik model"],
        ["test_decision_policy.py", "Segmentasyon, FPR bütçesi, eşik politikası"],
        ["test_transfer.py", "Kaynak filtreleme, tekilleştirme, uçtan uca transfer"],
        ["test_cross_dataset.py", "Öznitelik sırası, örtüşme temizliği, parçalı puanlama"],
        ["test_data_pipeline.py", "Varsayılan yapılandırma, zaman ifadeleri, gün bölmesi"],
        ["test_report.py", "Rapor bölümlerinin ve çıktıların varlığı"],
    ],
    widths=[6.0, 9.5],
)

h2("5.3. Boru Hattı Doğrulaması")
p(
    "Boru hattı doğrulaması üç değişmez üzerine kuruludur. Birincisi, her akışın "
    "tam olarak bir etiketi ve 77 özniteliği olmalıdır. İkincisi, HTTP isteği "
    "eşleştirmesi yalnızca (flow_id, timestamp) çiftiyle yapılmalıdır; bulanık "
    "eşleştirme kullanılmaz. Üçüncüsü, 2017 verisi hiçbir eşik veya model "
    "seçiminde kullanılmamalıdır."
)
p(
    "Bu değişmezler, raporun geçerliliğini doğrudan etkiler. Özellikle üçüncü "
    "madde, sonuçların kör bir test değil, önceden seçilmiş model ailesinin "
    "üst sınırı olduğunu gösterir. Bu nedenle raporda sonuçlar 'üst sınır' "
    "olarak sunulur."
)

h2("5.4. Deneysel Sonuçlar")
p(
    "Nihai işletim noktası; infiltration için 0,997 eşiği ve DDoS/DoS/botnet "
    "için kaynak bazlı agregasyondur. Çizelge 5.2, gün bazında akış, metin "
    "ve füzyon sonuçlarını verir."
)
table_caption("Çizelge 5.2. Gün bazında akış, metin ve füzyon sonuçları")
add_table(
    ["Gün", "Akış R / FPR", "Akış F1", "Metin R / FPR", "Füzyon R / FPR", "Füzyon F1"],
    [
        ["Pazartesi", "0,000 / %1,21", "0,000", "0,000 / %0,04", "0,000 / %1,25", "0,000"],
        ["Salı", "0,414 / %1,38", "0,416", "—", "0,414 / %1,38", "0,416"],
        ["Çarşamba", "0,607 / %1,34", "0,745", "—", "0,607 / %1,34", "0,745"],
        ["Perşembe", "0,587 / %1,80", "0,522", "0,021 / %0,06", "0,607 / %1,86", "0,530"],
        ["Cuma", "0,990 / %1,52", "0,976", "0,000 / %0,07", "0,990 / %1,58", "0,976"],
    ],
    widths=[2.2, 3.0, 1.8, 3.0, 3.0, 1.8],
)
p(
    "Çizelge 5.3, sınıf düzeyinde tespit oranlarını verir. Oranlar, nihai "
    "işletim noktasında füzyon kararına aittir. Kesinlik değerleri, birine karşı "
    "geri kalan tanımıyla hesaplandığında baskın sınıf nedeniyle düşük "
    "görünebilir; bu nedenle tablo tespit oranına odaklanmıştır."
)
table_caption("Çizelge 5.3. Sınıf bazında tespit sonuçları")
add_table(
    ["Gün", "Sınıf", "Akış", "Tespit oranı"],
    [
        ["Salı", "SSH-Patator", "2.961", "%96,7"],
        ["Salı", "FTP-Patator", "3.972", "%0,0"],
        ["Çarşamba", "DoS Hulk", "158.449", "%61,5"],
        ["Çarşamba", "DoS GoldenEye", "7.567", "%90,1"],
        ["Çarşamba", "DoS Slowloris", "3.592", "%38,6"],
        ["Çarşamba", "DoS Slowhttptest", "1.730", "%53,4"],
        ["Perşembe", "Infiltration - Portscan", "4.738", "%83,9"],
        ["Perşembe", "Infiltration", "36", "%41,7"],
        ["Perşembe", "Web brute force", "73", "%98,6"],
        ["Perşembe", "XSS", "18", "%100,0"],
        ["Perşembe", "SQL enjeksiyonu", "13", "%84,6"],
        ["Cuma", "DDoS", "95.144", "%99,98"],
        ["Cuma", "Portscan", "1.572", "%96,4"],
        ["Cuma", "Botnet", "736", "%2,2"],
        ["Cuma", "Botnet - Attempted", "1.183", "%85,7"],
    ],
    widths=[2.4, 6.0, 3.2, 3.6],
)
p(
    "Çizelge 5.4, üç işletim noktasını karşılaştırır: tüm eşikler 0,5, yalnızca "
    "infiltration 0,997, ve buna ek olarak DDoS/DoS/botnet için kaynak bazlı "
    "agregasyon. Agregasyon, yanlış alarm oranını yaklaşık yarıya indirirken "
    "DDoS, SSH ve Hulk tespitini korur; Slowloris ve Slowhttptest ise seyrek "
    "akış ürettikleri için geriler."
)
table_caption("Çizelge 5.4. İşletim noktalarına göre FPR")
add_table(
    ["Gün", "Tümü 0,5", "Infiltration 0,997", "+ DDoS/DoS/botnet"],
    [
        ["Pazartesi", "%2,31", "%1,40", "%1,21"],
        ["Salı", "%2,27", "%1,61", "%1,38"],
        ["Çarşamba", "%2,72", "%1,65", "%1,34"],
        ["Perşembe", "%2,80", "%2,12", "%1,80"],
        ["Cuma", "%2,55", "%1,78", "%1,52"],
    ],
    widths=[3.0, 4.0, 4.5, 4.0],
)
figure(FPR, "Şekil 5.1. Ham baseline ve nihai işletim noktası: günlük FPR ve recall")
p(
    "Çizelge 5.5, akış topluluğunun gün bazında karışıklık matrisini verir. "
    "Pazartesi'nin tamamı benign olduğu için recall tanımsızdır; bu gün yalnızca "
    "yanlış alarm ölçümü için kullanılır."
)
table_caption("Çizelge 5.5. Gün bazında karışıklık matrisi (akış topluluğu)")
add_table(
    ["Gün", "TP", "FP", "FN", "TN", "Recall", "FPR"],
    [
        ["Pazartesi", "0", "4.234", "0", "346.171", "—", "%1,21"],
        ["Salı", "2.885", "4.010", "4.087", "285.860", "%41,4", "%1,38"],
        ["Çarşamba", "107.454", "3.795", "69.613", "278.501", "%60,7", "%1,34"],
        ["Perşembe", "4.038", "4.561", "2.837", "248.446", "%58,7", "%1,80"],
        ["Cuma", "97.652", "3.754", "983", "243.926", "%99,0", "%1,52"],
    ],
    widths=[2.3, 2.2, 2.2, 2.2, 2.4, 1.8, 1.8],
)

h2("5.5. Bulguların Değerlendirilmesi")
p(
    "Sonuçlar üç bulguyu destekler. Birincisi, iki temsil düzeyi birbirini "
    "tamamlar: Perşembe günü akış modelleri başarılı web saldırılarının "
    "9/104'ünü (%8,7) yakalarken metin modeli 101/104'ünü (%97,1) yakalar; Cuma "
    "günü akış modeli DDoS'un %99,98'ini yakalarken metin modeli doğru biçimde "
    "sessiz kalır."
)
p(
    "İkincisi, aktarım kaybının önemli bir kısmı model kapasitesi değil "
    "kalibrasyon ve popülasyon sorunudur. 2018 izotonik eşikleri DoS'u %13,6, SSH "
    "brute force'u %0 düzeyine indirirken ham 0,5 eşiği bunları %60,7 ve %96,7'ye "
    "çıkarır. HTTP taşıyan alt küme botnet'i neredeyse sıfır gösterirken tam gün "
    "popülasyonu %76,4'e çıkarır. Ancak bu yüksek oranın büyük kısmı, diğer "
    "uzmanların botnet akışlarında ürettiği ve agregasyonla elenen alarmlardan "
    "gelir; geriye kalan %2,2, botnet uzmanının kendi başına ulaştığı orandır."
)
p(
    "Üçüncüsü, bazı sınıflar veri kısıtı nedeniyle öğrenilemez. FTP brute force, "
    "2018 kaynağında tekilleştirme sonrası yalnızca 46 benzersiz vektör sunar; SSH "
    "için bu sayı 94.197'dir. Denenmiş web saldırıları ise tamamlanmamış "
    "isteklerdir ve çoğu, puanlanabilecek kötücül bir değer taşımaz."
)
p(
    "Dördüncüsü, agregasyonun maliyeti sınıf başına farklıdır. DDoS gibi "
    "yoğun sınıflarda üç alarm şartı gerçek saldırıyı korurken botnet, "
    "Slowloris ve Slowhttptest gibi seyrek veya düşük hızlı saldırılarda tespit "
    "oranını belirgin biçimde düşürür. Bu ödünleşim, tek bir işletim noktasının "
    "tüm sınıflar için optimal olmadığını gösterir."
)
p(
    "Beşincisi, model seçiminin 2017'ye bakması sonuçları iyimser kılar. "
    "Dolayısıyla bu sayılar bir üretim garantisi değil, seçilen model ailesinin "
    "ulaşabileceği üst sınırın ölçüsüdür."
)

h2("5.6. Kabul Senaryoları")
p(
    "Bir projenin doğru çalıştığını göstermek için yalnızca birim testler yeterli "
    "değildir. Kullanıcı açısından uçtan uca senaryolar da tanımlanmalıdır. "
    "Aşağıdaki senaryolar teslimde kontrol edilmesi gereken davranışları özetler."
)
table_caption("Çizelge 5.6. Kabul senaryoları")
add_table(
    ["Senaryo", "Adımlar", "Beklenen sonuç"],
    [
        ["Tam gün değerlendirme", "Bir günün akışları ve eşikler verilir", "metrics.json ve summary.md oluşur"],
        ["Metinsiz gün", "HTTP isteği olmayan gün çalıştırılır", "Füzyon akış kararına eşit olur"],
        ["Düşük FPR", "Infiltration 0,997 uygulanır", "Pazartesi FPR %1,5'in altına iner"],
        ["Agregasyon", "k=3, pencere=60 sn verilir", "DDoS/DoS/botnet sınıflarında FPR düşer"],
        ["Seyrek sınıf", "Infiltration ve port tarama değerlendirilir", "Agregasyon dışı kalır"],
        ["Eksik model", "Artefakt yolu yanlış verilir", "Anlaşılır hata döner"],
        ["Şema kayması", "Eksik öznitelik verilir", "Puanlama başlamadan hata verir"],
    ],
    widths=[3.6, 6.2, 5.7],
)

h2("5.7. Değerlendirme Ölçütleri")
p(
    "Lorica gibi bir projede başarı çok boyutludur. Tek bir doğruluk değeri "
    "yeterli değildir; sınıf dengesizliği nedeniyle recall, FPR ve F1 birlikte "
    "okunmalıdır. Çizelge 5.7, kullanılan ölçütleri özetler."
)
table_caption("Çizelge 5.7. Değerlendirme ölçütleri")
add_table(
    ["Ölçüt", "Açıklama", "Ölçüm biçimi"],
    [
        ["Recall", "Saldırıların ne kadarının yakalandığı", "TP / (TP + FN)"],
        ["FPR", "Benign akışlarda yanlış alarm oranı", "FP / (FP + TN)"],
        ["F1", "Kesinlik ve recall dengesi", "2PR / (P + R)"],
        ["ROC-AUC", "Sıralama kalitesi", "Eşikten bağımsız"],
        ["PR-AUC", "Seyrek pozitiflerde sıralama", "Eşikten bağımsız"],
        ["Gecikme", "Toplu puanlama hızı", "Akış/sn"],
        ["Tekrar üretilebilirlik", "Aynı girdiyle aynı çıktı", "Seed ve sabit bölme"],
    ],
    widths=[3.6, 6.4, 5.5],
)

h2("5.8. Testlerin Genişletilmesi İçin Öneriler")
p("Mevcut testler projenin temel davranışlarını iyi kapsar. Yine de gelecekte şu testlerin eklenmesi önerilir:")
for item in (
    "Farklı PCAP'lerden üretilen akışlarla uçtan uca eşleştirme testi.",
    "Zeek çıktısı bozuk olduğunda metin kanalının güvenli biçimde devre dışı kalması.",
    "Çok büyük gün dosyalarında bellek ve süre testi.",
    "Farklı kaynak IP dağılımlarında agregasyonun denge testi.",
    "2017 dışında hiç kullanılmamış bir hedef kümede kör test.",
    "Model artefaktı sürümleri arasında geriye dönük uyumluluk testi.",
):
    bullet(item)

# --------------------------------------------------------------------------
# 6
# --------------------------------------------------------------------------
h1("6. SONUÇ")
h2("6.1. Genel Sonuç")
p(
    "Lorica, saldırı türüne özel akış modellerini HTTP değer modeliyle "
    "birleştiren, tam gün popülasyonu üzerinde değerlendirilen ve sonuçları "
    "yeniden üretilebilir biçimde raporlayan bir saldırı tespit sistemidir. "
    "Proje; veri hazırlama, uzman eğitimi, eşik yönetimi, HTTP eşleştirme, "
    "füzyon, alarm agregasyonu ve raporlama katmanlarını birlikte sunar."
)
p(
    "Nihai işletim noktasında DDoS %99,98, DoS %60,7, SSH brute force %96,7, "
    "port tarama %83,9–96,4, başarılı web saldırıları %97,1 düzeyinde tespit "
    "edilmektedir. Birleşik yanlış alarm oranı %1,2–1,8 aralığındadır. Bu "
    "sonuçlar, iki katmanlı temsilin tek modlu sistemlere göre kapsama "
    "avantajını göstermektedir."
)
p(
    "Projenin en güçlü yönü, başarısızlıkları gizlememesi ve nedenlerini "
    "ayrıştırmasıdır. FTP brute force'un sıfır olması, botnet'in agregasyon "
    "sonrası düşmesi ve Slowloris'in kaybı; model hatası olarak değil, veri ve "
    "işletim noktası ödünleşimi olarak açıklanmıştır."
)

h2("6.2. Sınırlılıklar")
for item in (
    "Model seçimi 2017 üzerinde yapıldığı için sonuçlar kör bir genelleme değil, üst sınırdır.",
    "Akış öznitelikleri CSV'den gelir; PCAP'ten yeniden çıkarılmamıştır.",
    "Metin olasılıkları EFE doğrulama dağılımında kalibre değildir.",
    "FTP brute force ve tam gün dışı HTTP alt kümeleri veri kısıtı nedeniyle sınırlıdır.",
    "Yoğun sınıf agregasyonu (DDoS/DoS/botnet) Slowloris ve Slowhttptest tespitini düşürür.",
    "Uçtan uca gerçek zamanlı gecikme ölçülmemiştir.",
):
    bullet(item)

h2("6.3. Gelecek Çalışmalar")
for item in (
    "Protokol/port ve akış şekli bazlı yönlendirme ile yanlış alarm oranının daha da düşürülmesi.",
    "Eşiklerin kaynak doğrulamasında ve ham puan uzayında seçilmesi.",
    "FTP brute force için çeşitliliği yüksek yeni kayıtlar veya kaynak başına bağlantı hızı gibi toplulaştırılmış öznitelikler.",
    "Model seçiminin 2017'den bağımsız yapıldığı, ön kayıtlı bir protokolle kör test.",
    "CIC-DoS2017 ve CIC-DDoS2019 gibi hiç kullanılmamış hedef kümelerde değerlendirme.",
    "Gerçek zamanlı akış kapatma ve kuyruk yönetimiyle uçtan uca gecikme ölçümü.",
):
    bullet(item)
p(
    "Sonuç olarak Lorica, saldırı türüne özel modellemenin ve iki katmanlı "
    "füzyonun uygulanabilir bir çerçevesini sunmaktadır. Sistem, akademik "
    "değerlendirme ile mühendislik pratiği arasında köprü kurmakta; her "
    "sonucun hangi veri, eşik ve işletim noktasında elde edildiğini açıkça "
    "belirtmektedir."
)

# --------------------------------------------------------------------------
# References
# --------------------------------------------------------------------------
h1("KAYNAKLAR")
refs = [
    "[1] I. Sharafaldin, A. H. Lashkari, A. A. Ghorbani, “Toward Generating a New Intrusion Detection Dataset and Intrusion Traffic Characterization,” ICISSP, 2018.",
    "[2] G. Engelen, V. Rimmer, W. Joosen, “Troubleshooting an Intrusion Detection Dataset: the CICIDS2017 Case Study,” IEEE Security and Privacy Workshops (WTMC), 2021.",
    "[3] R. Sommer, V. Paxson, “Outside the Closed World: On Using Machine Learning for Network Intrusion Detection,” IEEE Symposium on Security and Privacy, 2010.",
    "[4] D. Arp, E. Quiring, F. Pendlebury, A. Warnecke, F. Pierazzi, C. Wressnegger, L. Cavallaro, K. Rieck, “Dos and Don'ts of Machine Learning in Computer Security,” USENIX Security Symposium, 2022.",
    "[5] G. Apruzzese, P. Laskov, E. Montes de Oca, W. Mallouli, L. Búrdalo Rapa, A. V. Grammatopoulos, F. Di Franco, “The Role of Machine Learning in Cybersecurity,” ACM Digital Threats: Research and Practice, vol. 4, no. 1, 2023.",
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

doc.core_properties.title = (
    "Lorica: Saldırı Türüne Özel Akış Modelleri ve HTTP Füzyonu ile "
    "Ağ Saldırı Tespiti"
)
doc.core_properties.author = "Lorica"
OUTPUT.parent.mkdir(parents=True, exist_ok=True)
doc.save(OUTPUT)
print(f"[docx] {OUTPUT}")
