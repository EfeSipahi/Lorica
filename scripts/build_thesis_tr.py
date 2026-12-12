"""Build a thesis-style Turkish report for the flow + HTTP fusion evaluation.

Usage:
    python scripts/build_thesis_tr.py

Output:
    reports/fusion/rapor-tr-tez.pdf
"""
from __future__ import annotations

import os
from pathlib import Path

from reportlab.lib import colors
from reportlab.lib.enums import TA_CENTER, TA_JUSTIFY, TA_LEFT
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle
from reportlab.lib.units import cm
from reportlab.pdfbase import pdfmetrics
from reportlab.pdfbase.ttfonts import TTFont
from reportlab.platypus import (
    BaseDocTemplate,
    Frame,
    KeepTogether,
    PageBreak,
    PageTemplate,
    Paragraph,
    Spacer,
    Table,
    TableStyle,
)
from reportlab.platypus.tableofcontents import TableOfContents

ROOT = Path(__file__).resolve().parents[1]
OUTPUT = ROOT / "reports" / "fusion" / "rapor-tr-tez.pdf"

FONT_DIR = Path(os.environ.get("WINDIR", r"C:\Windows")) / "Fonts"
pdfmetrics.registerFont(TTFont("TR", str(FONT_DIR / "times.ttf")))
pdfmetrics.registerFont(TTFont("TR-Bold", str(FONT_DIR / "timesbd.ttf")))
pdfmetrics.registerFont(TTFont("TR-Italic", str(FONT_DIR / "timesi.ttf")))
pdfmetrics.registerFont(TTFont("TR-BoldItalic", str(FONT_DIR / "timesbi.ttf")))
pdfmetrics.registerFontFamily(
    "TR", normal="TR", bold="TR-Bold", italic="TR-Italic", boldItalic="TR-BoldItalic"
)

BODY = ParagraphStyle(
    "Body",
    fontName="TR",
    fontSize=12,
    leading=18,
    alignment=TA_JUSTIFY,
    firstLineIndent=1.0 * cm,
    spaceAfter=0,
)
BODY_NOINDENT = ParagraphStyle("BodyNoIndent", parent=BODY, firstLineIndent=0)
BODY_SMALL = ParagraphStyle("BodySmall", parent=BODY, fontSize=10.5, leading=15)
H1 = ParagraphStyle(
    "H1",
    fontName="TR-Bold",
    fontSize=14,
    leading=18,
    spaceBefore=18,
    spaceAfter=10,
    keepWithNext=True,
)
H2 = ParagraphStyle(
    "H2",
    fontName="TR-Bold",
    fontSize=12,
    leading=16,
    spaceBefore=12,
    spaceAfter=6,
    keepWithNext=True,
)
CAPTION = ParagraphStyle(
    "Caption",
    fontName="TR-Bold",
    fontSize=9.5,
    leading=12,
    alignment=TA_LEFT,
    spaceBefore=8,
    spaceAfter=3,
)
NOTE = ParagraphStyle(
    "Note",
    fontName="TR-Italic",
    fontSize=9,
    leading=12,
    alignment=TA_LEFT,
    spaceAfter=6,
)
COVER_TITLE = ParagraphStyle(
    "CoverTitle",
    fontName="TR-Bold",
    fontSize=20,
    leading=26,
    alignment=TA_CENTER,
)
COVER_SUB = ParagraphStyle(
    "CoverSub",
    fontName="TR",
    fontSize=13,
    leading=19,
    alignment=TA_CENTER,
)
COVER_META = ParagraphStyle(
    "CoverMeta",
    fontName="TR",
    fontSize=11,
    leading=18,
    alignment=TA_CENTER,
)
TOC_HEAD = ParagraphStyle(
    "TOCHead",
    fontName="TR-Bold",
    fontSize=14,
    leading=18,
    alignment=TA_CENTER,
    spaceAfter=14,
)
TOC0 = ParagraphStyle(
    "TOC0",
    fontName="TR-Bold",
    fontSize=12,
    leading=20,
    leftIndent=0,
    firstLineIndent=0,
    spaceBefore=4,
)
TOC1 = ParagraphStyle(
    "TOC1",
    fontName="TR",
    fontSize=11,
    leading=17,
    leftIndent=0.8 * cm,
    firstLineIndent=0,
)
BULLET = ParagraphStyle(
    "Bullet",
    parent=BODY,
    firstLineIndent=0,
    leftIndent=0.8 * cm,
    bulletIndent=0.3 * cm,
    spaceAfter=4,
)
REF = ParagraphStyle(
    "Ref",
    fontName="TR",
    fontSize=10.5,
    leading=15,
    alignment=TA_JUSTIFY,
    leftIndent=0.8 * cm,
    firstLineIndent=-0.8 * cm,
    spaceAfter=6,
)


class ThesisDoc(BaseDocTemplate):
    def __init__(self, filename: str, **kwargs):
        super().__init__(filename, **kwargs)
        frame = Frame(
            3.0 * cm,
            2.2 * cm,
            A4[0] - 5.5 * cm,
            A4[1] - 4.4 * cm,
            id="body",
            leftPadding=0,
            rightPadding=0,
            topPadding=0,
            bottomPadding=0,
        )
        self.addPageTemplates(
            [PageTemplate(id="main", frames=[frame], onPage=self._decorate)]
        )

    def _decorate(self, canvas, doc):
        if doc.page == 1:
            return
        canvas.saveState()
        canvas.setFont("TR", 10)
        canvas.drawCentredString(A4[0] / 2.0, 1.3 * cm, str(doc.page - 1))
        canvas.setFont("TR", 8)
        canvas.setFillColor(colors.grey)
        canvas.drawString(
            3.0 * cm,
            A4[1] - 1.5 * cm,
            "Lorica — Akış ve HTTP Tabanlı Füzyon ile Saldırı Tespiti",
        )
        canvas.setStrokeColor(colors.lightgrey)
        canvas.setLineWidth(0.4)
        canvas.line(3.0 * cm, A4[1] - 1.65 * cm, A4[0] - 2.5 * cm, A4[1] - 1.65 * cm)
        canvas.restoreState()

    def afterFlowable(self, flowable):
        if isinstance(flowable, Paragraph):
            style = flowable.style.name
            if style == "H1":
                self.notify(
                    "TOCEntry", (0, flowable.getPlainText(), self.page - 1)
                )
            elif style == "H2":
                self.notify(
                    "TOCEntry", (1, flowable.getPlainText(), self.page - 1)
                )


def h1(text: str) -> Paragraph:
    return Paragraph(text, H1)


def h2(text: str) -> Paragraph:
    return Paragraph(text, H2)


def p(text: str) -> Paragraph:
    return Paragraph(text, BODY)


def pn(text: str) -> Paragraph:
    return Paragraph(text, BODY_NOINDENT)


def bullet(text: str) -> Paragraph:
    return Paragraph(text, BULLET, bulletText="•")


def table(caption: str, header: list[str], rows: list[list[str]], widths):
    data = [[Paragraph(f"<b>{cell}</b>", BODY_SMALL) for cell in header]]
    for row in rows:
        data.append([Paragraph(str(cell), BODY_SMALL) for cell in row])
    tbl = Table(data, colWidths=widths, repeatRows=1, hAlign="CENTER")
    tbl.setStyle(
        TableStyle(
            [
                ("GRID", (0, 0), (-1, -1), 0.4, colors.HexColor("#8ea9c9")),
                ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#dbe5f1")),
                ("VALIGN", (0, 0), (-1, -1), "TOP"),
                ("TOPPADDING", (0, 0), (-1, -1), 3),
                ("BOTTOMPADDING", (0, 0), (-1, -1), 3),
                ("LEFTPADDING", (0, 0), (-1, -1), 4),
                ("RIGHTPADDING", (0, 0), (-1, -1), 4),
            ]
        )
    )
    return KeepTogether([Paragraph(caption, CAPTION), tbl])


def pipeline_figure():
    box_style = ParagraphStyle(
        "Box",
        fontName="TR",
        fontSize=9,
        leading=11,
        alignment=TA_CENTER,
    )
    cells = [
        [
            Paragraph("<b>Etiketli CSV</b><br/>77 akış özniteliği", box_style),
            Paragraph("→", box_style),
            Paragraph("<b>Beş akış modeli</b><br/>DDoS, DoS, brute, botnet, infiltration", box_style),
            Paragraph("→", box_style),
            Paragraph("<b>Maksimum / birleşim</b>", box_style),
        ],
        [
            Paragraph("<b>PCAP</b> → Zeek HTTP", box_style),
            Paragraph("→", box_style),
            Paragraph("<b>EFE baseline-v6</b><br/>istek puanı", box_style),
            Paragraph("→", box_style),
            Paragraph("<b>Füzyon kararı</b>", box_style),
        ],
    ]
    tbl = Table(cells, colWidths=[3.1 * cm, 0.8 * cm, 4.6 * cm, 0.8 * cm, 3.4 * cm], hAlign="CENTER")
    tbl.setStyle(
        TableStyle(
            [
                ("BOX", (0, 0), (0, 0), 0.6, colors.grey),
                ("BOX", (2, 0), (2, 0), 0.6, colors.grey),
                ("BOX", (4, 0), (4, 0), 0.6, colors.grey),
                ("BOX", (0, 1), (0, 1), 0.6, colors.grey),
                ("BOX", (2, 1), (2, 1), 0.6, colors.grey),
                ("BOX", (4, 1), (4, 1), 0.6, colors.grey),
                ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
                ("TOPPADDING", (0, 0), (-1, -1), 5),
                ("BOTTOMPADDING", (0, 0), (-1, -1), 5),
            ]
        )
    )
    return KeepTogether(
        [
            tbl,
            Paragraph(
                "Şekil 4.1: Değerlendirilen akış + HTTP füzyon mimarisi.", NOTE
            ),
        ]
    )


def cover() -> list:
    return [
        Spacer(1, 3.2 * cm),
        Paragraph("LORICA", COVER_TITLE),
        Spacer(1, 0.4 * cm),
        Paragraph(
            "Akış ve HTTP Tabanlı Füzyon Yöntemiyle<br/>Ağ Saldırı Tespiti",
            COVER_TITLE,
        ),
        Spacer(1, 1.4 * cm),
        Paragraph("CIC-IDS2017 Üzerinde Tam Gün Değerlendirmesi", COVER_SUB),
        Spacer(1, 3.4 * cm),
        Paragraph("Bitirme Projesi Raporu", COVER_META),
        Spacer(1, 0.5 * cm),
        Paragraph("Hazırlayan: [Ad Soyad]", COVER_META),
        Paragraph("Danışman: [Danışman Adı]", COVER_META),
        Paragraph("Ders: [Ders Adı]", COVER_META),
        Spacer(1, 2.2 * cm),
        Paragraph("Aralık 2026", COVER_META),
        PageBreak(),
    ]


def toc() -> list:
    toc_block = TableOfContents()
    toc_block.levelStyles = [TOC0, TOC1]
    toc_block.dotsMinLevel = 0
    return [
        Paragraph("İÇİNDEKİLER", TOC_HEAD),
        toc_block,
        PageBreak(),
    ]


def content() -> list:
    story: list = []

    story += [
        h1("1. GİRİŞ"),
        p(
            "Ağ tabanlı saldırı tespit sistemleri (NIDS), paket veya akış düzeyinde "
            "toplanan trafikten kötücül davranışı ayırmayı amaçlar. Son yirmi yılda "
            "denetimli makine öğrenmesi yöntemleri bu alanda yoğun biçimde "
            "kullanılmış, ancak yöntemlerin çoğu eğitim ve test kümelerinin aynı "
            "dağılımdan geldiği varsayımına dayanmıştır. Gerçek dağıtımda ise trafik "
            "kaynağı, saldırı araçları ve ağ mimarisi zamanla değişir. Bu nedenle "
            "bir modelin kendi test kümesindeki başarısı, yeni bir ağdaki başarısını "
            "garanti etmez [5]."
        ),
        p(
            "Bu çalışma, iki farklı temsil düzeyini birleştiren bir tespit sistemi "
            "üzerinedir. Akış tarafı, CSE-CIC-IDS2018 üzerinde eğitilmiş beş ağ akışı "
            "sınıflandırıcısından oluşur ve CIC-IDS2017 üzerinde yeniden eğitim "
            "yapılmadan uygulanır. Metin tarafı, HTTP isteklerinin başlık ve gövde "
            "değerlerini puanlayan EFE değer modelidir [4]. İki taraf, tamamlanmış "
            "bir akış ve o akışa ait istekler üzerinden tek bir karara füzyonlanır."
        ),
        h2("1.1 Problem Tanımı"),
        p(
            "Tek modlu bir tespit sistemi, saldırının yalnızca bir katmanındaki "
            "kanıtı görebilir. Akış düzeyindeki 77 toplulaştırılmış öznitelik, "
            "hacimsel saldırıları ve tarama davranışını iyi temsil ederken HTTP "
            "gövdesinde taşınan uygulama katmanı saldırılarını göremez. Buna karşılık "
            "HTTP değer modeli, istek içeriğini okuyabildiği için web saldırılarında "
            "güçlüdür, fakat ağ katmanındaki sel veya tarama davranışını görmez. "
            "İki temsilin birleştirilmesi, kapsama alanını genişletmelidir."
        ),
        p(
            "Bu projenin araştırma sorusu şudur: 2018 üzerinde eğitilmiş akış "
            "modelleri ile bağımsız bir HTTP değer modeli, 2017'nin tam gün "
            "trafiğinde hangi saldırı sınıflarını, hangi yanlış alarm oranında "
            "tespit edebilir? Yanıt, yalnızca başarı oranlarıyla değil, hangi "
            "sınıfların neden tespit edilemediğiyle de ilgilidir."
        ),
        h2("1.2 Amaç ve Kapsam"),
        p(
            "Amaç, iki model ailesini ortak bir olay sözleşmesi altında birleştirmek, "
            "CIC-IDS2017'nin beş gününü tam gün popülasyonu üzerinde değerlendirmek "
            "ve başarısızlıkların kaynağını ayırmaktır. Kapsam; DDoS, DoS, brute "
            "force, botnet, infiltration, port tarama ve web saldırıları ile "
            "sınırlıdır. 2017 üzerinde eşik veya kalibrasyon uydurulmamıştır; ancak "
            "model seçimi 2017 taramasına dayandığı için sonuçlar kör bir genelleme "
            "tahmini değil, bu model ailesi için bir üst sınırdır."
        ),
        h2("1.3 Katkılar"),
        p("Bu raporun başlıca katkıları şunlardır:"),
    ]
    for item in (
        "Beş akış uzmanı ile EFE HTTP değer modelini tek bir akış düzeyi kararında "
        "birleştiren, yeniden üretilebilir bir değerlendirme hattı.",
        "Tam gün popülasyonunun, HTTP taşıyan alt küme yerine kullanılmasının "
        "sonuçlar üzerindeki etkisinin gösterilmesi.",
        "2018 izotonik kalibratörlerinin 2017 puanlarını sıkıştırdığının ve ham "
        "0.5 eşiğinin DoS ile SSH brute force tespitini geri kazandırdığının "
        "gösterilmesi.",
        "Başarısızlıkların veri kısıtı (FTP), popülasyon etkisi (botnet, port "
        "tarama) ve tamamlanmamış istekler (denenmiş web saldırıları) olarak "
        "ayrıştırılması.",
    ):
        story.append(bullet(item))
    story += [
        h2("1.4 Raporun Yapısı"),
        p(
            "Bölüm 2 ilgili literatürü, Bölüm 3 veri kümelerini ve ön işlemeyi, "
            "Bölüm 4 yöntemi, Bölüm 5 bulguları, Bölüm 6 tartışmayı ve geçerlilik "
            "tehditlerini, Bölüm 7 ise sonuç ve önerileri sunar. Eklerde tekrar "
            "üretim komutları ve artefakt listesi yer alır."
        ),

        h1("2. LİTERATÜR"),
        h2("2.1 Ağ Tabanlı Saldırı Tespiti ve CIC Veri Kümeleri"),
        p(
            "Kanada Siber Güvenlik Enstitüsü (CIC), CIC-IDS2017 ve CSE-CIC-IDS2018 "
            "kümelerini CICFlowMeter aracıyla üretmiştir [1]. Her iki küme, akış "
            "başına onlarca toplulaştırılmış öznitelik ve saldırı etiketi sağlar. "
            "CIC-IDS2017 beş günlük bir kurum içi ağ kaydıdır; CSE-CIC-IDS2018 ise "
            "AWS üzerinde ölçeklendirilmiş on günlük bir kayıttır. İki küme aynı "
            "saldırı araçlarının bir kısmını paylaşır, ancak ağ mimarisi ve trafik "
            "dağılımı farklıdır."
        ),
        h2("2.2 Makine Öğrenmesi Yöntemlerinin Genelleşmesi"),
        p(
            "D'hooge ve arkadaşları [3], CSE-CIC-IDS2018 üzerinde eğitilen on iki "
            "denetimli sınıflandırıcıyı CIC-IDS2017, CIC-DoS2017 ve CIC-DDoS2019 "
            "üzerinde test etmiştir. Sonuç, küme içi başarının kümeler arası başarıyı "
            "öngörmediğidir. Ağ merkezli sınıflarda (DDoS, DoS, brute force) görece "
            "iyi aktarım görülürken botnet, infiltration ve web saldırılarında "
            "performans ciddi biçimde düşmektedir. Bu bulgu, mevcut çalışmanın "
            "değerlendirme tasarımının temelini oluşturur."
        ),
        h2("2.3 HTTP Değer Tabanlı Tespit"),
        p(
            "EFE değer modeli [4], bir HTTP isteğini (konum, ad, değer) üçlülerine "
            "ayırır ve her alanı doğrusal bir sınıflandırıcıyla puanlar. İstek puanı, "
            "alanların en yüksek puanıdır; karar, doğrulama kümesinde %1 yanlış alarm "
            "verecek biçimde seçilmiş bir marj eşiğiyle verilir. Model, web "
            "saldırılarının değer düzeyindeki izlerini yakalamak için tasarlanmıştır "
            "ve ağ katmanı saldırıları için uygun değildir."
        ),
        h2("2.4 Bu Çalışmanın Konumu"),
        p(
            "Bu çalışma yeni bir sınıflandırıcı önermez. Katkısı, iki bağımsız model "
            "ailesini ortak bir değerlendirme altında birleştirmek ve aktarım "
            "başarısızlıklarının nedenlerini deneysel olarak ayırmaktır. Bu yönüyle "
            "[3]'ün genelleşme bulgularını, füzyon bağlamında yeniden üretir ve "
            "genişletir."
        ),

        h1("3. VERİ KÜMELERİ VE ÖN İŞLEME"),
        h2("3.1 CIC-IDS2017"),
        p(
            "Değerlendirme hedefi, düzeltilmiş distrinet CIC-IDS2017 sürümüdür [2]. "
            "Bu sürüm, orijinal CICFlowMeter aracındaki FIN/RST akış sonlandırma, "
            "active/idle zaman damgası ve PSH/URG sayaç hatalarını düzeltir; ayrıca "
            "denenmiş (attempted) ve başarılı saldırıları ayıran bir etiket alanı "
            "ekler. Çalışmada kullanılan tüm etiketler bu düzeltilmiş sürümden "
            "gelir."
        ),
        p(
            "Beş gün değerlendirilir. Pazartesi yalnızca benign trafik içerir ve "
            "yanlış alarm ölçümü için referanstır. Salı FTP/SSH-Patator, Çarşamba "
            "DoS, Perşembe web saldırıları ile port tarama, Cuma ise DDoS, botnet ve "
            "port tarama içerir."
        ),
        table(
            "Tablo 3.1: Değerlendirilen günler ve popülasyonlar.",
            ["Gün", "Tarih", "Akış", "Saldırı", "HTTP'li akış"],
            [
                ["Pazartesi", "2017-07-03", "350.405", "0", "25.265"],
                ["Salı", "2017-07-04", "296.842", "6.972", "0"],
                ["Çarşamba", "2017-07-05", "459.363", "177.067", "0"],
                ["Perşembe", "2017-07-06", "259.882", "6.875", "21.435"],
                ["Cuma", "2017-07-07", "346.315", "98.635", "67.696"],
            ],
            [2.6 * cm, 2.6 * cm, 2.6 * cm, 2.6 * cm, 2.8 * cm],
        ),
        h2("3.2 Saldırı İçeriği"),
        p(
            "Sınıf dağılımı, günler arasında belirgin biçimde farklıdır. Bu fark, "
            "gün bazında raporlanan recall değerlerinin yorumlanmasında belirleyici "
            "rol oynar."
        ),
        table(
            "Tablo 3.2: Günlere göre saldırı sınıfları ve akış sayıları.",
            ["Gün", "Saldırı sınıfları", "Toplam"],
            [
                ["Pazartesi", "Yok (yalnızca benign)", "0"],
                ["Salı", "FTP-Patator 3.972; SSH-Patator 2.961; denenmiş 39", "6.972"],
                ["Çarşamba", "Hulk 158.449; GoldenEye 7.567; Slowloris 3.592; "
                 "Slowhttptest 1.730; denenmiş 5.718; Heartbleed 11", "177.067"],
                ["Perşembe", "Portscan 4.738; web brute force 73; XSS 18; SQLi 13; "
                 "denenmiş web 1.952; infiltration 36; denenmiş 45", "6.875"],
                ["Cuma", "DDoS 95.144; Portscan 1.572; Botnet 736; denenmiş 1.183",
                 "98.635"],
            ],
            [2.4 * cm, 9.6 * cm, 2.4 * cm],
        ),
        h2("3.3 Değerlendirme Popülasyonu"),
        p(
            "Her gün, ilgili CSV dosyasındaki tüm akışlar üzerinde değerlendirilir. "
            "Pazartesi, Perşembe ve Cuma günlerinde HTTP istekleri, beşli grup ve "
            "zaman damgası eşleşmesiyle akışlara bağlanır. HTTP isteği olmayan "
            "akışlar akış kararlarını korur ve metin kanıtı üretmez. Bu tasarım, "
            "dağıtımda görülecek popülasyona karşılık gelir; yalnızca HTTP taşıyan "
            "akışları değerlendirmek, botnet ve port tarama gibi sınıflarda yanlı "
            "bir tablo üretir."
        ),

        h1("4. YÖNTEM"),
        pipeline_figure(),
        h2("4.1 Akış Sınıflandırıcıları"),
        p(
            "Beş uzman model, CSE-CIC-IDS2018 kaynağının tekilleştirilmiş sürümünde "
            "ve sabit 1:3 pozitif:negatif oranıyla eğitilmiştir. DDoS için karar "
            "ağacı, DoS ve botnet ile infiltration için HistGradientBoosting, brute "
            "force için GradientBoosting kullanılır. Her model yalnızca kendi "
            "sınıfına karşı eğitilmiş ikili bir sınıflandırıcıdır."
        ),
        table(
            "Tablo 4.1: Akış artefaktları ve eğitim büyüklükleri.",
            ["Tür", "Artefakt", "Pozitif", "Negatif", "Kayıtlı eşik"],
            [
                ["DDoS", "ddos-dtree-dedup-pos1374", "1.374", "4.122", "0.9991"],
                ["DoS", "dos-histgb-dedup-pos1840", "1.840", "5.520", "0.6667"],
                ["Brute force", "brute_force-gb-dedup-pos942", "942", "2.826", "1.0000"],
                ["Botnet", "botnet-histgb-dedup-pos1431", "1.431", "4.293", "0.5000"],
                ["Infiltration", "infiltration-histgb-dedup-pos147", "147", "441", "0.3279"],
            ],
            [2.2 * cm, 6.2 * cm, 1.9 * cm, 1.9 * cm, 2.2 * cm],
        ),
        p(
            "Değerlendirmede, kayıtlı 2018 eşikleri yerine modelin ham olasılığında "
            "0.5 eşiği kullanılır. Bunun nedeni Bölüm 5.4'te ayrıntılandırılan "
            "kalibrasyon taşınması sorunudur: 2018 doğrulamasında uydurulan izotonik "
            "eşleme, 2017 puanlarını sıkıştırarak sıralamayı bozar."
        ),
        h2("4.2 HTTP Metin Modeli"),
        p(
            "EFE baseline-v6 [4], başlık seçeneği C ile kullanılır. Bir istek, "
            "(konum, ad, değer) üçlülerine ayrılır; her alan doğrusal modelle "
            "puanlanır ve istek puanı en yüksek alan puanı olarak alınır. Karar, "
            "doğrulama kümesinde %1 yanlış alarm için seçilmiş 1.2164 marj eşiğiyle "
            "verilir. Bir akışın metin puanı, isteklerinin en yüksek puanıdır."
        ),
        h2("4.3 Füzyon"),
        p(
            "Akış tarafında topluluk olasılığı, beş modelin en yüksek olasılığıdır; "
            "topluluk alarmı ise modellerin bireysel alarmlarının birleşimidir. "
            "Füzyon kararı, akış alarmı ile metin marj alarmının birleşimidir "
            "(OR-of-alarms). Ek olarak, olasılık düzeyinde gürültülü VEYA "
            "(noisy-OR) kolu raporlanır; ancak metin olasılıkları hedef dağılımda "
            "kalibre edilemediği için birincil karar kolu değildir."
        ),
        h2("4.4 Değerlendirme Protokolü"),
        p(
            "Protokol dört kurala dayanır. Birincisi, hiçbir eşik 2017 üzerinde "
            "ayarlanmamıştır; akış eşiği 0.5, metin eşiği EFE'nin kendi değeridir. "
            "İkincisi, metrikler akış düzeyinde ve günün tüm akışları üzerinden "
            "hesaplanır. Üçüncüsü, yanlış pozitif oranı yalnızca benign akışlar "
            "üzerinden ölçülür. Dördüncüsü, AUC günün tüm saldırı karışımına karşı "
            "raporlanır; bu nedenle bir uzmanın kendi sınıfı dışındaki AUC değeri "
            "model kalitesi göstergesi değildir."
        ),
        p(
            "Önemli bir sınırlama baştan belirtilmelidir: eşikler 2017'de "
            "ayarlanmamış olsa da model seçimi 2017 hacim taramasında yapılmıştır. "
            "Bu nedenle sonuçlar kör bir genelleme tahmini değil, bu model ailesinin "
            "CIC-IDS2017 üzerindeki üst sınırıdır."
        ),
        h2("4.5 Metrikler"),
        p(
            "Duyarlılık (recall), kesinlik (precision), F1 ve yanlış pozitif oranı "
            "(FPR) kullanılır. Recall, TP/(TP+FN); kesinlik, TP/(TP+FP); FPR, "
            "FP/(FP+TN) olarak tanımlanır. F1, kesinlik ve duyarlılığın harmonik "
            "ortalamasıdır."
        ),

        h1("5. BULGULAR"),
        h2("5.1 Gün Bazında Sonuçlar"),
        p(
            "Tablo 5.1, beş günün tam gün popülasyonundaki akış, metin ve füzyon "
            "sonuçlarını verir. Salı ve Çarşamba günlerinde HTTP isteği yoktur; bu "
            "günlerde metin uygulanmaz ve füzyon akış kararına eşittir."
        ),
        table(
            "Tablo 5.1: Gün bazında akış, metin ve füzyon sonuçları.",
            ["Gün", "Akış recall / FPR", "Akış F1", "Metin recall / FPR",
             "Füzyon recall / FPR", "Füzyon F1"],
            [
                ["Pazartesi", "0.000 / %2,31", "0.000", "0.000 / %0,04", "0.000 / %2,35", "0.000"],
                ["Salı", "0.416 / %2,27", "0.352", "—", "0.416 / %2,27", "0.352"],
                ["Çarşamba", "0.631 / %2,72", "0.754", "—", "0.631 / %2,72", "0.754"],
                ["Perşembe", "0.635 / %2,80", "0.476", "0.021 / %0,06", "0.654 / %2,86", "0.483"],
                ["Cuma", "0.996 / %2,55", "0.967", "0.000 / %0,07", "0.966 / %2,62", "0.966"],
            ],
            [2.0 * cm, 3.0 * cm, 1.6 * cm, 3.0 * cm, 3.2 * cm, 1.6 * cm],
        ),
        p(
            "Cuma günü neredeyse tüm saldırılar DDoS olduğu için akış recall değeri "
            "%99,6'ya ulaşır. Perşembe günü ise saldırıların %69'u port tarama, "
            "%30'u web saldırılarıdır; bu karışım, günün genel recall değerini "
            "aşağı çeker."
        ),
        h2("5.2 Saldırı Türüne Göre Tespit"),
        p(
            "Tablo 5.2, sınıf düzeyinde tespit oranlarını verir. Bu ayrıştırma, gün "
            "bazında görünen düşük recall değerlerinin hangi sınıflardan "
            "kaynaklandığını gösterir."
        ),
        table(
            "Tablo 5.2: Saldırı türüne göre tespit oranları.",
            ["Gün", "Etiket", "Akış", "Tespit", "Recall"],
            [
                ["Salı", "SSH-Patator", "2.961", "2.862", "%96,7"],
                ["Salı", "FTP-Patator", "3.972", "5", "%0,1"],
                ["Çarşamba", "DoS Slowloris", "3.592", "3.372", "%93,9"],
                ["Çarşamba", "DoS GoldenEye", "7.567", "6.826", "%90,2"],
                ["Çarşamba", "DoS Slowhttptest", "1.730", "1.525", "%88,2"],
                ["Çarşamba", "DoS Hulk", "158.449", "97.489", "%61,5"],
                ["Perşembe", "Infiltration - Portscan", "4.738", "4.255", "%89,8"],
                ["Perşembe", "Infiltration", "36", "28", "%77,8"],
                ["Perşembe", "Web, başarılı", "104", "101", "%97,1"],
                ["Perşembe", "Web, denenmiş", "1.952", "74", "%3,8"],
                ["Cuma", "DDoS", "95.144", "95.123", "%99,98"],
                ["Cuma", "Portscan", "1.572", "1.560", "%99,2"],
                ["Cuma", "Botnet", "736", "562", "%76,4"],
            ],
            [2.2 * cm, 5.4 * cm, 2.4 * cm, 2.2 * cm, 2.0 * cm],
        ),
        h2("5.3 Metin Modelinin Katkısı"),
        p(
            "Perşembe günü akış topluluğu web saldırılarının hiçbirini tespit "
            "etmez; bu sınıfın tespiti tamamen metin modeline aittir. Başarılı web "
            "saldırılarında (brute force, XSS, SQL enjeksiyonu) tespit oranı %97,1, "
            "denenmiş saldırılarda %3,8'dir. Metin modeli, akış modellerinin "
            "kaçırdığı 101 başarılı web saldırısını yakalar."
        ),
        p(
            "Metin modelinin katkısı yalnızca Perşembe ile sınırlı değildir: Cuma "
            "günü DDoS akışları için doğru biçimde sessiz kalır (recall %0, FPR "
            "%0,07). Bu davranış beklenen ve istenen davranıştır; HTTP değer modeli "
            "hacimsel sel tespiti için tasarlanmamıştır."
        ),
        h2("5.4 Eşik ve Kalibrasyon Analizi"),
        p(
            "İlk değerlendirme, artefaktlarda saklanan 2018 eşikleriyle yapıldığında "
            "DoS %13,6, SSH brute force %0 ve botnet %4,4 düzeyinde kaldı. Bunun "
            "nedeni modellerin sıralama gücünün olmaması değil, 2018 doğrulamasında "
            "uydurulan izotonik eşlemenin 2017 puanlarını sıkıştırmasıydı. Ham "
            "olasılıkta 0.5 eşiği kullanıldığında DoS %63,1'e, SSH brute force "
            "%96,7'ye, botnet tam gün popülasyonunda %76,4'e yükseldi."
        ),
        table(
            "Tablo 5.3: Kalibrasyonlu eşik ile ham 0.5 eşiğinin karşılaştırması.",
            ["Sınıf", "Kalibrasyonlu eşik", "Ham 0.5", "Fark"],
            [
                ["DoS (Çarşamba)", "%13,6", "%63,1", "+49,5 puan"],
                ["SSH brute force", "%0,0", "%96,7", "+96,7 puan"],
                ["Botnet (tam gün)", "%4,4 (HTTP alt kümesi)", "%76,4", "+72,0 puan"],
                ["DDoS", "%98,3", "%99,98", "+1,7 puan"],
            ],
            [4.2 * cm, 5.0 * cm, 3.2 * cm, 3.0 * cm],
        ),

        h1("6. TARTIŞMA"),
        h2("6.1 Popülasyon Etkisi"),
        p(
            "İlk denemede Pazartesi, Perşembe ve Cuma günleri yalnızca HTTP taşıyan "
            "akışlar üzerinde değerlendirildi. Bu alt küme, botnet ve port tarama "
            "gibi sınıflarda temsil edici değildir: Cuma günü 736 botnet akışının "
            "yalnızca 722'si, Perşembe günü 4.738 port tarama akışının yalnızca "
            "81'i HTTP taşıyordu. Tam gün popülasyonuna geçildiğinde botnet %4,4'ten "
            "%76,4'e, port tarama %0'dan %89,8'e yükseldi. Bu, modelin değil "
            "ölçümün değiştiğini gösterir."
        ),
        h2("6.2 Kalibrasyon ve Eşik Taşınması"),
        p(
            "İzotonik kalibratörler 2018 doğrulama puanlarına uydurulmuştur. 2017 "
            "puanları bu dağılımın dışında, çok daha küçük değerlerde kaldığı için "
            "kalibratör bunları sıfıra kırpmakta ve sıralamayı bozmaktadır. Ham "
            "olasılıkta 0.5 eşiği bu sorunu büyük ölçüde giderir; ancak ham eşikler "
            "de kaynak doğrulamasından türetildiğinde 2018'in aşırı özgüveni "
            "nedeniyle 1.0 veya sıfıra yakın değerlere düşmektedir. Bu nedenle "
            "eşiklerin hedef dağılımda değil, kaynak doğrulamada ve ham puan "
            "uzayında seçilmesi gerekir."
        ),
        h2("6.3 Denenmiş Saldırılar"),
        p(
            "Perşembe gününün genel recall değeri %65'tir; bunun nedeni web "
            "tespitinin zayıflığı değil, günün kompozisyonudur. Denenmiş web "
            "saldırıları günün saldırılarının %28'i, tüm kaçırmaların %79'udur. Bu "
            "akışlar tamamlanmamış isteklerdir ve çoğu, puanlanabilecek kötücül bir "
            "değer taşımaz. Başarılı web saldırılarında tespit %97,1'dir."
        ),
        h2("6.4 Literatürle Karşılaştırma"),
        p(
            "Bulgular, D'hooge ve arkadaşlarının [3] küme içi başarının kümeler "
            "arası başarıyı öngörmediği sonucuyla uyumludur. DDoS ve DoS aynı "
            "araçlarla üretildiği için aktarılır; brute force aynı Patator aracını "
            "kullanır ve SSH tarafında güçlü aktarım gösterir; botnet her iki kümede "
            "de ARES'tir, ancak recall düşer; infiltration 2018'de Nmap, 2017'de "
            "Metasploit kullanır ve port taramanın 2018 karşılığı yoktur. Web "
            "saldırıları akış düzeyinde ciddi biçimde bozulur; bu nedenle bu sınıfı "
            "HTTP modeli taşır."
        ),
        h2("6.5 Geçerlilik Tehditleri"),
        p(
            "Sonuçlar yorumlanırken dikkate alınması gereken altı tehdit vardır. "
            "Birincisi, model seçimi 2017 üzerinde yapılmıştır; sonuçlar bir üst "
            "sınırdır. İkincisi, birleşik yanlış alarm oranı %2,3–2,8 arasındadır ve "
            "dağıtım için yüksektir. Üçüncüsü, akış öznitelikleri CSV'den gelir; "
            "PCAP'ten yeniden çıkarılmamıştır. Dördüncüsü, metin olasılıkları EFE "
            "doğrulama dağılımında kalibre değildir. Beşincisi, FTP brute force "
            "2018'de yalnızca 46 benzersiz vektör sunar; öğrenilebilir bir sınıf "
            "değildir. Altıncısı, etiketler düzeltilmiş distrinet sürümüdür ve "
            "orijinal etiketlerle yapılan çalışmalarla karşılaştırma yaklaşıktır."
        ),

        h1("7. SONUÇ VE ÖNERİLER"),
        p(
            "Bu çalışma, 2018 üzerinde eğitilmiş beş akış uzmanını EFE HTTP değer "
            "modeliyle birleştirmiş ve CIC-IDS2017'nin tam gün popülasyonunda "
            "değerlendirmiştir. Ham 0.5 eşiği ve tam gün değerlendirmesi birlikte "
            "kullanıldığında DDoS %99,98, DoS %63,1, SSH brute force %96,7, port "
            "tarama %89,8–99,2, botnet %76,4 ve başarılı web saldırıları %97,1 "
            "düzeyinde tespit edilmektedir. Birleşik yanlış alarm oranı %2,3–2,8'dir."
        ),
        p(
            "Üç sonuç öne çıkar. Birincisi, iki temsil düzeyi birbirini tamamlar: "
            "akış modelleri ağ merkezli saldırıları, metin modeli uygulama katmanı "
            "saldırılarını yakalar. İkincisi, aktarım başarısızlıklarının önemli bir "
            "kısmı model kapasitesi değil, kalibrasyon ve popülasyon seçimi "
            "sorunudur. Üçüncüsü, FTP gibi bazı sınıflar mevcut kaynak veriyle "
            "öğrenilemez."
        ),
        p("Gelecek çalışmalar için öneriler şunlardır:"),
    ]
    for item in (
        "Protokol/port bazlı yönlendirme ile birleşik yanlış alarm oranının "
        "düşürülmesi.",
        "Eşiklerin kaynak doğrulamasında ve ham puan uzayında seçilmesi; hedef "
        "dağılımda ayar yapılmaması.",
        "FTP brute force için çeşitliliği yüksek yeni kayıtlar veya kaynak "
        "başına bağlantı hızı gibi toplulaştırılmış öznitelikler.",
        "Model seçiminin 2017'den bağımsız yapıldığı, ön kayıtlı bir protokolle "
        "kör test.",
        "CIC-DoS2017 ve CIC-DDoS2019 gibi hiç kullanılmamış hedef kümelerde "
        "değerlendirme.",
    ):
        story.append(bullet(item))

    story += [
        h1("KAYNAKÇA"),
        Paragraph(
            "[1] I. Sharafaldin, A. H. Lashkari, A. A. Ghorbani, “Toward Generating "
            "a New Intrusion Detection Dataset and Intrusion Traffic "
            "Characterization,” ICISSP, 2018.",
            REF,
        ),
        Paragraph(
            "[2] G. Engelen, V. Rimmer, W. Joosen, “Troubleshooting an Intrusion "
            "Detection Dataset: the CICIDS2017 Case Study,” IEEE Security and "
            "Privacy Workshops (WTMC), 2021.",
            REF,
        ),
        Paragraph(
            "[3] L. D'hooge, M. Verkerken, T. Wauters, F. De Turck, B. Volckaert, "
            "“Investigating Generalized Performance of Data-Constrained Supervised "
            "Machine Learning Models on Novel, Related Samples in Intrusion "
            "Detection,” Sensors, 23(4):1846, 2023.",
            REF,
        ),
        Paragraph(
            "[4] E. Sipahi, “Lorica HTTP değer modeli: baseline-v6,” proje içi "
            "teknik rapor, 2026.",
            REF,
        ),
        Paragraph(
            "[5] R. Sommer, V. Paxson, “Outside the Closed World: On Using Machine "
            "Learning for Network Intrusion Detection,” IEEE Symposium on Security "
            "and Privacy, 2010.",
            REF,
        ),

        h1("EK A. TEKRAR ÜRETİM"),
        pn(
            "Aşağıdaki komutlar, bir günün eşleştirilmiş ve tam gün verisini "
            "oluşturup değerlendirmeyi yeniden üretir."
        ),
        Paragraph(
            "python scripts/build_cic2017_fusion.py --pcap "
            "data/raw/cic-ids-2017/Thursday-WorkingHours.pcap<br/>"
            "--csv data/raw/cic-ids-2017/Infiltration-Webattacks-Thursday.csv<br/>"
            "--day 2017-07-06 --out data/processed/fusion/cic-ids-2017-thursday",
            ParagraphStyle("CodeBlock", fontName="TR", fontSize=8.5, leading=12,
                           backColor=colors.HexColor("#f7f7f7"), borderPadding=5,
                           spaceAfter=8),
        ),
        Paragraph(
            "python scripts/build_cic2017_flows_only.py --source-file "
            "Infiltration-Webattacks-Thursday.csv<br/>"
            "--day 2017-07-06 --paired-dir "
            "data/processed/fusion/cic-ids-2017-thursday<br/>"
            "--out data/processed/fusion/cic-ids-2017-thursday-full",
            ParagraphStyle("CodeBlock2", fontName="TR", fontSize=8.5, leading=12,
                           backColor=colors.HexColor("#f7f7f7"), borderPadding=5,
                           spaceAfter=8),
        ),
        Paragraph(
            "python scripts/run_fusion_eval.py --pair-dir "
            "data/processed/fusion/cic-ids-2017-thursday-full<br/>"
            "--score-space raw --raw-threshold 0.5 --flow-model "
            "[bes artefakt]<br/>"
            "--text-model data/processed/model/baseline-v6/model.joblib<br/>"
            "--calib-self-folds 5 --out "
            "reports/fusion/cic-ids-2017-thursday-full-raw05",
            ParagraphStyle("CodeBlock3", fontName="TR", fontSize=8.5, leading=12,
                           backColor=colors.HexColor("#f7f7f7"), borderPadding=5,
                           spaceAfter=8),
        ),

        h1("EK B. ARTEFAKTLAR"),
        pn(
            "Akış artefaktları runs/20261212-integration-scorers/ altında, günlük "
            "metrikler reports/fusion/cic-ids-2017-*-raw05/ altında, İngilizce "
            "rapor reports/fusion/integration-report-v3.md dosyasındadır."
        ),
    ]
    return story


def front_matter() -> list:
    return [
        h1("ÖZ"),
        p(
            "Bu rapor, CSE-CIC-IDS2018 üzerinde eğitilmiş beş ağ akışı "
            "sınıflandırıcısının EFE HTTP değer modeli baseline-v6 ile "
            "birleştirilmesini ve CIC-IDS2017'nin düzeltilmiş etiketli tam gün "
            "verisinde değerlendirilmesini sunar. Akış tarafı tüm akışları görür; "
            "metin tarafı yalnızca bir akışa ait HTTP isteklerini puanlar. "
            "Değerlendirmede hiçbir eşik 2017 üzerinde ayarlanmamış, akış kararları "
            "ham olasılıkta 0.5 sınırıyla verilmiştir. Sonuçlar DDoS için %99,98, "
            "DoS için %63,1, SSH brute force için %96,7, port tarama için "
            "%89,8–99,2, botnet için %76,4 ve başarılı web saldırıları için %97,1 "
            "tespit oranı göstermektedir. Sistemin birleşik yanlış alarm oranı "
            "%2,3–2,8 arasındadır. Bulgular, 2018 izotonik kalibratörlerinin 2017 "
            "puanlarını sıkıştırdığını ve aktarım başarısızlıklarının önemli bir "
            "kısmının model kapasitesinden değil kalibrasyon ile popülasyon "
            "seçiminden kaynaklandığını göstermektedir. FTP brute force ve tam "
            "gün dışı HTTP alt kümeleri veri kısıtı nedeniyle sınırlıdır."
        ),
        pn("Anahtar Kelimeler: saldırı tespiti, akış sınıflandırma, HTTP değer modeli, füzyon, CIC-IDS2017, genelleşme."),
        PageBreak(),
        h1("ABSTRACT"),
        p(
            "This report presents the fusion of five network-flow classifiers, "
            "trained on CSE-CIC-IDS2018, with EFE's HTTP value model baseline-v6, "
            "and evaluates the combined system on the corrected full-day "
            "CIC-IDS2017 data. The flow side observes every flow; the text side "
            "scores only the HTTP requests attached to a flow. No threshold is "
            "fitted on 2017: flow decisions use the raw probability at 0.5. The "
            "system detects 99.98% of DDoS, 63.1% of DoS, 96.7% of SSH brute "
            "force, 89.8–99.2% of port scans, 76.4% of botnet and 97.1% of "
            "successful web attacks. The union false-alarm rate is 2.3–2.8%. The "
            "results show that the 2018 isotonic calibrators compress 2017 scores "
            "and that a substantial part of the transfer loss comes from "
            "calibration and population choice rather than model capacity. FTP "
            "brute force and non-HTTP subsets remain data-limited."
        ),
        pn("Keywords: intrusion detection, flow classification, HTTP value model, fusion, CIC-IDS2017, generalization."),
        PageBreak(),
    ]


def main() -> int:
    OUTPUT.parent.mkdir(parents=True, exist_ok=True)
    doc = ThesisDoc(
        str(OUTPUT),
        pagesize=A4,
        title="Lorica — Akış ve HTTP Tabanlı Füzyon ile Saldırı Tespiti",
        author="Lorica",
    )
    story = cover() + front_matter() + toc() + content()
    doc.multiBuild(story)
    print(f"[done] {OUTPUT} ({OUTPUT.stat().st_size:,} bytes)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
