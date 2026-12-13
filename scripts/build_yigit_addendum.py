"""Build the YİĞİT appendix for the joint Lorica report.

The appendix uses the final operating point requested for the flow branch:
raw 0.5 thresholds, infiltration 0.997, and source aggregation (k=3 alarms in
60 s) only for DDoS, DoS and botnet. It is exported to DOCX and PDF, then merged
with the original joint report PDF.
"""
from __future__ import annotations

import subprocess
from pathlib import Path

import matplotlib
import matplotlib.pyplot as plt
from docx import Document
from docx.enum.table import WD_TABLE_ALIGNMENT
from docx.enum.text import WD_ALIGN_PARAGRAPH
from docx.oxml import OxmlElement
from docx.oxml.ns import qn
from docx.shared import Cm, Pt, RGBColor
from pypdf import PdfReader, PdfWriter

ROOT = Path(__file__).resolve().parents[1]
OUT_DIR = ROOT / "reports" / "fusion"
DOCX = OUT_DIR / "yigit_ekler.docx"
PDF = OUT_DIR / "yigit_ekler.pdf"
FIGURE = OUT_DIR / "yigit-ek-fpr.png"
ORIGINAL = Path(r"C:\Users\yigit\Desktop\Lorica-Proje-Raporu.pdf")
MERGED = OUT_DIR / "Lorica-Proje-Raporu-guncel.pdf"
SOFFICE = Path(
    r"C:\Users\yigit\.lmstudio\extensions\frameworks"
    r"\office-document-processor-win-x86_64-avx2-1.0.0"
    r"\LibreOffice\program\soffice.exe"
)

NAVY = RGBColor(0x1F, 0x38, 0x64)
BLUE = RGBColor(0x2E, 0x5C, 0x8A)
DARK = RGBColor(0x1A, 0x1A, 0x1A)
GRAY = RGBColor(0x59, 0x59, 0x59)

# ---------------------------------------------------------------------------
# Figure: raw baseline vs final operating point
# ---------------------------------------------------------------------------
def build_figure() -> None:
    days = ["Pzt", "Sal", "Çar", "Per", "Cum"]
    raw_fpr = [2.31, 2.27, 2.72, 2.80, 2.55]
    final_fpr = [1.21, 1.38, 1.34, 1.80, 1.52]
    raw_recall = [0.0, 41.6, 63.1, 63.5, 99.6]
    final_recall = [0.0, 41.4, 60.7, 58.7, 99.0]

    matplotlib.rcParams.update(
        {
            "font.family": "serif",
            "font.serif": ["Times New Roman", "DejaVu Serif"],
            "font.size": 10,
            "axes.edgecolor": "#444444",
            "axes.linewidth": 0.8,
        }
    )
    fig, axes = plt.subplots(1, 2, figsize=(10.0, 3.6), dpi=200)
    x = range(len(days))
    width = 0.36

    ax = axes[0]
    ax.bar([i - width / 2 for i in x], raw_fpr, width, label="Ham 0,5", color="#9DB4D6")
    ax.bar([i + width / 2 for i in x], final_fpr, width, label="Nihai", color="#1F3864")
    ax.set_title("Yanlış alarm oranı (flow, %)", fontsize=11, pad=8)
    ax.set_xticks(list(x), days)
    ax.set_ylim(0, 3.2)
    ax.set_ylabel("%")
    ax.legend(frameon=False, fontsize=8, loc="upper right")
    ax.grid(axis="y", color="#DDDDDD", linewidth=0.6)
    ax.set_axisbelow(True)

    ax = axes[1]
    ax.bar([i - width / 2 for i in x], raw_recall, width, label="Ham 0,5", color="#9DB4D6")
    ax.bar([i + width / 2 for i in x], final_recall, width, label="Nihai", color="#1F3864")
    ax.set_title("Tespit oranı (flow, %)", fontsize=11, pad=8)
    ax.set_xticks(list(x), days)
    ax.set_ylim(0, 108)
    ax.set_ylabel("%")
    ax.legend(frameon=False, fontsize=8, loc="lower right")
    ax.grid(axis="y", color="#DDDDDD", linewidth=0.6)
    ax.set_axisbelow(True)

    fig.tight_layout()
    fig.savefig(FIGURE, bbox_inches="tight")
    plt.close(fig)


# ---------------------------------------------------------------------------
# DOCX helpers
# ---------------------------------------------------------------------------
doc = Document()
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


def p(text: str = "", *, align=None, bold=False, italic=False, size=None, space_after=None, color=None):
    para = doc.add_paragraph()
    run = para.add_run(text)
    run.bold = bold
    run.italic = italic
    if size:
        run.font.size = Pt(size)
    if color is not None:
        run.font.color.rgb = color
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


def figure(path: Path, caption: str, width_cm: float = 15.5):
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
    # Keep rows intact and repeat the header on page breaks.
    for r_idx, row in enumerate(table.rows):
        tr_pr = row._tr.get_or_add_trPr()
        cant_split = OxmlElement("w:cantSplit")
        tr_pr.append(cant_split)
        if r_idx == 0:
            header = OxmlElement("w:tblHeader")
            tr_pr.append(header)
    if widths:
        for row in table.rows:
            for i, width in enumerate(widths):
                row.cells[i].width = Cm(width)
    doc.add_paragraph().paragraph_format.space_after = Pt(2)
    return table


def add_page_number_footer():
    footer = section.footer
    para = footer.paragraphs[0]
    para.alignment = WD_ALIGN_PARAGRAPH.CENTER
    run = para.add_run("Ek A · Sayfa ")
    run.font.size = Pt(9)
    run.font.color.rgb = GRAY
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

build_figure()

# ---------------------------------------------------------------------------
# Title page
# ---------------------------------------------------------------------------
for _ in range(3):
    p("")
p("EK A", align=WD_ALIGN_PARAGRAPH.CENTER, bold=True, size=30, color=NAVY)
p("YİĞİT AKIŞ KATMANI", align=WD_ALIGN_PARAGRAPH.CENTER, bold=True, size=20, color=NAVY)
p("Nihai İşletim Noktası ve Tamamlayıcı Tablolar", align=WD_ALIGN_PARAGRAPH.CENTER, size=14)
for _ in range(2):
    p("")
p(
    "Bu ek, Lorica proje raporunun 3.3.8, 4.5 ve 5.4 bölümlerini tamamlar. "
    "Akış katmanının nihai işletim noktasını, sınıf bazında sonuçları ve "
    "tekrar üretilebilirlik bilgilerini tek yerde toplar.",
    align=WD_ALIGN_PARAGRAPH.CENTER,
)
for _ in range(4):
    p("")
p("Lorica · YİĞİT hattı", align=WD_ALIGN_PARAGRAPH.CENTER, bold=True)
p("Aralık 2026", align=WD_ALIGN_PARAGRAPH.CENTER, color=GRAY)
doc.add_page_break()

# ---------------------------------------------------------------------------
# A.1
# ---------------------------------------------------------------------------
h1("A.1. Kapsam ve Düzeltme Notu")
p(
    "Ana raporun 5.4 ve 6.2 bölümlerinde akış katmanı için verilen %2,3–2,9 "
    "yanlış alarm aralığı, botnet için %76,4 ve port tarama için %89,8–99,2 "
    "değerleri ham 0,5 baseline'a aittir. Bu ek, nihai işletim noktasını ayrı "
    "tanımlar ve tüm YİĞİT sonuçlarını bu noktada yeniden verir."
)
p(
    "Nihai işletim noktası üç bileşenden oluşur. Birincisi, beş uzmanın ham "
    "olasılığında 0,5 sınırıdır; hiçbir eşik 2017 üzerinde ayarlanmamıştır. "
    "İkincisi, infiltration uzmanı için 2018 doğrulamasından gelen 0,997 "
    "eşiğidir. Üçüncüsü, yalnızca DDoS, DoS ve botnet alarmlarına uygulanan "
    "kaynak bazlı agregasyondur: aynı kaynaktan 60 saniye içinde en az üç alarm "
    "yoksa alarm tutulmaz. Brute force, infiltration ve port tarama bu kuralın "
    "dışındadır."
)
p(
    "Bu yapılandırmada günlük akış FPR'si %1,21–1,80, füzyon FPR'si "
    "%1,25–1,86 aralığındadır. DDoS %99,98, DoS %60,7, SSH brute force %96,7, "
    "port tarama %83,9–96,4, botnet %2,2 düzeyinde tespit edilir. Web "
    "saldırılarında akış uzmanları zayıftır; başarılı XSS ve SQL enjeksiyonu "
    "örneklerinin %93,5'i HTTP katmanından gelir."
)

h1("A.2. YİĞİT Katkıları")
for item in (
    "CSE-CIC-IDS2018 üzerinde beş saldırı türü uzmanı: DDoS, DoS, brute force, botnet, infiltration.",
    "2018 → 2017 sıfır-atış transferi; LODO çöküşünün ve hacim etkisinin ayrıştırılması.",
    "Ham olasılık ve 0,5 sınırına dönüş; 2018 isotonic kalibratörünün taşınmaması.",
    "Tam gün popülasyonu üzerinde değerlendirme; botnet ve port taramanın HTTP alt kümesinde görünmemesinin düzeltilmesi.",
    "Akış ve HTTP alarmlarının OR kuralıyla füzyonu; olay sözleşmesi ve değerlendirme hattı.",
    "Yalnızca DDoS/DoS/botnet için kaynak bazlı agregasyon; yanlış alarmın %2,3–2,9'dan %1,2–1,8'e indirilmesi.",
):
    bullet(item)

# ---------------------------------------------------------------------------
# A.3 day table
# ---------------------------------------------------------------------------
doc.add_page_break()
h1("A.3. Nihai İşletim Noktası: Gün Bazında")
p(
    "Çizelge A.1, nihai yapılandırmada gün bazında akış ve füzyon sonuçlarını "
    "verir. Pazartesi günü saldırı yoktur; bu gün yalnızca yanlış alarm ölçümü "
    "için kullanılır."
)
table_caption("Çizelge A.1. Nihai işletim noktasında gün bazında sonuçlar")
add_table(
    ["Gün", "Akış", "Saldırı", "Flow R / FPR", "Fusion R / FPR", "Fusion F1"],
    [
        ["Pazartesi", "350.405", "0", "0,0 / %1,21", "0,0 / %1,25", "0,000"],
        ["Salı", "296.842", "6.972", "41,4 / %1,38", "41,4 / %1,38", "0,416"],
        ["Çarşamba", "459.363", "177.067", "60,7 / %1,34", "60,7 / %1,34", "0,745"],
        ["Perşembe", "259.882", "6.875", "58,7 / %1,80", "60,7 / %1,86", "0,530"],
        ["Cuma", "346.315", "98.635", "99,0 / %1,52", "99,0 / %1,58", "0,976"],
    ],
    widths=[2.4, 2.6, 2.4, 3.0, 3.0, 2.0],
)
p(
    "Salı ve Çarşamba günlerinde HTTP isteği yoktur; bu günlerde füzyon akış "
    "kararına eşittir. Perşembe günü HTTP katmanı, başarılı web saldırılarını "
    "ekleyerek füzyon recall'ını %58,7'den %60,7'ye çıkarır."
)

# ---------------------------------------------------------------------------
# A.4 class table
# ---------------------------------------------------------------------------
doc.add_page_break()
h1("A.4. Nihai İşletim Noktası: Sınıf Bazında")
p(
    "Çizelge A.2, saldırı türüne göre tespit oranlarını verir. Oranlar akış "
    "düzeyindedir; web satırları füzyon kararına aittir. FTP brute force, 2018 "
    "kaynağında tekilleştirme sonrası yalnızca 46 farklı vektör sunduğu için "
    "öğrenilememiştir."
)
table_caption("Çizelge A.2. Nihai işletim noktasında sınıf bazında tespit")
add_table(
    ["Gün", "Sınıf", "Akış", "Tespit"],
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
    widths=[2.6, 6.9, 3.0, 3.0],
)

# ---------------------------------------------------------------------------
# A.5 operating points
# ---------------------------------------------------------------------------
doc.add_page_break()
h1("A.5. Üç İşletim Noktası")
p(
    "Çizelge A.3, ham baseline, yalnız infiltration eşiği ve nihai agregasyon "
    "adımlarını karşılaştırır. Değerler akış dalına aittir; füzyon FPR'si "
    "Perşembe ve Cuma günlerinde 0,06–0,08 puan daha yüksektir."
)
table_caption("Çizelge A.3. İşletim noktalarına göre akış sonuçları")
add_table(
    ["Konfigürasyon", "Flow FPR", "Cuma recall", "Perşembe recall", "Not"],
    [
        ["0,5 · tüm uzmanlar", "%2,27–2,80", "%99,6", "%63,5", "Ham baseline"],
        ["+ infiltration 0,997", "%1,40–2,12", "%99,1", "—", "Eşik düzeltmesi"],
        ["+ k=3/60 sn (DDoS/DoS/botnet)", "%1,21–1,80", "%99,0", "%58,7", "Nihai"],
    ],
    widths=[4.8, 3.2, 2.7, 2.7, 2.0],
)
p(
    "Agregasyonun bedeli seyrek saldırılarda görülür: Slowloris %93,9'dan "
    "%38,6'ya, Slowhttptest %88,2'den %53,4'e, botnet %76,4'ten %2,2'ye iner. "
    "Buna karşılık DDoS, SSH ve port tarama neredeyse korunur; günlük FPR "
    "yaklaşık yarıya düşer."
)
figure(FIGURE, "Şekil A.1. Ham baseline ve nihai işletim noktası: günlük FPR ve recall")

# ---------------------------------------------------------------------------
# A.6 model cards
# ---------------------------------------------------------------------------
doc.add_page_break()
h1("A.6. Uzman Model Kartları")
p(
    "Beş uzman, 2018 kaynağının tekilleştirilmiş sürümünde ve sabit 1:3 "
    "pozitif:negatif oranıyla eğitilmiştir. Seed 42'dir. Stored threshold, 2018 "
    "doğrulamasının en iyi F1 değeridir ve yalnızca referans içindir; nihai "
    "değerlendirme ham 0,5 (infiltration 0,997) kullanır."
)
table_caption("Çizelge A.4. Uzman model kartları")
add_table(
    ["Tür", "2018 günü", "Model", "Poz / Neg", "Stored eşik", "2017 AUC"],
    [
        ["DDoS", "20–21 Şubat", "Karar ağacı", "1.374 / 4.122", "0,9991", "0,9997"],
        ["DoS", "15–16 Şubat", "HistGB", "1.840 / 5.520", "0,6667", "0,9751"],
        ["Brute force", "14 Şubat", "GB", "942 / 2.826", "1,0000", "0,9518"],
        ["Botnet", "2 Mart", "HistGB", "1.431 / 4.293", "0,5000", "0,7552"],
        ["Infiltration", "28 Şubat–1 Mart", "HistGB", "147 / 441", "0,3279", "0,9646"],
    ],
    widths=[2.2, 3.0, 4.0, 2.6, 2.0, 2.0],
)

# ---------------------------------------------------------------------------
# A.7 selection / transfer
# ---------------------------------------------------------------------------
doc.add_page_break()
h1("A.7. Model Seçimi ve Eşik Transferi")
p(
    "Uzmanlar, 2017 hacim taramasındaki AUC'ye göre seçilmiştir; bu nedenle "
    "sonuçlar kör bir genelleme değil, bu model ailesi için üst sınırdır. "
    "Çizelge A.5, tür başına en iyi bütçeyi ve 2018 eşiğinin 2017'deki F1'ini "
    "gösterir. DDoS dışındaki uzmanlarda 2018 eşiği transfer olmamaktadır."
)
table_caption("Çizelge A.5. Model/hacim seçimi ve eşik transferi")
add_table(
    ["Tür", "Bütçe", "Model", "2017 AUC", "2018 eşik F1", "Teşhis"],
    [
        ["DDoS", "%0,1", "Karar ağacı", "0,9997", "0,998", "Transfer oluyor"],
        ["DoS", "%0,1", "HistGB", "0,9751", "0,231", "Eşik çok yüksek"],
        ["Brute force", "%1", "GB", "0,9518", "0,000", "Hiç alarm yok"],
        ["Botnet", "%1", "HistGB", "0,7552", "0,350", "Kısmi transfer"],
        ["Infiltration", "%1", "HistGB", "0,9646", "0,179", "Muhafazakâr"],
    ],
    widths=[2.2, 1.8, 4.0, 2.4, 2.4, 2.7],
)

# ---------------------------------------------------------------------------
# A.8 fusion evidence
# ---------------------------------------------------------------------------
doc.add_page_break()
h1("A.8. Füzyon Kanıtı")
p(
    "İki katman aynı hataları yapmaz. Perşembe günü akış uzmanları başarılı web "
    "saldırılarının 9/104'ünü (%8,7) yakalarken HTTP katmanı 101/104'ünü "
    "(%97,1) yakalar. Cuma günü HTTP katmanı sessiz kalırken akış uzmanları "
    "DDoS'un %99,98'ini bulur. Bu nedenle füzyon, tek bir modelin recall'ını "
    "şişirmek yerine kapsama alanını genişletir."
)
table_caption("Çizelge A.6. Katmanların tamamlayıcılığı")
add_table(
    ["Gün / saldırı", "Örnek", "Akış katmanı", "HTTP / füzyon"],
    [
        ["Perşembe / başarılı web", "104", "9 (%8,7)", "101 (%97,1)"],
        ["Perşembe / XSS + SQLi", "31", "0 (%0,0)", "29 (%93,5)"],
        ["Perşembe / web brute", "73", "0 (%0,0)", "72 (%98,6)*"],
        ["Cuma / DDoS", "95.144", "95.122 (%99,98)", "0 (HTTP sessiz)"],
        ["Salı–Çarşamba", "6.972 / 177.067", "%41,4 / %60,7", "HTTP yok"],
    ],
    widths=[3.8, 2.6, 4.3, 4.8],
)
p(
    "* Web brute force tespiti büyük ölçüde giriş formundaki username=admin "
    "değerine dayanır. Bu değer üç günün hiçbir normal isteğinde yoktur; gerçek "
    "bir sitede her yönetici girişi aynı alarmı verebilir. Bu nedenle web "
    "brute force ayrı ve bu açıklamayla raporlanmalıdır. XSS ve SQL enjeksiyonu "
    "için düzeltilmiş başarılı web ölçüsü 29/31 = %93,5'tir."
)

# ---------------------------------------------------------------------------
# A.9 limitations
# ---------------------------------------------------------------------------
doc.add_page_break()
h1("A.9. Sınırlılıklar ve Gelecek Çalışmalar")
for item in (
    "Model seçimi 2017 hacim taramasına dayanır; sonuçlar üst sınırdır, kör genelleme değildir.",
    "Akış öznitelikleri düzeltilmiş CSV'den gelir; PCAP yalnızca HTTP istekleri için kullanılmıştır.",
    "Agregasyon yalnızca DDoS/DoS/botnet için uygulanır; botnet %2,2, Slowloris %38,6 ve Slowhttptest %53,4 ile bedel öder.",
    "Brute force agregasyona dahil değildir; SSH dışı FTP brute force veri kısıtı nedeniyle %0'dadır.",
    "Metin olasılıkları hedef dağılımda kalibre değildir; füzyon OR-of-alarms olarak raporlanır.",
    "Akış tarafında tek seed (42) ve tek eğitim vardır; günler arası varyans ölçülmemiştir.",
    "Uçtan uca PCAP→CICFlowMeter→karar gecikmesi ölçülmemiştir.",
):
    bullet(item)
p(
    "Sonraki adım, protokol/port bazlı yönlendirme ve sınıf başına eşik "
    "politikasıdır. Botnet ve FTP için daha çeşitli 2018 kayıtları; gerçek "
    "zamanlı akış kapatma ve kuyruk yönetimi de tamamlayıcı çalışmalardır."
)

# ---------------------------------------------------------------------------
# References
# ---------------------------------------------------------------------------
h1("A.10. Kaynaklar")
refs = [
    "[1] I. Sharafaldin, A. H. Lashkari, A. A. Ghorbani, “Toward Generating a New Intrusion Detection Dataset and Intrusion Traffic Characterization,” ICISSP, 2018.",
    "[2] G. Engelen, V. Rimmer, W. Joosen, “Troubleshooting an Intrusion Detection Dataset: the CICIDS2017 Case Study,” IEEE Security and Privacy Workshops (WTMC), 2021.",
    "[3] N. Moustafa, J. Slay, “UNSW-NB15: a Comprehensive Data Set for Network Intrusion Detection Systems,” MilCIS, 2015.",
    "[4] Canadian Institute for Cybersecurity, “CSE-CIC-IDS2018 Dataset,” University of New Brunswick.",
    "[5] L. Breiman, “Random Forests,” Machine Learning, vol. 45, pp. 5–32, 2001.",
    "[6] J. H. Friedman, “Greedy Function Approximation: A Gradient Boosting Machine,” Annals of Statistics, vol. 29, no. 5, 2001.",
    "[7] A. Niculescu-Mizil, R. Caruana, “Predicting Good Probabilities with Supervised Learning,” ICML, 2005.",
    "[8] H. He, E. A. Garcia, “Learning from Imbalanced Data,” IEEE TKDE, vol. 21, no. 9, 2009.",
    "[9] J. Gama, I. Žliobaitė, A. Bifet, M. Pechenizkiy, A. Bouchachia, “A Survey on Concept Drift Adaptation,” ACM Computing Surveys, vol. 46, no. 4, 2014.",
]
for ref in refs:
    para = doc.add_paragraph()
    para.paragraph_format.left_indent = Cm(0.8)
    para.paragraph_format.first_line_indent = Cm(-0.8)
    para.paragraph_format.line_spacing = 1.0
    run = para.add_run(ref)
    run.font.size = Pt(10)

doc.core_properties.title = "Ek A — YİĞİT Akış Katmanı"
doc.core_properties.author = "Lorica · YİĞİT"
OUT_DIR.mkdir(parents=True, exist_ok=True)
doc.save(DOCX)
print(f"[docx] {DOCX}")

# ---------------------------------------------------------------------------
# DOCX -> PDF
# ---------------------------------------------------------------------------
profile = Path(r"C:\Users\yigit\AppData\Local\Temp\opencode\lo-profile-addendum")
profile.mkdir(parents=True, exist_ok=True)
subprocess.run(
    [
        str(SOFFICE),
        f"-env:UserInstallation=file:///{profile.as_posix()}",
        "--headless",
        "--norestore",
        "--convert-to",
        "pdf",
        "--outdir",
        str(OUT_DIR),
        str(DOCX),
    ],
    check=True,
)
print(f"[pdf] {PDF}")

# ---------------------------------------------------------------------------
# Merge original + appendix
# ---------------------------------------------------------------------------
writer = PdfWriter()
for source in (ORIGINAL, PDF):
    reader = PdfReader(str(source))
    for page in reader.pages:
        writer.add_page(page)
with MERGED.open("wb") as handle:
    writer.write(handle)
print(f"[merged] {MERGED} ({len(PdfReader(str(MERGED)).pages)} pages)")
