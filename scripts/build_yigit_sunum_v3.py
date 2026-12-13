"""Build a detailed deck on per-attack-type models and the flow + HTTP fusion.

Only two topics: (1) the five attack-type specialists, (2) the fusion experiment.
"""
from __future__ import annotations

from pathlib import Path

from pptx import Presentation
from pptx.dml.color import RGBColor
from pptx.enum.shapes import MSO_SHAPE
from pptx.enum.text import MSO_ANCHOR, PP_ALIGN
from pptx.util import Inches, Pt

ROOT = Path(__file__).resolve().parents[1]
OUT = ROOT / "sunum" / "yigit_sunum_v3.pptx"
FPR_PLOT = ROOT / "sunum" / "fpr-operating-point-tr.png"

# ---------------------------------------------------------------- palette
NAVY = RGBColor(0x14, 0x2B, 0x4F)
BLUE = RGBColor(0x2E, 0x5C, 0x8A)
STEEL = RGBColor(0x5B, 0x7F, 0xB5)
SKY = RGBColor(0x9D, 0xB4, 0xD6)
LIGHT = RGBColor(0xEE, 0xF3, 0xF9)
PALE = RGBColor(0xF7, 0xF9, 0xFC)
BORDER = RGBColor(0xD8, 0xE2, 0xEF)
DARK = RGBColor(0x1A, 0x1A, 0x1A)
GRAY = RGBColor(0x5A, 0x6B, 0x80)
TEAL = RGBColor(0x1F, 0x7A, 0x6B)
TEAL_LIGHT = RGBColor(0xE6, 0xF2, 0xEF)
AMBER = RGBColor(0xB9, 0x77, 0x0E)
AMBER_LIGHT = RGBColor(0xFB, 0xF1, 0xE2)
RED = RGBColor(0xA3, 0x3B, 0x32)
RED_LIGHT = RGBColor(0xF9, 0xE9, 0xE7)
GREEN = RGBColor(0x2E, 0x7D, 0x4F)
GREEN_LIGHT = RGBColor(0xE8, 0xF3, 0xEC)
WHITE = RGBColor(0xFF, 0xFF, 0xFF)

FONT = "Arial"

prs = Presentation()
prs.slide_width = Inches(13.333)
prs.slide_height = Inches(7.5)
BLANK = prs.slide_layouts[6]


# ---------------------------------------------------------------- helpers
def _set_spacing(run, value: int) -> None:
    run.font._element.set("spc", str(value))


def rect(slide, x, y, w, h, fill, *, line=None, radius=None):
    kind = MSO_SHAPE.ROUNDED_RECTANGLE if radius is not None else MSO_SHAPE.RECTANGLE
    shape = slide.shapes.add_shape(kind, Inches(x), Inches(y), Inches(w), Inches(h))
    shape.fill.solid()
    shape.fill.fore_color.rgb = fill
    if line is None:
        shape.line.fill.background()
    else:
        shape.line.color.rgb = line
        shape.line.width = Pt(0.75)
    if radius is not None:
        shape.adjustments[0] = radius
    shape.shadow.inherit = False
    return shape


def tb(slide, x, y, w, h, value, *, size=14, bold=False, color=DARK,
       align=PP_ALIGN.LEFT, anchor=MSO_ANCHOR.TOP, spacing=1.0, italic=False):
    box = slide.shapes.add_textbox(Inches(x), Inches(y), Inches(w), Inches(h))
    frame = box.text_frame
    frame.word_wrap = True
    frame.margin_left = 0
    frame.margin_right = 0
    frame.margin_top = 0
    frame.margin_bottom = 0
    frame.vertical_anchor = anchor
    para = frame.paragraphs[0]
    para.alignment = align
    para.line_spacing = spacing
    run = para.add_run()
    run.text = value
    run.font.size = Pt(size)
    run.font.bold = bold
    run.font.italic = italic
    run.font.color.rgb = color
    run.font.name = FONT
    return box


def rich(slide, x, y, w, h, parts, *, size=14, color=DARK, align=PP_ALIGN.LEFT,
         spacing=1.0, anchor=MSO_ANCHOR.TOP):
    """parts: list of (text, bold, color) for one paragraph."""
    box = slide.shapes.add_textbox(Inches(x), Inches(y), Inches(w), Inches(h))
    frame = box.text_frame
    frame.word_wrap = True
    frame.margin_left = 0
    frame.margin_right = 0
    frame.margin_top = 0
    frame.margin_bottom = 0
    frame.vertical_anchor = anchor
    para = frame.paragraphs[0]
    para.alignment = align
    para.line_spacing = spacing
    for value, bold, fill in parts:
        run = para.add_run()
        run.text = value
        run.font.size = Pt(size)
        run.font.bold = bold
        run.font.color.rgb = fill
        run.font.name = FONT
    return box


def bullets(slide, x, y, w, h, items, *, size=13, color=DARK, gap=7,
            bullet_color=BLUE, spacing=1.04):
    box = slide.shapes.add_textbox(Inches(x), Inches(y), Inches(w), Inches(h))
    frame = box.text_frame
    frame.word_wrap = True
    frame.margin_left = 0
    frame.margin_right = 0
    frame.margin_top = 0
    frame.margin_bottom = 0
    for i, item in enumerate(items):
        para = frame.paragraphs[0] if i == 0 else frame.add_paragraph()
        para.space_after = Pt(gap)
        para.line_spacing = spacing
        dot = para.add_run()
        dot.text = "•  "
        dot.font.size = Pt(size)
        dot.font.color.rgb = bullet_color
        dot.font.name = FONT
        for j, part in enumerate(item.split("**")):
            if not part:
                continue
            run = para.add_run()
            run.text = part
            run.font.size = Pt(size)
            run.font.bold = j % 2 == 1
            run.font.color.rgb = color
            run.font.name = FONT
    return box


def tag(slide, x, y, w, h, label, fill, *, color=WHITE, size=9, bold=True):
    shape = rect(slide, x, y, w, h, fill, radius=0.5)
    frame = shape.text_frame
    frame.word_wrap = False
    frame.margin_left = 0
    frame.margin_right = 0
    frame.margin_top = 0
    frame.margin_bottom = 0
    frame.vertical_anchor = MSO_ANCHOR.MIDDLE
    para = frame.paragraphs[0]
    para.alignment = PP_ALIGN.CENTER
    run = para.add_run()
    run.text = label
    run.font.size = Pt(size)
    run.font.bold = bold
    run.font.color.rgb = color
    run.font.name = FONT
    _set_spacing(run, 60)
    return shape


def chip(slide, x, y, w, h, label, *, fill=LIGHT, color=BLUE, size=10, bold=True):
    shape = rect(slide, x, y, w, h, fill, line=BORDER, radius=0.25)
    frame = shape.text_frame
    frame.margin_left = 0
    frame.margin_right = 0
    frame.margin_top = 0
    frame.margin_bottom = 0
    frame.vertical_anchor = MSO_ANCHOR.MIDDLE
    para = frame.paragraphs[0]
    para.alignment = PP_ALIGN.CENTER
    run = para.add_run()
    run.text = label
    run.font.size = Pt(size)
    run.font.bold = bold
    run.font.color.rgb = color
    run.font.name = FONT
    return shape


def notes(slide, value: str) -> None:
    slide.notes_slide.notes_text_frame.text = value


def add_slide(kicker: str, title: str, *, source: str | None = None):
    slide = prs.slides.add_slide(BLANK)
    rect(slide, 0, 0, 13.333, 0.09, NAVY)
    k = tb(slide, 0.75, 0.36, 11.8, 0.26, kicker.upper(), size=9.5, bold=True, color=BLUE)
    for run in k.text_frame.paragraphs[0].runs:
        _set_spacing(run, 150)
    tb(slide, 0.75, 0.64, 11.9, 0.58, title, size=25, bold=True, color=NAVY)
    rect(slide, 0.75, 1.33, 11.83, 0.022, NAVY)
    rect(slide, 0.75, 7.12, 11.83, 0.012, BORDER)
    tb(slide, 0.75, 7.19, 7.6, 0.2, "Lorica · YİĞİT hattı", size=8.5, color=GRAY)
    if source:
        tb(slide, 4.2, 7.19, 7.4, 0.2, source, size=8, color=GRAY)
    tb(slide, 12.05, 7.17, 0.55, 0.22, str(len(prs.slides)), size=9, bold=True,
       color=NAVY, align=PP_ALIGN.RIGHT)
    return slide


def section(number: str, title: str, lead: str, items: list[str], note: str):
    slide = prs.slides.add_slide(BLANK)
    rect(slide, 0, 0, 13.333, 7.5, NAVY)
    rect(slide, 0, 0, 0.18, 7.5, STEEL)
    tb(slide, 0.95, 1.15, 2.0, 1.4, number, size=76, bold=True, color=RGBColor(0x3D, 0x5D, 0x8C))
    tb(slide, 2.65, 1.42, 9.7, 0.9, title, size=36, bold=True, color=WHITE)
    tb(slide, 2.68, 2.45, 9.3, 1.05, lead, size=16, color=RGBColor(0xD5, 0xDF, 0xEE),
       spacing=1.12)
    y = 3.95
    for i, item in enumerate(items, start=1):
        tb(slide, 2.68, y, 0.45, 0.3, f"0{i}", size=11, bold=True, color=SKY)
        tb(slide, 3.2, y - 0.02, 8.9, 0.35, item, size=15, color=WHITE)
        y += 0.62
    rect(slide, 2.68, 6.55, 9.6, 0.012, RGBColor(0x3D, 0x5D, 0x8C))
    tb(slide, 2.68, 6.7, 9.3, 0.3, "YİĞİT hattı · Lorica", size=9,
       color=RGBColor(0x9D, 0xB4, 0xD6))
    notes(slide, note)
    return slide


def data_table(slide, headers, rows, x, y, w, widths, *, font=11.5, header_font=10.5,
               row_h=0.46, header_h=0.42, align=None, bold_col0=True,
               cell_colors=None, cell_fills=None, first_col_color=NAVY,
               header_fill=NAVY, right_cols=()):
    n_rows = len(rows) + 1
    n_cols = len(headers)
    shape = slide.shapes.add_table(n_rows, n_cols, Inches(x), Inches(y),
                                   Inches(w), Inches(header_h + row_h * len(rows)))
    tbl = shape.table
    tbl.first_row = True
    tbl.horz_banding = False
    tbl.rows[0].height = Inches(header_h)
    for i, width in enumerate(widths):
        tbl.columns[i].width = Inches(width)
    for r in range(1, n_rows):
        tbl.rows[r].height = Inches(row_h)

    align = align or [PP_ALIGN.LEFT] + [PP_ALIGN.CENTER] * (n_cols - 1)
    for c, head in enumerate(headers):
        cell = tbl.cell(0, c)
        cell.text = head
        cell.fill.solid()
        cell.fill.fore_color.rgb = header_fill
        cell.margin_left = Inches(0.08)
        cell.margin_right = Inches(0.08)
        cell.margin_top = Inches(0.03)
        cell.margin_bottom = Inches(0.03)
        cell.vertical_anchor = MSO_ANCHOR.MIDDLE
        for para in cell.text_frame.paragraphs:
            para.alignment = align[c]
            for run in para.runs:
                run.font.size = Pt(header_font)
                run.font.bold = True
                run.font.color.rgb = WHITE
                run.font.name = FONT

    for r, row in enumerate(rows, start=1):
        for c, value in enumerate(row):
            cell = tbl.cell(r, c)
            cell.text = str(value)
            cell.fill.solid()
            fill = LIGHT if r % 2 == 0 else WHITE
            if cell_fills and (r, c) in cell_fills:
                fill = cell_fills[(r, c)]
            cell.fill.fore_color.rgb = fill
            cell.margin_left = Inches(0.08)
            cell.margin_right = Inches(0.08)
            cell.margin_top = Inches(0.03)
            cell.margin_bottom = Inches(0.03)
            cell.vertical_anchor = MSO_ANCHOR.MIDDLE
            for para in cell.text_frame.paragraphs:
                para.alignment = align[c]
                for run in para.runs:
                    run.font.size = Pt(font)
                    run.font.name = FONT
                    run.font.bold = bool(bold_col0 and c == 0)
                    color = DARK
                    if bold_col0 and c == 0:
                        color = first_col_color
                    if cell_colors and (r, c) in cell_colors:
                        color = cell_colors[(r, c)]
                        run.font.bold = True
                    run.font.color.rgb = color
    return shape


# ================================================================ 1 · cover
slide = prs.slides.add_slide(BLANK)
rect(slide, 0, 0, 13.333, 7.5, NAVY)
rect(slide, 0, 0, 0.2, 7.5, STEEL)
tb(slide, 1.0, 0.95, 8.5, 0.3, "BLM411 PROJE I · YİĞİT HATTI", size=11, bold=True,
   color=SKY)
rect(slide, 1.0, 1.38, 1.1, 0.05, STEEL)
tb(slide, 1.0, 1.75, 11.0, 1.7,
   "Saldırı Türüne Özel Modeller\nve Akış + HTTP Füzyonu", size=38, bold=True,
   color=WHITE, spacing=1.02)
tb(slide, 1.0, 3.55, 10.9, 0.55,
   "CSE-CIC-IDS2018'de eğitim · CIC-IDS2017'de tam gün değerlendirme",
   size=16, color=RGBColor(0xD5, 0xDF, 0xEE))
tb(slide, 1.0, 4.35, 10.3, 1.1,
   "Beş saldırı türü için ayrı ikili sınıflandırıcı kurduk; sonra bu akış\n"
   "uzmanlarını HTTP değer modeliyle tek kararda birleştirdik.",
   size=13, color=RGBColor(0xB9, 0xC8, 0xDD), spacing=1.2)

# right-side motif
motif = [
    ("77 akış özelliği", "CSV · süre, bayt, IAT, bayrak"),
    ("5 tür uzmanı", "DDoS · DoS · brute · botnet · infiltration"),
    ("1 füzyon kararı", "akış alarmı VEYA metin alarmı"),
]
y = 1.95
for i, (head, sub) in enumerate(motif):
    rect(slide, 9.75, y, 0.06, 1.05, STEEL if i < 2 else RGBColor(0xC9, 0x8A, 0x3A))
    tb(slide, 9.98, y + 0.02, 2.65, 0.35, head, size=12.5, bold=True, color=WHITE)
    tb(slide, 9.98, y + 0.36, 2.7, 0.65, sub, size=9.5, color=RGBColor(0xA9, 0xBC, 0xD6),
       spacing=1.1)
    y += 1.3

rect(slide, 1.0, 6.55, 11.5, 0.012, RGBColor(0x3D, 0x5D, 0x8C))
tb(slide, 1.0, 6.72, 8.5, 0.3, "[Ekip] · Danışman: [Unvan Ad SOYAD] · Aralık 2026",
   size=10.5, color=RGBColor(0x9D, 0xB4, 0xD6))
tb(slide, 10.4, 6.72, 2.2, 0.3, "Yalnızca iki konu", size=10.5, bold=True,
   color=RGBColor(0x9D, 0xB4, 0xD6), align=PP_ALIGN.RIGHT)
notes(slide, "Bu sunum iki konuya odaklanıyor: saldırı türüne özel modeller ve "
             "akış + HTTP füzyon deneyi. Veri kümesi tanıtımı, literatür taraması ve "
             "karar politikası gibi yan deneyleri bilinçli olarak dışarıda bıraktım.")

# ================================================================ 2 · scope
slide = add_slide("Kapsam", "Sunumun iki ayağı")
cards = [
    ("01", "Saldırı türüne özel modeller", BLUE,
     "Neden tek bir genel model yetmiyor? 2018'in ilgili gününde her tür için ayrı "
     "ikili sınıflandırıcı; tekilleştirme, 1:3 örnekleme, model × hacim taraması ve "
     "beş uzmanın künyesi.",
     ["Neden tür bazında model?", "Eğitim protokolü", "Model ve hacim seçimi",
      "Beş uzmanın teşhisi"]),
    ("02", "Füzyon deneyi", TEAL,
     "Akış kolu ağ şeklini, metin kolu HTTP isteğinin içeriğini görür. İki kolu "
     "OR-of-alarms ile birleştirip CIC-IDS2017'nin beş gününü tam gün olarak "
     "değerlendiriyoruz.",
     ["İki kolun kör noktası", "Mimari ve karar kuralı", "Eşik ve toplulaştırma",
      "Günlük ve sınıf bazında sonuç"]),
]
x = 0.75
for num, head, accent, body, items in cards:
    rect(slide, x, 1.7, 5.82, 4.45, PALE, line=BORDER, radius=0.035)
    rect(slide, x, 1.7, 5.82, 0.07, accent)
    tb(slide, x + 0.35, 1.95, 0.7, 0.5, num, size=26, bold=True, color=accent)
    tb(slide, x + 1.15, 2.05, 4.3, 0.45, head, size=18, bold=True, color=NAVY)
    tb(slide, x + 0.35, 2.68, 5.1, 1.35, body, size=12.5, color=DARK, spacing=1.12)
    yy = 4.2
    for item in items:
        tb(slide, x + 0.35, yy, 0.18, 0.25, "›", size=13, bold=True, color=accent)
        tb(slide, x + 0.58, yy, 4.8, 0.25, item, size=11.5, color=GRAY)
        yy += 0.34
    x += 6.0

tb(slide, 0.75, 6.38, 11.8, 0.35,
   "Kapsam dışı: veri kümesi tanıtımı, literatür taraması, karar politikası ve "
   "oturum bazlı deneyler.", size=10.5, italic=True, color=GRAY)
notes(slide, "Sunumu iki ayağa böldüm. Birinci ayak, modellerin nasıl kurulduğu ve "
             "her birinin ne öğrendiği. İkinci ayak, bu modellerin HTTP modeliyle "
             "nasıl birleştirildiği ve ne sonuç verdiği. Diğer malzemeyi kapsam dışı "
             "bırakıyorum ki her iki konu da hak ettiği detayı alsın.")

# ================================================================ 3 · section 01
section("01", "Saldırı Türüne Özel Modeller",
        "Tek bir karar sınırı bütün saldırı ailelerine yetmediği için her tür için "
        "ayrı bir ikili sınıflandırıcı eğittik.",
        ["Neden tür bazında model?", "Eğitim protokolü ve model × hacim seçimi",
         "Beş uzmanın künyesi ve transfer teşhisi"],
        "Bu bölümün ana fikri: aynı 77 özellik, saldırı türüne göre farklı anlam "
        "taşıyor. Bu yüzden modeli de türe göre seçiyoruz.")

# ================================================================ 4 · why per type
slide = add_slide("Gerekçe", "Neden saldırı türüne özel model?")
cards = [
    ("01", "Tek sınırın bedeli", BLUE,
     "Tek bir genel model; DDoS'un hacmini, port taramasının kısa akışını ve brute "
     "force'un oturum tekrarını aynı karar sınırına sıkıştırır. Biri lehine yapılan "
     "ayar, diğerini feda eder.", "5 ayrı karar sınırı"),
    ("02", "İmzalar farklı", STEEL,
     "DDoS: paket/bayt hızı. Portscan: çok kısa, çok sayıda akış. Slowloris: uzun "
     "süre açık, düşük hacimli bağlantı. Brute force: aynı hedefe tekrarlı oturum. "
     "Aynı özellikler, farklı ağırlıklar.", "77 ortak özellik"),
    ("03", "Uzman + ortak karar", TEAL,
     "Her tür kendi etiketli gününde ikili sınıflandırıcı olur. Uzmanlar aynı ham "
     "olasılık uzayında konuşur; füzyon tek karar üretir. Bu, daha çok öznitelik "
     "değil, daha doğru bir karar sınırıdır.", "1 füzyon kararı"),
]
x = 0.75
for num, head, accent, body, metric in cards:
    rect(slide, x, 1.72, 3.82, 3.85, PALE, line=BORDER, radius=0.04)
    rect(slide, x, 1.72, 0.07, 3.85, accent)
    tb(slide, x + 0.3, 1.95, 0.5, 0.3, num, size=11, bold=True, color=accent)
    tb(slide, x + 0.3, 2.3, 3.2, 0.75, head, size=16.5, bold=True, color=NAVY)
    tb(slide, x + 0.3, 3.12, 3.25, 1.65, body, size=12, color=DARK, spacing=1.14)
    rect(slide, x + 0.3, 4.78, 3.2, 0.012, BORDER)
    tb(slide, x + 0.3, 4.92, 3.2, 0.3, metric, size=11, bold=True, color=accent)
    x += 4.0

rect(slide, 0.75, 5.88, 11.83, 0.95, NAVY, radius=0.06)
tb(slide, 1.05, 6.05, 2.2, 0.55, "Beş uzman", size=12, bold=True, color=SKY,
   anchor=MSO_ANCHOR.MIDDLE)
tb(slide, 2.6, 6.02, 9.7, 0.6,
   "DDoS · DoS · brute force · botnet · infiltration", size=20, bold=True,
   color=WHITE, anchor=MSO_ANCHOR.MIDDLE)
notes(slide, "Tek model neden yetmiyor? Çünkü saldırı ailelerinin ağ imzaları "
             "birbirine benzemiyor. DDoS hacimde, port taraması akış sayısında, "
             "Slowloris sürede, brute force tekrarda saklı. Tek bir sınır, bu "
             "sinyallerden birine göre ayarlanınca diğerlerini kaçırıyor. Çözüm, her "
             "aile için ayrı ikili model; ortak karar ise füzyonda.")

# ================================================================ 5 · protocol
slide = add_slide("Protokol", "Bir uzman nasıl eğitiliyor?")
steps = [
    ("1", "Kaynak gün", "2018'de türün görüldüğü gün dosyaları. Aynı gündeki diğer "
     "saldırı aileleri atılır."),
    ("2", "Etiket", "Pozitif: o türün akışları. Negatif: aynı günün benign akışları. "
     "Sınıf dengesi korunur."),
    ("3", "Tekilleştirme", "77 özellik vektörünün birebir kopyaları atılır. Ağaç "
     "modelleri için kritik adım."),
    ("4", "Örnekleme", "Sabit 1:3 pozitif:negatif. Bütçe, türün pozitiflerinin "
     "%0,1–1'i; en çok 1M satır."),
    ("5", "Doğrulama", "Aynı günün stratifiye %20'si: kalibrasyon ve eşik burada. "
     "2017'ye hiç dokunulmaz."),
]
x = 0.75
for num, head, body in steps:
    rect(slide, x, 1.72, 2.19, 1.62, PALE, line=BORDER, radius=0.05)
    tag(slide, x + 0.18, 1.88, 0.36, 0.3, num, BLUE, size=9.5)
    tb(slide, x + 0.18, 2.25, 1.85, 0.3, head, size=12.5, bold=True, color=NAVY)
    tb(slide, x + 0.18, 2.58, 1.85, 0.68, body, size=9.2, color=GRAY, spacing=1.08)
    x += 2.38

guard = [
    ("2017 sızıntısı yok", "Hedef satırlar, kaynak hash'leriyle anti-join edilir. "
     "Eğitimde 2017'den tek satır yok."),
    ("Aynı gün doğrulaması", "Günler arası varyans yok; kalibrasyon ve eşik kalitesi "
     "iyimser olabilir. Bu bir sınırlama."),
    ("Eşik yalnızca referans", "Kayıtlı eşik 2018 en iyi F1'i. Değerlendirmede ham "
     "0,5 kullanılır; ikisi aynı şey değil."),
]
x = 0.75
for head, body in guard:
    rect(slide, x, 3.72, 3.82, 1.55, WHITE, line=BORDER, radius=0.05)
    rect(slide, x + 0.22, 3.95, 0.05, 0.28, AMBER)
    tb(slide, x + 0.4, 3.94, 3.2, 0.3, head, size=11.5, bold=True, color=NAVY)
    tb(slide, x + 0.22, 4.32, 3.38, 0.82, body, size=10.2, color=GRAY, spacing=1.1)
    x += 4.0

tb(slide, 0.75, 5.6, 11.8, 0.5,
   "Sonuç: her uzman, kendi türü için bir “ne kadar saldırı gibi?” puanı üretir.",
   size=14, bold=True, color=NAVY)
tb(slide, 0.75, 6.12, 11.8, 0.65,
   "Tekilleştirme özellikle FTP'de belirleyici: 2018 FTP trafiği 46 benzersiz vektöre "
   "iniyor. SSH'de aynı sayı 94.197; bu yüzden brute force uzmanı fiilen SSH öğreniyor.",
   size=11, color=GRAY, spacing=1.12)
notes(slide, "Eğitim protokolü beş adım. En kritik iki nokta: birincisi, aynı günün "
             "diğer saldırı ailelerini negatife koymuyoruz; ikincisi, hedef 2017 "
             "satırlarını kaynak hash'leriyle anti-join ediyoruz. Tekilleştirme "
             "özellikle ağaç modellerinde kopyaları şişirmemek için gerekli. Son "
             "adımda eşiği aynı günün %20'sinde seçiyoruz; bu yüzden sonuçlar "
             "iyimser olabilir, bunu sınırlama olarak taşıyoruz.")

# ================================================================ 6 · model/volume
slide = add_slide("Seçim", "Model ve hacim: tek bir doğru yok",
                  source="Kaynak: reports/transfer-by-attack-type/volume-sweep-findings.md")
tb(slide, 0.75, 1.58, 11.8, 0.55,
   "Dokuz model ailesi (karar ağacı, RF, GB, HistGB, AdaBoost, LogReg, SVM, "
   "nearest-centroid, XGB) × birden çok pozitif bütçe. Her hücre aynı 2017 "
   "hedefinde puanlandı.", size=11.5, color=GRAY, spacing=1.1)

headers = ["Tür", "Pozitif bütçesi", "Seçilen model", "2017 AUC", "2018 eşiği F1"]
rows = [
    ["DDoS", "0,1% · 1.374", "Karar ağacı", "0,9997", "0,998"],
    ["DoS", "0,1% · 1.840", "HistGradientBoosting", "0,9751", "0,231"],
    ["Brute force", "1% · 942", "GradientBoosting", "0,9518", "0,000"],
    ["Botnet", "1% · 1.431", "HistGradientBoosting", "0,7552", "0,350"],
    ["Infiltration", "1% · 147", "HistGradientBoosting", "0,9646", "0,179"],
]
data_table(slide, headers, rows, 0.75, 2.38, 11.83,
           [1.75, 1.9, 3.7, 2.2, 2.28], font=12, header_font=10.5, row_h=0.5,
           cell_colors={(1, 4): GREEN, (3, 4): RED, (5, 4): AMBER})

insights = [
    ("Bütçe türe göre değişiyor", "DDoS ve DoS %0,1'de; brute, botnet ve infiltration "
     "%1'de en iyi. Tek bir “çok veri iyidir” kuralı yok.", BLUE),
    ("Yanlış hacim çökertiyor", "Aynı türde RF 75k'da AUC 0,50'ye düşebiliyor; HistGB "
     "DDoS'ta 250k'da 0,9996 kalıyor.", TEAL),
    ("Seçim 2017'ye baktı", "Bu tablo 2017 AUC'sine göre seçildi. Sonuçlar bu model "
     "ailesi için üst sınırdır, kör seçim değil.", AMBER),
]
x = 0.75
for head, body, accent in insights:
    rect(slide, x, 5.55, 3.82, 1.25, PALE, line=BORDER, radius=0.05)
    rect(slide, x, 5.55, 0.06, 1.25, accent)
    tb(slide, x + 0.24, 5.68, 3.4, 0.28, head, size=10.5, bold=True, color=NAVY)
    tb(slide, x + 0.24, 5.99, 3.4, 0.72, body, size=9.4, color=GRAY, spacing=1.05)
    x += 4.0
notes(slide, "Model seçimi bir tarama işi: dokuz model ailesini birden çok pozitif "
             "bütçesinde denedik. Tablo, her tür için seçilen noktayı gösteriyor. "
             "Dikkat: AUC ile son sütundaki F1 ayrışıyor. Bu, modelin sıralamasının "
             "iyi olabileceği ama 2018'de seçilen eşiğin 2017'ye taşınmadığı anlamına "
             "geliyor. Bir sonraki slaytın konusu tam olarak bu.")

# ================================================================ 7 · model cards
slide = add_slide("Künye", "Beş uzmanın kimliği",
                  source="Artefaktlar: runs/20261212-integration-scorers/")
headers = ["Tür", "2018 günü", "Model", "Poz / Neg", "Kayıtlı eşik", "2017 AUC"]
rows = [
    ["DDoS", "20–21 Şubat", "Karar ağacı", "1.374 / 4.122", "0,9991", "0,9997"],
    ["DoS", "15–16 Şubat", "HistGradientBoosting", "1.840 / 5.520", "0,6667", "0,9751"],
    ["Brute force", "14 Şubat", "GradientBoosting", "942 / 2.826", "1,0000", "0,9518"],
    ["Botnet", "2 Mart", "HistGradientBoosting", "1.431 / 4.293", "0,5000", "0,7552"],
    ["Infiltration", "28 Şubat–1 Mart", "HistGradientBoosting", "147 / 441", "0,3279", "0,9646"],
]
data_table(slide, headers, rows, 0.75, 1.78, 11.83,
           [1.55, 1.65, 3.55, 1.75, 1.6, 1.73], font=12, header_font=10.5, row_h=0.52,
           cell_colors={(1, 5): GREEN, (4, 5): RED})

tb(slide, 0.75, 5.25, 3.7, 0.35, "Ortak özellikler", size=12, bold=True, color=NAVY)
bullets(slide, 0.75, 5.7, 5.6, 1.3, [
    "2018 kaynağının tekilleştirilmiş sürümü",
    "Sabit 1:3 pozitif:negatif oranı",
    "Aynı gün %20 stratifiye doğrulama",
], size=11.5)
tb(slide, 6.65, 5.25, 5.9, 0.35, "Eşiklerin rolü", size=12, bold=True, color=NAVY)
bullets(slide, 6.65, 5.7, 5.9, 1.3, [
    "Kayıtlı eşik = 2018 doğrulamasının en iyi F1'i; yalnızca referans",
    "Temel değerlendirme = ham olasılıkta 0,5",
    "İyileştirilmiş nokta = infiltration için 0,997",
], size=11.5)
rect(slide, 0.75, 6.55, 11.83, 0.42, AMBER_LIGHT, radius=0.15)
tb(slide, 0.95, 6.63, 11.45, 0.3,
   "Altıncı tür web: 2018'de yalnızca 438 saldırı var; hiçbir modelde sinyal çıkmıyor "
   "(2017 AUC ≈ 0,50). Bu yüzden akış füzyonuna alınmadı; web'i metin kolu kapsıyor.",
   size=9, bold=True, color=AMBER)
notes(slide, "Beş uzmanın künyesi. Hepsi 2018'in tekilleştirilmiş kaynağında, 1:3 "
             "oranıyla ve aynı gün doğrulamasıyla eğitildi. Pozitif sayılarına dikkat: "
             "infiltration yalnızca 147 pozitifle en küçük uzman; DDoS ise 1.374. "
             "Kayıtlı eşikler 2018'de en iyi F1'i veren eşikler; bunları referans "
             "olarak tutuyoruz, çünkü 2017'de aynı eşikler çalışmıyor.")

# ================================================================ 8 · diagnosis
slide = add_slide("Teşhis", "Uzman uzman: ne öğrendi, nerede zorlanıyor?")
headers = ["Tür", "Model · bütçe", "Güçlü yanı", "Sınırı"]
rows = [
    ["DDoS", "Karar ağacı · 0,1%",
     "Hacim ve paket hızı imzası çok net. Eşik de taşınıyor: 2018 eşiğiyle F1 0,998.",
     "2018'in DDoS portuna/örüntüsüne bağlı; yine de 2017'de %99,98."],
    ["DoS", "HistGB · 0,1%",
     "Hulk ve GoldenEye'yi iyi ayırıyor; sıralama AUC 0,975.",
     "Eşik taşınmıyor (F1 0,231). Slowloris gibi düşük hacimli saldırılar toplulaştırmada düşüyor."],
    ["Brute force", "GradientBoosting · 1%",
     "SSH-Patator'ı %96,7 yakalıyor; AUC 0,952.",
     "FTP tekilleştirmede 46 vektöre iniyor; model fiilen SSH-only. Kayıtlı eşik 1,0 → hiç alarm yok."],
    ["Botnet", "HistGB · 1%",
     "Zombi oturumlarını yakalıyor; eşik 0,5 ile taşınıyor.",
     "En zayıf sıralama (AUC 0,755). Toplulaştırma sonrası Cuma botnet'i %0,5'e iniyor."],
    ["Infiltration", "HistGB · 1%",
     "Portscan + sızma ayrımı güçlü; AUC 0,965.",
     "Yalnızca 147 pozitif. 2017 görünümü portscan baskın (4.738 / 4.778)."],
]
data_table(slide, headers, rows, 0.75, 1.6, 11.83,
           [1.45, 2.25, 4.0, 4.13], font=10.6, header_font=10, row_h=0.82,
           align=[PP_ALIGN.LEFT] * 4)
notes(slide, "Her uzmanın bir güçlü yanı, bir de sınırı var. DDoS neredeyse kusursuz; "
             "çünkü imza hem 2018'de hem 2017'de çok belirgin. DoS sıralamada iyi ama "
             "eşik taşınmıyor. Brute force'un trajikomik durumu: AUC 0,952, ama kayıtlı "
             "eşik 1,0 olduğu için tek alarm üretmiyor. Botnet en zayıf sıralama; "
             "infiltration ise çok az pozitife rağmen portscan sayesinde yüksek AUC "
             "tutuyor.")

# ================================================================ 9 · threshold transport
slide = add_slide("Kritik ayrım", "Sıralama iyi, eşik taşınmıyor")
tb(slide, 0.75, 1.62, 5.5, 0.35, "AUC neyi ölçer, neyi ölçmez?", size=14, bold=True,
   color=NAVY)
bullets(slide, 0.75, 2.05, 5.35, 3.15, [
    "**AUC sıralamayı ölçer;** alarm üretmez. İyi AUC, doğru eşik olmadan işe yaramaz.",
    "2018 doğrulamasında seçilen **en iyi F1 eşiği** 2017'ye taşındığında dört uzmanda F1 çöküyor.",
    "En net örnek: **brute force AUC 0,952**, kayıtlı eşik **1,000** → tek alarm yok, F1 **0,000**.",
    "**DDoS istisna:** eşik 0,9991 taşınıyor, F1 0,998 kalıyor.",
    "Bu yüzden **model seçimi** ile **işletim noktasını** ayrı raporluyoruz.",
], size=11.5, gap=8)

headers = ["Tür", "2017 AUC", "2018 eşiğiyle F1", "Teşhis"]
rows = [
    ["DDoS", "0,9997", "0,998", "eşik taşınıyor"],
    ["DoS", "0,9751", "0,231", "eşik çok yüksek"],
    ["Brute force", "0,9518", "0,000", "hiç alarm yok"],
    ["Botnet", "0,7552", "0,350", "kısmi taşınma"],
    ["Infiltration", "0,9646", "0,179", "muhafazakâr"],
]
data_table(slide, headers, rows, 6.55, 1.85, 6.03,
           [1.4, 1.25, 1.55, 1.83], font=11, header_font=9.8, row_h=0.46,
           cell_colors={(3, 2): RED, (1, 2): GREEN, (5, 2): AMBER})

rect(slide, 0.75, 5.7, 11.83, 1.1, NAVY, radius=0.05)
tb(slide, 1.0, 5.84, 1.6, 0.3, "ÇÖZÜM", size=10, bold=True, color=SKY)
tb(slide, 1.0, 6.12, 11.3, 0.6,
   "Kalibratörü bırak, sınıflandırıcının doğal sınırı olan ham 0,5'i kullan. Bu tek "
   "değişiklik, 2017'ye dokunmadan DoS'u %13,6 → %63,1'e, SSH brute force'u %0 → "
   "%96,7'ye çıkarıyor.", size=12.5, color=WHITE, spacing=1.12)
notes(slide, "Bu slayt, model seçimiyle işletim noktasını ayırıyor. AUC iyi olabilir; "
             "ama 2018'de en iyi F1'i veren eşik 2017'ye taşınınca alarm üretmiyor. "
             "Brute force bunun en net örneği: AUC 0,952, F1 sıfır. Çözüm, kalibratörü "
             "bırakıp ham olasılıkta 0,5 kullanmak. Bu, 2017 etiketine bakmadan "
             "yapılan tek değişiklik ve DoS ile SSH'yi ayağa kaldırıyor.")

# ================================================================ 10 · section 02
section("02", "Füzyon Deneyi",
        "Akış kolu ağ şeklini, metin kolu HTTP isteğinin içeriğini görür. İkisini tek "
        "kararda birleştiriyoruz.",
        ["İki kolun kör noktası", "Mimari, karar kuralı ve eşikler",
         "Tam gün sonuçları ve tamamlayıcılık kanıtı"],
        "Füzyonun amacı tek kolun recall'ını şişirmek değil; iki farklı kanıt "
        "türünü aynı akış üzerinde birleştirmek.")

# ================================================================ 11 · blind spots
slide = add_slide("Gerekçe", "Neden füzyon? İki kolun kör noktası")
flows = [
    ("AKIŞ KOLU", "Ağ şeklini görür, içeriği görmez.", BLUE, LIGHT,
     [("Perşembe", "2.051 web saldırısı akışı → akış alarmı 0"),
      ("Cuma", "95.144 DDoS → 95.123 alarm (%99,98)"),
      ("Salı / Çarşamba", "HTTP yok; tek kanıt akış kolu")]),
    ("METİN KOLU", "İsteğin içeriğini görür, ağ bağlamını görmez.", TEAL, TEAL_LIGHT,
     [("Perşembe", "Başarılı web saldırıları → %97,1"),
      ("Cuma", "67.696 HTTP'li akış, web saldırısı yok → metin sessiz, FPR %0,07"),
      ("Salı / Çarşamba", "Hiç HTTP isteği yok; metin uygulanamaz")]),
]
x = 0.75
for head, sub, accent, fill, items in flows:
    rect(slide, x, 1.72, 5.82, 4.0, fill, line=BORDER, radius=0.035)
    rect(slide, x, 1.72, 0.08, 4.0, accent)
    tb(slide, x + 0.32, 1.95, 3.8, 0.28, head, size=10, bold=True, color=accent)
    tb(slide, x + 0.32, 2.28, 5.1, 0.35, sub, size=14, bold=True, color=NAVY)
    yy = 2.95
    for label, value in items:
        tb(slide, x + 0.32, yy, 1.5, 0.26, label, size=9.5, bold=True, color=accent)
        box = tb(slide, x + 0.32, yy + 0.27, 5.05, 0.62, value, size=10.2, color=DARK,
                 spacing=1.08)
        yy += 0.9
    x += 6.0

rect(slide, 0.75, 5.95, 11.83, 0.82, NAVY, radius=0.05)
tb(slide, 1.0, 6.12, 11.3, 0.5,
   "İki kolun hataları aynı yerde değil. Füzyon recall'ı artırmıyor; kapsama alanını "
   "genişletiyor.", size=13, bold=True, color=WHITE)
notes(slide, "Füzyonun gerekçesi iki kör nokta. Akış kolu ağ şeklini görür ama HTTP "
             "içeriğini görmez: Perşembe'de 2.051 web saldırısı akışının hiçbirini "
             "yakalayamıyor. Metin kolu ise tam tersi: Cuma'da 67.696 HTTP'li akış var "
             "ama web saldırısı yok, doğru biçimde sessiz kalıyor; Salı ve Çarşamba'da "
             "hiç HTTP yok. Bu yüzden iki kolu birleştirmek, aynı kanıtı iki kez "
             "saymak değil; farklı kanıtları toplamak.")

# ================================================================ 12 · architecture
slide = add_slide("Mimari", "Aynı akış, iki kanıt, tek karar")

# flow lane
rect(slide, 0.75, 1.6, 11.83, 1.62, LIGHT, line=BORDER, radius=0.03)
tag(slide, 0.95, 1.72, 1.75, 0.26, "AKIŞ KOLU · 77 ÖZELLİK", BLUE, size=8)
flow_boxes = [
    ("Etiketli CSV", "77 akış özelliği"),
    ("5 uzman", "p_DDoS … p_inf"),
    ("p_flow = max(p_i)", "topluluk olasılığı"),
    ("alarm_flow", "beş alarmın birleşimi"),
]
x = 0.95
for i, (head, sub) in enumerate(flow_boxes):
    rect(slide, x, 2.08, 2.45, 0.92, WHITE, line=RGBColor(0xB9, 0xCB, 0xE2), radius=0.06)
    tb(slide, x + 0.14, 2.2, 2.18, 0.3, head, size=11.5, bold=True, color=NAVY)
    tb(slide, x + 0.14, 2.53, 2.18, 0.4, sub, size=9, color=GRAY)
    if i < 3:
        tb(slide, x + 2.45, 2.3, 0.34, 0.5, "›", size=16, bold=True, color=STEEL,
           align=PP_ALIGN.CENTER, anchor=MSO_ANCHOR.MIDDLE)
    x += 2.79

# text lane
rect(slide, 0.75, 3.4, 11.83, 1.62, TEAL_LIGHT, line=RGBColor(0xC3, 0xDF, 0xD8), radius=0.03)
tag(slide, 0.95, 3.52, 1.7, 0.26, "METİN KOLU · HTTP", TEAL, size=8)
text_boxes = [
    ("PCAP → Zeek", "HTTP istekleri"),
    ("EFE", "(konum, ad, değer)"),
    ("istek puanı", "max alan puanı"),
    ("marj > 1,2164", "alarm_text"),
]
x = 0.95
for i, (head, sub) in enumerate(text_boxes):
    rect(slide, x, 3.88, 2.45, 0.92, WHITE, line=RGBColor(0xBF, 0xDC, 0xD4), radius=0.06)
    tb(slide, x + 0.14, 4.0, 2.18, 0.3, head, size=11.5, bold=True, color=NAVY)
    tb(slide, x + 0.14, 4.33, 2.18, 0.4, sub, size=9, color=GRAY)
    if i < 3:
        tb(slide, x + 2.45, 4.1, 0.34, 0.5, "›", size=16, bold=True, color=TEAL,
           align=PP_ALIGN.CENTER, anchor=MSO_ANCHOR.MIDDLE)
    x += 2.79

tb(slide, 5.6, 3.22, 2.4, 0.2, "aynı flow_id · timestamp", size=7.5, color=GRAY,
   align=PP_ALIGN.CENTER)

tb(slide, 4.15, 5.08, 0.4, 0.28, "↓", size=18, bold=True, color=STEEL,
   align=PP_ALIGN.CENTER)
tb(slide, 9.0, 5.08, 0.4, 0.28, "↓", size=18, bold=True, color=TEAL,
   align=PP_ALIGN.CENTER)

rect(slide, 2.35, 5.42, 8.65, 0.98, NAVY, radius=0.06)
tb(slide, 2.55, 5.53, 2.0, 0.28, "FÜZYON", size=9, bold=True, color=SKY)
tb(slide, 2.55, 5.8, 8.25, 0.45,
   "akış alarmı = alarm_flow VEYA alarm_text", size=17, bold=True, color=WHITE)

tb(slide, 0.75, 6.62, 11.83, 0.32,
   "HTTP isteği olmayan akışta metin puanı 0'dır; akış kararı aynen korunur.",
   size=10.5, italic=True, color=GRAY)
notes(slide, "Mimari iki paralel kol. Üstte akış kolu: 77 özellik, beş uzman, en "
             "yüksek olasılık ve alarmların birleşimi. Altta metin kolu: PCAP'ten "
             "Zeek ile HTTP istekleri, EFE ile alan bazlı puanlama, marj eşiği. "
             "İki kol aynı flow_id ve timestamp üzerinden eşleşiyor; karar OR-of-"
             "alarms. HTTP yoksa metin puanı sıfır, akış kararı bozulmuyor.")

# ================================================================ 13 · text arm
slide = add_slide("Metin kolu", "EFE bir HTTP isteğini nasıl puanlıyor?")
steps = [
    ("1", "Ayrıştır", "İstek, (konum, ad, değer) üçlülerine bölünür: başlık, çerez, "
     "gövde parametresi."),
    ("2", "Puanla", "Doğrusal SGD modeli her alanı 0–1 arası bir skorla puanlar."),
    ("3", "Topla", "İsteğin puanı, en yüksek alan puanıdır. Marj 1,2164'ü geçerse "
     "istek alarm olur."),
    ("4", "Akışa bağla", "Akışın metin puanı, isteklerinin en yükseğidir. HTTP yoksa "
     "puan 0'dır."),
]
y = 1.62
for num, head, body in steps:
    tag(slide, 0.75, y + 0.02, 0.34, 0.28, num, TEAL, size=9)
    tb(slide, 1.22, y, 4.55, 0.28, head, size=12.5, bold=True, color=NAVY)
    tb(slide, 1.22, y + 0.31, 4.55, 0.55, body, size=10, color=GRAY, spacing=1.1)
    y += 1.02

rect(slide, 6.3, 1.62, 6.28, 3.72, PALE, line=BORDER, radius=0.035)
tb(slide, 6.55, 1.82, 5.7, 0.3, "Neden OR-of-alarms, neden noisy-OR değil?",
   size=13, bold=True, color=NAVY)
bullets(slide, 6.55, 2.28, 5.75, 2.8, [
    "EFE'nin **val-scores** dosyası yok; metin olasılıkları hedef dağılımda kalibre edilemiyor.",
    "Kalibre olmayan olasılıkları çarpmak (noisy-OR) yanıltıcı olur. Bu yüzden ikincil koldur.",
    "Raporlanan karar, iki **ikili alarmın** birleşimidir: daha basit, kalibrasyona duyarsız.",
    "Metin kararı kendi marj eşiğini kullanır; akış kararı ham 0,5'te kalır.",
    "**Tek yönlü kanıt:** metin alarmı akış kararını yukarı çekebilir; tek başına susturamaz.",
], size=10.3, gap=6)
rect(slide, 6.55, 3.98, 5.75, 0.72, WHITE, line=BORDER, radius=0.04)
tb(slide, 6.72, 4.06, 5.45, 0.56,
   "istek_alarm = 1[ max_alan(puan) > 1,2164 ]\n"
   "akış_metin = max_istek(istek_puanı)", size=8.8, color=TEAL, spacing=1.25)
tb(slide, 6.55, 4.85, 5.75, 0.45,
   "Yani füzyon, iki modelin olasılığını karıştırmıyor; iki uzmanın “alarm var mı?” "
   "cevabını birleştiriyor.", size=10, italic=True, color=GRAY, spacing=1.05)

rect(slide, 0.75, 5.75, 11.83, 0.85, TEAL_LIGHT, line=RGBColor(0xC3, 0xDF, 0xD8),
     radius=0.06)
stats = [
    ("EFE baseline-v6", "başlık seçeneği C"),
    ("Marj eşiği 1,2164", "EFE'nin kendi değeri"),
    ("Metin FPR %0,04–0,07", "günlük, yalnızca benign"),
    ("max over requests", "akış düzeyinde toplama"),
]
x = 1.0
for head, sub in stats:
    tb(slide, x, 5.9, 2.65, 0.25, head, size=10.5, bold=True, color=TEAL)
    tb(slide, x, 6.17, 2.65, 0.28, sub, size=8.8, color=GRAY)
    x += 2.9
notes(slide, "Metin kolu EFE'nin baseline-v6 modeli. İstek üçlülere ayrılıyor, her "
             "alan puanlanıyor, isteğin puanı en yüksek alan puanı oluyor. Eşik bir "
             "marj: 1,2164. Akış düzeyinde isteklerin en yükseğini alıyoruz. Neden "
             "olasılıkları çarpmıyoruz? Çünkü EFE'nin doğrulama skorları elimizde yok; "
             "hedef dağılımda kalibre değil. Bu yüzden OR-of-alarms ana kural, "
             "noisy-OR yalnızca ikincil.")

# ================================================================ 14 · operating point
slide = add_slide("İşletim", "Karar kuralı ve işletim noktası")
rules = [
    ("Akış puanı", "p_flow = max(p_i)"),
    ("Akış alarmı", "alarmların birleşimi"),
    ("Füzyon", "akış VEYA metin alarmı"),
    ("Toplulaştırma", "kaynak başına 60 sn'de ≥3 alarm"),
]
x = 0.75
for head, value in rules:
    rect(slide, x, 1.58, 2.86, 0.9, PALE, line=BORDER, radius=0.05)
    tb(slide, x + 0.18, 1.68, 2.55, 0.22, head, size=8.5, bold=True, color=BLUE)
    tb(slide, x + 0.18, 1.94, 2.55, 0.42, value, size=11, bold=True, color=NAVY)
    x += 3.0

headers = ["Yapılandırma", "Günlük füzyon FPR", "Cuma recall", "Perşembe recall"]
rows = [
    ["0,5 · tüm uzmanlar", "2,31–2,86%", "99,6%", "65,4%"],
    ["+ infiltration 0,997", "1,18–1,76%", "99,1%", "60,6%"],
    ["+ toplulaştırma k≥3 / 60s", "1,06–1,60%", "98,5%", "60,7%"],
]
data_table(slide, headers, rows, 0.75, 2.72, 7.55,
           [2.55, 1.75, 1.55, 1.7], font=10.5, header_font=9.5, row_h=0.52,
           cell_fills={(3, 1): GREEN_LIGHT})
tb(slide, 0.75, 4.78, 7.55, 0.55,
   "FPR, Pazartesi–Cuma aralığıdır. Recall yalnızca saldırı içeren günlerde anlamlı. "
   "Ara adım yalnızca infiltration eşiğini yükseltir.", size=9, color=GRAY,
   spacing=1.1)

# side explanation
rect(slide, 8.55, 2.72, 4.03, 2.55, PALE, line=BORDER, radius=0.05)
tb(slide, 8.75, 2.88, 3.6, 0.28, "Neden yalnızca infiltration?", size=10.5, bold=True,
   color=NAVY)
tb(slide, 8.75, 3.22, 3.6, 1.3,
   "Infiltration uzmanı tüm trafiğe uygulandığında en çok yanlış alarmı üretiyor. "
   "0,997, onun kaynak doğrulamasındaki %1 FPR noktası. Diğer uzmanların 0,5 sınırı "
   "korunuyor; böylece tek tek eşik ayarı yapılmıyor.", size=9.2, color=GRAY,
   spacing=1.08)
rect(slide, 8.75, 4.42, 3.6, 0.012, BORDER)
tb(slide, 8.75, 4.56, 3.6, 0.28, "Pazartesi FPR: 2,31% → 1,06%", size=9.5, bold=True,
   color=GREEN)
tb(slide, 8.75, 4.84, 3.6, 0.28, "Cuma recall: 99,6% → 98,5%", size=9.5, bold=True,
   color=AMBER)

rect(slide, 0.75, 5.55, 11.83, 0.85, NAVY, radius=0.05)
tb(slide, 0.98, 5.7, 11.3, 0.6,
   "FPR yarıya iniyor; bedeli, seyrek ve düşük hacimli saldırılarda (Slowloris, "
   "botnet) recall kaybı.", size=11, bold=True, color=WHITE, spacing=1.05)
notes(slide, "Karar kuralı net: akışta en yüksek olasılık ve alarmların birleşimi, "
             "metinde marj eşiği, füzyonda OR. Toplulaştırma yalnızca aynı kaynaktan "
             "60 saniyede en az üç alarm istiyor. Tablo üç işletim noktasını "
             "karşılaştırıyor: tümü 0,5, yalnızca infiltration 0,997, bir de "
             "toplulaştırma. FPR 2,3–2,9'dan 1,06–1,60'a iniyor; Cuma recall'ı 99,6'dan "
             "98,5'e, Perşembe 65,4'ten 60,7'ye düşüyor. Bu bedel özellikle botnet ve "
             "Slowloris gibi seyrek saldırılarda sert.")

# ================================================================ 15 · chart
slide = add_slide("Görsel", "FPR nasıl yarıya indi?",
                  source="Akış kolu; füzyon değerleri önceki tabloda")
tb(slide, 0.75, 1.55, 11.83, 0.35,
   "Üç yapılandırma, aynı akış kolu. Solda günlük benign yanlış alarm oranı, sağda "
   "nihai noktada recall.", size=10.5, color=GRAY)
pic = slide.shapes.add_picture(str(FPR_PLOT), Inches(1.37), Inches(1.95), width=Inches(10.6))
tb(slide, 0.75, 1.95 + pic.height / 914400 + 0.03, 11.83, 0.25,
   "Şekil: akış kolunun işletim noktaları. Füzyon değerleri önceki slayttaki tabloda.",
   size=8, color=GRAY, align=PP_ALIGN.CENTER)

chart_notes = [
    ("Eşik etkisi", "Yalnızca infiltration 0,997: Pazartesi FPR %2,31 → %1,14.", BLUE),
    ("Toplulaştırma", "k≥3 / 60s: %1,14 → %1,02; Cuma recall %99,0 → %98,4.", TEAL),
    ("Bedel", "Slowloris %93,9 → %38,7; botnet %76,4 → %0,5.", AMBER),
]
x = 0.75
for head, body, accent in chart_notes:
    rect(slide, x, 6.12, 3.82, 0.72, PALE, line=BORDER, radius=0.05)
    rect(slide, x, 6.12, 0.06, 0.72, accent)
    tb(slide, x + 0.22, 6.18, 3.4, 0.22, head, size=9.2, bold=True, color=accent)
    tb(slide, x + 0.22, 6.42, 3.45, 0.34, body, size=8.4, color=GRAY, spacing=1.02)
    x += 4.0
notes(slide, "Bu grafik üç işletim noktasını yan yana koyuyor. Sol panelde her gün "
             "için üç çubuk var: tümü 0,5, yalnızca infiltration 0,997 ve ek olarak "
             "toplulaştırma. Sağ panel nihai noktada akış recall'ı. Görüldüğü gibi "
             "FPR her günde yarıya iniyor; Cuma recall'ı yalnızca 0,6 puan düşüyor. "
             "Ama bu ortalamanın altında Slowloris ve botnet gibi seyrek saldırılar "
             "çok daha sert etkileniyor.")

# ================================================================ 16 · daily results
slide = add_slide("Sonuçlar", "Tam gün, nihai işletim noktası",
                  source="Nihai: infiltration 0,997 + toplulaştırma k≥3/60s")
headers = ["Gün", "Akış recall / FPR", "Metin recall / FPR", "Füzyon recall / FPR",
           "Füzyon F1"]
rows = [
    ["Pazartesi", "0,000 / 1,02%", "0,000 / 0,04%", "0,000 / 1,06%", "0,000"],
    ["Salı", "0,414 / 1,10%", "—", "0,414 / 1,10%", "0,442"],
    ["Çarşamba", "0,607 / 1,10%", "—", "0,607 / 1,10%", "0,747"],
    ["Perşembe", "0,587 / 1,54%", "0,021 / 0,06%", "0,607 / 1,60%", "0,553"],
    ["Cuma", "0,984 / 1,28%", "0,000 / 0,07%", "0,985 / 1,35%", "0,976"],
]
data_table(slide, headers, rows, 0.75, 1.78, 11.83,
           [1.55, 2.55, 2.55, 2.62, 1.75], font=11.5, header_font=9.8, row_h=0.52,
           cell_colors={(5, 3): GREEN})
tb(slide, 0.75, 5.0, 11.83, 0.5,
   "Salı ve Çarşamba'da HTTP isteği yok; füzyon akış kararına eşittir. FPR yalnızca "
   "benign akışlar üzerinden hesaplanır.", size=10, color=GRAY)

# three takeaway tiles
tiles = [
    ("99,98%", "Cuma DDoS recall", GREEN),
    ("96,7%", "Salı SSH-Patator recall", BLUE),
    ("97,1%", "Perşembe başarılı web recall", TEAL),
]
x = 0.75
for value, label, accent in tiles:
    rect(slide, x, 5.7, 3.82, 1.05, PALE, line=BORDER, radius=0.05)
    rect(slide, x, 5.7, 0.06, 1.05, accent)
    tb(slide, x + 0.25, 5.82, 1.6, 0.5, value, size=20, bold=True, color=accent)
    tb(slide, x + 1.85, 5.92, 1.85, 0.6, label, size=9.5, color=GRAY, spacing=1.05)
    x += 4.0
notes(slide, "Bu tablo nihai işletim noktası: infiltration 0,997 ve toplulaştırma. "
             "Pazartesi yalnızca FPR anlamlı: %1,06. Salı ve Çarşamba'da HTTP yok; "
             "füzyon akışla aynı. Perşembe'de metin 1,60 FPR karşılığında füzyonu "
             "%60,7'ye çıkarıyor. Cuma DDoS sayesinde %98,5. F1'e bakınca Cuma çok "
             "güçlü, Perşembe ise web'in denenmiş kısmı yüzünden 0,553'te kalıyor.")

# ================================================================ 16 · origins
slide = add_slide("Kanıt", "Tespit nereden geliyor?")
rect(slide, 0.75, 1.58, 5.82, 3.95, LIGHT, line=BORDER, radius=0.035)
rect(slide, 0.75, 1.58, 0.07, 3.95, BLUE)
tb(slide, 1.02, 1.75, 5.2, 0.3, "AKIŞ UZMANLARI · nihai nokta", size=9.5, bold=True,
   color=BLUE)
flow_rows = [
    ("DDoS", "99,98%"), ("SSH-Patator", "96,7%"), ("Port tarama (Cuma)", "96,3%"),
    ("Portscan (Perşembe)", "84,0%"), ("DoS GoldenEye", "90,1%"),
    ("DoS Hulk", "61,5%"), ("DoS Slowhttptest", "53,4%"),
    ("DoS Slowloris", "38,7%"), ("Botnet (Cuma)", "0,5%"), ("FTP-Patator", "0,0%"),
]
yy = 2.15
for label, value in flow_rows:
    tb(slide, 1.02, yy, 3.55, 0.24, label, size=9.4, color=DARK)
    tb(slide, 4.55, yy, 1.7, 0.24, value, size=9.4, bold=True,
       color=GREEN if value.startswith(("99", "96", "90", "84")) else
       RED if value.startswith(("0,", "38")) else NAVY, align=PP_ALIGN.RIGHT)
    yy += 0.325

rect(slide, 6.78, 1.58, 5.8, 3.95, TEAL_LIGHT, line=RGBColor(0xC3, 0xDF, 0xD8),
     radius=0.035)
rect(slide, 6.78, 1.58, 0.07, 3.95, TEAL)
tb(slide, 7.05, 1.75, 5.2, 0.3, "METİN MODELİ · füzyon görünümü", size=9.5, bold=True,
   color=TEAL)
text_rows = [
    ("Web brute force", "98,6%"), ("XSS", "100%"), ("SQL enjeksiyonu", "84,6%"),
    ("Başarılı web (toplam)", "97,1%"), ("Denenmiş web", "2,0%"),
    ("Metin FPR", "0,04–0,07%"),
]
yy = 2.15
for label, value in text_rows:
    tb(slide, 7.05, yy, 3.55, 0.24, label, size=9.4, color=DARK)
    tb(slide, 10.58, yy, 1.7, 0.24, value, size=9.4, bold=True,
       color=GREEN if value.startswith(("98", "100", "84", "97")) else
       RED if value.startswith("2,") else NAVY, align=PP_ALIGN.RIGHT)
    yy += 0.325
tb(slide, 7.05, 4.35, 5.2, 0.95,
   "Akış kolu web'i hiç görmez; metin kolu ağ saldırılarını görmez. Aynı gün içinde "
   "iki farklı kanıt türü devreye giriyor.", size=9.2, italic=True, color=GRAY,
   spacing=1.08)

rect(slide, 0.75, 5.72, 11.83, 0.95, NAVY, radius=0.05)
tb(slide, 1.0, 5.86, 11.3, 0.7,
   "Perşembe: akış web'in %0'ını görürken metin başarılıların %97,1'ini yakalıyor.  "
   "Cuma: metin sessizken akış DDoS'un %99,98'ini yakalıyor.", size=11.5, bold=True,
   color=WHITE, spacing=1.1)
notes(slide, "Bu slayt iki kolun ne yakaladığını yan yana koyuyor. Akış tarafında "
             "DDoS, SSH ve port tarama güçlü; web sıfır. Metin tarafında web brute "
             "force, XSS ve SQL çok güçlü; ağ saldırılarında sessiz. Perşembe ve Cuma "
             "tam olarak bu tamamlayıcılığı gösteriyor. Dikkat: buradaki akış değerleri "
             "nihai toplulaştırma noktası; bu yüzden Slowloris ve botnet düşük.")

# ================================================================ 17 · balance
slide = add_slide("Bilanço", "Ne kazandık, ne kaybettik?")
quads = [
    ("KAZANÇ", GREEN, GREEN_LIGHT,
     ["DDoS %99,98; SSH-Patator %96,7",
      "Başarılı web saldırıları %97,1",
      "Tam gün FPR 1,06–1,60"]),
    ("BEDEL", AMBER, AMBER_LIGHT,
     ["Toplulaştırma Slowloris'i %93,9 → %38,7'ye indiriyor",
      "Cuma botnet %76,4 → %0,5",
      "Denenmiş web %2,0"]),
    ("AÇIK PROBLEM", RED, RED_LIGHT,
     ["Her uzman tüm trafiğe bakıyor: FPR hâlâ yüksek",
      "Metin olasılıkları kalibre değil",
      "Model seçimi 2017'ye baktı: üst sınır"]),
    ("SONRAKİ ADIM", BLUE, LIGHT,
     ["Protokol/port bazlı yönlendirme",
      "Segment bazlı eşikler",
      "PCAP → akış hattı ve uçtan uca gecikme"]),
]
coords = [(0.75, 1.6), (6.8, 1.6), (0.75, 4.05), (6.8, 4.05)]
for (head, accent, fill, items), (x, y) in zip(quads, coords):
    rect(slide, x, y, 5.78, 2.22, fill, line=BORDER, radius=0.04)
    rect(slide, x, y, 0.07, 2.22, accent)
    tb(slide, x + 0.3, y + 0.14, 3.6, 0.28, head, size=10, bold=True, color=accent)
    yy = y + 0.55
    for item in items:
        tb(slide, x + 0.3, yy, 0.16, 0.25, "–", size=10, color=accent)
        tb(slide, x + 0.52, yy, 5.0, 0.52, item, size=10.2, color=DARK, spacing=1.05)
        yy += 0.55

tb(slide, 0.75, 6.55, 11.83, 0.35,
   "Füzyonun değeri kapsamda; maliyeti seyrek saldırılarda. İkisini birlikte "
   "raporlamak zorundayız.", size=10.5, italic=True, color=GRAY)
notes(slide, "Dürüst bilanço dört kutuda. Kazanç tarafı net: DDoS, SSH ve web. Bedel "
             "tarafı da net: toplulaştırma seyrek saldırıları vuruyor; Slowloris "
             "%93,9'dan %38,7'ye, Cuma botnet %76,4'ten %0,5'e iniyor. Açık problem "
             "FPR ve kalibrasyon. Sonraki adım protokol/port yönlendirmesi ve segment "
             "bazlı eşikler. Bu tabloyu gizlemek, sistemi olduğundan iyi göstermek "
             "olur.")

# ================================================================ 18 · close
slide = prs.slides.add_slide(BLANK)
rect(slide, 0, 0, 13.333, 7.5, NAVY)
rect(slide, 0, 0, 0.2, 7.5, STEEL)
tb(slide, 1.0, 1.05, 11.2, 0.3, "TOPARLAMA", size=10.5, bold=True, color=SKY)
tb(slide, 1.0, 1.55, 11.3, 1.35,
   "Beş uzman ağ şeklini,\nEFE istek içeriğini görür.", size=32, bold=True,
   color=WHITE, spacing=1.05)
tb(slide, 1.0, 3.1, 11.3, 0.7, "Tek karar, iki kanıt.", size=24, bold=True,
   color=RGBColor(0xC9, 0x8A, 0x3A))
rect(slide, 1.0, 4.1, 11.3, 0.012, RGBColor(0x3D, 0x5D, 0x8C))
stats = [("99,98%", "DDoS"), ("96,7%", "SSH brute"), ("97,1%", "başarılı web"),
         ("1,06–1,60%", "füzyon FPR")]
x = 1.0
for value, label in stats:
    tb(slide, x, 4.4, 2.6, 0.6, value, size=24, bold=True, color=WHITE)
    tb(slide, x, 5.0, 2.6, 0.3, label, size=10, color=RGBColor(0xA9, 0xBC, 0xD6))
    x += 2.85
tb(slide, 1.0, 6.35, 8.0, 0.35, "Teşekkürler · Sorular", size=15,
   color=RGBColor(0xD5, 0xDF, 0xEE))
notes(slide, "Kapanış: iki farklı kanıt katmanı, tek karar. Beş uzman ağ şeklini, "
             "EFE istek içeriğini görüyor. Sayılar DDoS, SSH ve web tarafındaki "
             "kazancı; FPR ise ana açık problemi gösteriyor. Sorular.")

# ---------------------------------------------------------------- save
OUT.parent.mkdir(parents=True, exist_ok=True)
prs.save(OUT)
print(f"[pptx] {OUT} ({OUT.stat().st_size:,} bytes, {len(prs.slides)} slides)")
