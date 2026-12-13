"""Build the corrected deck: attack-type specialists + flow/HTTP fusion.

Language policy: Turkish prose, English technical terms (flow, threshold, recall,
aggregation, ...). Kickers are English to avoid Turkish uppercase errors.
"""
from __future__ import annotations

from pathlib import Path

from pptx import Presentation
from pptx.dml.color import RGBColor
from pptx.enum.shapes import MSO_SHAPE
from pptx.enum.text import MSO_ANCHOR, PP_ALIGN
from pptx.util import Inches, Pt

ROOT = Path(__file__).resolve().parents[1]
OUT = ROOT / "sunum" / "yigit_sunum_v4.pptx"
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


def notes(slide, value: str) -> None:
    slide.notes_slide.notes_text_frame.text = value


def add_slide(kicker: str, title: str, *, source: str | None = None):
    slide = prs.slides.add_slide(BLANK)
    rect(slide, 0, 0, 13.333, 0.09, NAVY)
    k = tb(slide, 0.75, 0.36, 11.8, 0.26, kicker, size=9.5, bold=True, color=BLUE)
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
               header_fill=NAVY):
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
tb(slide, 1.0, 1.75, 11.2, 1.7,
   "Attack Type Bazlı Modeller\nve Flow + HTTP Fusion", size=38, bold=True,
   color=WHITE, spacing=1.02)
tb(slide, 1.0, 3.55, 10.9, 0.55,
   "CSE-CIC-IDS2018'de training · CIC-IDS2017'de full-day evaluation",
   size=16, color=RGBColor(0xD5, 0xDF, 0xEE))
tb(slide, 1.0, 4.35, 10.6, 1.1,
   "Beş attack type için ayrı birer binary classifier kurduk; ardından bu flow\n"
   "specialist'lerini EFE HTTP value modeli ile tek bir decision altında birleştirdik.",
   size=13, color=RGBColor(0xB9, 0xC8, 0xDD), spacing=1.2)

motif = [
    ("77 flow feature'ı", "CSV · duration, bytes, IAT, flags"),
    ("5 attack type specialist'i", "DDoS · DoS · brute force · botnet · infiltration"),
    ("1 fusion decision'ı", "flow alarm'ı VEYA text alarm'ı"),
]
y = 1.95
for i, (head, sub) in enumerate(motif):
    rect(slide, 9.75, y, 0.06, 1.05, STEEL if i < 2 else RGBColor(0xC9, 0x8A, 0x3A))
    tb(slide, 9.98, y + 0.02, 2.75, 0.35, head, size=12.5, bold=True, color=WHITE)
    tb(slide, 9.98, y + 0.36, 2.8, 0.65, sub, size=9.5, color=RGBColor(0xA9, 0xBC, 0xD6),
       spacing=1.1)
    y += 1.3

rect(slide, 1.0, 6.55, 11.5, 0.012, RGBColor(0x3D, 0x5D, 0x8C))
tb(slide, 1.0, 6.72, 8.5, 0.3, "[Ekip] · Danışman: [Unvan Ad SOYAD] · Aralık 2026",
   size=10.5, color=RGBColor(0x9D, 0xB4, 0xD6))
tb(slide, 9.8, 6.72, 2.8, 0.3, "Yalnızca iki konu", size=10.5, bold=True,
   color=RGBColor(0x9D, 0xB4, 0xD6), align=PP_ALIGN.RIGHT)
notes(slide, "Bu sunum iki konuya odaklanıyor: attack type bazlı modeller ve flow + "
             "HTTP fusion deneyi. Dataset tanıtımı, literature review ve decision "
             "policy gibi yan deneyleri bilinçli olarak kapsam dışında bıraktım.")

# ================================================================ 2 · scope
slide = add_slide("SCOPE", "Sunumun iki bölümü")
cards = [
    ("01", "Attack type bazlı modeller", BLUE,
     "Neden tek bir genel model yetmiyor? 2018'in ilgili gününde her attack type "
     "için ayrı bir binary classifier kurduk. Dedup, 1:3 sampling, model × volume "
     "sweep'i ve beş specialist'in model card'ları bu bölümde.",
     ["Neden attack type bazlı model?", "Training protocol'ü",
      "Model ve volume selection'ı", "Beş specialist'in diagnosis'i"]),
    ("02", "Fusion experiment", TEAL,
     "Flow branch'i ağ şeklini, text branch'i HTTP request'inin içeriğini görür. "
     "İki branch'i OR-of-alarms ile birleştirip CIC-IDS2017'nin beş gününü full-day "
     "olarak değerlendiriyoruz.",
     ["İki branch'in blind spot'u", "Architecture ve decision rule",
      "Threshold ve aggregation", "Günlük ve class bazlı results"]),
]
x = 0.75
for num, head, accent, body, items in cards:
    rect(slide, x, 1.7, 5.82, 4.45, PALE, line=BORDER, radius=0.035)
    rect(slide, x, 1.7, 5.82, 0.07, accent)
    tb(slide, x + 0.35, 1.95, 0.7, 0.5, num, size=26, bold=True, color=accent)
    tb(slide, x + 1.15, 2.03, 4.35, 0.45, head, size=17.5, bold=True, color=NAVY)
    tb(slide, x + 0.35, 2.68, 5.1, 1.45, body, size=12.5, color=DARK, spacing=1.12)
    yy = 4.25
    for item in items:
        tb(slide, x + 0.35, yy, 0.18, 0.25, "›", size=13, bold=True, color=accent)
        tb(slide, x + 0.58, yy, 4.8, 0.25, item, size=11.5, color=GRAY)
        yy += 0.34
    x += 6.0

tb(slide, 0.75, 6.38, 11.8, 0.35,
   "Scope dışı: dataset tanıtımı, literature review, decision policy ve session "
   "bazlı deneyler.", size=10.5, italic=True, color=GRAY)
notes(slide, "Sunumu iki bölüme ayırdım. Birinci bölüm, specialist'lerin nasıl "
             "kurulduğu ve her birinin ne öğrendiği. İkinci bölüm, bu specialist'lerin "
             "HTTP model'i ile nasıl birleştirildiği ve ne sonuç verdiği. Diğer "
             "malzemeyi scope dışı bırakıyorum ki iki konu da hak ettiği detayı alsın.")

# ================================================================ 3 · section 01
section("01", "Attack Type Bazlı Modeller",
        "Tek bir decision boundary bütün attack ailelerine yetmediği için her type "
        "için ayrı bir binary classifier train ettik.",
        ["Neden attack type bazlı model?",
         "Training protocol'ü ve model × volume selection'ı",
         "Beş specialist'in model card'ları ve transfer diagnosis'i"],
        "Bu bölümün ana fikri: aynı 77 feature, attack type'a göre farklı anlam "
        "taşıyor. Bu yüzden model'i de type'a göre seçiyoruz.")

# ================================================================ 4 · why per type
slide = add_slide("RATIONALE", "Neden attack type bazlı model?")
cards = [
    ("01", "Tek boundary'nin bedeli", BLUE,
     "Tek bir genel model; DDoS'un volume'ünü, portscan'in kısa flow'unu ve brute "
     "force'un tekrarlı session'ını aynı decision boundary'ye sıkıştırır. Biri lehine "
     "yapılan ayar, diğerini feda eder.", "5 ayrı decision boundary"),
    ("02", "Signature'lar farklı", STEEL,
     "DDoS: packet/byte rate. Portscan: çok kısa, çok sayıda flow. Slowloris: uzun "
     "süre açık, düşük volume'lü connection. Brute force: aynı target'a tekrarlı "
     "session. Aynı feature'lar, farklı ağırlıklar.", "77 ortak feature"),
    ("03", "Specialist + ortak decision", TEAL,
     "Her type kendi labeled gününde binary classifier olur. Specialist'ler aynı raw "
     "probability space'inde konuşur; fusion tek decision üretir. Bu, daha çok feature "
     "engineering değil, daha doğru bir decision boundary.", "1 fusion decision"),
]
x = 0.75
for num, head, accent, body, metric in cards:
    rect(slide, x, 1.72, 3.82, 3.85, PALE, line=BORDER, radius=0.04)
    rect(slide, x, 1.72, 0.07, 3.85, accent)
    tb(slide, x + 0.3, 1.95, 0.5, 0.3, num, size=11, bold=True, color=accent)
    tb(slide, x + 0.3, 2.3, 3.2, 0.75, head, size=16, bold=True, color=NAVY)
    tb(slide, x + 0.3, 3.12, 3.25, 1.65, body, size=11.8, color=DARK, spacing=1.14)
    rect(slide, x + 0.3, 4.78, 3.2, 0.012, BORDER)
    tb(slide, x + 0.3, 4.92, 3.2, 0.3, metric, size=11, bold=True, color=accent)
    x += 4.0

rect(slide, 0.75, 5.88, 11.83, 0.95, NAVY, radius=0.06)
tb(slide, 1.05, 6.05, 2.2, 0.55, "Beş specialist", size=12, bold=True, color=SKY,
   anchor=MSO_ANCHOR.MIDDLE)
tb(slide, 2.7, 6.02, 9.6, 0.6,
   "DDoS · DoS · brute force · botnet · infiltration", size=20, bold=True,
   color=WHITE, anchor=MSO_ANCHOR.MIDDLE)
notes(slide, "Tek model neden yetmiyor? Çünkü attack ailelerinin ağ signature'ları "
             "birbirine benzemiyor. DDoS volume'de, portscan flow sayısında, "
             "Slowloris duration'da, brute force tekrarda saklı. Tek bir boundary, bu "
             "signal'lerden birine göre ayarlanınca diğerlerini kaçırıyor. Çözüm, her "
             "aile için ayrı binary model; ortak decision ise fusion'da.")

# ================================================================ 5 · protocol
slide = add_slide("PROTOCOL", "Bir specialist nasıl train ediliyor?")
steps = [
    ("1", "Kaynak gün", "2018'de type'ın görüldüğü günlere ait dosyalar. Aynı gündeki "
     "diğer attack aileleri atılır."),
    ("2", "Label", "Positive: o type'ın flow'ları. Negative: aynı günün benign "
     "flow'ları. Class balance korunur."),
    ("3", "Dedup", "77 feature vector'ünün exact duplicate'leri atılır. Tree "
     "model'leri için kritik adım."),
    ("4", "Sampling", "Sabit 1:3 positive:negative. Budget, type'ın positive'lerinin "
     "%0,1–1'i; en fazla 1M row."),
    ("5", "Validation", "Aynı günün stratified %20'si: calibration ve threshold "
     "burada. 2017'ye hiç dokunulmaz."),
]
x = 0.75
for num, head, body in steps:
    rect(slide, x, 1.72, 2.19, 1.62, PALE, line=BORDER, radius=0.05)
    tag(slide, x + 0.18, 1.88, 0.36, 0.3, num, BLUE, size=9.5)
    tb(slide, x + 0.18, 2.25, 1.85, 0.3, head, size=12.5, bold=True, color=NAVY)
    tb(slide, x + 0.18, 2.58, 1.85, 0.68, body, size=9.2, color=GRAY, spacing=1.08)
    x += 2.38

guard = [
    ("2017 leakage'ı yok", "Target row'lar, source hash'leriyle anti-join edilir. "
     "Training'de 2017'den tek row yok."),
    ("Aynı gün validation'ı", "Day-to-day variance yok; calibration ve threshold "
     "kalitesi iyimser olabilir. Bu bir limitation."),
    ("Threshold yalnızca referans", "Stored threshold 2018 best-F1'i. Değerlendirmede "
     "raw 0,5 kullanılır; ikisi aynı şey değil."),
]
x = 0.75
for head, body in guard:
    rect(slide, x, 3.72, 3.82, 1.55, WHITE, line=BORDER, radius=0.05)
    rect(slide, x + 0.22, 3.95, 0.05, 0.28, AMBER)
    tb(slide, x + 0.4, 3.94, 3.2, 0.3, head, size=11.5, bold=True, color=NAVY)
    tb(slide, x + 0.22, 4.32, 3.38, 0.82, body, size=10.2, color=GRAY, spacing=1.1)
    x += 4.0

tb(slide, 0.75, 5.6, 11.8, 0.5,
   "Sonuç: her specialist, kendi type'ı için bir “ne kadar attack gibi?” score'u üretir.",
   size=14, bold=True, color=NAVY)
tb(slide, 0.75, 6.12, 11.8, 0.65,
   "Dedup özellikle FTP'de belirleyici: 2018 FTP traffic'i 46 unique feature vector'e "
   "iniyor. SSH'de aynı sayı 94.197; bu yüzden brute force specialist'i fiilen SSH öğreniyor.",
   size=11, color=GRAY, spacing=1.12)
notes(slide, "Training protocol'ü beş adım. En kritik iki nokta: birincisi, aynı günün "
             "diğer attack ailelerini negative'e koymuyoruz; ikincisi, target 2017 "
             "row'larını source hash'leriyle anti-join ediyoruz. Dedup özellikle tree "
             "model'lerinde duplicate'leri şişirmemek için gerekli. Son adımda "
             "threshold'u aynı günün %20'sinde seçiyoruz; bu yüzden sonuçlar iyimser "
             "olabilir, bunu limitation olarak taşıyoruz.")

# ================================================================ 6 · model/volume
slide = add_slide("SELECTION", "Model ve volume: tek bir doğru yok",
                  source="Kaynak: reports/transfer-by-attack-type/volume-sweep-findings.md")
tb(slide, 0.75, 1.58, 11.8, 0.55,
   "Dokuz model ailesi (decision tree, RF, GB, HistGB, AdaBoost, LogReg, SVM, "
   "nearest-centroid, XGB) × birden çok positive budget. Her hücre aynı 2017 "
   "target'ında score edildi.", size=11.5, color=GRAY, spacing=1.1)

headers = ["Type", "Positive budget", "Seçilen model", "2017 AUC", "2018 threshold ile F1"]
rows = [
    ["DDoS", "0,1% · 1.374", "Decision tree", "0,9997", "0,998"],
    ["DoS", "0,1% · 1.840", "HistGradientBoosting", "0,9751", "0,231"],
    ["Brute force", "1% · 942", "GradientBoosting", "0,9518", "0,000"],
    ["Botnet", "1% · 1.431", "HistGradientBoosting", "0,7552", "0,350"],
    ["Infiltration", "1% · 147", "HistGradientBoosting", "0,9646", "0,179"],
]
data_table(slide, headers, rows, 0.75, 2.38, 11.83,
           [1.75, 2.0, 3.45, 2.05, 2.58], font=11.5, header_font=9.8, row_h=0.5,
           cell_colors={(1, 4): GREEN, (3, 4): RED, (5, 4): AMBER})

insights = [
    ("Budget, type'a göre değişiyor", "DDoS ve DoS %0,1'de; brute, botnet ve "
     "infiltration %1'de en iyi. Tek bir “daha çok data her zaman daha iyidir” kuralı "
     "yok.", BLUE),
    ("Yanlış volume AUC'yi çökertiyor", "Aynı type'ta RF 75k'da AUC 0,50'ye "
     "düşebiliyor; HistGB DDoS'ta 250k'da 0,9996 kalıyor.", TEAL),
    ("Selection 2017'ye baktı", "Bu tablo 2017 AUC'sine göre seçildi. Sonuçlar bu "
     "model ailesi için upper bound'dur, blind selection değil.", AMBER),
]
x = 0.75
for head, body, accent in insights:
    rect(slide, x, 5.55, 3.82, 1.25, PALE, line=BORDER, radius=0.05)
    rect(slide, x, 5.55, 0.06, 1.25, accent)
    tb(slide, x + 0.24, 5.68, 3.4, 0.28, head, size=10.2, bold=True, color=NAVY)
    tb(slide, x + 0.24, 5.99, 3.4, 0.72, body, size=9.4, color=GRAY, spacing=1.05)
    x += 4.0
notes(slide, "Model selection bir sweep işi: dokuz model ailesini birden çok positive "
             "budget'ta denedik. Tablo, her type için seçilen noktayı gösteriyor. "
             "Dikkat: AUC ile son sütundaki F1 ayrışıyor. Bu, model'in ranking'inin iyi "
             "olabileceği ama 2018'de seçilen threshold'un 2017'ye transfer olmadığı "
             "anlamına geliyor. Bir sonraki slaytın konusu tam olarak bu.")

# ================================================================ 7 · model cards
slide = add_slide("MODEL CARDS", "Beş specialist'in model card'ları",
                  source="Artefaktlar: runs/20261212-integration-scorers/")
headers = ["Type", "2018 günü", "Model", "Positive / Negative", "Stored threshold", "2017 AUC"]
rows = [
    ["DDoS", "20–21 Şubat", "Decision tree", "1.374 / 4.122", "0,9991", "0,9997"],
    ["DoS", "15–16 Şubat", "HistGradientBoosting", "1.840 / 5.520", "0,6667", "0,9751"],
    ["Brute force", "14 Şubat", "GradientBoosting", "942 / 2.826", "1,0000", "0,9518"],
    ["Botnet", "2 Mart", "HistGradientBoosting", "1.431 / 4.293", "0,5000", "0,7552"],
    ["Infiltration", "28 Şubat–1 Mart", "HistGradientBoosting", "147 / 441", "0,3279", "0,9646"],
]
data_table(slide, headers, rows, 0.75, 1.78, 11.83,
           [1.45, 1.65, 3.45, 1.85, 1.65, 1.78], font=11.5, header_font=9.2,
           row_h=0.52, cell_colors={(1, 5): GREEN, (4, 5): RED})

tb(slide, 0.75, 5.22, 3.7, 0.35, "Shared setup", size=12, bold=True, color=NAVY)
bullets(slide, 0.75, 5.65, 5.6, 1.3, [
    "2018 source'unun dedup edilmiş sürümü",
    "Sabit 1:3 positive:negative ratio",
    "Aynı günün %20'sinde stratified validation",
], size=11.2)
tb(slide, 6.65, 5.22, 5.9, 0.35, "Threshold'ların rolü", size=12, bold=True, color=NAVY)
bullets(slide, 6.65, 5.65, 5.9, 1.3, [
    "Stored threshold = 2018 validation'ının best F1'i; yalnızca referans",
    "Temel evaluation = raw probability üzerinde 0,5",
    "İyileştirilmiş operating point = infiltration için 0,997",
], size=11.2)
rect(slide, 0.75, 6.55, 11.83, 0.42, AMBER_LIGHT, radius=0.15)
tb(slide, 0.95, 6.63, 11.45, 0.3,
   "Altıncı type web: 2018'de yalnızca 438 attack var; hiçbir modelde signal çıkmıyor "
   "(2017 AUC ≈ 0,50). Bu yüzden flow fusion'a alınmadı; web'i text branch'i kapsıyor.",
   size=8.8, bold=True, color=AMBER)
notes(slide, "Beş specialist'in model card'ı. Hepsi 2018'in dedup edilmiş source'unda, "
             "1:3 ratio ile ve aynı gün validation'ı ile train edildi. Positive sayılarına "
             "dikkat: infiltration yalnızca 147 positive ile en küçük specialist; DDoS "
             "ise 1.374. Stored threshold'lar 2018'de best F1'i veren threshold'lar; "
             "bunları referans olarak tutuyoruz, çünkü 2017'de aynı threshold'lar "
             "çalışmıyor. Altıncı type web ise data-limited olduğu için flow fusion'da "
             "yok; onu text branch'i kapsıyor.")

# ================================================================ 8 · diagnosis
slide = add_slide("DIAGNOSIS", "Her specialist ne öğrendi, nerede zorlanıyor?")
headers = ["Type", "Model · budget", "Strength", "Limitation"]
rows = [
    ["DDoS", "Decision tree · 0,1%",
     "Volume ve packet rate signature'ı çok net. Threshold da transfer oluyor: 2018 "
     "threshold'u ile F1 0,998.",
     "2018'in DDoS portuna ve pattern'ine bağlı; yine de 2017'de %99,98."],
    ["DoS", "HistGB · 0,1%",
     "Hulk ve GoldenEye'yi iyi ayırıyor; ranking AUC 0,975.",
     "Threshold transfer olmuyor (F1 0,231). Slowloris gibi düşük volume'lü attack'lar "
     "aggregation'da düşüyor."],
    ["Brute force", "GradientBoosting · 1%",
     "SSH-Patator'ı %96,7 detect ediyor; AUC 0,952.",
     "FTP dedup sonrası 46 vector'e iniyor; model fiilen SSH-only. Stored threshold "
     "1,0 → hiç alarm yok."],
    ["Botnet", "HistGB · 1%",
     "Zombie session'larını yakalıyor; threshold 0,5 ile transfer oluyor.",
     "En zayıf ranking (AUC 0,755). Aggregation sonrası Cuma botnet'i %0,5'e iniyor."],
    ["Infiltration", "HistGB · 1%",
     "Portscan + infiltration ayrımı güçlü; AUC 0,965.",
     "Yalnızca 147 positive. 2017 görünümü portscan baskın (4.738 / 4.778)."],
]
data_table(slide, headers, rows, 0.75, 1.6, 11.83,
           [1.45, 2.25, 4.0, 4.13], font=10.4, header_font=10, row_h=0.82,
           align=[PP_ALIGN.LEFT] * 4)
notes(slide, "Her specialist'in bir strength'i, bir de limitation'ı var. DDoS neredeyse "
             "kusursuz; çünkü signature hem 2018'de hem 2017'de çok belirgin. DoS "
             "ranking'de iyi ama threshold transfer olmuyor. Brute force'un durumu: AUC "
             "0,952, ama stored threshold 1,0 olduğu için tek alarm üretmiyor. Botnet en "
             "zayıf ranking; infiltration ise çok az positive'e rağmen portscan sayesinde "
             "yüksek AUC tutuyor.")

# ================================================================ 9 · threshold transport
slide = add_slide("KEY DISTINCTION", "Ranking iyi, threshold transfer olmuyor")
tb(slide, 0.75, 1.62, 5.5, 0.35, "AUC neyi ölçer, neyi ölçmez?", size=14, bold=True,
   color=NAVY)
bullets(slide, 0.75, 2.05, 5.35, 3.15, [
    "**AUC ranking'i ölçer;** alarm üretmez. İyi AUC, doğru threshold olmadan işe yaramaz.",
    "2018 validation'ında seçilen **best-F1 threshold'u** 2017'ye transfer edildiğinde "
    "dört specialist'in dördünde de F1 çöküyor.",
    "En net örnek: **brute force AUC 0,952**, stored threshold **1,000** → tek alarm "
    "yok, F1 **0,000**.",
    "**DDoS istisna:** threshold 0,9991 transfer oluyor, F1 0,998 kalıyor.",
    "Bu yüzden **model selection** ile **operating point**'i ayrı raporluyoruz.",
], size=11.3, gap=8)

headers = ["Type", "2017 AUC", "2018 threshold ile F1", "Diagnosis"]
rows = [
    ["DDoS", "0,9997", "0,998", "threshold transfer oluyor"],
    ["DoS", "0,9751", "0,231", "threshold çok yüksek"],
    ["Brute force", "0,9518", "0,000", "hiç alarm yok"],
    ["Botnet", "0,7552", "0,350", "kısmi transfer"],
    ["Infiltration", "0,9646", "0,179", "muhafazakâr"],
]
data_table(slide, headers, rows, 6.55, 1.85, 6.03,
           [1.4, 1.2, 1.6, 1.83], font=10.6, header_font=8.8, row_h=0.46,
           cell_colors={(3, 2): RED, (1, 2): GREEN, (5, 2): AMBER})

rect(slide, 0.75, 5.7, 11.83, 1.1, NAVY, radius=0.05)
tb(slide, 1.0, 5.84, 1.9, 0.3, "SOLUTION", size=10, bold=True, color=SKY)
tb(slide, 1.0, 6.12, 11.3, 0.6,
   "Calibrator'ı bırak, classifier'ın doğal boundary'si olan raw 0,5'i kullan. Bu tek "
   "değişiklik, 2017'ye dokunmadan DoS'u %13,6 → %63,1'e, SSH brute force'u %0 → "
   "%96,7'ye çıkarıyor.", size=12.2, color=WHITE, spacing=1.12)
notes(slide, "Bu slayt, model selection ile operating point'i ayırıyor. AUC iyi olabilir; "
             "ama 2018'de best F1'i veren threshold 2017'ye transfer olunca alarm "
             "üretmiyor. Brute force bunun en net örneği: AUC 0,952, F1 sıfır. Çözüm, "
             "calibrator'ı bırakıp raw probability'de 0,5 kullanmak. Bu, 2017 label'ına "
             "bakmadan yapılan tek değişiklik ve DoS ile SSH'yi ayağa kaldırıyor.")

# ================================================================ 10 · section 02
section("02", "Fusion Experiment",
        "Flow branch'i ağ şeklini, text branch'i HTTP request'inin içeriğini görür. "
        "İkisini tek decision'da birleştiriyoruz.",
        ["İki branch'in blind spot'u",
         "Architecture, decision rule ve threshold'lar",
         "Full-day results ve complementarity evidence'i"],
        "Fusion'ın amacı tek branch'in recall'ını şişirmek değil; iki farklı evidence "
        "türünü aynı flow üzerinde birleştirmek.")

# ================================================================ 11 · blind spots
slide = add_slide("RATIONALE", "Neden fusion? İki branch'in blind spot'u")
flows = [
    ("FLOW BRANCH", "Ağ şeklini görür, içeriği görmez.", BLUE, LIGHT,
     [("Perşembe", "2.051 web attack flow'u → flow alarm'ı: 0"),
      ("Cuma", "95.144 DDoS → 95.123 alarm (%99,98)"),
      ("Salı / Çarşamba", "HTTP yok; tek evidence flow branch'inden geliyor")]),
    ("TEXT BRANCH", "Request'in içeriğini görür, ağ context'ini görmez.", TEAL,
     TEAL_LIGHT,
     [("Perşembe", "Successful web attacks → %97,1"),
      ("Cuma", "67.696 HTTP'li flow, web attack yok → text sessiz, FPR %0,07"),
      ("Salı / Çarşamba", "Hiç HTTP request yok; text uygulanamaz")]),
]
x = 0.75
for head, sub, accent, fill, items in flows:
    rect(slide, x, 1.72, 5.82, 4.0, fill, line=BORDER, radius=0.035)
    rect(slide, x, 1.72, 0.08, 4.0, accent)
    tb(slide, x + 0.32, 1.95, 4.8, 0.28, head, size=10, bold=True, color=accent)
    tb(slide, x + 0.32, 2.28, 5.1, 0.35, sub, size=13.5, bold=True, color=NAVY)
    yy = 2.95
    for label, value in items:
        tb(slide, x + 0.32, yy, 1.5, 0.26, label, size=9.5, bold=True, color=accent)
        tb(slide, x + 0.32, yy + 0.27, 5.05, 0.62, value, size=10.2, color=DARK,
           spacing=1.08)
        yy += 0.9
    x += 6.0

rect(slide, 0.75, 5.95, 11.83, 0.82, NAVY, radius=0.05)
tb(slide, 1.0, 6.12, 11.3, 0.5,
   "İki branch'in hataları aynı yerde değil. Fusion recall'ı artırmıyor; coverage'ı "
   "genişletiyor.", size=13, bold=True, color=WHITE)
notes(slide, "Fusion'ın gerekçesi iki blind spot. Flow branch'i ağ şeklini görür ama "
             "HTTP içeriğini görmez: Perşembe'de 2.051 web attack flow'unun hiçbirini "
             "yakalayamıyor. Text branch'i ise tam tersi: Cuma'da 67.696 HTTP'li flow var "
             "ama web attack yok, doğru biçimde sessiz kalıyor; Salı ve Çarşamba'da hiç "
             "HTTP yok. Bu yüzden iki branch'i birleştirmek, aynı evidence'ı iki kez "
             "saymak değil; farklı evidence'ları toplamak.")

# ================================================================ 12 · architecture
slide = add_slide("ARCHITECTURE", "Aynı flow, iki evidence, tek decision")

rect(slide, 0.75, 1.6, 11.83, 1.62, LIGHT, line=BORDER, radius=0.03)
tag(slide, 0.95, 1.72, 2.15, 0.26, "FLOW BRANCH · 77 FEATURES", BLUE, size=8)
flow_boxes = [
    ("Labeled CSV", "77 flow feature'ı"),
    ("5 specialist", "p_DDoS … p_inf"),
    ("p_flow = max(p_i)", "ensemble probability"),
    ("alarm_flow", "beş alarmın union'ı"),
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

rect(slide, 0.75, 3.4, 11.83, 1.62, TEAL_LIGHT, line=RGBColor(0xC3, 0xDF, 0xD8), radius=0.03)
tag(slide, 0.95, 3.52, 1.95, 0.26, "TEXT BRANCH · HTTP", TEAL, size=8)
text_boxes = [
    ("PCAP → Zeek", "HTTP request'leri"),
    ("EFE", "(location, name, value)"),
    ("request score'u", "max field score'u"),
    ("margin > 1,2164", "alarm_text"),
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
tb(slide, 2.55, 5.53, 2.0, 0.28, "FUSION", size=9, bold=True, color=SKY)
tb(slide, 2.55, 5.8, 8.25, 0.45,
   "flow alarm'ı = alarm_flow VEYA alarm_text", size=17, bold=True, color=WHITE)

tb(slide, 0.75, 6.62, 11.83, 0.32,
   "HTTP request'i olmayan flow'da text score'u 0'dır; flow decision'ı aynen korunur.",
   size=10.5, italic=True, color=GRAY)
notes(slide, "Architecture iki paralel branch. Üstte flow branch'i: 77 feature, beş "
             "specialist, en yüksek probability ve alarm'ların union'ı. Altta text "
             "branch'i: PCAP'ten Zeek ile HTTP request'leri, EFE ile field bazlı "
             "score'lama, margin threshold'u. İki branch aynı flow_id ve timestamp "
             "üzerinden eşleşiyor; decision OR-of-alarms. HTTP yoksa text score'u sıfır, "
             "flow decision'ı bozulmuyor.")

# ================================================================ 13 · text arm
slide = add_slide("TEXT BRANCH", "EFE bir HTTP request'ini nasıl score ediyor?")
steps = [
    ("1", "Parse et", "Request, (location, name, value) triplet'lerine bölünür: header, "
     "cookie, body parameter."),
    ("2", "Score'la", "Linear SGD model'i her field'a 0–1 arası bir score verir."),
    ("3", "Topla", "Request'in score'u, en yüksek field score'udur. Margin 1,2164'ü "
     "geçerse request alarm üretir."),
    ("4", "Flow'a bağla", "Flow'un text score'u, request'lerinin en yükseğidir. HTTP "
     "yoksa score 0'dır."),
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
bullets(slide, 6.55, 2.28, 5.75, 1.75, [
    "EFE'nin **val-scores** dosyası yok; text probability'leri target distribution'da "
    "calibrate edilemiyor.",
    "Calibrate olmayan probability'leri çarpmak (noisy-OR) yanıltıcı olur. Bu yüzden "
    "ikincil branch.",
    "Raporlanan decision, iki **binary alarm'ın** union'ı: daha basit, calibration'a "
    "duyarsız.",
    "Text decision'ı kendi margin threshold'unu kullanır; flow decision'ı raw 0,5'te "
    "kalır.",
    "**Tek yönlü evidence:** text alarm'ı flow decision'ını yukarı çekebilir; tek başına "
    "susturamaz.",
], size=10, gap=5)
rect(slide, 6.55, 3.98, 5.75, 0.72, WHITE, line=BORDER, radius=0.04)
tb(slide, 6.72, 4.06, 5.45, 0.56,
   "request_alarm = 1[ max_field(score) > 1,2164 ]\n"
   "flow_text = max_request(request_score)", size=8.6, color=TEAL, spacing=1.25)
tb(slide, 6.55, 4.85, 5.75, 0.45,
   "Yani fusion, iki modelin probability'sini karıştırmıyor; iki specialist'in “alarm "
   "var mı?” cevabını birleştiriyor.", size=10, italic=True, color=GRAY, spacing=1.05)

rect(slide, 0.75, 5.75, 11.83, 0.85, TEAL_LIGHT, line=RGBColor(0xC3, 0xDF, 0xD8),
     radius=0.06)
stats = [
    ("EFE baseline-v6", "header option C"),
    ("Margin threshold 1,2164", "EFE'nin kendi değeri"),
    ("Text FPR %0,04–0,07", "günlük, yalnızca benign"),
    ("max over requests", "flow seviyesinde toplama"),
]
x = 1.0
for head, sub in stats:
    tb(slide, x, 5.9, 2.65, 0.25, head, size=10.5, bold=True, color=TEAL)
    tb(slide, x, 6.17, 2.65, 0.28, sub, size=8.8, color=GRAY)
    x += 2.9
notes(slide, "Text branch'i EFE'nin baseline-v6 model'i. Request triplet'lere ayrılıyor, "
             "her field score'lanıyor, request'in score'u en yüksek field score'u oluyor. "
             "Threshold bir margin: 1,2164. Flow seviyesinde request'lerin en yükseğini "
             "alıyoruz. Neden probability'leri çarpmıyoruz? Çünkü EFE'nin validation "
             "score'ları elimizde yok; target distribution'da calibrate değil. Bu yüzden "
             "OR-of-alarms ana kural, noisy-OR yalnızca ikincil.")

# ================================================================ 14 · operating point
slide = add_slide("OPERATING POINT", "Decision rule ve operating point")
rules = [
    ("Flow score'u", "p_flow = max(p_i)"),
    ("Flow alarm'ı", "alarm'ların union'ı"),
    ("Fusion", "flow VEYA text alarm'ı"),
    ("Aggregation", "source başına 60 sn içinde ≥3 alarm"),
]
x = 0.75
for head, value in rules:
    rect(slide, x, 1.58, 2.86, 0.9, PALE, line=BORDER, radius=0.05)
    tb(slide, x + 0.18, 1.68, 2.55, 0.22, head, size=8.5, bold=True, color=BLUE)
    tb(slide, x + 0.18, 1.94, 2.55, 0.42, value, size=11, bold=True, color=NAVY)
    x += 3.0

headers = ["Configuration", "Günlük fusion FPR", "Cuma recall", "Perşembe recall"]
rows = [
    ["0,5 · tüm specialist'ler", "2,31–2,86%", "99,6%", "65,4%"],
    ["+ infiltration 0,997", "1,18–1,76%", "99,1%", "60,6%"],
    ["+ aggregation k≥3 / 60s", "1,06–1,60%", "98,5%", "60,7%"],
]
data_table(slide, headers, rows, 0.75, 2.72, 7.55,
           [2.6, 1.75, 1.5, 1.7], font=10.3, header_font=9.5, row_h=0.52,
           cell_fills={(3, 1): GREEN_LIGHT})
tb(slide, 0.75, 4.78, 7.55, 0.55,
   "FPR, Pazartesi–Cuma aralığıdır. Recall yalnızca attack içeren günlerde anlamlı. Ara "
   "adım yalnızca infiltration threshold'unu yükseltir.", size=9, color=GRAY,
   spacing=1.1)

rect(slide, 8.55, 2.72, 4.03, 2.55, PALE, line=BORDER, radius=0.05)
tb(slide, 8.75, 2.88, 3.6, 0.28, "Neden yalnızca infiltration?", size=10.5, bold=True,
   color=NAVY)
tb(slide, 8.75, 3.22, 3.6, 1.3,
   "Infiltration specialist'i tüm traffic'e uygulandığında en çok false positive "
   "üretiyor. 0,997, onun source validation'ındaki %1 FPR noktası. Diğer specialist'lerin "
   "0,5 boundary'si korunuyor; böylece tek tek threshold tuning yapılmıyor.",
   size=9.2, color=GRAY, spacing=1.08)
rect(slide, 8.75, 4.42, 3.6, 0.012, BORDER)
tb(slide, 8.75, 4.56, 3.6, 0.28, "Pazartesi FPR: 2,31% → 1,06%", size=9.5, bold=True,
   color=GREEN)
tb(slide, 8.75, 4.84, 3.6, 0.28, "Cuma recall: 99,6% → 98,5%", size=9.5, bold=True,
   color=AMBER)

rect(slide, 0.75, 5.55, 11.83, 0.85, NAVY, radius=0.05)
tb(slide, 0.98, 5.7, 11.3, 0.6,
   "FPR yarıya iniyor; bedeli, seyrek ve düşük volume'lü attack'larda (Slowloris, "
   "botnet) recall kaybı.", size=11, bold=True, color=WHITE, spacing=1.05)
notes(slide, "Decision rule net: flow'da en yüksek probability ve alarm'ların union'ı, "
             "text'te margin threshold'u, fusion'da OR. Aggregation yalnızca aynı "
             "source'tan 60 saniyede en az üç alarm istiyor. Tablo üç operating point'i "
             "karşılaştırıyor: tümü 0,5, yalnızca infiltration 0,997, bir de aggregation. "
             "FPR 2,3–2,9'dan 1,06–1,60'a iniyor; Cuma recall'ı 99,6'dan 98,5'e, "
             "Perşembe 65,4'ten 60,7'ye düşüyor. Bu bedel özellikle botnet ve Slowloris "
             "gibi seyrek attack'larda sert.")

# ================================================================ 15 · chart
slide = add_slide("VISUAL", "FPR nasıl yarıya indi?",
                  source="Flow branch'i; fusion değerleri önceki tabloda")
tb(slide, 0.75, 1.55, 11.83, 0.35,
   "Üç farklı configuration, aynı flow branch'i. Solda günlük false positive rate, "
   "sağda final operating point'te flow recall.", size=10.5, color=GRAY)
pic = slide.shapes.add_picture(str(FPR_PLOT), Inches(1.37), Inches(1.95), width=Inches(10.6))
tb(slide, 0.75, 1.95 + pic.height / 914400 + 0.03, 11.83, 0.25,
   "Figure: flow branch'inin operating point'leri. Fusion değerleri önceki slayttaki "
   "tabloda.", size=8, color=GRAY, align=PP_ALIGN.CENTER)

chart_notes = [
    ("Threshold etkisi", "Yalnızca infiltration 0,997: Pazartesi FPR %2,31 → %1,14.",
     BLUE),
    ("Aggregation", "k≥3 / 60s: %1,14 → %1,02; Cuma recall %99,0 → %98,4.", TEAL),
    ("Bedel", "Slowloris %93,9 → %38,7; botnet %76,4 → %0,5.", AMBER),
]
x = 0.75
for head, body, accent in chart_notes:
    rect(slide, x, 6.12, 3.82, 0.72, PALE, line=BORDER, radius=0.05)
    rect(slide, x, 6.12, 0.06, 0.72, accent)
    tb(slide, x + 0.22, 6.18, 3.4, 0.22, head, size=9.2, bold=True, color=accent)
    tb(slide, x + 0.22, 6.42, 3.45, 0.34, body, size=8.4, color=GRAY, spacing=1.02)
    x += 4.0
notes(slide, "Bu grafik üç operating point'i yan yana koyuyor. Sol panelde her gün için "
             "üç bar var: tümü 0,5, yalnızca infiltration 0,997 ve ek olarak aggregation. "
             "Sağ panel final operating point'te flow recall'ı. Görüldüğü gibi FPR her "
             "günde yarıya iniyor; Cuma recall'ı yalnızca 0,6 puan düşüyor. Ama bu "
             "ortalamanın altında Slowloris ve botnet gibi seyrek attack'lar çok daha "
             "sert etkileniyor.")

# ================================================================ 16 · daily results
slide = add_slide("RESULTS", "Full-day, final operating point",
                  source="Final: infiltration 0,997 + aggregation k≥3/60s")
headers = ["Gün", "Flow recall / FPR", "Text recall / FPR", "Fusion recall / FPR",
           "Fusion F1"]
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
   "Salı ve Çarşamba'da HTTP request yok; fusion flow decision'ına eşittir. FPR yalnızca "
   "benign flow'lar üzerinden hesaplanır.", size=10, color=GRAY)

tiles = [
    ("99,98%", "Cuma DDoS recall", GREEN),
    ("96,7%", "Salı SSH-Patator recall", BLUE),
    ("97,1%", "Perşembe successful web recall", TEAL),
]
x = 0.75
for value, label, accent in tiles:
    rect(slide, x, 5.7, 3.82, 1.05, PALE, line=BORDER, radius=0.05)
    rect(slide, x, 5.7, 0.06, 1.05, accent)
    tb(slide, x + 0.25, 5.82, 1.6, 0.5, value, size=20, bold=True, color=accent)
    tb(slide, x + 1.85, 5.92, 1.85, 0.6, label, size=9.5, color=GRAY, spacing=1.05)
    x += 4.0
notes(slide, "Bu tablo final operating point: infiltration 0,997 ve aggregation. "
             "Pazartesi yalnızca FPR anlamlı: %1,06. Salı ve Çarşamba'da HTTP yok; fusion "
             "flow ile aynı. Perşembe'de text 1,60 FPR karşılığında fusion'ı %60,7'ye "
             "çıkarıyor. Cuma DDoS sayesinde %98,5. F1'e bakınca Cuma çok güçlü, "
             "Perşembe ise web'in attempted kısmı yüzünden 0,553'te kalıyor.")

# ================================================================ 17 · origins
slide = add_slide("EVIDENCE", "Detection nereden geliyor?")
rect(slide, 0.75, 1.58, 5.82, 3.95, LIGHT, line=BORDER, radius=0.035)
rect(slide, 0.75, 1.58, 0.07, 3.95, BLUE)
tb(slide, 1.02, 1.75, 5.2, 0.3, "FLOW SPECIALISTS · final operating point",
   size=9.5, bold=True, color=BLUE)
flow_rows = [
    ("DDoS", "99,98%"), ("SSH-Patator", "96,7%"), ("Portscan (Cuma)", "96,3%"),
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
tb(slide, 7.05, 1.75, 5.2, 0.3, "TEXT MODEL · fusion view", size=9.5, bold=True,
   color=TEAL)
text_rows = [
    ("Web brute force", "98,6%"), ("XSS", "100%"), ("SQL injection", "84,6%"),
    ("Successful web (total)", "97,1%"), ("Attempted web", "2,0%"),
    ("Text FPR", "0,04–0,07%"),
]
yy = 2.15
for label, value in text_rows:
    tb(slide, 7.05, yy, 3.55, 0.24, label, size=9.4, color=DARK)
    tb(slide, 10.58, yy, 1.7, 0.24, value, size=9.4, bold=True,
       color=GREEN if value.startswith(("98", "100", "84", "97")) else
       RED if value.startswith("2,") else NAVY, align=PP_ALIGN.RIGHT)
    yy += 0.325
tb(slide, 7.05, 4.35, 5.2, 0.95,
   "Flow branch'i web'i hiç görmez; text branch'i ağ attack'larını görmez. Aynı gün "
   "içinde iki farklı evidence türü devreye giriyor.", size=9.2, italic=True,
   color=GRAY, spacing=1.08)

rect(slide, 0.75, 5.72, 11.83, 0.95, NAVY, radius=0.05)
tb(slide, 1.0, 5.86, 11.3, 0.7,
   "Perşembe: flow web'in %0'ını görürken text successful web attack'lerin %97,1'ini "
   "yakalıyor. Cuma: text sessizken flow DDoS'un %99,98'ini yakalıyor.", size=11.3,
   bold=True, color=WHITE, spacing=1.1)
notes(slide, "Bu slayt iki branch'in ne yakaladığını yan yana koyuyor. Flow tarafında "
             "DDoS, SSH ve portscan güçlü; web sıfır. Text tarafında web brute force, "
             "XSS ve SQL çok güçlü; ağ attack'larında sessiz. Perşembe ve Cuma tam "
             "olarak bu complementarity'yi gösteriyor. Dikkat: buradaki flow değerleri "
             "final aggregation noktası; bu yüzden Slowloris ve botnet düşük.")

# ================================================================ 18 · balance
slide = add_slide("BALANCE", "Ne kazandık, ne kaybettik?")
quads = [
    ("KAZANÇ", GREEN, GREEN_LIGHT,
     ["DDoS %99,98; SSH-Patator %96,7",
      "Successful web attacks %97,1",
      "Full-day FPR 1,06–1,60"]),
    ("BEDEL", AMBER, AMBER_LIGHT,
     ["Aggregation Slowloris'i %93,9 → %38,7'ye indiriyor",
      "Cuma botnet %76,4 → %0,5",
      "Attempted web %2,0"]),
    ("AÇIK PROBLEM", RED, RED_LIGHT,
     ["Her specialist tüm traffic'i görüyor: FPR hâlâ yüksek",
      "Text probability'leri calibrate edilmemiş",
      "Model selection 2017'ye baktı: upper bound"]),
    ("SONRAKİ ADIM", BLUE, LIGHT,
     ["Protocol/port bazlı routing",
      "Segment bazlı threshold'lar",
      "PCAP → flow pipeline'ı ve end-to-end latency"]),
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
   "Fusion'ın değeri coverage'da; maliyeti seyrek attack'larda. İkisini birlikte "
   "raporlamak zorundayız.", size=10.5, italic=True, color=GRAY)
notes(slide, "Dürüst bilanço dört kutuda. Kazanç tarafı net: DDoS, SSH ve web. Bedel "
             "tarafı da net: aggregation seyrek attack'ları vuruyor; Slowloris %93,9'dan "
             "%38,7'ye, Cuma botnet %76,4'ten %0,5'e iniyor. Açık problem FPR ve "
             "calibration. Sonraki adım protocol/port routing ve segment bazlı "
             "threshold'lar. Bu tabloyu gizlemek, sistemi olduğundan iyi göstermek olur.")

# ================================================================ 19 · close
slide = prs.slides.add_slide(BLANK)
rect(slide, 0, 0, 13.333, 7.5, NAVY)
rect(slide, 0, 0, 0.2, 7.5, STEEL)
tb(slide, 1.0, 1.05, 11.2, 0.3, "SUMMARY", size=10.5, bold=True, color=SKY)
tb(slide, 1.0, 1.55, 11.3, 1.35,
   "Ağ şeklini beş specialist,\nrequest içeriğini EFE görür.", size=32, bold=True,
   color=WHITE, spacing=1.05)
tb(slide, 1.0, 3.1, 11.3, 0.7, "Tek decision, iki evidence.", size=24, bold=True,
   color=RGBColor(0xC9, 0x8A, 0x3A))
rect(slide, 1.0, 4.1, 11.3, 0.012, RGBColor(0x3D, 0x5D, 0x8C))
stats = [("99,98%", "DDoS"), ("96,7%", "SSH brute"), ("97,1%", "successful web"),
         ("1,06–1,60%", "fusion FPR")]
x = 1.0
for value, label in stats:
    tb(slide, x, 4.4, 2.6, 0.6, value, size=24, bold=True, color=WHITE)
    tb(slide, x, 5.0, 2.6, 0.3, label, size=10, color=RGBColor(0xA9, 0xBC, 0xD6))
    x += 2.85
tb(slide, 1.0, 6.35, 8.0, 0.35, "Teşekkürler · Sorular", size=15,
   color=RGBColor(0xD5, 0xDF, 0xEE))
notes(slide, "Kapanış: iki farklı evidence katmanı, tek decision. Beş specialist ağ "
             "şeklini, EFE request içeriğini görüyor. Sayılar DDoS, SSH ve web "
             "tarafındaki kazancı; FPR ise ana açık problemi gösteriyor. Sorular.")

# ---------------------------------------------------------------- save
OUT.parent.mkdir(parents=True, exist_ok=True)
prs.save(OUT)
print(f"[pptx] {OUT} ({OUT.stat().st_size:,} bytes, {len(prs.slides)} slides)")
