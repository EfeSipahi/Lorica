"""Editorial, paper-style deck: attack-type specialists and flow/HTTP fusion.

Design notes: warm paper, serif display type, thin rules, asymmetric layouts,
no filled cards, no dark section dividers. Technical terms stay in English.
"""
from __future__ import annotations

from pathlib import Path

from lxml import etree
from pptx import Presentation
from pptx.dml.color import RGBColor
from pptx.enum.shapes import MSO_CONNECTOR, MSO_SHAPE
from pptx.enum.text import MSO_ANCHOR, PP_ALIGN
from pptx.oxml.ns import qn
from pptx.util import Inches, Pt

ROOT = Path(__file__).resolve().parents[1]
OUT = ROOT / "sunum" / "yigit_sunum_v5.pptx"
CHART = ROOT / "sunum" / "fpr-operating-point-paper.png"

# ---------------------------------------------------------------- palette
PAPER = RGBColor(0xF7, 0xF4, 0xEE)
INK = RGBColor(0x1B, 0x1B, 0x1B)
MUTED = RGBColor(0x6E, 0x66, 0x5B)
RULE = RGBColor(0xD9, 0xD1, 0xC3)
ACCENT = RGBColor(0xB3, 0x4A, 0x2C)
ACCENT_LIGHT = RGBColor(0xEF, 0xE0, 0xD8)
TEAL = RGBColor(0x2C, 0x6A, 0x63)
TEAL_LIGHT = RGBColor(0xE3, 0xEE, 0xEB)
GOLD = RGBColor(0xA9, 0x7B, 0x2F)
WHITE = RGBColor(0xFF, 0xFF, 0xFF)

SERIF = "Georgia"
SANS = "Calibri"
MONO = "Consolas"

prs = Presentation()
prs.slide_width = Inches(13.333)
prs.slide_height = Inches(7.5)
BLANK = prs.slide_layouts[6]


# ---------------------------------------------------------------- primitives
def _spacing(run, value: int) -> None:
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


def hairline(slide, x, y, w, color=RULE, weight=0.6):
    return rect(slide, x, y, w, weight / 72, color)


def vline(slide, x, y, h, color=RULE, weight=0.6):
    return rect(slide, x, y, weight / 72, h, color)


def tb(slide, x, y, w, h, value, *, size=11, font=SANS, bold=False, italic=False,
       color=INK, align=PP_ALIGN.LEFT, anchor=MSO_ANCHOR.TOP, spacing=1.0):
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
    run.font.name = font
    return box


def label(slide, x, y, w, value, *, color=ACCENT, size=7.5, align=PP_ALIGN.LEFT):
    box = tb(slide, x, y, w, 0.22, value.upper(), size=size, font=MONO, bold=True,
             color=color, align=align)
    for run in box.text_frame.paragraphs[0].runs:
        _spacing(run, 140)
    return box


def bullet_list(slide, x, y, w, items, *, size=10, color=INK, gap=9,
                bullet="—", bullet_color=ACCENT, spacing=1.05):
    box = slide.shapes.add_textbox(Inches(x), Inches(y), Inches(w), Inches(3))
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
        dot.text = f"{bullet}  "
        dot.font.size = Pt(size)
        dot.font.color.rgb = bullet_color
        dot.font.name = SANS
        for j, part in enumerate(item.split("**")):
            if not part:
                continue
            run = para.add_run()
            run.text = part
            run.font.size = Pt(size)
            run.font.bold = j % 2 == 1
            run.font.color.rgb = color
            run.font.name = SANS
    return box


def arrow(slide, x1, y1, x2, y2, color=INK, weight=0.9):
    conn = slide.shapes.add_connector(MSO_CONNECTOR.STRAIGHT, Inches(x1), Inches(y1),
                                      Inches(x2), Inches(y2))
    conn.line.color.rgb = color
    conn.line.width = Pt(weight)
    ln = conn.line._get_or_add_ln()
    tail = etree.SubElement(ln, qn("a:tailEnd"))
    tail.set("type", "triangle")
    tail.set("w", "sm")
    tail.set("len", "sm")
    return conn


def dot(slide, x, y, d, number, *, color=ACCENT, size=8):
    shape = rect(slide, x, y, d, d, PAPER, line=color, radius=0.5)
    frame = shape.text_frame
    frame.margin_left = 0
    frame.margin_right = 0
    frame.margin_top = 0
    frame.margin_bottom = 0
    frame.vertical_anchor = MSO_ANCHOR.MIDDLE
    para = frame.paragraphs[0]
    para.alignment = PP_ALIGN.CENTER
    run = para.add_run()
    run.text = str(number)
    run.font.size = Pt(size)
    run.font.bold = True
    run.font.color.rgb = color
    run.font.name = MONO
    return shape


def notes(slide, value: str) -> None:
    slide.notes_slide.notes_text_frame.text = value


NO_STYLE = "{2D5ABB26-0587-4C30-8999-92F81FD0307C}"


def _bottom_border(cell, color: RGBColor, weight: float) -> None:
    tcPr = cell._tc.get_or_add_tcPr()
    for tag in ("a:lnL", "a:lnR", "a:lnT", "a:lnB"):
        for el in tcPr.findall(qn(tag)):
            tcPr.remove(el)
    ln = etree.SubElement(tcPr, qn("a:lnB"))
    ln.set("w", str(int(weight * 12700)))
    ln.set("cap", "flat")
    ln.set("cmpd", "sng")
    ln.set("algn", "ctr")
    fill = etree.SubElement(ln, qn("a:solidFill"))
    etree.SubElement(fill, qn("a:srgbClr")).set(
        "val", "%02X%02X%02X" % (color[0], color[1], color[2])
    )
    etree.SubElement(ln, qn("a:prstDash")).set("val", "solid")


def table(slide, headers, rows, x, y, widths, *, font=10.2, header_font=7.8,
          row_h=0.48, header_h=0.36, aligns=None, colors=None,
          first_serif=True):
    n_rows = len(rows) + 1
    n_cols = len(headers)
    shape = slide.shapes.add_table(n_rows, n_cols, Inches(x), Inches(y),
                                   Inches(sum(widths)),
                                   Inches(header_h + row_h * len(rows)))
    tbl = shape.table
    tbl.first_row = False
    tbl.horz_banding = False
    tbl.rows[0].height = Inches(header_h)
    for i, width in enumerate(widths):
        tbl.columns[i].width = Inches(width)
    for r in range(1, n_rows):
        tbl.rows[r].height = Inches(row_h)

    for el in tbl._tbl.tblPr.findall(qn("a:tableStyleId")):
        el.text = NO_STYLE

    aligns = aligns or [PP_ALIGN.LEFT] + [PP_ALIGN.CENTER] * (n_cols - 1)
    for c, head in enumerate(headers):
        cell = tbl.cell(0, c)
        _bottom_border(cell, INK, 0.9)
        cell.fill.solid()
        cell.fill.fore_color.rgb = PAPER
        cell.margin_left = Inches(0.06)
        cell.margin_right = Inches(0.06)
        cell.margin_top = Inches(0.02)
        cell.margin_bottom = Inches(0.02)
        cell.vertical_anchor = MSO_ANCHOR.MIDDLE
        p = cell.text_frame.paragraphs[0]
        p.alignment = aligns[c]
        run = p.add_run()
        run.text = head.upper()
        run.font.size = Pt(header_font)
        run.font.bold = True
        run.font.color.rgb = MUTED
        run.font.name = MONO
        _spacing(run, 60)

    for r, row in enumerate(rows, start=1):
        for c, value in enumerate(row):
            cell = tbl.cell(r, c)
            _bottom_border(cell, RULE, 0.5)
            cell.fill.solid()
            cell.fill.fore_color.rgb = PAPER
            cell.margin_left = Inches(0.06)
            cell.margin_right = Inches(0.06)
            cell.margin_top = Inches(0.02)
            cell.margin_bottom = Inches(0.02)
            cell.vertical_anchor = MSO_ANCHOR.MIDDLE
            p = cell.text_frame.paragraphs[0]
            p.alignment = aligns[c]
            run = p.add_run()
            run.text = str(value)
            run.font.size = Pt(font)
            run.font.name = SERIF if (first_serif and c == 0) else SANS
            run.font.bold = bool(first_serif and c == 0)
            run.font.color.rgb = INK
            if colors and (r, c) in colors:
                run.font.color.rgb = colors[(r, c)]
                run.font.bold = True
    return shape


def new_slide(section: str, title: str, *, lead: str | None = None,
              title_size=26, page=True):
    slide = prs.slides.add_slide(BLANK)
    rect(slide, 0, 0, 13.333, 7.5, PAPER)
    label(slide, 0.9, 0.42, 6.0, section)
    tb(slide, 10.15, 0.42, 2.3, 0.2, "Lorica / YİĞİT", size=7.5, font=MONO,
       color=MUTED, align=PP_ALIGN.RIGHT)
    rect(slide, 0.9, 0.82, 0.5, 0.035, ACCENT)
    tb(slide, 0.9, 0.95, 11.4, 0.7, title, size=title_size, font=SERIF, color=INK,
       spacing=1.0)
    if lead:
        tb(slide, 0.9, 1.63, 10.9, 0.45, lead, size=11, color=MUTED, spacing=1.08)
    hairline(slide, 0.9, 7.04, 11.45, RULE, 0.5)
    tb(slide, 0.9, 7.12, 6.0, 0.2, "Lorica · YİĞİT hattı", size=7.5, font=SANS,
       color=MUTED)
    if page:
        tb(slide, 11.85, 7.1, 0.5, 0.2, str(len(prs.slides)), size=8, font=MONO,
           color=MUTED, align=PP_ALIGN.RIGHT)
    return slide


# ================================================================ 1 · cover
slide = prs.slides.add_slide(BLANK)
rect(slide, 0, 0, 13.333, 7.5, PAPER)
rect(slide, 0.9, 0.75, 0.045, 5.85, ACCENT)
label(slide, 1.15, 0.72, 6.0, "BLM411 · Proje I")
tb(slide, 1.15, 1.28, 7.5, 1.0, "Attack type bazlı modeller", size=35, font=SERIF,
   color=INK, spacing=1.02)
tb(slide, 1.15, 2.12, 7.5, 1.0, "ve flow + HTTP fusion", size=35, font=SERIF,
   color=ACCENT, spacing=1.02)
tb(slide, 1.15, 3.3, 6.6, 0.35,
   "CSE-CIC-IDS2018'de training · CIC-IDS2017'de full-day evaluation",
   size=12.5, color=MUTED)
tb(slide, 1.15, 3.9, 6.3, 1.2,
   "Beş attack type için ayrı birer binary classifier kurduk; ardından bu flow\n"
   "specialist'lerini, baseline-v6 HTTP value modeli ile tek bir decision altında\n"
   "birleştirdik.", size=11.5, color=INK, spacing=1.18)
hairline(slide, 1.15, 5.65, 5.1, RULE, 0.6)
tb(slide, 1.15, 5.82, 6.4, 0.3, "[Ekip] · Danışman: [Unvan Ad SOYAD]", size=9.5,
   color=MUTED)
tb(slide, 1.15, 6.12, 6.4, 0.3, "Aralık 2026 · YİĞİT hattı", size=9.5, color=MUTED)

# right index
index = [
    ("77", "FLOW FEATURES", "duration, bytes, IAT, flags"),
    ("05", "SPECIALISTS", "DDoS, DoS, brute force, botnet, infiltration"),
    ("01", "FUSION DECISION", "flow alarm'ı VEYA text alarm'ı"),
]
y = 1.25
for num, head, sub in index:
    hairline(slide, 8.55, y, 3.75, RULE, 0.6)
    tb(slide, 8.55, y + 0.18, 1.1, 0.7, num, size=30, font=SERIF, color=ACCENT)
    label(slide, 9.55, y + 0.24, 2.7, head, color=MUTED, size=7)
    tb(slide, 9.55, y + 0.5, 2.7, 0.55, sub, size=9.5, color=INK, spacing=1.05)
    y += 1.52
hairline(slide, 8.55, 5.8, 3.75, RULE, 0.6)
tb(slide, 8.55, 5.92, 3.75, 0.5, "Yalnızca iki konu:\nmodeller ve fusion experiment.",
   size=9.5, italic=True, color=MUTED, spacing=1.1)
notes(slide, "Bu sunum iki konuya odaklanıyor: attack type bazlı modeller ve flow + "
             "HTTP fusion deneyi. Dataset tanıtımı, literature review ve decision "
             "policy gibi yan deneyleri bilinçli olarak kapsam dışında bıraktım.")

# ================================================================ 2 · scope
slide = new_slide("SCOPE", "Sunumun iki bölümü",
                  lead="İki soru: specialist'ler nasıl kuruldu, fusion ne kazandırdı?")
cols = [
    (0.9, "01", "Attack type bazlı modeller",
     "Neden tek bir genel model yetmiyor? 2018'in ilgili gününde her attack type "
     "için ayrı bir binary classifier kurduk. Dedup, 1:3 sampling, model × volume "
     "sweep'i ve beş specialist'in model card'ları bu bölümde.",
     ["Neden attack type bazlı model?", "Training protocol'ü",
      "Model ve volume selection'ı", "Beş specialist'in diagnosis'i"]),
    (6.85, "02", "Fusion experiment",
     "Flow branch'i ağ şeklini, text branch'i HTTP request'inin içeriğini görür. "
     "İki branch'i OR-of-alarms ile birleştirip CIC-IDS2017'nin beş gününü full-day "
     "olarak değerlendiriyoruz.",
     ["İki branch'in blind spot'u", "Architecture ve decision rule",
      "Threshold ve aggregation", "Günlük ve class bazlı results"]),
]
for x, num, head, body, items in cols:
    tb(slide, x, 2.15, 0.8, 0.5, num, size=26, font=SERIF, color=ACCENT)
    tb(slide, x + 0.82, 2.22, 4.4, 0.35, head, size=16.5, font=SERIF, color=INK)
    tb(slide, x, 2.86, 5.1, 1.35, body, size=10.6, color=INK, spacing=1.14)
    yy = 4.55
    for item in items:
        hairline(slide, x, yy - 0.08, 5.05, RULE, 0.5)
        tb(slide, x, yy, 0.2, 0.25, "›", size=11, font=SANS, color=ACCENT)
        tb(slide, x + 0.24, yy, 4.8, 0.25, item, size=10.2, color=MUTED)
        yy += 0.4
vline(slide, 6.55, 2.12, 4.15, RULE, 0.6)
tb(slide, 0.9, 6.55, 11.4, 0.3,
   "Scope dışı: dataset tanıtımı, literature review, decision policy ve session "
   "bazlı deneyler.", size=9, italic=True, color=MUTED)
notes(slide, "Sunumu iki bölüme ayırdım. Birinci bölüm, specialist'lerin nasıl "
             "kurulduğu ve her birinin ne öğrendiği. İkinci bölüm, bu specialist'lerin "
             "HTTP modeli ile nasıl birleştirildiği ve ne sonuç verdiği.")

# ================================================================ 3 · section 01
slide = prs.slides.add_slide(BLANK)
rect(slide, 0, 0, 13.333, 7.5, PAPER)
tb(slide, 0.55, 0.55, 2.4, 1.7, "01", size=118, font=SERIF, color=ACCENT)
vline(slide, 3.0, 1.0, 5.3, RULE, 0.7)
label(slide, 3.35, 0.95, 4.0, "Section one", color=MUTED)
tb(slide, 3.35, 1.2, 9.0, 0.85, "Attack Type Bazlı Modeller", size=36, font=SERIF,
   color=INK)
tb(slide, 3.35, 2.35, 8.6, 1.1,
   "Tek bir decision boundary bütün attack ailelerine yetmediği için her type için "
   "ayrı bir binary classifier train ettik.", size=13.5, color=MUTED, spacing=1.16)
items = ["Neden attack type bazlı model?",
         "Training protocol'ü ve model × volume selection'ı",
         "Beş specialist'in model card'ları ve transfer diagnosis'i"]
y = 4.05
for i, item in enumerate(items, start=1):
    label(slide, 3.35, y, 0.4, f"0{i}", color=ACCENT, size=8)
    tb(slide, 3.9, y - 0.03, 8.0, 0.35, item, size=14, font=SERIF, color=INK)
    y += 0.55
tb(slide, 3.35, 6.35, 8.2, 0.5,
   "Bu bölümün ana fikri: aynı 77 feature, attack type'a göre farklı anlam taşıyor.",
   size=9.5, italic=True, color=MUTED)
tb(slide, 11.85, 7.1, 0.5, 0.2, str(len(prs.slides)), size=8, font=MONO, color=MUTED,
   align=PP_ALIGN.RIGHT)
notes(slide, "Bu bölümün ana fikri: aynı 77 feature, attack type'a göre farklı anlam "
             "taşıyor. Bu yüzden model'i de type'a göre seçiyoruz.")

# ================================================================ 4 · why per type
slide = new_slide("RATIONALE", "Neden attack type bazlı model?")
tb(slide, 0.9, 1.82, 4.15, 1.6,
   "Tek bir genel model; DDoS'un volume'ünü, portscan'in kısa flow'unu ve brute "
   "force'un tekrarlı session'ını aynı decision boundary'ye sıkıştırır.",
   size=11, color=INK, spacing=1.14)
tb(slide, 0.9, 3.55, 4.1, 0.4, "Bu yüzden", size=9, font=MONO, color=MUTED)
tb(slide, 0.9, 3.9, 4.2, 1.5, "Aynı 77 feature,\nbeş farklı ağırlık.", size=19,
   font=SERIF, italic=True, color=ACCENT, spacing=1.08)
vline(slide, 5.35, 1.8, 4.1, RULE, 0.6)

blocks = [
    ("01", "Signature'lar farklı",
     "DDoS: packet/byte rate. Portscan: çok kısa, çok sayıda flow. Slowloris: uzun "
     "süre açık, düşük volume'lü connection. Brute force: aynı target'a tekrarlı "
     "session."),
    ("02", "Tek boundary'nin bedeli",
     "Biri lehine yapılan ayar, diğerini feda eder. DDoS'a göre ayarlanmış bir sınır "
     "portscan'i; portscan'e göre ayarlanmış bir sınır DDoS'u kaçırır."),
    ("03", "Specialist + ortak decision",
     "Her type kendi labeled gününde binary classifier olur. Specialist'ler aynı raw "
     "probability space'inde konuşur; fusion tek decision üretir."),
]
y = 1.8
for num, head, body in blocks:
    hairline(slide, 5.85, y - 0.08, 6.5, RULE, 0.5)
    label(slide, 5.85, y, 0.4, num, color=ACCENT, size=8)
    tb(slide, 6.35, y - 0.05, 5.9, 0.3, head, size=14, font=SERIF, color=INK)
    tb(slide, 6.35, y + 0.32, 5.9, 0.8, body, size=10.2, color=MUTED, spacing=1.1)
    y += 1.4

hairline(slide, 0.9, 5.95, 11.45, RULE, 0.6)
tb(slide, 0.9, 6.08, 11.3, 0.4,
   "Beş specialist   ·   DDoS   ·   DoS   ·   brute force   ·   botnet   ·   infiltration",
   size=13, font=SERIF, color=INK)
notes(slide, "Tek model neden yetmiyor? Çünkü attack ailelerinin ağ signature'ları "
             "birbirine benzemiyor. DDoS volume'de, portscan flow sayısında, Slowloris "
             "duration'da, brute force tekrarda saklı. Tek bir boundary, bu "
             "signal'lerden birine göre ayarlanınca diğerlerini kaçırıyor.")

# ================================================================ 5 · protocol
slide = new_slide("PROTOCOL", "Bir specialist nasıl train ediliyor?",
                  lead="Beş adım: kaynak gün, label, dedup, sampling, validation.")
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
line_y = 2.55
hairline(slide, 1.15, line_y, 11.1, RULE, 0.8)
x = 1.3
for num, head, body in steps:
    dot(slide, x - 0.15, line_y - 0.15, 0.3, num, color=ACCENT, size=8)
    tb(slide, x - 0.15, line_y + 0.28, 1.9, 0.3, head, size=13, font=SERIF, color=INK)
    tb(slide, x - 0.15, line_y + 0.62, 1.9, 0.9, body, size=9.1, color=MUTED,
       spacing=1.08)
    x += 2.32

guard = [
    ("01", "2017 leakage'ı yok",
     "Target row'lar, source hash'leriyle anti-join edilir. Training'de 2017'den tek "
     "row yok."),
    ("02", "Aynı gün validation'ı",
     "Day-to-day variance yok; calibration ve threshold kalitesi iyimser olabilir. "
     "Bu bir limitation."),
    ("03", "Threshold yalnızca referans",
     "Stored threshold 2018 best-F1'i. Değerlendirmede raw 0,5 kullanılır; ikisi aynı "
     "şey değil."),
]
x = 0.9
for num, head, body in guard:
    hairline(slide, x, 4.35, 3.65, RULE, 0.5)
    label(slide, x, 4.48, 0.4, num, color=MUTED, size=7.5)
    tb(slide, x + 0.45, 4.44, 3.2, 0.3, head, size=10.5, bold=True, color=INK)
    tb(slide, x, 4.82, 3.65, 0.75, body, size=9.1, color=MUTED, spacing=1.1)
    x += 3.95

tb(slide, 0.9, 6.0, 11.2, 0.35,
   "Sonuç: her specialist, kendi type'ı için bir “ne kadar attack gibi?” score'u üretir.",
   size=14, font=SERIF, italic=True, color=INK)
tb(slide, 0.9, 6.5, 11.4, 0.35,
   "Dedup özellikle FTP'de belirleyici: 2018 FTP traffic'i 46 unique feature vector'e "
   "iniyor. SSH'de aynı sayı 94.197.", size=8.8, color=MUTED)
notes(slide, "Training protocol'ü beş adım. En kritik iki nokta: birincisi, aynı günün "
             "diğer attack ailelerini negative'e koymuyoruz; ikincisi, target 2017 "
             "row'larını source hash'leriyle anti-join ediyoruz. Dedup özellikle tree "
             "model'lerinde duplicate'leri şişirmemek için gerekli.")

# ================================================================ 6 · model/volume
slide = new_slide("SELECTION", "Model ve volume: tek bir doğru yok",
                  lead="Dokuz model ailesi × birden çok positive budget. Her hücre aynı "
                       "2017 target'ında score edildi.")
headers = ["Type", "Positive budget", "Seçilen model", "2017 AUC", "2018 threshold F1"]
rows = [
    ["DDoS", "0,1% · 1.374", "Decision tree", "0,9997", "0,998"],
    ["DoS", "0,1% · 1.840", "HistGradientBoosting", "0,9751", "0,231"],
    ["Brute force", "1% · 942", "GradientBoosting", "0,9518", "0,000"],
    ["Botnet", "1% · 1.431", "HistGradientBoosting", "0,7552", "0,350"],
    ["Infiltration", "1% · 147", "HistGradientBoosting", "0,9646", "0,179"],
]
table(slide, headers, rows, 0.9, 2.05,
      [1.45, 1.85, 3.0, 1.35, 1.45], font=10.2, header_font=7.2, row_h=0.49,
      colors={(1, 4): TEAL, (3, 4): ACCENT, (5, 4): GOLD})

x = 10.2
hairline(slide, x, 2.0, 2.15, ACCENT, 0.8)
label(slide, x, 2.12, 2.15, "Caveat", color=ACCENT)
tb(slide, x, 2.4, 2.15, 2.4,
   "Bu tablo 2017 AUC'sine göre seçildi. Sonuçlar bu model ailesi için upper bound'dur; "
   "blind selection değil.", size=9.2, italic=True, color=MUTED, spacing=1.12)

notes_data = [
    ("Budget, type'a göre değişiyor",
     "DDoS ve DoS %0,1'de; brute, botnet ve infiltration %1'de en iyi. Tek bir “daha "
     "çok data her zaman daha iyidir” kuralı yok."),
    ("Yanlış volume AUC'yi çökertiyor",
     "Aynı type'ta RF 75k'da AUC 0,50'ye düşebiliyor; HistGB DDoS'ta 250k'da 0,9996 "
     "kalıyor."),
]
x = 0.9
for head, body in notes_data:
    hairline(slide, x, 5.55, 5.25, RULE, 0.5)
    tb(slide, x, 5.65, 5.2, 0.3, head, size=10.5, bold=True, color=INK)
    tb(slide, x, 5.98, 5.2, 0.7, body, size=9.4, color=MUTED, spacing=1.1)
    x += 5.95
notes(slide, "Model selection bir sweep işi: dokuz model ailesini birden çok positive "
             "budget'ta denedik. Tablo, her type için seçilen noktayı gösteriyor. "
             "Dikkat: AUC ile F1 ayrışıyor; bu, ranking iyi olsa da threshold'un "
             "transfer olmadığı anlamına geliyor.")

# ================================================================ 7 · model cards
slide = new_slide("MODEL CARDS", "Beş specialist'in model card'ları",
                  lead="Aynı 2018 source'u, aynı 1:3 ratio, aynı gün validation'ı.")
headers = ["Type", "2018 günü", "Model", "Positive / Negative", "Stored threshold",
           "2017 AUC"]
rows = [
    ["DDoS", "20–21 Şubat", "Decision tree", "1.374 / 4.122", "0,9991", "0,9997"],
    ["DoS", "15–16 Şubat", "HistGradientBoosting", "1.840 / 5.520", "0,6667", "0,9751"],
    ["Brute force", "14 Şubat", "GradientBoosting", "942 / 2.826", "1,0000", "0,9518"],
    ["Botnet", "2 Mart", "HistGradientBoosting", "1.431 / 4.293", "0,5000", "0,7552"],
    ["Infiltration", "28 Şubat–1 Mart", "HistGradientBoosting", "147 / 441", "0,3279",
     "0,9646"],
]
table(slide, headers, rows, 0.9, 1.9,
      [1.2, 1.5, 3.05, 1.8, 1.75, 2.05], font=9.9, header_font=6.9, row_h=0.47,
      colors={(1, 5): TEAL, (4, 5): ACCENT})

x = 0.9
for head, items in [
    ("Shared setup", ["2018 source'unun dedup edilmiş sürümü",
                      "Sabit 1:3 positive:negative ratio",
                      "Aynı günün %20'sinde stratified validation"]),
    ("Threshold'ların rolü", ["Stored threshold = 2018 validation'ının best F1'i",
                              "Temel evaluation = raw probability üzerinde 0,5",
                              "İyileştirilmiş operating point = infiltration 0,997"]),
]:
    tb(slide, x, 4.95, 5.4, 0.3, head, size=10.5, bold=True, color=INK)
    yy = 5.3
    for item in items:
        tb(slide, x, yy, 0.14, 0.25, "—", size=9, color=ACCENT)
        tb(slide, x + 0.24, yy, 5.2, 0.35, item, size=9.2, color=MUTED)
        yy += 0.3
    x += 5.95

hairline(slide, 0.9, 6.4, 11.45, RULE, 0.5)
tb(slide, 0.9, 6.52, 11.3, 0.4,
   "Altıncı type web: 2018'de yalnızca 438 attack var; hiçbir modelde signal çıkmıyor "
   "(2017 AUC ≈ 0,50). Bu yüzden flow fusion'a alınmadı; web'i text branch'i kapsıyor.",
   size=8.6, italic=True, color=ACCENT)
notes(slide, "Beş specialist'in model card'ı. Hepsi 2018'in dedup edilmiş source'unda, "
             "1:3 ratio ile ve aynı gün validation'ı ile train edildi. Positive sayılarına "
             "dikkat: infiltration yalnızca 147 positive ile en küçük specialist; DDoS "
             "ise 1.374. Stored threshold'lar 2018'de best F1'i veren threshold'lar. "
             "Altıncı type web ise data-limited olduğu için flow fusion'da yok.")

# ================================================================ 8 · diagnosis
slide = new_slide("DIAGNOSIS", "Her specialist ne öğrendi, nerede zorlanıyor?")
headers = ["Type", "Model · budget", "Strength", "Limitation"]
rows = [
    ["DDoS", "Decision tree · 0,1%",
     "Volume ve packet rate signature'ı çok net. Threshold da transfer oluyor: 2018 "
     "threshold'u ile F1 0,998.",
     "2018'in DDoS portuna ve pattern'ine bağlı; yine de 2017'de %99,98."],
    ["DoS", "HistGB · 0,1%",
     "Hulk ve GoldenEye'yi iyi ayırıyor; ranking AUC 0,975.",
     "Threshold transfer olmuyor (stored threshold ile F1 0,231). Slowloris gibi "
     "düşük volume'lü attack'lar aggregation'da düşüyor."],
    ["Brute force", "GradientBoosting · 1%",
     "SSH-Patator'ı %96,7 detect ediyor; AUC 0,952.",
     "FTP dedup sonrası 46 vector'e iniyor; model fiilen SSH-only. Stored threshold "
     "1,0 → hiç alarm yok."],
    ["Botnet", "HistGB · 1%",
     "Zombie session'larını yakalıyor; threshold 0,5 ile transfer oluyor.",
     "En zayıf ranking (AUC 0,755). Aggregation sonrası Cuma botnet'i %0,5'e iniyor."],
    ["Infiltration", "HistGB · 1%",
     "Portscan + infiltration ayrımı güçlü; AUC 0,965.",
     "Yalnızca 147 positive. 2017 matching view'inde portscan baskın (4.697 / 4.778)."],
]
table(slide, headers, rows, 0.9, 1.65,
      [1.25, 2.0, 3.85, 4.35], font=9.5, header_font=7.2, row_h=0.8,
      aligns=[PP_ALIGN.LEFT] * 4)
tb(slide, 0.9, 6.35, 11.4, 0.3,
   "AUC = matching 2017 family; F1 = stored 2018 threshold'u ile.", size=8.5,
   italic=True, color=MUTED)
notes(slide, "Her specialist'in bir strength'i, bir de limitation'ı var. DDoS neredeyse "
             "kusursuz; çünkü signature hem 2018'de hem 2017'de çok belirgin. DoS "
             "ranking'de iyi ama threshold transfer olmuyor. Brute force'un durumu: AUC "
             "0,952, ama stored threshold 1,0 olduğu için tek alarm üretmiyor.")

# ================================================================ 9 · threshold transport
slide = new_slide("KEY DISTINCTION", "Ranking iyi, threshold transfer olmuyor")
tb(slide, 0.9, 1.75, 4.9, 1.2, "AUC sıralar,\nthreshold karar verir.", size=21,
   font=SERIF, italic=True, color=ACCENT, spacing=1.08)
tb(slide, 0.9, 3.1, 5.1, 0.8,
   "AUC alarm üretmez. İyi bir ranking, doğru threshold olmadan işe yaramaz.",
   size=10.2, color=INK, spacing=1.12)
items = [
    "2018 validation'ında seçilen best-F1 threshold'u 2017'ye transfer edildiğinde "
    "dört specialist'in dördünde de F1 çöküyor.",
    "En net örnek: brute force AUC 0,952, stored threshold 1,000 → tek alarm yok, "
    "F1 0,000.",
    "DDoS istisna: threshold 0,9991 transfer oluyor, F1 0,998 kalıyor.",
]
yy = 4.0
for item in items:
    hairline(slide, 0.9, yy - 0.08, 4.9, RULE, 0.5)
    tb(slide, 0.9, yy, 4.9, 0.55, item, size=9.5, color=MUTED, spacing=1.1)
    yy += 0.7

headers = ["Type", "2017 AUC", "2018 threshold F1", "Diagnosis"]
rows = [
    ["DDoS", "0,9997", "0,998", "transfer oluyor"],
    ["DoS", "0,9751", "0,231", "çok yüksek"],
    ["Brute force", "0,9518", "0,000", "hiç alarm yok"],
    ["Botnet", "0,7552", "0,350", "kısmi transfer"],
    ["Infiltration", "0,9646", "0,179", "muhafazakâr"],
]
table(slide, headers, rows, 6.15, 1.9,
      [1.35, 1.15, 1.55, 1.7], font=9.8, header_font=7.0, row_h=0.46,
      colors={(1, 2): TEAL, (3, 2): ACCENT, (5, 2): GOLD})

vline(slide, 0.9, 5.85, 0.85, ACCENT, 1.4)
label(slide, 1.15, 5.78, 1.5, "Solution", color=ACCENT)
tb(slide, 1.15, 5.98, 9.8, 0.7,
   "Calibrator'ı bırak, classifier'ın doğal boundary'si olan raw 0,5'i kullan. Bu tek "
   "değişiklik, 2017'ye dokunmadan DoS'u %13,6 → %63,1'e, SSH brute force'u %0 → "
   "%96,7'ye çıkarıyor.", size=10.4, color=INK, spacing=1.12)
notes(slide, "Bu slayt, model selection ile operating point'i ayırıyor. AUC iyi olabilir; "
             "ama 2018'de best F1'i veren threshold 2017'ye transfer olunca alarm "
             "üretmiyor. Brute force bunun en net örneği: AUC 0,952, F1 sıfır. Çözüm, "
             "calibrator'ı bırakıp raw probability'de 0,5 kullanmak.")

# ================================================================ 10 · section 02
slide = prs.slides.add_slide(BLANK)
rect(slide, 0, 0, 13.333, 7.5, PAPER)
tb(slide, 0.55, 0.55, 2.4, 1.7, "02", size=118, font=SERIF, color=ACCENT)
vline(slide, 3.0, 1.0, 5.3, RULE, 0.7)
label(slide, 3.35, 0.95, 4.0, "Section two", color=MUTED)
tb(slide, 3.35, 1.2, 9.0, 0.85, "Fusion Experiment", size=36, font=SERIF, color=INK)
tb(slide, 3.35, 2.35, 8.6, 1.1,
   "Flow branch'i ağ şeklini, text branch'i HTTP request'inin içeriğini görür. İkisini "
   "tek decision'da birleştiriyoruz.", size=13.5, color=MUTED, spacing=1.16)
items = ["İki branch'in blind spot'u",
         "Architecture, decision rule ve threshold'lar",
         "Full-day results ve complementarity evidence'i"]
y = 4.05
for i, item in enumerate(items, start=1):
    label(slide, 3.35, y, 0.4, f"0{i}", color=ACCENT, size=8)
    tb(slide, 3.9, y - 0.03, 8.0, 0.35, item, size=14, font=SERIF, color=INK)
    y += 0.55
tb(slide, 3.35, 6.35, 8.2, 0.5,
   "Fusion'ın amacı tek branch'in recall'ını şişirmek değil; iki evidence türünü aynı "
   "flow üzerinde birleştirmek.", size=9.5, italic=True, color=MUTED)
tb(slide, 11.85, 7.1, 0.5, 0.2, str(len(prs.slides)), size=8, font=MONO, color=MUTED,
   align=PP_ALIGN.RIGHT)
notes(slide, "Fusion'ın amacı tek branch'in recall'ını şişirmek değil; iki farklı "
             "evidence türünü aynı flow üzerinde birleştirmek.")

# ================================================================ 11 · blind spots
slide = new_slide("RATIONALE", "Neden fusion? İki branch'in blind spot'u")
cols = [
    (0.9, "FLOW BRANCH", ACCENT, "Ağ şeklini görür, içeriği görmez.",
     [("Perşembe", "104 successful web attack → flow alarm'ı: 9 (%8,7)"),
      ("Cuma", "95.144 DDoS → 95.123 alarm (%99,98)"),
      ("Salı / Çarşamba", "HTTP yok; tek evidence flow branch'inden geliyor")]),
    (6.9, "TEXT BRANCH", TEAL, "Request'in içeriğini görür, ağ context'ini görmez.",
     [("Perşembe", "Successful web attacks → %97,1"),
      ("Cuma", "67.696 HTTP'li flow, web attack yok → text sessiz, FPR %0,07"),
      ("Salı / Çarşamba", "Hiç HTTP request yok; text uygulanamaz")]),
]
for x, head, color, sub, items in cols:
    label(slide, x, 1.75, 3.0, head, color=color, size=8)
    tb(slide, x, 2.02, 5.2, 0.6, sub, size=15, font=SERIF, color=INK, spacing=1.05)
    yy = 2.95
    for day, text in items:
        hairline(slide, x, yy - 0.08, 5.2, RULE, 0.5)
        label(slide, x, yy, 1.2, day, color=color, size=7)
        tb(slide, x, yy + 0.24, 5.2, 0.55, text, size=10, color=INK, spacing=1.08)
        yy += 0.95
vline(slide, 6.55, 1.72, 4.0, RULE, 0.6)

vline(slide, 0.9, 5.95, 0.9, ACCENT, 1.4)
tb(slide, 1.15, 5.95, 11.0, 0.8,
   "İki branch'in hataları aynı yerde değil. Fusion recall'ı artırmıyor; coverage'ı "
   "genişletiyor.", size=15, font=SERIF, italic=True, color=INK, spacing=1.08)
notes(slide, "Fusion'ın gerekçesi iki blind spot. Flow branch'i ağ şeklini görür ama "
             "HTTP içeriğini görmez: Perşembe'de 104 successful web attack'ın yalnızca "
             "9'unu yakalıyor (%8,7); text 101'ini (%97,1). Text branch'i ise Cuma'da "
             "doğru biçimde sessiz kalıyor. Bu yüzden iki branch'i birleştirmek, aynı "
             "evidence'ı iki kez saymak değil; farklı evidence'ları toplamak.")

# ================================================================ 12 · architecture
slide = new_slide("ARCHITECTURE", "Aynı flow, iki evidence, tek decision")
node_y1, node_y2 = 2.35, 4.25
nodes_x = [1.55, 4.25, 6.95, 9.65]
flow_nodes = [
    ("1", "CSV", "77 flow feature'ı"),
    ("2", "5 specialist", "p_DDoS … p_inf"),
    ("3", "p_flow = max(p_i)", "ensemble probability"),
    ("4", "alarm_flow", "alarm'ların union'ı"),
]
text_nodes = [
    ("1", "PCAP → Zeek", "HTTP request'leri"),
    ("2", "baseline-v6", "(location, name, value)"),
    ("3", "request score", "max field score"),
    ("4", "margin > 1,2164", "alarm_text"),
]
for i, (num, head, sub) in enumerate(flow_nodes):
    x = nodes_x[i]
    dot(slide, x - 0.15, node_y1 - 0.15, 0.3, num, color=ACCENT, size=7.5)
    tb(slide, x - 1.0, node_y1 + 0.22, 2.0, 0.25, head, size=9.8, bold=True,
       color=INK, align=PP_ALIGN.CENTER)
    tb(slide, x - 1.0, node_y1 + 0.48, 2.0, 0.25, sub, size=7.8, color=MUTED,
       align=PP_ALIGN.CENTER)
    if i < 3:
        arrow(slide, x + 0.18, node_y1, nodes_x[i + 1] - 0.18, node_y1, ACCENT, 0.8)
for i, (num, head, sub) in enumerate(text_nodes):
    x = nodes_x[i]
    dot(slide, x - 0.15, node_y2 - 0.15, 0.3, num, color=TEAL, size=7.5)
    tb(slide, x - 1.0, node_y2 + 0.22, 2.0, 0.25, head, size=9.8, bold=True,
       color=INK, align=PP_ALIGN.CENTER)
    tb(slide, x - 1.0, node_y2 + 0.48, 2.0, 0.25, sub, size=7.8, color=MUTED,
       align=PP_ALIGN.CENTER)
    if i < 3:
        arrow(slide, x + 0.18, node_y2, nodes_x[i + 1] - 0.18, node_y2, TEAL, 0.8)

label(slide, 0.9, 1.82, 2.6, "FLOW BRANCH", color=ACCENT, size=8)
label(slide, 0.9, 3.72, 2.6, "TEXT BRANCH", color=TEAL, size=8)

# dashed matching line
conn = slide.shapes.add_connector(MSO_CONNECTOR.STRAIGHT, Inches(1.15), Inches(3.28),
                                  Inches(12.25), Inches(3.28))
conn.line.color.rgb = RULE
conn.line.width = Pt(0.7)
ln = conn.line._get_or_add_ln()
etree.SubElement(ln, qn("a:prstDash")).set("val", "dash")
tb(slide, 5.0, 3.16, 3.2, 0.22, "aynı flow_id · timestamp", size=7.2, font=MONO,
   color=MUTED, align=PP_ALIGN.CENTER)

# buses to fusion
arrow(slide, 9.85, node_y1, 12.25, node_y1, ACCENT, 0.8)
arrow(slide, 9.85, node_y2, 12.25, node_y2, TEAL, 0.8)
arrow(slide, 12.25, node_y1, 12.25, 5.55, INK, 0.9)
hairline(slide, 2.1, 5.55, 10.15, ACCENT, 1.4)
label(slide, 0.9, 5.28, 1.2, "FUSION", color=ACCENT, size=8)
tb(slide, 0.9, 5.7, 11.3, 0.4,
   "flow alarm'ı = alarm_flow VEYA alarm_text", size=17, font=SERIF, color=INK)
tb(slide, 0.9, 6.55, 11.3, 0.3,
   "HTTP request'i olmayan flow'da text score'u 0'dır; flow decision'ı aynen korunur.",
   size=8.8, italic=True, color=MUTED)
notes(slide, "Architecture iki paralel branch. Üstte flow branch'i: 77 feature, beş "
             "specialist, en yüksek probability ve alarm'ların union'ı. Altta text "
             "branch'i: PCAP'ten Zeek ile HTTP request'leri, baseline-v6 ile field bazlı "
             "score'lama, margin threshold'u. Fusion, OR-of-alarms.")

# ================================================================ 13 · text branch
slide = new_slide("TEXT BRANCH", "baseline-v6 HTTP request'ini nasıl score ediyor?")
vline(slide, 1.05, 1.82, 3.7, RULE, 0.6)
steps = [
    ("1", "Parse et", "Request, (location, name, value) triplet'lerine bölünür: header, "
     "cookie, body parameter."),
    ("2", "Score'la", "Linear SGD modeli her field'a 0–1 arası bir score verir."),
    ("3", "Topla", "Request'in score'u, en yüksek field score'udur. Margin 1,2164'ü "
     "geçerse request alarm üretir."),
    ("4", "Flow'a bağla", "Flow'un text score'u, request'lerinin en yükseğidir. HTTP "
     "yoksa score 0'dır."),
]
y = 1.85
for num, head, body in steps:
    dot(slide, 0.93, y - 0.02, 0.24, num, color=TEAL, size=6.5)
    tb(slide, 1.38, y - 0.06, 4.6, 0.3, head, size=11.5, bold=True, color=INK)
    tb(slide, 1.38, y + 0.25, 4.6, 0.55, body, size=9.2, color=MUTED, spacing=1.08)
    y += 0.93

label(slide, 6.2, 1.78, 2.0, "WHY", color=TEAL, size=8)
tb(slide, 6.2, 2.02, 6.0, 0.35,
   "Neden OR-of-alarms, neden noisy-OR değil?", size=15, font=SERIF, color=INK)
bullet_list(slide, 6.2, 2.55, 6.1, [
    "baseline-v6'nın **val-scores** dosyası yok; text probability'leri target "
    "distribution'da calibrate edilemiyor.",
    "Calibrate olmayan probability'leri çarpmak yanıltıcı olur. Bu yüzden noisy-OR "
    "ikincil branch.",
    "Raporlanan decision, iki **binary alarm'ın** union'ı.",
    "**Tek yönlü evidence:** text alarm'ı flow decision'ını yukarı çekebilir; tek "
    "başına susturamaz.",
], size=9.4, gap=5, bullet="—", bullet_color=TEAL)

hairline(slide, 6.2, 4.35, 6.0, RULE, 0.5)
tb(slide, 6.2, 4.45, 6.0, 0.6,
   "request_alarm = 1[ max_field(score) > 1,2164 ]\n"
   "flow_text = max_request(request_score)", size=8.4, font=MONO, color=TEAL,
   spacing=1.3)
hairline(slide, 6.2, 5.1, 6.0, RULE, 0.5)
tb(slide, 6.2, 5.2, 6.0, 0.5,
   "Fusion, iki modelin probability'sini karıştırmıyor; iki specialist'in “alarm var "
   "mı?” cevabını birleştiriyor.", size=9.2, italic=True, color=MUTED, spacing=1.08)

stats = [
    ("baseline-v6", "header option C"),
    ("Margin threshold 1,2164", "baseline-v6'nın kendi değeri"),
    ("Text FPR %0,04–0,07", "günlük, yalnızca benign"),
    ("max over requests", "flow seviyesinde toplama"),
]
x = 0.9
for head, sub in stats:
    hairline(slide, x, 6.1, 2.6, RULE, 0.5)
    tb(slide, x, 6.18, 2.6, 0.25, head, size=9.6, bold=True, color=TEAL)
    tb(slide, x, 6.45, 2.6, 0.25, sub, size=8, color=MUTED)
    x += 2.85
notes(slide, "Text branch'i baseline-v6 modeli. Request triplet'lere ayrılıyor, her "
             "field score'lanıyor, request'in score'u en yüksek field score'u oluyor. "
             "Threshold bir margin: 1,2164. Neden probability'leri çarpmıyoruz? Çünkü "
             "baseline-v6'nın validation score'ları elimizde yok.")

# ================================================================ 14 · operating point
slide = new_slide("OPERATING POINT", "Decision rule ve operating point",
                  lead="Akışta max probability ve alarm union'ı; text'te margin; fusion'da OR.")
headers = ["Configuration", "Günlük fusion FPR", "Cuma recall", "Perşembe recall"]
rows = [
    ["0,5 · tüm specialist'ler", "2,31–2,86%", "99,6%", "65,4%"],
    ["+ infiltration 0,997", "1,18–1,76%", "99,1%", "60,6%"],
    ["+ aggregation k≥3 / 60s", "1,06–1,60%", "98,5%", "60,7%"],
]
table(slide, headers, rows, 0.9, 1.95,
      [2.5, 1.7, 1.35, 1.9], font=9.8, header_font=6.9, row_h=0.52,
      colors={(3, 1): TEAL})

tb(slide, 0.9, 4.15, 7.4, 0.4,
   "FPR, Pazartesi–Cuma aralığıdır. Recall yalnızca attack içeren günlerde anlamlı. "
   "Ara adım yalnızca infiltration threshold'unu yükseltir.", size=8.6, color=MUTED,
   spacing=1.1)

hairline(slide, 8.6, 1.95, 3.75, ACCENT, 0.9)
label(slide, 8.6, 2.08, 3.6, "The trade-off", color=ACCENT)
tb(slide, 8.6, 2.4, 3.8, 0.75, "2,31 → 1,06", size=28, font=SERIF, color=ACCENT)
tb(slide, 8.6, 3.05, 3.7, 0.4, "Pazartesi FPR", size=9, color=MUTED)
hairline(slide, 8.6, 3.55, 3.75, RULE, 0.5)
tb(slide, 8.6, 3.7, 3.8, 0.75, "99,6 → 98,5", size=28, font=SERIF, color=TEAL)
tb(slide, 8.6, 4.35, 3.7, 0.4, "Cuma recall", size=9, color=MUTED)
tb(slide, 8.6, 4.9, 3.75, 0.8,
   "Infiltration specialist'i tüm traffic'e uygulandığında en çok false positive "
   "üretiyor. 0,997, onun source validation'ındaki %1 FPR noktası.",
   size=8.4, italic=True, color=MUTED, spacing=1.1)

vline(slide, 0.9, 5.65, 0.85, ACCENT, 1.4)
tb(slide, 1.15, 5.65, 11.0, 0.8,
   "FPR yarıya iniyor; bedeli, seyrek ve düşük volume'lü attack'larda (Slowloris, "
   "botnet) recall kaybı.", size=13, font=SERIF, italic=True, color=INK, spacing=1.08)
notes(slide, "Decision rule net: flow'da en yüksek probability ve alarm'ların union'ı, "
             "text'te margin threshold'u, fusion'da OR. Aggregation yalnızca aynı "
             "source'tan 60 saniyede en az üç alarm istiyor. FPR 2,3–2,9'dan 1,06–1,60'a "
             "iniyor; Cuma recall'ı 99,6'dan 98,5'e düşüyor.")

# ================================================================ 15 · chart
slide = new_slide("VISUAL", "FPR nasıl yarıya indi?",
                  lead="Üç farklı configuration, aynı flow branch'i. Solda false positive "
                       "rate, sağda final operating point'te flow recall.")
pic = slide.shapes.add_picture(str(CHART), Inches(1.37), Inches(1.95), width=Inches(10.6))
tb(slide, 0.9, 1.95 + pic.height / 914400 + 0.04, 11.4, 0.22,
   "Figure: flow branch'inin operating point'leri. Fusion değerleri önceki tabloda.",
   size=7.8, italic=True, color=MUTED, align=PP_ALIGN.CENTER)

chart_notes = [
    ("Threshold etkisi", "Yalnızca infiltration 0,997: Pazartesi FPR %2,31 → %1,14.",
     ACCENT),
    ("Aggregation", "k≥3 / 60s: %1,14 → %1,02; Cuma recall %99,0 → %98,4.", TEAL),
    ("Bedel", "Slowloris %93,9 → %38,7; botnet %76,4 → %0,5.", GOLD),
]
x = 0.9
for head, body, color in chart_notes:
    hairline(slide, x, 6.05, 3.6, RULE, 0.5)
    tb(slide, x, 6.12, 3.6, 0.25, head, size=9.2, bold=True, color=color)
    tb(slide, x, 6.38, 3.6, 0.35, body, size=8.3, color=MUTED, spacing=1.03)
    x += 3.95
notes(slide, "Bu grafik üç operating point'i yan yana koyuyor. Sol panelde her gün için "
             "üç bar var. Sağ panel final operating point'te flow recall'ı. FPR her günde "
             "yarıya iniyor; ama Slowloris ve botnet gibi seyrek attack'lar çok daha "
             "sert etkileniyor.")

# ================================================================ 16 · daily results
slide = new_slide("RESULTS", "Full-day, final operating point",
                  lead="Infiltration 0,997 + aggregation k≥3/60s.")
headers = ["Gün", "Flow recall / FPR", "Text recall / FPR", "Fusion recall / FPR",
           "Fusion F1"]
rows = [
    ["Pazartesi", "0,000 / 1,02%", "0,000 / 0,04%", "0,000 / 1,06%", "0,000"],
    ["Salı", "0,414 / 1,10%", "—", "0,414 / 1,10%", "0,442"],
    ["Çarşamba", "0,607 / 1,10%", "—", "0,607 / 1,10%", "0,747"],
    ["Perşembe", "0,587 / 1,54%", "0,021 / 0,06%", "0,607 / 1,60%", "0,553"],
    ["Cuma", "0,984 / 1,28%", "0,000 / 0,07%", "0,985 / 1,35%", "0,976"],
]
table(slide, headers, rows, 0.9, 1.95,
      [1.5, 2.5, 2.5, 2.55, 1.8], font=10.2, header_font=7.2, row_h=0.5,
      colors={(5, 3): TEAL})
tb(slide, 0.9, 4.9, 11.4, 0.4,
   "Salı ve Çarşamba'da HTTP request yok; fusion flow decision'ına eşittir. FPR yalnızca "
   "benign flow'lar üzerinden hesaplanır.", size=8.8, color=MUTED)

tiles = [
    ("99,98%", "Cuma DDoS recall", TEAL),
    ("96,7%", "Salı SSH-Patator recall", ACCENT),
    ("97,1%", "Perşembe successful web recall", GOLD),
]
x = 0.9
for value, label_text, color in tiles:
    hairline(slide, x, 5.65, 3.6, RULE, 0.5)
    tb(slide, x, 5.76, 3.6, 0.6, value, size=28, font=SERIF, color=color)
    tb(slide, x, 6.4, 3.6, 0.35, label_text, size=9, color=MUTED)
    x += 3.95
notes(slide, "Bu tablo final operating point. Pazartesi yalnızca FPR anlamlı: %1,06. "
             "Salı ve Çarşamba'da HTTP yok; fusion flow ile aynı. Perşembe'de text 1,60 "
             "FPR karşılığında fusion'ı %60,7'ye çıkarıyor. Cuma DDoS sayesinde %98,5.")

# ================================================================ 17 · evidence
slide = new_slide("EVIDENCE", "Detection nereden geliyor?")
label(slide, 0.9, 1.72, 4.5, "FLOW SPECIALISTS · final operating point", color=ACCENT,
      size=7.5)
label(slide, 6.9, 1.72, 4.5, "TEXT MODEL · fusion view", color=TEAL, size=7.5)
flow_rows = [
    ("DDoS", "99,98%", TEAL), ("SSH-Patator", "96,7%", TEAL),
    ("Portscan (Cuma)", "96,3%", TEAL), ("Portscan (Perşembe)", "84,0%", TEAL),
    ("DoS GoldenEye", "90,1%", TEAL), ("DoS Hulk", "61,5%", INK),
    ("DoS Slowhttptest", "53,4%", INK), ("DoS Slowloris", "38,7%", ACCENT),
    ("Infiltration", "27,8%", ACCENT),
    ("Botnet (Cuma)", "0,5%", ACCENT), ("FTP-Patator", "0,0%", ACCENT),
]
text_rows = [
    ("Web brute force", "98,6%", TEAL), ("XSS", "100%", TEAL),
    ("SQL injection", "84,6%", TEAL), ("Successful web (total)", "97,1%", TEAL),
    ("Attempted web", "2,0%", ACCENT), ("Text FPR", "0,04–0,07%", INK),
]
yy = 2.12
for name, value, color in flow_rows:
    hairline(slide, 0.9, yy - 0.06, 5.3, RULE, 0.4)
    tb(slide, 0.9, yy, 3.9, 0.24, name, size=9.3, color=INK)
    tb(slide, 4.65, yy - 0.02, 1.5, 0.24, value, size=9.8, font=SERIF, bold=True,
       color=color, align=PP_ALIGN.RIGHT)
    yy += 0.335
yy = 2.12
for name, value, color in text_rows:
    hairline(slide, 6.9, yy - 0.06, 5.4, RULE, 0.4)
    tb(slide, 6.9, yy, 4.0, 0.24, name, size=9.3, color=INK)
    tb(slide, 10.95, yy - 0.02, 1.3, 0.24, value, size=9.8, font=SERIF, bold=True,
       color=color, align=PP_ALIGN.RIGHT)
    yy += 0.335
vline(slide, 6.55, 1.72, 4.0, RULE, 0.5)
tb(slide, 6.9, 4.15, 5.3, 0.8,
   "Flow branch'i web'de zayıf; text branch'i ağ attack'larını görmez. Aynı gün "
   "içinde iki farklı evidence türü devreye giriyor.", size=8.8, italic=True,
   color=MUTED, spacing=1.08)

vline(slide, 0.9, 5.9, 0.9, ACCENT, 1.4)
tb(slide, 1.15, 5.9, 11.0, 0.8,
   "Perşembe: flow successful web attack'lerin yalnızca %8,7'sini görürken text "
   "%97,1'ini yakalıyor. Cuma: text sessizken flow DDoS'un %99,98'ini yakalıyor.",
   size=12.5, font=SERIF, italic=True, color=INK, spacing=1.08)
notes(slide, "Bu slayt iki branch'in ne yakaladığını yan yana koyuyor. Flow tarafında "
             "DDoS, SSH ve portscan güçlü; web sıfır. Text tarafında web brute force, "
             "XSS ve SQL çok güçlü; ağ attack'larında sessiz. Buradaki flow değerleri "
             "final aggregation noktası.")

# ================================================================ 18 · balance
slide = new_slide("BALANCE", "Ne kazandık, ne kaybettik?")
quads = [
    (0.9, 1.72, "KAZANÇ", TEAL,
     ["DDoS %99,98; SSH-Patator %96,7",
      "Successful web attacks %97,1",
      "Full-day FPR 1,06–1,60"]),
    (6.85, 1.72, "BEDEL", GOLD,
     ["Slowloris 93,9 → 38,7; Slowhttptest 88,2 → 53,4",
      "Friday portscan 99,2 → 96,3; botnet 76,4 → 0,5",
      "pure infiltration 77,8 → 27,8; attempted web 3,8 → 2,0"]),
    (0.9, 4.1, "AÇIK PROBLEM", ACCENT,
     ["Her specialist tüm traffic'i görüyor: FPR hâlâ yüksek",
      "Text probability'leri calibrate edilmemiş",
      "Model selection 2017'ye baktı: upper bound"]),
    (6.85, 4.1, "SONRAKİ ADIM", MUTED,
     ["Protocol/port bazlı routing",
      "Segment bazlı threshold'lar",
      "PCAP → flow pipeline'ı ve end-to-end latency"]),
]
for x, y, head, color, items in quads:
    hairline(slide, x, y, 5.5, color, 0.9)
    label(slide, x, y + 0.12, 2.4, head, color=color, size=7.5)
    yy = y + 0.5
    for item in items:
        tb(slide, x, yy, 0.16, 0.25, "—", size=9.5, color=color)
        tb(slide, x + 0.28, yy, 5.2, 0.45, item, size=9.8, color=INK, spacing=1.05)
        yy += 0.55
vline(slide, 6.6, 1.72, 4.55, RULE, 0.5)
hairline(slide, 0.9, 3.95, 11.45, RULE, 0.5)

tb(slide, 0.9, 6.45, 11.3, 0.35,
   "Fusion'ın değeri coverage'da; maliyeti seyrek attack'larda. İkisini birlikte "
   "raporlamak zorundayız.", size=9.5, italic=True, color=MUTED)
notes(slide, "Dürüst bilanço dört kutuda. Kazanç tarafı net: DDoS, SSH ve web. Bedel "
             "tarafı da net: aggregation seyrek attack'ları vuruyor; Slowloris %93,9'dan "
             "%38,7'ye, Cuma botnet %76,4'ten %0,5'e iniyor. Açık problem FPR ve "
             "calibration.")

# ================================================================ 19 · close
slide = prs.slides.add_slide(BLANK)
rect(slide, 0, 0, 13.333, 7.5, PAPER)
rect(slide, 0.9, 0.9, 0.045, 5.1, ACCENT)
label(slide, 1.15, 0.88, 4.0, "Summary")
tb(slide, 1.15, 1.35, 10.8, 1.3,
   "Ağ şeklini beş specialist,\nrequest içeriğini baseline-v6 görür.", size=33, font=SERIF,
   color=INK, spacing=1.08)
tb(slide, 1.15, 3.05, 10.8, 0.7, "Tek decision, iki evidence.", size=22, font=SERIF,
   italic=True, color=ACCENT)
hairline(slide, 1.15, 4.0, 10.9, RULE, 0.6)
stats = [("99,98%", "DDoS"), ("96,7%", "SSH brute"), ("97,1%", "successful web"),
         ("1,06–1,60%", "fusion FPR")]
x = 1.15
for value, name in stats:
    tb(slide, x, 4.25, 2.5, 0.6, value, size=26, font=SERIF, color=INK)
    tb(slide, x, 4.9, 2.5, 0.3, name, size=9, color=MUTED)
    x += 2.75
tb(slide, 1.15, 6.15, 5.0, 0.4, "Teşekkürler.", size=18, font=SERIF, italic=True,
   color=INK)
tb(slide, 11.85, 7.1, 0.5, 0.2, str(len(prs.slides)), size=8, font=MONO, color=MUTED,
   align=PP_ALIGN.RIGHT)
notes(slide, "Kapanış: iki farklı evidence katmanı, tek decision. Beş specialist ağ "
             "şeklini, baseline-v6 request içeriğini görüyor. Sayılar DDoS, SSH ve web "
             "tarafındaki kazancı; FPR ise ana açık problemi gösteriyor. Sorular.")

OUT.parent.mkdir(parents=True, exist_ok=True)
prs.save(OUT)
print(f"[pptx] {OUT} ({OUT.stat().st_size:,} bytes, {len(prs.slides)} slides)")
