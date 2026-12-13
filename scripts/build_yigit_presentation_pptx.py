"""Build the YİĞİT-branch presentation: per-attack-type models and fusion."""
from __future__ import annotations

from pathlib import Path

from pptx import Presentation
from pptx.dml.color import RGBColor
from pptx.enum.text import PP_ALIGN
from pptx.util import Inches, Pt

ROOT = Path(__file__).resolve().parents[1]
OUT = ROOT / "sunum" / "yigit_sunum_v2.pptx"
ARCH = ROOT / "sunum" / "architecture.png"
FPR = ROOT / "sunum" / "fpr-operating-point.png"

NAVY = RGBColor(0x14, 0x2B, 0x4F)
BLUE = RGBColor(0x2E, 0x5C, 0x8A)
LIGHT = RGBColor(0xE8, 0xEF, 0xF7)
WHITE = RGBColor(0xFF, 0xFF, 0xFF)
GRAY = RGBColor(0x5A, 0x5A, 0x5A)
DARK = RGBColor(0x1A, 0x1A, 0x1A)

prs = Presentation()
prs.slide_width = Inches(13.333)
prs.slide_height = Inches(7.5)
BLANK = prs.slide_layouts[6]


def rect(slide, x, y, w, h, color):
    shape = slide.shapes.add_shape(1, x, y, w, h)
    shape.fill.solid()
    shape.fill.fore_color.rgb = color
    shape.line.fill.background()
    return shape


def text(slide, x, y, w, h, value, *, size=18, bold=False, color=DARK, align=PP_ALIGN.LEFT):
    box = slide.shapes.add_textbox(x, y, w, h)
    frame = box.text_frame
    frame.word_wrap = True
    para = frame.paragraphs[0]
    para.alignment = align
    run = para.add_run()
    run.text = value
    run.font.size = Pt(size)
    run.font.bold = bold
    run.font.color.rgb = color
    run.font.name = "Arial"
    return box


def tr_upper(value: str) -> str:
    return value.replace("i", "İ").upper()


def frame_slide(kicker, title):
    slide = prs.slides.add_slide(BLANK)
    text(slide, Inches(0.8), Inches(0.42), Inches(11.8), Inches(0.3), tr_upper(kicker), size=10, bold=True, color=BLUE)
    text(slide, Inches(0.8), Inches(0.7), Inches(11.8), Inches(0.6), title, size=27, bold=True, color=NAVY)
    line = slide.shapes.add_shape(1, Inches(0.8), Inches(1.42), Inches(11.7), Inches(0.025))
    line.fill.solid()
    line.fill.fore_color.rgb = NAVY
    line.line.fill.background()
    foot = slide.shapes.add_shape(1, Inches(0.8), Inches(7.02), Inches(11.7), Inches(0.012))
    foot.fill.solid()
    foot.fill.fore_color.rgb = RGBColor(0xC9, 0xD4, 0xE3)
    foot.line.fill.background()
    text(slide, Inches(0.8), Inches(7.08), Inches(8), Inches(0.3), "YİĞİT · Lorica", size=9, color=GRAY)
    text(slide, Inches(12.0), Inches(7.08), Inches(0.5), Inches(0.3), str(len(prs.slides)), size=9, color=GRAY, align=PP_ALIGN.RIGHT)
    return slide


def bullets(slide, items, *, x=0.9, y=1.75, w=11.6, h=4.9, size=18):
    height = min(h, 6.9 - y)
    box = slide.shapes.add_textbox(Inches(x), Inches(y), Inches(w), Inches(height))
    frame = box.text_frame
    frame.word_wrap = True
    frame.margin_left = 0
    for i, item in enumerate(items):
        para = frame.paragraphs[0] if i == 0 else frame.add_paragraph()
        para.space_after = Pt(10)
        first = para.add_run()
        first.text = "•  "
        first.font.size = Pt(size)
        first.font.color.rgb = DARK
        first.font.name = "Arial"
        for j, part in enumerate(item.split("**")):
            if not part:
                continue
            run = para.add_run()
            run.text = part
            run.font.size = Pt(size)
            run.font.bold = j % 2 == 1
            run.font.color.rgb = DARK
            run.font.name = "Arial"


def notes(slide, value):
    return


def table(slide, headers, rows, *, x=0.9, y=1.75, w=11.5, font=13):
    height = 0.44 + 0.36 * len(rows)
    shape = slide.shapes.add_table(len(rows) + 1, len(headers), Inches(x), Inches(y), Inches(w), Inches(height))
    tbl = shape.table
    for i, head in enumerate(headers):
        cell = tbl.cell(0, i)
        cell.text = head
        cell.fill.solid()
        cell.fill.fore_color.rgb = NAVY
        for para in cell.text_frame.paragraphs:
            para.alignment = PP_ALIGN.CENTER
            for run in para.runs:
                run.font.size = Pt(font)
                run.font.bold = True
                run.font.color.rgb = WHITE
                run.font.name = "Arial"
    for r, row in enumerate(rows, start=1):
        for c, value in enumerate(row):
            cell = tbl.cell(r, c)
            cell.text = str(value)
            cell.fill.solid()
            cell.fill.fore_color.rgb = WHITE if r % 2 else LIGHT
            for para in cell.text_frame.paragraphs:
                para.alignment = PP_ALIGN.CENTER
                for run in para.runs:
                    run.font.size = Pt(font)
                    run.font.color.rgb = DARK
                    run.font.name = "Arial"
    return shape


def image_slide(kicker, title, path, caption, points, *, img_w=10.2):
    slide = frame_slide(kicker, title)
    pic = slide.shapes.add_picture(str(path), Inches((13.333 - img_w) / 2), Inches(1.65), width=Inches(img_w))
    text(slide, Inches(0.9), Inches(1.65 + pic.height / 914400 + 0.04), Inches(11.5), Inches(0.3), caption, size=10, color=GRAY, align=PP_ALIGN.CENTER)
    if points:
        bullets(slide, points, y=5.65, h=1.2, size=15)
    return slide


# 1. Cover
slide = prs.slides.add_slide(BLANK)
rect(slide, 0, 0, prs.slide_width, prs.slide_height, NAVY)
text(slide, Inches(0.9), Inches(1.2), Inches(11.5), Inches(0.4), "BLM411 PROJE I · YİĞİT HATTI", size=14, bold=True, color=RGBColor(0x9D, 0xB4, 0xD6))
text(slide, Inches(0.9), Inches(2.35), Inches(11.6), Inches(1.5), "Saldırı Türüne Özel\nAkış Modelleri ve Füzyon", size=36, bold=True, color=WHITE)
text(slide, Inches(0.9), Inches(4.25), Inches(11.6), Inches(0.5), "CIC-IDS2017 · 2018 → 2017 · beş uzman · HTTP füzyonu", size=16, color=RGBColor(0xD5, 0xDF, 0xEE))
text(slide, Inches(0.9), Inches(6.1), Inches(11.6), Inches(0.4), "[Ekip] · Danışman: [Unvan Ad SOYAD] · Aralık 2026", size=12, color=RGBColor(0xB9, 0xC8, 0xDD))

# 2. Agenda
slide = frame_slide("Ajanda", "Sunum planı")
bullets(slide, [
    "CIC-IDS2017 tam gün verisi",
    "Neden saldırı türüne özel model?",
    "Tür bazlı transfer ve hacim seçimi",
    "Beş uzman ve füzyon mimarisi",
    "Sonuçlar, FPR ve sınırlamalar",
], y=1.9, size=21)

# 3. Data
slide = frame_slide("Veri", "CIC-IDS2017: beş gün, tam gün")
table(slide, ["Gün", "Akış", "Saldırı", "HTTP'li akış"], [
    ["Pazartesi", "350.405", "0", "25.265"],
    ["Salı", "296.842", "6.972", "0"],
    ["Çarşamba", "459.363", "177.067", "0"],
    ["Perşembe", "259.882", "6.875", "21.435"],
    ["Cuma", "346.315", "98.635", "67.696"],
], y=1.75, w=9.2, font=14)
bullets(slide, [
    "Düzeltilmiş distrinet sürümü; 77 akış özniteliği.",
    "Her gün tüm akışlar değerlendirilir.",
    "HTTP istekleri varsa akışlara bağlanır; yoksa akış kararı korunur.",
    "Model seçimi 2017'ye baktı: sonuçlar üst sınırdır.",
], x=10.3, y=1.85, w=2.6, size=13)

# 4. Why per-type
slide = frame_slide("Yaklaşım", "Neden saldırı türüne özel model?")
bullets(slide, [
    "Tek bir genel akış modeli, farklı saldırı ailelerini aynı karar sınırında toplamak zorunda kalıyor.",
    "Saldırı türleri farklı öznitelik imzalarına sahip: DDoS hacim, tarama kısa akış, brute oturum şekli.",
    "Her tür için 2018'in ilgili gününde ayrı ikili sınıflandırıcı eğitildi.",
    "Beş uzman: DDoS, DoS, brute force, botnet, infiltration.",
    "Füzyon, uzmanların çıktısını HTTP değer modeliyle birleştirir.",
], y=1.8, size=19)

# 5. Per-type transfer
slide = frame_slide("Transfer", "2018 → 2017: tür bazında")
table(slide, ["Tür", "2018 günü", "2017 karşılığı", "Eşleşen AUC"], [
    ["Brute force", "14 Şubat", "FTP / SSH-Patator", "0,4997"],
    ["DoS", "15–16 Şubat", "Hulk, GoldenEye, Slowloris", "0,9369"],
    ["DDoS", "20–21 Şubat", "DDoS", "0,4998"],
    ["Web", "22–23 Şubat", "Brute force, XSS, SQLi", "0,5000"],
    ["Infiltration", "28 Şubat–1 Mart", "Infiltration / Portscan", "0,9795"],
    ["Botnet", "2 Mart", "Botnet", "0,7559"],
], y=1.75, w=11.4, font=13)
bullets(slide, [
    "2018'de seçilen eşikle: DoS ve infiltration iyi sıralıyor; brute, DDoS ve web çöküyor.",
], y=5.0, size=16)

# 6. Volume
slide = frame_slide("Hacim", "Tür bazında hacim ve model seçimi")
table(slide, ["Tür", "En iyi bütçe", "Model", "2017 AUC"], [
    ["DDoS", "0,1%", "Karar ağacı", "0,9997"],
    ["DoS", "0,1%", "HistGB", "0,9751"],
    ["Brute force", "1%", "GradientBoosting", "0,9518"],
    ["Botnet", "0,1%", "SVM", "0,9253"],
    ["Infiltration", "1%", "HistGB", "0,9646"],
], y=1.75, w=10.6, font=14)
bullets(slide, [
    "Hacim-model etkileşimi: brute 1% ister, DoS 0,1%'te daha iyi.",
    "Aynı türde bile yanlış hacim AUC'yi 0,50'ye düşürebiliyor.",
], y=4.7, size=16)

# 7. Specialists
slide = frame_slide("Uzmanlar", "Beş saldırı türü uzmanı")
table(slide, ["Tür", "Model", "Pozitif", "Negatif", "Eşik"], [
    ["DDoS", "Karar ağacı", "1.374", "4.122", "0,5"],
    ["DoS", "HistGradientBoosting", "1.840", "5.520", "0,5"],
    ["Brute force", "GradientBoosting", "942", "2.826", "0,5"],
    ["Botnet", "HistGradientBoosting", "1.431", "4.293", "0,5"],
    ["Infiltration", "HistGradientBoosting", "147", "441", "0,997"],
], y=1.75, w=11.0, font=14)
bullets(slide, [
    "2018 kaynağının tekilleştirilmiş sürümü; sabit 1:3 pozitif:negatif oranı.",
    "İnfiltrasyon eşiği 2018 doğrulamasından; diğerleri 0,5.",
], y=4.9, size=16)

# 8. Architecture
image_slide("Füzyon", "Akış + HTTP mimarisi", ARCH, "Şekil 1. Füzyon mimarisi", [
    "Akış: 77 öznitelik → beş uzman → maksimum/birleşim",
    "HTTP: PCAP → Zeek → EFE → istek puanı",
    "Karar: OR-of-alarms; yoğun sınıflarda kaynak agregasyonu",
], img_w=10.6)

# 9. Threshold and aggregation
slide = frame_slide("İşletim", "Eşik ve alarm agregasyonu")
bullets(slide, [
    "**Akış puanı:** ham olasılık; eşikler DDoS/DoS/brute/botnet 0,5, infiltration 0,997.",
    "**Topluluk:** en yüksek olasılık; alarm, uzman alarmlarının birleşimi.",
    "**Metin:** EFE değer modeli, marj eşiği 1,2164.",
    "**Füzyon:** OR-of-alarms.",
    "**Agregasyon:** yalnızca DDoS/DoS/brute için, kaynak başına 60 sn'de en az 3 alarm.",
], y=1.8, size=19)

# 10. Daily results
slide = frame_slide("Sonuçlar", "Tam gün, gün bazında")
table(slide, ["Gün", "Akış recall", "Akış FPR", "Füzyon recall", "Füzyon FPR"], [
    ["Pazartesi", "—", "%1,14", "—", "%1,18"],
    ["Salı", "%41,4", "%1,26", "%41,4", "%1,26"],
    ["Çarşamba", "%60,7", "%1,28", "%60,7", "%1,28"],
    ["Perşembe", "%58,7", "%1,70", "%60,6", "%1,76"],
    ["Cuma", "%99,0", "%1,43", "%99,1", "%1,50"],
], y=1.75, w=11.0, font=15)
bullets(slide, [
    "Birleşik FPR %1,1–1,7 (başlangıç %2,3–2,8).",
    "Cuma DDoS ağırlıklı; Perşembe denenmiş web ağırlıklı.",
], y=4.6, size=17)

# 11. Per-class
slide = frame_slide("Sonuçlar", "Saldırı türüne göre tespit")
table(slide, ["Sınıf", "Recall", "Sınıf", "Recall"], [
    ["DDoS", "%100,0", "Portscan", "%83,9–96,4"],
    ["DoS Hulk", "%61,5", "Botnet", "%7,6"],
    ["DoS GoldenEye", "%90,1", "Web brute force", "%98,6"],
    ["DoS Slowloris", "%38,6", "XSS", "%100,0"],
    ["DoS Slowhttptest", "%53,4", "SQL enjeksiyonu", "%84,6"],
    ["SSH brute force", "%96,7", "FTP brute force", "%0,0"],
], y=1.75, w=11.4, font=14)

# 12. Complementarity
slide = frame_slide("Kanıt", "Uzmanlar ve metin modeli birbirini tamamlıyor")
bullets(slide, [
    "**Perşembe:** akış uzmanları web saldırılarının %0'ını yakalar; metin modeli başarılıların %97,1'ini.",
    "**Cuma:** DDoS uzmanı DDoS'un %99'unu yakalar; metin modeli doğru biçimde sessiz kalır.",
    "Aynı sistemde iki kanıt katmanı: ağ şekli ve istek değeri.",
], y=1.9, size=21)

# 13. FPR
image_slide("Yanlış alarm", "İşletim noktası", FPR, "Şekil 2. İşletim noktalarına göre FPR ve recall", [
    "Tümü 0,5: %2,3–2,8",
    "İnfiltrasyon 0,997: %1,4–2,1",
    "+ yoğun sınıf agregasyonu: %1,1–1,7",
], img_w=9.2)

# 14. Limitations
slide = frame_slide("Sınırlamalar", "Dürüst bilanço")
bullets(slide, [
    "Model seçimi 2017'ye baktı: sonuçlar kör genelleme değil, üst sınır.",
    "Akış öznitelikleri CSV'den; uçtan uca PCAP hattı değil.",
    "Metin olasılıkları hedef dağılımda kalibre değil.",
    "Agregasyon Slowloris ve Slowhttptest'i düşürüyor.",
    "Gerçek zamanlı gecikme ölçülmedi.",
], y=1.8, size=18)

# 15. Close
slide = prs.slides.add_slide(BLANK)
rect(slide, 0, 0, prs.slide_width, prs.slide_height, NAVY)
text(slide, Inches(0.9), Inches(2.2), Inches(11.5), Inches(0.9), "Tek model değil, tür bazlı uzmanlar:", size=30, bold=True, color=WHITE)
text(slide, Inches(0.9), Inches(3.05), Inches(11.5), Inches(1.2), "her saldırı ailesi kendi modeliyle,\nhepsi HTTP füzyonunda.", size=32, bold=True, color=WHITE)
text(slide, Inches(0.9), Inches(4.9), Inches(11.5), Inches(0.5), "Teşekkürler · Sorular", size=18, color=RGBColor(0xD5, 0xDF, 0xEE))

OUT.parent.mkdir(parents=True, exist_ok=True)
prs.save(OUT)
print(f"[pptx] {OUT} ({OUT.stat().st_size:,} bytes, {len(prs.slides)} slides)")
