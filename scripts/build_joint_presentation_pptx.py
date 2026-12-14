"""Build the joint EFE + TUNA + YİĞİT presentation."""
from __future__ import annotations

from pathlib import Path

from pptx import Presentation
from pptx.dml.color import RGBColor
from pptx.enum.text import PP_ALIGN
from pptx.util import Inches, Pt

ROOT = Path(__file__).resolve().parents[1]
OUT = ROOT / "sunum" / "ortak_sunum.pptx"
ARCH = ROOT / "sunum" / "architecture.png"
FPR = ROOT / "sunum" / "fpr-operating-point.png"

NAVY = RGBColor(0x1F, 0x38, 0x64)
BLUE = RGBColor(0x2E, 0x5C, 0x8A)
LIGHT = RGBColor(0xDB, 0xE5, 0xF1)
PALE = RGBColor(0xF2, 0xF6, 0xFB)
WHITE = RGBColor(0xFF, 0xFF, 0xFF)
GRAY = RGBColor(0x59, 0x59, 0x59)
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


def textbox(slide, x, y, w, h, text, *, size=20, bold=False, color=DARK, align=PP_ALIGN.LEFT):
    box = slide.shapes.add_textbox(x, y, w, h)
    frame = box.text_frame
    frame.word_wrap = True
    para = frame.paragraphs[0]
    para.alignment = align
    run = para.add_run()
    run.text = text
    run.font.size = Pt(size)
    run.font.bold = bold
    run.font.color.rgb = color
    run.font.name = "Arial"
    return box


def footer(slide, index):
    line = slide.shapes.add_shape(1, Inches(0.6), Inches(6.95), Inches(12.1), Inches(0.02))
    line.fill.solid()
    line.fill.fore_color.rgb = LIGHT
    line.line.fill.background()
    textbox(slide, Inches(0.6), Inches(7.0), Inches(9), Inches(0.35), "Lorica · Ortak Sunum · BLM411", size=10, color=GRAY)
    textbox(slide, Inches(12.1), Inches(7.0), Inches(0.6), Inches(0.35), str(index), size=10, color=GRAY, align=PP_ALIGN.RIGHT)


def header(slide, title, index=None):
    rect(slide, Inches(0), Inches(0), prs.slide_width, Inches(1.05), NAVY)
    textbox(slide, Inches(0.55), Inches(0.18), Inches(12.2), Inches(0.7), title, size=28, bold=True, color=WHITE)
    footer(slide, len(prs.slides))


def bullets(slide, items, *, x=0.7, y=1.45, w=12.0, h=5.2, size=21):
    height = min(h, 6.9 - y)
    box = slide.shapes.add_textbox(Inches(x), Inches(y), Inches(w), Inches(height))
    frame = box.text_frame
    frame.word_wrap = True
    frame.margin_left = 0
    first_para = True
    for item in items:
        if isinstance(item, tuple):
            text, level = item
        else:
            text, level = item, 0
        para = frame.paragraphs[0] if first_para else frame.add_paragraph()
        first_para = False
        para.level = level
        para.space_after = Pt(9)
        prefix = para.add_run()
        prefix.text = "•  " if level == 0 else "–  "
        prefix.font.size = Pt(size if level == 0 else size - 2)
        prefix.font.color.rgb = DARK if level == 0 else GRAY
        prefix.font.name = "Arial"
        for j, part in enumerate(text.split("**")):
            if not part:
                continue
            run = para.add_run()
            run.text = part
            run.font.size = Pt(size if level == 0 else size - 2)
            run.font.bold = j % 2 == 1
            run.font.color.rgb = DARK if level == 0 else GRAY
            run.font.name = "Arial"
    return box


def notes(slide, text):
    slide.notes_slide.notes_text_frame.text = text


def table(slide, headers, rows, *, x=0.8, y=1.55, w=11.7, h=None, font=13):
    height = h or (0.42 + 0.34 * len(rows))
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


def image_slide(index, title, path, caption, points, *, img_w=10.6, note=""):
    slide = prs.slides.add_slide(BLANK)
    header(slide, title, len(prs.slides))
    pic = slide.shapes.add_picture(str(path), Inches((13.333 - img_w) / 2), Inches(1.3), width=Inches(img_w))
    textbox(slide, Inches(0.7), Inches(1.3 + pic.height / 914400 + 0.06), Inches(12), Inches(0.35), caption, size=11, color=GRAY, align=PP_ALIGN.CENTER)
    bullets(slide, points, y=5.55, h=1.3, size=15)
    if note:
        notes(slide, note)
    return slide


def branch_cards(slide, cards):
    width = 3.9
    gap = 0.25
    x = 0.65
    for title, color, lines in cards:
        rect(slide, Inches(x), Inches(1.55), Inches(width), Inches(4.9), color)
        textbox(slide, Inches(x + 0.2), Inches(1.75), Inches(width - 0.4), Inches(0.5), title, size=19, bold=True, color=WHITE)
        body = "\n".join("• " + line for line in lines)
        textbox(slide, Inches(x + 0.2), Inches(2.35), Inches(width - 0.4), Inches(3.9), body, size=13, color=WHITE)
        x += width + gap


# 1. Cover
slide = prs.slides.add_slide(BLANK)
rect(slide, 0, 0, prs.slide_width, prs.slide_height, NAVY)
rect(slide, Inches(0.9), Inches(2.75), Inches(1.6), Inches(0.06), RGBColor(0x8E, 0xA9, 0xC9))
textbox(slide, Inches(0.9), Inches(1.35), Inches(11.5), Inches(0.5), "BLM411 PROJE I · ORTAK SUNUM", size=17, bold=True, color=RGBColor(0x8E, 0xA9, 0xC9))
textbox(slide, Inches(0.9), Inches(2.95), Inches(11.6), Inches(1.2), "Lorica: HTTP Değer Modeli,\nAkış Sınıflandırma ve Füzyon", size=36, bold=True, color=WHITE)
textbox(slide, Inches(0.9), Inches(4.55), Inches(11.6), Inches(0.5), "EFE · TUNA · YİĞİT çalışma hatlarının birleşik özeti", size=19, color=RGBColor(0xDB, 0xE5, 0xF1))
textbox(slide, Inches(0.9), Inches(6.2), Inches(11.6), Inches(0.5), "[Ekip] · Danışman: [Unvan Ad SOYAD] · Aralık 2026", size=13, color=RGBColor(0xB4, 0xC6, 0xE7))
notes(slide, "Bu sunum üç çalışma hattının ortak özeti: TUNA veri hattı ve ilk HTTP modelleri, EFE final HTTP değer sistemi, YİĞİT akış modelleri ve füzyon. Amaç, üç hattın nasıl tek bir sisteme dönüştüğünü göstermek.")

# 2. Map
slide = prs.slides.add_slide(BLANK)
header(slide, "Üç hat, tek proje", 2)
branch_cards(slide, [
    ("TUNA", RGBColor(0x2E, 0x5C, 0x8A), [
        "Veri dönüştürücüler ve ortak format",
        "Değer çıkarma, enjeksiyon, bölme",
        "Baseline + boosted hand features",
        "LODO ve site profili fikri",
    ]),
    ("EFE", RGBColor(0x1F, 0x38, 0x64), [
        "HTTP değer modeli: baseline-v6",
        "Yol ve deserialization kuralları",
        "Byte CNN (ikinci model)",
        "Site profili (deneysel)",
    ]),
    ("YİĞİT", RGBColor(0x3B, 0x6E, 0xA5), [
        "2018 → 2017 akış transferi",
        "Beş akış uzmanı",
        "Hacim taraması ve tam gün",
        "Akış + HTTP füzyonu",
    ]),
])
notes(slide, "TUNA hattı veri altyapısını ve ilk HTTP modellerini kurdu. EFE bunu final modele taşıdı: baseline-v6, kurallar, CNN ve site profili. YİĞİT ağ tarafını ekledi ve iki modeli CIC-IDS2017 üzerinde birleştirdi.")

# 3. Common problem
slide = prs.slides.add_slide(BLANK)
header(slide, "Ortak problem: iki farklı kanıt katmanı", 3)
bullets(slide, [
    "HTTP saldırıları isteğin **değerinde** saklıdır: SQLi, XSS, path traversal, deserialization.",
    "Ağ saldırıları akışın **şeklinde** saklıdır: DDoS, DoS, tarama, brute force.",
    "Tek bir model iki katmanı aynı anda göremez.",
    "Üç hat da aynı soruya farklı katmanlardan cevap verdi.",
], y=1.8, size=24)
notes(slide, "Üç ekip de aynı temel problemi farklı katmanlarda çözdü. TUNA ve EFE HTTP değerine, YİĞİT ağ akışına odaklandı. Sunumun geri kalanı bu iki katmanın nasıl birleştiğini gösteriyor.")

# 4. TUNA work
slide = prs.slides.add_slide(BLANK)
header(slide, "TUNA: ilk uçtan uca HTTP hattı", 4)
bullets(slide, [
    "CSIC, ECML/PKDD, GoTestWAF, ModSec, open-appsec ve SR-BH için dönüştürücüler.",
    "Ortak istek/alan formatı; değer çıkarma ve saldırı enjeksiyonu.",
    "Baseline doğrusal model + boosted el-özellikleri; LODO ile dış veri testi.",
    "Site profili fikri: her siteye ait normal değerlerden öğrenilen ikinci aşama.",
], y=1.7, size=21)
notes(slide, "TUNA'nın ana katkısı veri hattı ve ilk modellerdi. 13 veri kümesini ortak formata çevirdi, değer çıkardı, enjeksiyonla denge kurdu. LODO protokolü ve site profili fikri buradan çıktı.")

# 4b. TUNA data pipeline
slide = prs.slides.add_slide(BLANK)
header(slide, "TUNA: veri hattı", 0)
bullets(slide, [
    "13 veri kümesi, yaklaşık 2,2 GB ham veri: CSIC, ECML/PKDD, GoTestWAF, ModSec, open-appsec, SR-BH, ATRDF.",
    "Dönüştürücüler her kümeyi ortak istek/alan formatına çevirir.",
    "Değer çıkarma, saldırı enjeksiyonu, tekrar kontrolü ve train/val/test bölmesi.",
    "Bu hat bugünkü HTTP modelinin de temelidir.",
], y=1.7, size=21)
notes(slide, "TUNA'nın ilk işi veri hattıydı. 13 veri kümesini ortak formata çevirdi, değerleri çıkardı, saldırı enjeksiyonuyla denge kurdu ve bölmeleri tanımladı. Bugün EFE'nin kullandığı veri formatı da bu hattan geliyor.")

# 4c. TUNA LODO and profile
slide = prs.slides.add_slide(BLANK)
header(slide, "TUNA: LODO ve site profili", 0)
bullets(slide, [
    "**LODO:** bir veri kümesini dışarıda bırakıp diğerlerinde eğit; dışarıdaki kümede test et.",
    "**Faz 6b:** karakter n-gram doğrusal model + boosted el-özellikleri; puanların ortalaması.",
    "**Faz 6d:** site profili; puan = model − shift + β·novelty, tek global eşik.",
    "Profil, her parametrenin normal değer aralığını öğrenir; yeni şekil ve semboller novelty üretir.",
    "Bedeli: site başına binlerce normal istek gerekiyor.",
], y=1.7, size=20)
notes(slide, "TUNA'nın ikinci katkısı LODO protokolü ve site profili. LODO, dışarıda bırakılan kümeyi gerçek bir test gibi kullanıyor. Site profili ise her parametrenin normal aralığını öğrenip yanlış alarmı düşürüyor; ama öğrenme periyodu pahalı.")

# 5. TUNA results
slide = prs.slides.add_slide(BLANK)
header(slide, "TUNA: sonuçlar", 5)
table(slide, ["Test kümesi", "FPR", "Tespit"], [
    ["ECML/PKDD 2007", "%0,8", "%84,3"],
    ["CSIC 2010", "%0,01", "%38,6"],
    ["ATRDF", "%0,05", "%48,8"],
    ["ModSec-WP", "%0,2", "%92,7"],
    ["SR-BH 2020 †", "%0,09", "%10,8"],
], y=1.5, w=9.2, font=15)
bullets(slide, [
    "Tek global eşik, site başına öğrenme sonrası",
    "ECML FPR: %74 → %0,8",
    "† SR-BH etiketleri güvenilmez",
], x=9.9, y=1.6, w=3.2, size=14)
notes(slide, "Bu tablo 6d'nin test kümelerindeki sonucudur: site başına öğrenme ve tek global eşik. ECML'de yanlış alarmı yüzde 74'ten yüzde 0,8'e indiriyor. CSIC ve SR-BH tespiti düşük; SR-BH etiketleri zaten güvenilmez. Öğrenme periyodunun maliyeti var. Tuna daha sonra 6d'yi hiç görülmemiş 535 sitede denedi ve tam öğrenmeyle bile yüzde 4,5 yanlış alarm buldu; bu yüzden TUNA dalının son önerisi siteye göre eşikli 6b'dir.")

# 5b. TUNA learning period
slide = prs.slides.add_slide(BLANK)
header(slide, "TUNA: öğrenme periyodunun maliyeti", 0)
table(slide, ["Öğrenme isteği / site", "En kötü FPR (β2)", "ECML tespit", "CSIC tespit"], [
    ["100", "%7,8", "%35,2", "%15,9"],
    ["1.000", "%15,7", "%82,8", "%36,9"],
    ["tümü", "%0,8", "%84,3", "%38,6"],
], y=1.6, w=10.6, font=15)
bullets(slide, [
    "Küçük sitelerde 1.000 istek yetmiyor; ATRDF ve SR-BH %13–16 yanlış alarmda kalıyor.",
    "Test kümelerinde tam öğrenmeyle %1'in altı; görülmemiş 535 sitede ise %4,5 (siteye eşikli 6b: %1,8).",
], y=4.4, size=18)
notes(slide, "Bu tablo, site profilinin bedelini gösteriyor. 100 veya 1.000 istekle büyük sitelerde yanlış alarm yüksek kalıyor. Tam öğrenme periyodunda tek global eşik test kümelerinde yüzde 1'in altına iniyor. Hiç görülmemiş 535 sitede ise tam öğrenmeyle bile yüzde 4,5 yanlış alarm çıktı.")

# 6. TUNA contribution
slide = prs.slides.add_slide(BLANK)
header(slide, "TUNA: katkı ve sınırlar", 6)
bullets(slide, [
    "**Katkı:** ortak veri formatı, dönüştürücüler, LODO protokolü, site profili fikri.",
    "**Katkı:** yanlış alarmın değer düzeyinde değil, parametre normalinden ölçülmesi gerektiği.",
    "**Sınır:** her site için binlerce normal istek gerekiyor.",
    "**Sınır:** yeni ama zararsız değerler alarm üretiyor (swap gap).",
    "**Sınır:** normal trafiği olmayan 30 günlük loglar profile alınamıyor.",
], y=1.8, size=21)
notes(slide, "TUNA'nın kalıcı katkısı veri hattı ve site profili fikri. Sınırı, öğrenme periyodunun uzun olması ve yeni zararsız değerleri alarm olarak işaretlemesi.")

# 7. EFE work
slide = prs.slides.add_slide(BLANK)
header(slide, "EFE: HTTP değer modeli", 7)
bullets(slide, [
    "Her HTTP alanını (yol, sorgu, gövde, başlık) karakter n-gramlarıyla puanlayan doğrusal model.",
    "**baseline-v6:** ana sistem; alan düzeyinde lojistik regresyon, seçenek C, distinct eşik.",
    "Yol kuralı + deserialization kuralı modele OR ile eklenir.",
    "İkinci model: byte CNN (`cnn-final-val30`).",
    "Deneysel: site profili (open-appsec fikri).",
], y=1.7, size=21)
notes(slide, "EFE'nin ana sistemi baseline-v6: her alanı karakter n-gramlarıyla puanlayan doğrusal model. Yol ve deserialization kuralları OR ile ekleniyor. CNN ikinci model; site profili deneysel.")

# 7b. EFE rules and threshold
slide = prs.slides.add_slide(BLANK)
header(slide, "EFE: kurallar ve eşik", 0)
bullets(slide, [
    "**Seçenek C:** yol, sorgu, gövde ve sabit olmayan tüm başlıklar puanlanır.",
    "**Yol kuralı:** hassas yollar (/admin, /etc/passwd, dizin geçişleri) doğrudan alarm.",
    "**Deserialization kuralı:** Java serileştirilmiş nesneleri ve base64 taşıyıcılarını yakalar.",
    "**Distinct eşik:** normal isteklerin %1'i değil, normal (konum, değer) gruplarının %1'i.",
    "Model OR kurallar; doğrulama ve enjekte testte yalnızca model ölçülür.",
], y=1.7, size=20)
notes(slide, "EFE'de üç bileşen var: değer modeli, yol kuralı ve deserialization kuralı. Eşik, normal isteklerin değil normal değer gruplarının yüzde 1'i üzerinden seçiliyor; böylece tek bir yaygın değer eşiği belirlemiyor.")

# 7c. EFE version table
slide = prs.slides.add_slide(BLANK)
header(slide, "EFE: sürümler (tespit / yanlış alarm)", 0)
table(slide, ["Sürüm", "Doğrulama", "Enjekte", "CSIC", "SR-BH", "ECML", "ModSec", "ATRDF"], [
    ["v1", "91,3 / 0,39", "90,6 / 0,87", "8,5 / 0,00", "8,9 / 0,10", "65,2 / 3,62", "74,2 / 0,05", "26,6 / 0,00"],
    ["v2", "96,3 / 0,35", "96,5 / 0,09", "15,2 / 0,00", "33,2 / 0,17", "85,5 / 3,60", "78,4 / 0,04", "32,7 / 0,00"],
    ["v3", "98,6 / 0,45", "99,1 / 0,21", "24,3 / 0,02", "74,0 / 3,95", "93,1 / 14,13", "91,9 / 0,44", "37,7 / 0,01"],
    ["v4", "98,6 / 0,46", "98,9 / 0,21", "24,5 / 0,06", "43,5 / 0,40", "92,8 / 15,48", "93,0 / 0,28", "39,0 / 0,01"],
    ["v5", "98,8 / 1,51", "99,0 / 0,30", "24,6 / 0,05", "44,0 / 0,40", "93,0 / 13,31", "93,2 / 0,55", "39,0 / 0,05"],
    ["v6", "98,8 / 1,85", "99,2 / 0,39", "28,7 / 0,03", "52,1 / 0,55", "92,6 / 12,18", "92,7 / 0,47", "46,1 / 1,78"],
], x=0.45, y=1.55, w=12.4, font=9.5)
notes(slide, "Sürüm tablosu, v1'den v6'ya ilerlemeyi gösteriyor. Doğrulama ve enjekte testte tespit yüzde 99'a çıkıyor; ama ECML'de yanlış alarm yüzde 12'de kalıyor. v6, CSIC, SR-BH ve ATRDF'de önceki sürümlerden daha iyi.")

# 8. EFE results
slide = prs.slides.add_slide(BLANK)
header(slide, "EFE: ana sistem sonuçları", 8)
table(slide, ["Küme", "Tespit", "Yanlış alarm"], [
    ["Doğrulama (v6)", "%98,8", "%1,85"],
    ["Enjekte test", "%99,2", "%1,65"],
    ["CSIC 2010", "%28,7", "%0,03"],
    ["SR-BH 2020", "%52,1", "%0,55"],
    ["ECML/PKDD 2007", "%92,6", "%12,18"],
    ["ModSec-WP", "%92,7", "%0,47"],
    ["ATRDF", "%66,8", "%1,78"],
    ["modsec-logs", "%92,5", "—"],
], y=1.4, w=10.0, font=13)
bullets(slide, [
    "Enjeksiyon değerlerinde güçlü",
    "CSIC/SR-BH/ATRDF'de zayıf",
    "Yanlış alarm taşınması sürüyor",
], x=10.6, y=1.5, w=2.6, size=13)
notes(slide, "EFE ana sistemi doğrulamada yüzde 98,8 tespit ve yüzde 1,85 yanlış alarm veriyor. Enjekte testte yüzde 99,2. ECML ve ModSec'te çok iyi; CSIC, SR-BH ve ATRDF'de düşük. Bu, değer modelinin her veri kümesine eşit taşınmadığını gösteriyor.")

# 8b. EFE vs open-appsec
slide = prs.slides.add_slide(BLANK)
header(slide, "EFE: open-appsec karşılaştırması", 0)
table(slide, ["Küme", "open-appsec High", "v6 + kurallar", "CNN + kurallar"], [
    ["CSIC 2010", "20,8 / 2,62", "29,2 / 0,02", "23,8 / 0,06"],
    ["SR-BH 2020", "63,2 / 1,10", "53,4 / 0,43", "60,4 / 0,78"],
    ["ECML/PKDD 2007", "20,2 / 0,32", "92,5 / 12,59", "93,7 / 18,18"],
    ["ModSec-WP", "86,7 / 4,44", "92,6 / 0,52", "88,0 / 3,40"],
    ["ATRDF", "63,9 / 12,74", "62,8 / 1,98", "70,6 / 0,02"],
    ["modsec-logs", "87,4 / —", "93,4 / —", "92,9 / —"],
], y=1.55, w=11.8, font=12)
bullets(slide, [
    "Hücreler: tespit / yanlış alarm (%)",
    "ECML ve ModSec'te açık üstünlük",
    "CSIC ve SR-BH'de açık kayıp",
], y=4.6, size=17)
notes(slide, "open-appsec karşılaştırması, modelin nerede üstün olduğunu gösteriyor: ECML ve ModSec'te açık ara önde. CSIC ve SR-BH'de ise geride. Bu, değer modelinin her saldırı ailesine eşit taşınmadığının kanıtı.")

# 9. EFE CNN + profile
slide = prs.slides.add_slide(BLANK)
header(slide, "EFE: CNN ve site profili", 9)
bullets(slide, [
    "**CNN (`cnn-final-val30`):** doğrulamada %99,7 / %0,31; enjekte testte %99,7 / %1,53.",
    "Enjekte test yanlış alarm korumasını geçemediği için ikinci model.",
    "**Site profili (M2x k=3 cap=+1.0):** doğrulama yanlış alarmı %2,1 → %0,86.",
    "Tespit kaybı neredeyse yok; ancak kazancın çoğu tek sitenin çerezlerinden.",
    "Bu nedenle ana sisteme alınmadı, deneysel kaldı.",
], y=1.8, size=21)
notes(slide, "CNN daha yüksek tespit veriyor ama enjekte testte yüzde 1,53 yanlış alarmla koruma eşiğini aşıyor. Site profili yanlış alarmı yarıya indiriyor, ancak kazanç tek siteye bağlı olduğu için ana sisteme alınmadı.")

# 10. YİĞİT flow
slide = prs.slides.add_slide(BLANK)
header(slide, "YİĞİT: akış tarafı", 10)
bullets(slide, [
    "Beş uzman: DDoS ağacı, DoS/brute/botnet/infiltration için boosting.",
    "CSE-CIC-IDS2018'de eğitim, CIC-IDS2017'de yeniden eğitim yok.",
    "Kontrollü hacim taraması: 0,1% / 1% / 11% pozitif bütçeleri.",
    "Tam gün değerlendirme: yalnızca HTTP taşıyan akışlar değil, tüm akışlar.",
    "Uyarı: model seçimi 2017'ye baktı; sonuçlar üst sınırdır.",
], y=1.7, size=21)
notes(slide, "YİĞİT tarafında beş akış uzmanı var. 2018'de eğitildi, 2017'de yeniden eğitim yok. Hacim taraması ve tam gün değerlendirme yaptık. Önemli uyarı: model seçimi 2017'ye baktığı için sonuçlar üst sınır.")

# 10b. YİĞİT volume sweep
slide = prs.slides.add_slide(BLANK)
header(slide, "YİĞİT: hacim taraması", 0)
table(slide, ["Tür", "En iyi pozitif bütçesi", "Model", "2017 AUC"], [
    ["DDoS", "0,1%", "Karar ağacı", "0,9997"],
    ["DoS", "0,1%", "HistGB", "0,9751"],
    ["Brute force", "1%", "GradientBoosting", "0,9518"],
    ["Botnet", "0,1%", "SVM", "0,9253"],
    ["Infiltration", "1%", "HistGB", "0,9646"],
], y=1.55, w=10.6, font=14)
bullets(slide, [
    "Hacim-model etkileşimi: brute 1% ister, DoS 0,1%'te daha iyi.",
    "11% bütçede XGBoost 0,50'ye çöküyor; model ailesi hacimden bağımsız değil.",
], y=4.4, size=18)
notes(slide, "Hacim taraması, her sınıfın farklı bir pozitif bütçesi olduğunu gösterdi. Brute force 1% isterken DoS 0,1%'te daha iyi. 11% bütçede XGBoost çöküyor. Yani hacim ve model ailesi birlikte seçilmeli.")

# 10c. YİĞİT full-day data
slide = prs.slides.add_slide(BLANK)
header(slide, "YİĞİT: tam gün veri", 0)
table(slide, ["Gün", "Akış", "Saldırı", "HTTP'li akış"], [
    ["Pazartesi", "350.405", "0", "25.265"],
    ["Salı", "296.842", "6.972", "0"],
    ["Çarşamba", "459.363", "177.067", "0"],
    ["Perşembe", "259.882", "6.875", "21.435"],
    ["Cuma", "346.315", "98.635", "67.696"],
], y=1.55, w=9.4, font=14)
bullets(slide, [
    "Düzeltilmiş distrinet CIC-IDS2017",
    "Her gün tüm akışlar değerlendirilir",
    "HTTP istekleri varsa akışlara bağlanır",
], x=10.1, y=1.6, w=3.0, size=15)
notes(slide, "Tam gün popülasyonu, yalnızca HTTP taşıyan akışları değil, günün tüm akışlarını içeriyor. Bu, botnet ve port tarama gibi seyrek sınıfların doğru ölçülmesi için gerekliydi.")

# 11. Architecture
image_slide(11, "Ortak sistem: akış + HTTP füzyonu", ARCH, "Şekil 1. Füzyon mimarisi", [
    "Akış: 77 öznitelik → beş uzman → maksimum/birleşim",
    "HTTP: PCAP → Zeek → EFE → istek puanı",
    "Füzyon: OR-of-alarms + yoğun sınıflarda agregasyon",
], img_w=10.8, note="İki hattı tek olay sözleşmesinde birleştirdik. Akış tarafı ağ katmanını, HTTP tarafı uygulama katmanını taşıyor.")

# 12. Joint results
slide = prs.slides.add_slide(BLANK)
header(slide, "Ortak sistem: gün bazında sonuçlar", 12)
table(slide, ["Gün", "Akış recall", "Akış FPR", "Füzyon recall", "Füzyon FPR"], [
    ["Pazartesi", "—", "%1,14", "—", "%1,18"],
    ["Salı", "%41,4", "%1,26", "%41,4", "%1,26"],
    ["Çarşamba", "%60,7", "%1,28", "%60,7", "%1,28"],
    ["Perşembe", "%58,7", "%1,70", "%60,6", "%1,76"],
    ["Cuma", "%99,0", "%1,43", "%99,1", "%1,50"],
], y=1.5, w=11.0, font=15)
bullets(slide, [
    "Birleşik FPR: %1,1–1,7 (başlangıçta %2,3–2,8)",
    "Cuma DDoS ağırlıklı; Perşembe denenmiş web ağırlıklı",
], y=4.4, size=18)
notes(slide, "Ortak sistemin tam gün sonuçları. Cuma yüksek çünkü DDoS; Perşembe düşük çünkü denenmiş web saldırıları. Birleşik FPR yüzde 1,1–1,7.")

# 13. Per-class
slide = prs.slides.add_slide(BLANK)
header(slide, "Ortak sistem: sınıf bazında", 13)
table(slide, ["Sınıf", "Recall", "Sınıf", "Recall"], [
    ["DDoS", "%100,0", "Portscan", "%83,9–96,4"],
    ["DoS Hulk", "%61,5", "Botnet", "%7,6"],
    ["DoS GoldenEye", "%90,1", "Web brute force", "%98,6"],
    ["DoS Slowloris", "%38,6", "XSS", "%100,0"],
    ["DoS Slowhttptest", "%53,4", "SQL enjeksiyonu", "%84,6"],
    ["SSH brute force", "%96,7", "FTP brute force", "%0,0"],
], y=1.5, w=11.4, font=14)
notes(slide, "DDoS ve SSH neredeyse çözülmüş. Slowloris ve Slowhttptest agregasyon nedeniyle düştü. Botnet tek başına düşük; FTP veri kısıtı nedeniyle sıfır. Web tarafında başarılı saldırılar metin modeliyle çok iyi.")

# 13b. Confusion matrices
slide = prs.slides.add_slide(BLANK)
header(slide, "Ortak sistem: karışıklık matrisleri", 0)
table(slide, ["Gün", "TP", "FP", "FN", "TN", "Recall", "FPR"], [
    ["Pazartesi", "0", "3.983", "0", "346.422", "—", "%1,14"],
    ["Salı", "2.886", "3.653", "4.086", "286.217", "%41,4", "%1,26"],
    ["Çarşamba", "107.454", "3.612", "69.613", "278.684", "%60,7", "%1,28"],
    ["Perşembe", "4.032", "4.311", "2.843", "248.696", "%58,7", "%1,70"],
    ["Cuma", "97.692", "3.548", "943", "244.132", "%99,0", "%1,43"],
], y=1.55, w=11.4, font=13)
bullets(slide, [
    "Pazartesi yalnızca yanlış alarmı ölçer.",
    "Cuma'da FP ve FN küçük; DDoS ağırlığı.",
    "Perşembe'de FN büyük: denenmiş web + tarama.",
], y=4.4, size=18)
notes(slide, "Karışıklık matrisleri, gün bazında hata yapısını gösteriyor. Cuma'da hata küçük. Perşembe'de kaçırmalar yüksek; bunlar denenmiş web saldırıları ve bir kısım tarama.")

# 14. Complementarity
slide = prs.slides.add_slide(BLANK)
header(slide, "Kanıt: iki katman birbirini tamamlıyor", 14)
bullets(slide, [
    "**Perşembe:** akış modelleri web saldırılarının %0'ını yakalar; metin modeli başarılıların %97,1'ini.",
    "**Cuma:** akış modeli DDoS'un %99'unu yakalar; metin modeli doğru biçimde sessiz kalır.",
    "Aynı sistem, aynı gün: biri ağ katmanını, diğeri uygulama katmanını taşır.",
], y=1.8, size=24)
notes(slide, "Bu, füzyonun neden gerekli olduğunun en net kanıtı. Perşembe'de metin, Cuma'da akış taşıyor. İkisi birbirinin yerine geçmiyor, tamamlıyor.")

# 15. Failure analysis
slide = prs.slides.add_slide(BLANK)
header(slide, "Neden bazı sınıflar düşük?", 15)
bullets(slide, [
    "**Kalibrasyon:** 2018 izotonik eşikleri DoS'u %13,6'ya, SSH'ı %0'a indiriyordu; ham 0.5 → %60,7 ve %96,7.",
    "**Popülasyon:** HTTP alt kümesi botnet'i %4,4 gösteriyordu; tam gün %76,4.",
    "**Veri kısıtı:** FTP 2018'de 46 benzersiz vektör; SSH 94.197.",
    "**Denenmiş web:** tamamlanmamış istekler; değer modeli okuyacak bir şey bulamıyor.",
], y=1.7, size=20)
notes(slide, "Başarısızlıkların çoğu model kapasitesi değil. Kalibrasyon, popülasyon ve veri çeşitliliği. Bunları ayrı ayrı ölçtük.")

# 16. FPR
image_slide(16, "Yanlış alarm: nereden nereye", FPR, "Şekil 2. İşletim noktalarına göre FPR ve recall", [
    "Tümü 0.5: %2,3–2,8",
    "Infiltration 0.997: %1,4–2,1",
    "+ yoğun sınıf agregasyonu: %1,1–1,7",
], img_w=9.4, note="Agregasyon FPR'yi yaklaşık yarıya indiriyor; bedeli Slowloris ve Slowhttptest.")

# 17. Limitations & future
slide = prs.slides.add_slide(BLANK)
header(slide, "Sınırlamalar ve gelecek", 17)
bullets(slide, [
    "**Sınır:** model seçimi 2017'ye baktı; sonuçlar üst sınır.",
    "**Sınır:** akış öznitelikleri CSV'den; uçtan uca PCAP hattı değil.",
    "**Sınır:** metin olasılıkları hedef dağılımda kalibre değil.",
    "**Gelecek:** protokol/port yönlendirmesi, kaynak taraflı eşikler, yeni öznitelikler.",
    "**Gelecek:** CIC-DoS2017 / CIC-DDoS2019 üzerinde kör test.",
], y=1.7, size=20)
notes(slide, "Sınırlamaları açıkça söylüyoruz. Gelecek çalışmalar: yönlendirme, kaynak taraflı eşik, yeni öznitelikler ve yeni bir hedef kümede kör test.")

# 18. Close
slide = prs.slides.add_slide(BLANK)
rect(slide, 0, 0, prs.slide_width, prs.slide_height, NAVY)
textbox(slide, Inches(0.9), Inches(2.0), Inches(11.5), Inches(1.0), "Üç hat, tek sistem:", size=32, bold=True, color=WHITE)
textbox(slide, Inches(0.9), Inches(2.85), Inches(11.5), Inches(1.2), "HTTP değerini okuyan model,\nağ akışını okuyan modeller\nve ikisini birleştiren füzyon.", size=32, bold=True, color=WHITE)
textbox(slide, Inches(0.9), Inches(4.7), Inches(11.5), Inches(0.6), "Teşekkürler · Sorular", size=20, color=RGBColor(0xDB, 0xE5, 0xF1))
notes(slide, "Kapanış: üç hattın birleşimi tek bir sistem oluşturuyor. HTTP değer modeli, akış modelleri ve füzyon. Soruları alabilirim.")

OUT.parent.mkdir(parents=True, exist_ok=True)
prs.save(OUT)
print(f"[pptx] {OUT} ({OUT.stat().st_size:,} bytes, {len(prs.slides)} slides)")
