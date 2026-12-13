"""Build the Turkish project presentation (16:9 PPTX)."""
from __future__ import annotations

from pathlib import Path

from pptx import Presentation
from pptx.dml.color import RGBColor
from pptx.enum.text import PP_ALIGN
from pptx.util import Inches, Pt

ROOT = Path(__file__).resolve().parents[1]
OUT = ROOT / "sunum" / "sunum.pptx"
ARCH = ROOT / "sunum" / "architecture.png"
FPR = ROOT / "sunum" / "fpr-operating-point.png"

NAVY = RGBColor(0x1F, 0x38, 0x64)
BLUE = RGBColor(0x2E, 0x5C, 0x8A)
LIGHT = RGBColor(0xDB, 0xE5, 0xF1)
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
    textbox(slide, Inches(0.6), Inches(7.0), Inches(9), Inches(0.35), "Lorica · BLM411 Proje I", size=10, color=GRAY)
    textbox(slide, Inches(12.1), Inches(7.0), Inches(0.6), Inches(0.35), str(index), size=10, color=GRAY, align=PP_ALIGN.RIGHT)


def header(slide, title, index):
    rect(slide, Inches(0), Inches(0), prs.slide_width, Inches(1.05), NAVY)
    textbox(slide, Inches(0.55), Inches(0.18), Inches(12.2), Inches(0.7), title, size=28, bold=True, color=WHITE)
    footer(slide, index)


def bullets(slide, items, *, x=0.7, y=1.45, w=12.0, h=5.2, size=21):
    box = slide.shapes.add_textbox(Inches(x), Inches(y), Inches(w), Inches(h))
    frame = box.text_frame
    frame.word_wrap = True
    frame.margin_left = 0
    first = True
    for item in items:
        if isinstance(item, tuple):
            text, level = item
        else:
            text, level = item, 0
        para = frame.paragraphs[0] if first else frame.add_paragraph()
        first = False
        para.level = level
        para.space_after = Pt(9)
        run = para.add_run()
        run.text = ("• " if level == 0 else "– ") + text
        run.font.size = Pt(size if level == 0 else size - 2)
        run.font.color.rgb = DARK if level == 0 else GRAY
        run.font.name = "Arial"
        run.font.bold = level == 0 and text.startswith("**")
        run.text = run.text.replace("**", "")
    return box


def notes(slide, text):
    slide.notes_slide.notes_text_frame.text = text


def table(slide, headers, rows, *, x=0.8, y=1.6, w=11.7, h=None, font=13):
    height = h or (0.4 + 0.36 * len(rows))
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


def image_slide(index, title, path, caption, bullets_text=None, *, img_w=11.2):
    slide = prs.slides.add_slide(BLANK)
    header(slide, title, index)
    pic = slide.shapes.add_picture(str(path), Inches((13.333 - img_w) / 2), Inches(1.35), width=Inches(img_w))
    textbox(slide, Inches(0.7), Inches(1.35 + pic.height / 914400 + 0.08), Inches(12), Inches(0.4), caption, size=12, color=GRAY, align=PP_ALIGN.CENTER)
    if bullets_text:
        bullets(slide, bullets_text, y=5.7, h=1.2, size=16)
    return slide


def section_title(index, title, subtitle, points):
    slide = prs.slides.add_slide(BLANK)
    header(slide, title, index)
    bullets(slide, points, y=2.0, size=22)
    return slide


# ---------------- 1. Cover ----------------
slide = prs.slides.add_slide(BLANK)
rect(slide, 0, 0, prs.slide_width, prs.slide_height, NAVY)
rect(slide, Inches(0.9), Inches(2.65), Inches(1.6), Inches(0.06), RGBColor(0x8E, 0xA9, 0xC9))
textbox(slide, Inches(0.9), Inches(1.3), Inches(11.5), Inches(0.6), "BLM411 PROJE I", size=18, bold=True, color=RGBColor(0x8E, 0xA9, 0xC9))
textbox(slide, Inches(0.9), Inches(2.9), Inches(11.5), Inches(1.3), "Akış ve HTTP Tabanlı Füzyon ile\nAğ Saldırı Tespiti", size=38, bold=True, color=WHITE)
textbox(slide, Inches(0.9), Inches(4.55), Inches(11.5), Inches(0.5), "Lorica · CIC-IDS2017 üzerinde tam gün değerlendirmesi", size=20, color=RGBColor(0xDB, 0xE5, 0xF1))
textbox(slide, Inches(0.9), Inches(6.2), Inches(11.5), Inches(0.6), "[Ekip] · Danışman: [Unvan Ad SOYAD] · Aralık 2026", size=13, color=RGBColor(0xB4, 0xC6, 0xE7))
notes(slide, "Merhaba. Bu sunumda iki farklı tespit katmanını birleştiren Lorica sistemini ve CIC-IDS2017 üzerindeki tam gün sonuçlarını anlatacağım. Vurgu, füzyonun neden gerekli olduğu ve başarısızlıkların neden kaynaklandığı üzerinde olacak.")

# ---------------- 2. Problem ----------------
slide = prs.slides.add_slide(BLANK)
header(slide, "Problem: tek modalite, tek kör nokta", 2)
bullets(slide, [
    "**Akış modeli** hız, paket boyu, bayrak ve süre görür; HTTP gövdesini okuyamaz.",
    "**Metin modeli** istek değerlerini okur; DDoS selini veya port taramayı görmez.",
    "Tek başına her model, saldırı uzayının yalnızca bir yarısını kapsar.",
    "Ayrıca 2018'de eğitilen bir modelin 2017 dağılımında aynı başarıyı göstermesi beklenemez.",
], y=1.8, size=24)
notes(slide, "Buradaki temel gözlem şu: iki model farklı kanıt katmanlarına bakıyor. Akış modeli ağın şeklini, metin modeli isteğin içeriğini görüyor. İkisini birleştirmek, kapsama alanını genişletmenin en doğrudan yolu.")

# ---------------- 3. Architecture ----------------
slide3 = image_slide(3, "Fikir: iki kanıt katmanı, tek karar", ARCH, "Şekil 1. Akış ve HTTP füzyon mimarisi", [
    "Üst hat: 77 akış özniteliği → beş uzman model → maksimum/birleşim",
    "Alt hat: PCAP → Zeek HTTP → EFE değer modeli → istek puanı",
    "Füzyon: akış alarmı VEYA metin alarmı",
])
notes(slide3, "Mimari iki paralel hat. Üstte akış öznitelikleri beş uzmana gidiyor, en yüksek olasılık ve alarm birleşimi alınıyor. Altta PCAP'ten Zeek ile HTTP çıkarılıp EFE'ye veriliyor. İki hat akış düzeyinde OR ile birleşiyor.")

# ---------------- 4. Data & protocol ----------------
slide = prs.slides.add_slide(BLANK)
header(slide, "Veri ve değerlendirme protokolü", 4)
table(slide, ["Gün", "Akış", "Saldırı", "HTTP'li akış"], [
    ["Pazartesi", "350.405", "0", "25.265"],
    ["Salı", "296.842", "6.972", "0"],
    ["Çarşamba", "459.363", "177.067", "0"],
    ["Perşembe", "259.882", "6.875", "21.435"],
    ["Cuma", "346.315", "98.635", "67.696"],
], y=1.5, w=8.6, font=14)
bullets(slide, [
    "Düzeltilmiş distrinet CIC-IDS2017",
    "Her gün tam gün popülasyonu",
    "Eşikler 2017'de ayarlanmadı",
    "Model seçimi 2017'ye baktı → üst sınır",
], x=9.4, y=1.6, w=3.4, size=15)
notes(slide, "Veri, düzeltilmiş CIC-IDS2017. Beş günün tamamını, tüm akışlarla değerlendiriyoruz; yalnızca HTTP taşıyan alt kümeyi değil. Eşikleri 2017'de ayarlamadık. Ancak model seçimi 2017 taramasına dayandığı için bunu bir üst sınır olarak sunuyoruz.")

# ---------------- 5. How it works ----------------
slide = prs.slides.add_slide(BLANK)
header(slide, "Nasıl çalışıyor?", 5)
bullets(slide, [
    "**Akış:** DDoS ağacı, DoS/brute/botnet/infiltration için boosting modelleri.",
    "**Puan:** ham olasılık; eşikler DDoS/DoS/brute/botnet 0.5, infiltration 0.997.",
    "**Metin:** EFE baseline-v6, en yüksek alan puanı, marj eşiği 1.2164.",
    "**Füzyon:** OR-of-alarms; noisy-OR ikincil.",
    "**Agregasyon:** yalnızca yoğun sınıflarda, kaynak başına 60 sn'de ≥3 alarm.",
], y=1.7, size=22)
notes(slide, "Akış tarafında beş ikili sınıflandırıcı var. Ham olasılık kullanıyoruz çünkü 2018 kalibratörleri 2017 puanlarını sıkıştırıyor. Metin tarafında EFE, isteği alanlara ayırıp en yüksek alan puanını alıyor. Karar OR; ardından yalnızca DDoS, DoS ve brute force için kaynak bazlı agregasyon uyguluyoruz.")

# ---------------- 6. Daily results ----------------
slide = prs.slides.add_slide(BLANK)
header(slide, "Sonuçlar: gün bazında", 6)
table(slide, ["Gün", "Akış recall", "Akış FPR", "Füzyon recall", "Füzyon FPR"], [
    ["Pazartesi", "—", "%1,14", "—", "%1,18"],
    ["Salı", "%41,4", "%1,26", "%41,4", "%1,26"],
    ["Çarşamba", "%60,7", "%1,28", "%60,7", "%1,28"],
    ["Perşembe", "%58,7", "%1,70", "%60,6", "%1,76"],
    ["Cuma", "%99,0", "%1,43", "%99,1", "%1,50"],
], y=1.55, w=10.8, font=15)
bullets(slide, [
    "Birleşik FPR: %1,1–1,7",
    "Cuma: saldırıların %96,5'i DDoS → recall yüksek",
    "Perşembe: %28 denenmiş web saldırısı → recall düşük",
], y=4.4, size=18)
notes(slide, "Gün bazında tablo. Cuma yüksek çünkü günün neredeyse tamamı DDoS ve DDoS'u neredeyse tamamen yakalıyoruz. Perşembe düşük çünkü saldırıların yüzde 28'i denenmiş web saldırısı; bunları metin modeli yakalayamıyor. Birleşik yanlış alarm oranı yüzde 1,1–1,7.")

# ---------------- 7. Per-class ----------------
slide = prs.slides.add_slide(BLANK)
header(slide, "Sınıf bazında tespit", 7)
table(slide, ["Sınıf", "Recall", "Sınıf", "Recall"], [
    ["DDoS", "%100,0", "Portscan (Perşembe)", "%83,9"],
    ["DoS Hulk", "%61,5", "Portscan (Cuma)", "%96,4"],
    ["DoS GoldenEye", "%90,1", "Botnet", "%7,6"],
    ["DoS Slowloris", "%38,6", "Web brute force", "%98,6"],
    ["DoS Slowhttptest", "%53,4", "XSS", "%100,0"],
    ["SSH brute force", "%96,7", "SQL enjeksiyonu", "%84,6"],
], y=1.5, w=11.6, font=14)
notes(slide, "Sınıf bazında: DDoS ve SSH neredeyse çözülmüş; Hulk ve GoldenEye iyi. Slowloris ve Slowhttptest, agregasyon nedeniyle geriledi. Botnet modeli tek başına düşük; DDoS modeli de botnet akışlarını yakalıyordu, agregasyon onları filtreledi. Web tarafında başarılı saldırılar metin modeliyle çok iyi.")

# ---------------- 8. Complementarity ----------------
slide = prs.slides.add_slide(BLANK)
header(slide, "Kanıt: iki katman birbirini tamamlıyor", 8)
bullets(slide, [
    "**Perşembe:** akış modelleri web saldırılarının %0'ını yakalar; metin modeli başarılıların %97,1'ini.",
    "**Cuma:** akış modeli DDoS'un %99'unu yakalar; metin modeli doğru biçimde sessiz kalır.",
    "Aynı gün, aynı sistem: biri ağ katmanını, diğeri uygulama katmanını taşır.",
], y=1.8, size=24)
notes(slide, "Bu slayt projenin özü. Perşembe'de akış modelleri web saldırılarını hiç yakalayamıyor, metin modeli yakalıyor. Cuma'da tam tersi: akış DDoS'u yakalıyor, metin sessiz kalıyor çünkü HTTP değer modeli sel tespit etmez. Füzyon bu iki örneği aynı sistemde birleştiriyor.")

# ---------------- 9. Failure analysis ----------------
slide = prs.slides.add_slide(BLANK)
header(slide, "Neden bazı sınıflar düşük?", 9)
bullets(slide, [
    "**Kalibrasyon:** 2018 isotonik eşikleri DoS'u %13,6'ya, SSH'ı %0'a indiriyordu; ham 0.5 bunları %60,7 ve %96,7'ye çıkardı.",
    "**Popülasyon:** HTTP alt kümesi botnet'i %4,4 gösteriyordu; tam gün %76,4.",
    "**Veri kısıtı:** FTP brute force 2018'de 46 benzersiz vektör; SSH 94.197.",
    "**Denenmiş web:** tamamlanmamış istekler; değer modeli okuyacak bir şey bulamıyor.",
], y=1.7, size=20)
notes(slide, "Başarısızlıkların çoğu model kapasitesi değil. Kalibrasyon eşikleri 2017'ye taşınmıyor; ham olasılık bunu düzeltiyor. Değerlendirme popülasyonu botnet'i olduğundan kötü gösteriyordu. FTP'de veri çeşitliliği yok. Denenmiş web saldırılarında ise istek gerçekten zararsız görünüyor.")

# ---------------- 10. FPR ----------------
slide10 = image_slide(10, "Yanlış alarm: nereden nereye", FPR, "Şekil 2. İşletim noktalarına göre FPR ve recall", [
    "Tümü 0.5: %2,3–2,8",
    "Infiltration 0.997: %1,4–2,1",
    "+ yoğun sınıf agregasyonu: %1,1–1,7",
], img_w=9.6)
notes(slide10, "Grafik üç işletim noktasını gösteriyor. Solda gün bazında FPR, sağda nihai yapılandırmanın recall değerleri. Agregasyon FPR'yi yaklaşık yarıya indiriyor; bedeli Slowloris ve Slowhttptest.")

# ---------------- 11. Limitations ----------------
slide = prs.slides.add_slide(BLANK)
header(slide, "Sınırlamalar", 11)
bullets(slide, [
    "Model seçimi 2017'ye baktı: sonuçlar kör genelleme değil, üst sınır.",
    "Akış öznitelikleri CSV'den; uçtan uca PCAP hattı değil.",
    "Metin olasılıkları hedef dağılımda kalibre değil.",
    "Agregasyon Slowloris/Slowhttptest'i düşürüyor.",
    "Gerçek zamanlı gecikme ölçülmedi.",
], y=1.8, size=22)
notes(slide, "Bunları jüri sormadan söylüyoruz. En önemlisi model seçiminin 2017'ye bakması; bu yüzden sonuçları üst sınır olarak sunuyoruz. Akış öznitelikleri CSV'den geliyor, PCAP'ten yeniden çıkarılmıyor. Agregasyonun bedeli Slowloris ve Slowhttptest.")

# ---------------- 12. Future ----------------
slide = prs.slides.add_slide(BLANK)
header(slide, "Gelecek çalışmalar", 12)
bullets(slide, [
    "Protokol/port bazlı yönlendirme ile FPR'yi %1'in altına indirmek.",
    "Eşikleri kaynak doğrulamasında ve ham puan uzayında seçmek.",
    "FTP ve tarama için toplulaştırılmış öznitelikler (kaynak başına hız, port çeşitliliği).",
    "CIC-DoS2017 / CIC-DDoS2019 üzerinde kör test.",
    "Uçtan uca gecikme ve throughput ölçümü.",
], y=1.8, size=22)
notes(slide, "Sıradaki adımlar: yönlendirme, kaynak taraflı eşik seçimi, FTP ve tarama için yeni öznitelikler, yeni bir hedef kümede kör test ve gerçek zamanlı ölçüm.")

# ---------------- 13. Close ----------------
slide = prs.slides.add_slide(BLANK)
rect(slide, 0, 0, prs.slide_width, prs.slide_height, NAVY)
textbox(slide, Inches(0.9), Inches(2.0), Inches(11.5), Inches(1.0), "Füzyon, tek daha iyi model değil;", size=32, bold=True, color=WHITE)
textbox(slide, Inches(0.9), Inches(2.85), Inches(11.5), Inches(1.0), "iki kanıt katmanını kapsamak ve\nher birinin nerede tükendiğini söylemek.", size=32, bold=True, color=WHITE)
textbox(slide, Inches(0.9), Inches(4.5), Inches(11.5), Inches(0.6), "Teşekkürler · Sorular", size=20, color=RGBColor(0xDB, 0xE5, 0xF1))
notes(slide, "Kapanış: füzyonun değeri tek bir modelin skorunu artırmak değil, iki kanıt katmanını kapsamak ve sınırları dürüstçe söylemek. Soruları alabilirim.")

OUT.parent.mkdir(parents=True, exist_ok=True)
prs.save(OUT)
print(f"[pptx] {OUT} ({OUT.stat().st_size:,} bytes, {len(prs.slides)} slides)")
