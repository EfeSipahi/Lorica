"""Lorica Lab: a small local web UI for the Lorica HTTP model.

Pages: "İstek Dene" (write an HTTP request and see the decision, the field scores and why),
"Veri" (the datasets, and real requests to score) and "Sonuçlar" (the metrics).

Run (binds to this computer only):
    ui/run_lab.sh            then open http://localhost:8501
Query parameters for fixed views (used for the report screenshots):
    ?sayfa=istek&ornek=sqli   ?sayfa=veri&kume=CIC-IDS2017+Perşembe&tur=saldiri   ?sayfa=sonuc
"""
from __future__ import annotations

import html
import random
import sys
from pathlib import Path

import altair as alt
import pandas as pd
import streamlit as st

sys.path.insert(0, str(Path(__file__).resolve().parent))
import lab_core as lc  # noqa: E402

DOCS = lc.ROOT / "docs"
REPORT_MD = DOCS / "rapor" / "lorica-rapor.md"
RESULTS_MD = DOCS / "final-results.md"
FUSION_MD = DOCS / "yigit-fusion-readme.md"
PALETTE = ["#257de0", "#f47230", "#00b894", "#f2a600", "#ee7fac", "#008a17"]  # fixed order
POS, NEG = "#f47230", "#257de0"  # n-gram toward attack / toward normal
PAGES = {"istek": "İstek Dene", "veri": "Veri", "sonuc": "Sonuçlar"}
SHORT = {"v6": "v6", "tuna": "Tuna", "joint": "Ortak"}

st.set_page_config(page_title="Lorica Lab", layout="wide")


@st.cache_resource(show_spinner="Modeller yükleniyor...")
def scorers():
    return lc.load_scorers()


@st.cache_data(show_spinner="Veri okunuyor...")
def head(path: str):
    return lc.read_head(Path(path))


def table_frame(rows: list[list[str]]) -> pd.DataFrame:
    return pd.DataFrame(rows[1:], columns=rows[0])


# --------------------------------------------------------------------------- analysis view
def highlighted(ex: lc.Explanation) -> str:
    peak = max((abs(w) for w in ex.char_weight), default=0.0) or 1.0
    spans = []
    for ch, w in zip(ex.text, ex.char_weight):
        a = min(abs(w) / peak, 1.0) * 0.75
        rgb = "244,114,48" if w > 0 else "37,125,224"
        spans.append(f'<span style="background: rgba({rgb},{a:.2f})">{html.escape(ch)}</span>')
    return ('<div style="font-family: monospace; font-size: 1.05rem; line-height: 1.9; '
            'word-break: break-all; padding: .6rem .8rem; border: 1px solid #d0d7de; '
            'border-radius: 6px">' + "".join(spans) + "</div>")


def show_analysis(record: dict, compact: bool = False) -> lc.Analysis:
    sc = scorers()
    a = lc.analyze(record, sc)
    v6s, t6 = a.request_scores["v6"], a.thresholds["v6"]
    reasons = []
    if a.model_alarm("v6"):
        loc, name, _ = a.fields[a.top_field]
        reasons.append(f"v6 modeli: istek puanı **{v6s:.2f}**, eşik {t6:.3f} "
                       f"(en yüksek puanlı alan: `{loc}` {name or ''})")
    if a.path_rule:
        reasons.append(f"Yol kuralı: `{a.path_rule}`")
    if a.deser_rule:
        loc, name, fmt = a.deser_rule[:3]
        reasons.append(f"Seri nesne kuralı: `{loc}` {name or ''} alanında **{fmt}** nesnesi")
    if a.main_alarm:
        st.error("**SALDIRI**: ana sistem (v6 VEYA iki kural) alarm verdi.", icon=":material/gpp_bad:")
    else:
        st.success("**NORMAL**: ana sistem alarm vermedi.", icon=":material/verified_user:")
    for r in reasons:
        st.markdown(f"- {r}")

    c = st.columns(4)
    c[0].metric("v6 istek puanı", "puanlanmadı" if v6s is None else f"{v6s:.2f}",
                help="En yüksek alan puanı (logit). Eşiğin üstü alarmdır.")
    c[1].metric("v6 eşiği", f"{t6:.3f}", help="Doğrulama normallerinin %1'i bu eşiğin üstünde.")
    c[2].metric("Alan sayısı", len(a.fields))
    c[3].metric("Kural", "yol" if a.path_rule else "seri nesne" if a.deser_rule else "yok")

    rows = []
    for i, (loc, name, value) in enumerate(a.fields):
        row = {"Konum": loc, "Ad": name or "", "Değer": value if len(value) <= 60 else value[:57] + "..."}
        for key in a.field_scores:
            s = a.field_scores[key][i]
            row[SHORT[key]] = None if s is None else round(s, 2)
        s6 = a.field_scores["v6"][i]
        row["Alarm"] = "evet" if s6 is not None and s6 > t6 else ""
        rows.append(row)
    st.markdown("**Alanlar ve puanları** (boş puan: alan puanlanmaz, örneğin 3 karakterden kısa)")
    st.dataframe(pd.DataFrame(rows), hide_index=True)

    if compact or a.top_field is None:
        return a
    loc, name, value = a.fields[a.top_field]
    st.markdown(f"#### Neden? En yüksek puanlı alanın açıklaması: `{loc}` {name or ''}")
    ex = lc.explain(loc, value, sc["v6"])
    if ex is None:
        st.info("Bu değer için açıklama üretilemedi.")
        return a
    st.markdown("Model değeri normalleştirip karakter 1-5-gramlarına ayırır. Turuncu karakterler "
                "puanı saldırıya doğru, mavi karakterler normale doğru iter.")
    st.markdown(highlighted(ex), unsafe_allow_html=True)
    c = st.columns(4)
    c[0].metric("n-gram katkısı", f"{ex.ngram_part:+.2f}")
    c[1].metric("Diğer özellikler", f"{ex.other_part:+.2f}", help="konum, uzunluk ve çözme geçişleri")
    c[2].metric("Sabit terim", f"{ex.intercept:+.2f}")
    c[3].metric("Değerin puanı", f"{ex.score:.2f}")
    top = ex.grams[:8] + [g for g in ex.grams[::-1][:4] if g[2] < 0]
    df = pd.DataFrame([{"n-gram": g.replace(" ", "␣"), "Katkı": round(v, 3), "Yön": "saldırıya" if v > 0 else "normale"}
                       for g, _, v in top]).drop_duplicates("n-gram")
    chart = alt.Chart(df).mark_bar(cornerRadiusEnd=4, height=14).encode(
        x=alt.X("Katkı:Q", title="Puana katkı"),
        y=alt.Y("n-gram:N", sort="-x", title=None,
                axis=alt.Axis(labelOverlap=False, labelFont="monospace", labelFontSize=13)),
        color=alt.Color("Yön:N", scale=alt.Scale(domain=["saldırıya", "normale"], range=[POS, NEG]),
                        legend=alt.Legend(title=None, orient="bottom")),
        tooltip=["n-gram", "Katkı", "Yön"]).properties(height=28 * len(df))
    st.altair_chart(chart, width="stretch")

    st.markdown("#### Diğer modeller (karşılaştırma)")
    comp = []
    for key, s in a.request_scores.items():
        t = a.thresholds[key]
        comp.append({"Model": lc.MODEL_NAMES[key], "İstek puanı": None if s is None else round(s, 2),
                     "Eşik": round(t, 3), "Karar": "alarm" if s is not None and s > t else "normal"})
    st.dataframe(pd.DataFrame(comp), hide_index=True)
    st.caption("Ana sistem yalnızca v6 ve iki kuraldır. Tuna'nın modeli ve ortak model karşılaştırma içindir.")
    return a


# --------------------------------------------------------------------------- pages
def page_request():
    st.subheader("Bir HTTP isteği yazın ya da örnek seçin")
    params = st.query_params
    names = list(lc.EXAMPLES)
    first = lc.EXAMPLE_KEYS.get(params.get("ornek", ""), names[0])
    if "raw" not in st.session_state:
        st.session_state.raw = lc.EXAMPLES[first]
        st.session_state.example = first

    def use_example():
        st.session_state.raw = lc.EXAMPLES[st.session_state.example]

    left, right = st.columns([5, 7])
    with left:
        st.selectbox("Örnek istek", names, key="example", on_change=use_example)
        st.text_area("Ham istek (ilk satır, başlıklar, boş satır, gövde)", key="raw", height=230)
        with st.expander("Form ile oluştur"):
            m = st.selectbox("Yöntem", ["GET", "POST", "PUT", "DELETE"], key="f_method")
            url = st.text_input("Yol ve sorgu", "/ara?q=deneme", key="f_url")
            hdr = st.text_area("Başlıklar (her satıra 'Ad: değer')", "Host: site.example.com", key="f_hdr")
            body = st.text_area("Gövde", "", key="f_body")
            if st.button("İsteğe aktar"):
                st.session_state.raw = f"{m} {url} HTTP/1.1\n{hdr.strip()}\n" + (f"\n{body}" if body else "")
                st.rerun()
    with right:
        try:
            record = lc.parse_raw(st.session_state.raw)
        except ValueError as e:
            st.warning(str(e))
            return
        show_analysis(record)


def page_data():
    st.subheader("Veri")
    c = st.columns(4)
    c[0].metric("Normal eğitim trafiği", "1.040.242 istek", help="open-appsec projesi, 692 gerçek site")
    c[1].metric("Site ayrımı", "531 / 80 / 81", help="eğitim / doğrulama / test siteleri")
    c[2].metric("Saldırı değerleri", "≈112.000", help="Test kümeleriyle çakışan 1.723 değer çıkarıldı")
    c[3].metric("v6 eğitim alanları", "1,6 M + 208 bin", help="normal + saldırı alan değerleri")
    st.markdown("**Test kümeleri** (eğitimde hiç kullanılmadı)")
    st.dataframe(table_frame(lc.md_table(REPORT_MD, "Çizelge: Test kümeleri")), hide_index=True)
    try:
        st.markdown("**CIC-IDS2017 günleri** (Yiğit'in akış ve HTTP birleşimi)")
        st.dataframe(table_frame(lc.md_table(FUSION_MD, "## Data")), hide_index=True)
    except StopIteration:
        pass

    st.markdown("#### Veri kümesinden gerçek bir istek deneyin")
    sets = lc.sample_sets()
    if not sets:
        st.info("Bu bilgisayarda örnek alınacak veri dosyası yok (LORICA_DATA ortam değişkeni).")
        return
    params = st.query_params
    keys = list(sets)
    chosen = st.selectbox("Veri kümesi", keys,
                          index=keys.index(params["kume"]) if params.get("kume") in keys else 0)
    b = st.columns(3)
    want = None
    if b[0].button("Rastgele normal istek"):
        want = False
    if b[1].button("Rastgele saldırı isteği"):
        want = True
    if want is None and params.get("tur") in ("normal", "saldiri") and "sample" not in st.session_state:
        want = params["tur"] == "saldiri"
    if want is not None:
        rng = random.Random() if "tur" not in params else random.Random(2026)
        rec = lc.pick(head(str(sets[chosen])), want, rng)
        st.session_state.sample = (chosen, rec)
    if "sample" in st.session_state and st.session_state.sample[1] is not None:
        name, rec = st.session_state.sample
        st.markdown(f"**{name}**, etiket: **{lc.label_text(rec)}**")
        st.code(lc.to_raw(rec), language="http", wrap_lines=True)
        a = show_analysis(rec, compact=True)
        right = a.main_alarm == lc.is_attack(rec)
        st.markdown(f"Model kararı etiketle {'**uyumlu**' if right else '**uyumsuz**'}.")
    elif "sample" in st.session_state:
        st.info("Bu kümenin okunan kısmında bu türde istek yok.")


def page_results():
    st.subheader("Sonuçlar")
    st.caption("Her hücre 'tespit / yanlış alarm' çiftidir; eşikler yalnızca doğrulama verisinden gelir.")
    names = ["Ana sistem", "Sürümler v1-v6", "open-appsec", "Üç HTTP modeli", "CIC-IDS2017"]
    first = {"surum": 1, "cic": 4}.get(st.query_params.get("sekme", ""), 0)
    order = [first] + [i for i in range(len(names)) if i != first]
    shown = st.tabs([names[i] for i in order])
    tabs = {i: shown[order.index(i)] for i in range(len(names))}
    with tabs[0]:
        st.dataframe(table_frame(lc.md_table(RESULTS_MD, "## 2.")), hide_index=True)
    with tabs[1]:
        rows = lc.md_table(RESULTS_MD, "## 1.")
        df = table_frame(rows)
        sets = ["CSIC 2010", "SR-BH 2020 (X-WAD)", "ECML/PKDD 2007", "ModSec-WP", "ATRDF",
                "modsec-logs (attacks only)"]
        long = [{"Sürüm": r["Version"].split()[0], "Test kümesi": s, "Tespit (%)": lc.first_percent(r[s])}
                for _, r in df.iterrows() for s in sets]
        data = pd.DataFrame(long)
        base = alt.Chart(data).encode(
            x=alt.X("Sürüm:N", title="Model sürümü", axis=alt.Axis(labelAngle=0)),
            y=alt.Y("Tespit (%):Q", scale=alt.Scale(domain=[0, 100])),
            color=alt.Color("Test kümesi:N", sort=sets, scale=alt.Scale(domain=sets, range=PALETTE),
                            legend=alt.Legend(orient="bottom", columns=3)),
            tooltip=["Sürüm", "Test kümesi", "Tespit (%)"])
        st.altair_chart((base.mark_line(strokeWidth=2) + base.mark_point(size=64, filled=True))
                        .properties(height=380), width="stretch")
        st.dataframe(df, hide_index=True)
    with tabs[2]:
        st.dataframe(table_frame(lc.md_table(RESULTS_MD, "## 3.")), hide_index=True)
    with tabs[3]:
        st.dataframe(table_frame(lc.md_table(REPORT_MD, "Çizelge: Üç HTTP modeli")), hide_index=True)
        st.caption("5 tohumun ortalaması, iki kuralla. Ortak model yeni sitelerde daha çok yanlış "
                   "alarm verdiği için önerilen sistem olmadı.")
    with tabs[4]:
        rows = lc.md_table(REPORT_MD, "Çizelge: HTTP tarafının yanlış alarmları")
        df = table_frame(rows)
        days = rows[0][1:]
        long = [{"Gün": d.split(" (")[0], "HTTP tarafı": r[rows[0][0]].split(" (")[0],
                 "Yanlış alarm (%)": lc.first_percent(r[d].split("(")[1]) if "(" in r[d] else None}
                for _, r in df.iterrows() for d in days]
        data = pd.DataFrame(long)
        order = list(dict.fromkeys(data["HTTP tarafı"]))
        chart = alt.Chart(data).mark_bar(cornerRadiusEnd=4).encode(
            x=alt.X("Gün:N", title=None, sort=[d.split(" (")[0] for d in days], axis=alt.Axis(labelAngle=0)),
            xOffset=alt.XOffset("HTTP tarafı:N", sort=order),
            y=alt.Y("Yanlış alarm (%):Q", title="HTTP içeren normal akışlarda yanlış alarm (%)"),
            color=alt.Color("HTTP tarafı:N", sort=order, scale=alt.Scale(domain=order, range=PALETTE[:len(order)]),
                            legend=alt.Legend(orient="bottom", columns=2)),
            tooltip=["Gün", "HTTP tarafı", "Yanlış alarm (%)"]).properties(height=340)
        st.altair_chart(chart, width="stretch")
        st.dataframe(df, hide_index=True)
        st.markdown("**Perşembe günündeki web saldırıları** (HTTP tarafının bulduğu akışlar)")
        st.dataframe(table_frame(lc.md_table(REPORT_MD, "Çizelge: Perşembe günündeki web saldırıları")),
                     hide_index=True)
        st.caption("v6'nın kaba kuvvet sonucu 'username=admin' değerinden gelir; gerçek tespit değildir.")


# --------------------------------------------------------------------------- main
st.title("Lorica Lab")
st.caption("HTTP isteklerinde alan düzeyinde saldırı tespiti. Ana model: v6 lojistik regresyon "
           "ve iki kural. Yalnızca bu bilgisayarda çalışır.")
start = st.query_params.get("sayfa", "istek")
labels = list(PAGES.values())
page = st.sidebar.radio("Sayfa", labels, index=labels.index(PAGES.get(start, labels[0])))
st.sidebar.markdown("**Modeller**")
for key, name in lc.MODEL_NAMES.items():
    if key in scorers():
        st.sidebar.markdown(f"- {name}")
if page == PAGES["istek"]:
    page_request()
elif page == PAGES["veri"]:
    page_data()
else:
    page_results()
