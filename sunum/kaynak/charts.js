/* Lorica sunumu: slayt animasyonları ve grafikler.
   Bütün sayılar docs/rapor/lorica-rapor.md'den (çizelgeler ve şekiller) alınmıştır.
   Her animasyon: init(slayt) bir kez çizer, render(slayt, adım, canlı) o adımın durumunu kurar.
   canlı = false ise son durum hemen çizilir (yazdırma, genel görünüm, geri gitme). */
(function () {
  "use strict";
  const NS = "http://www.w3.org/2000/svg";
  const A = (window.ANIMS = window.ANIMS || {});

  // ---------- yardımcılar ----------
  function S(tag, attrs, parent, text) {
    const e = document.createElementNS(NS, tag);
    if (attrs) for (const k in attrs) e.setAttribute(k, attrs[k]);
    if (text != null) e.textContent = text;
    if (parent) parent.appendChild(e);
    return e;
  }
  const tr = (v, d = 1) => {
    const s = Math.abs(v).toLocaleString("tr-TR", { minimumFractionDigits: d, maximumFractionDigits: d });
    return (v < 0 ? "−" : "") + s;
  };
  const sgn = (v, d = 2) => (v > 0 ? "+" : "") + tr(v, d);
  const pct = (v, d = 1) => "%" + tr(v, d);
  const ease = (t) => 1 - Math.pow(1 - t, 3);
  const lin = (d0, d1, r0, r1) => (v) => r0 + ((v - d0) / (d1 - d0)) * (r1 - r0);
  const css = (n) => getComputedStyle(document.documentElement).getPropertyValue(n).trim();
  const sig = (z) => 1 / (1 + Math.exp(-z));
  function newGen(s) { s._gen = (s._gen || 0) + 1; return s._gen; }
  function tween(s, g, dur, fn, delay = 0) {
    const t0 = performance.now() + delay;
    function f(now) {
      if (s._gen !== g) return;
      let t = (now - t0) / dur;
      if (t < 0) { requestAnimationFrame(f); return; }
      if (t > 1) t = 1;
      fn(ease(t), t);
      if (t < 1) requestAnimationFrame(f);
    }
    requestAnimationFrame(f);
  }
  function tip(el, html) {
    el.addEventListener("mousemove", (ev) => window.TIP && window.TIP.show(typeof html === "function" ? html(ev) : html, ev));
    el.addEventListener("mouseleave", () => window.TIP && window.TIP.hide());
  }
  const swatch = (v) => `<span class="sw" style="background:var(${v})"></span>`;
  const isOverview = () => document.getElementById("stage").classList.contains("overview");

  // Yatay çubuk: x0'dan x1'e büyür (x1 < x0 olabilir).
  function hbar(parent, y, h, fill, cls) {
    const r = S("rect", { x: 0, y, width: 0, height: h, rx: 4, fill, class: cls || "" }, parent);
    r.setSpan = (a, b) => { r.setAttribute("x", Math.min(a, b)); r.setAttribute("width", Math.max(0, Math.abs(b - a))); };
    return r;
  }
  function growBars(s, g, items, animate, dur = 900, gap = 90) {
    // items: [{bar, a, b, lab, labX(b)}]
    items.forEach((it, k) => {
      const set = (t) => {
        const cur = it.a + (it.b - it.a) * t;
        it.bar.setSpan(it.a, cur);
        if (it.lab) it.lab.setAttribute("opacity", t > 0.85 ? 1 : 0);
      };
      if (animate) { set(0); tween(s, g, dur, (e) => set(e), k * gap); } else set(1);
    });
  }
  function hideBars(items) { items.forEach((it) => { it.bar.setSpan(it.a, it.a); if (it.lab) it.lab.setAttribute("opacity", 0); }); }

  // ---------- 10.000 isteklik ızgara ----------
  function mulberry(a) { return function () { a |= 0; a = (a + 0x6d2b79f5) | 0; let t = Math.imul(a ^ (a >>> 15), 1 | a); t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t; return ((t ^ (t >>> 14)) >>> 0) / 4294967296; }; }
  const ORDER = (() => { const r = mulberry(2026); const a = Array.from({ length: 10000 }, (_, i) => i); for (let i = a.length - 1; i > 0; i--) { const j = Math.floor(r() * (i + 1)); [a[i], a[j]] = [a[j], a[i]]; } return a; })();
  const ATT = ORDER.slice(0, 77), FA = ORDER.slice(77, 77 + 160);
  const waffles = [];
  function Waffle(canvas) {
    const ctx = canvas.getContext("2d");
    const W = canvas.width, pitch = W / 100, gapRatio = W >= 1000 ? 0.18 : 0.12;
    let cur = { found: 0, missed: 0, fa: 0 }, from = cur, p = 1, token = 0;
    function kind(i, st) {
      const a = ATT.indexOf(i);
      if (a >= 0) return a < st.found ? "found" : a < st.found + st.missed ? "missed" : null;
      const f = FA.indexOf(i);
      return f >= 0 && f < st.fa ? "fa" : null;
    }
    const special = ATT.concat(FA);
    function draw() {
      const cg = css("--grid"), c1 = css("--s1"), c2 = css("--s2"), paper = css("--paper");
      ctx.clearRect(0, 0, W, W);
      ctx.fillStyle = cg;
      const sz = pitch * (1 - gapRatio);
      for (let i = 0; i < 10000; i++) ctx.fillRect((i % 100) * pitch, Math.floor(i / 100) * pitch, sz, sz);
      const big = pitch * 1.0;
      const paint = (i, k, alpha) => {
        if (!k || alpha <= 0) return;
        const x = (i % 100) * pitch, y = Math.floor(i / 100) * pitch;
        ctx.globalAlpha = alpha;
        if (k === "found") { ctx.fillStyle = c1; ctx.fillRect(x - pitch * 0.15, y - pitch * 0.15, big * 1.15, big * 1.15); }
        else if (k === "fa") { ctx.fillStyle = c2; ctx.fillRect(x - pitch * 0.15, y - pitch * 0.15, big * 1.15, big * 1.15); }
        else if (k === "missed") { ctx.fillStyle = paper; ctx.fillRect(x - pitch * 0.15, y - pitch * 0.15, big * 1.15, big * 1.15); ctx.strokeStyle = c1; ctx.lineWidth = Math.max(1.5, pitch * 0.25); ctx.strokeRect(x, y, big * 0.85, big * 0.85); }
        ctx.globalAlpha = 1;
      };
      special.forEach((i) => {
        const ka = kind(i, from), kb = kind(i, cur);
        if (ka === kb) paint(i, kb, 1);
        else { paint(i, ka, 1 - p); paint(i, kb, p); }
      });
    }
    const api = {
      set(st, animate) {
        from = animate ? cur : st; cur = st; p = animate ? 0 : 1;
        const my = ++token;
        if (!animate) { draw(); return; }
        const t0 = performance.now();
        const f = (now) => { if (my !== token) return; p = Math.min(1, (now - t0) / 900); draw(); if (p < 1) requestAnimationFrame(f); };
        requestAnimationFrame(f);
      },
      draw,
    };
    waffles.push(api);
    return api;
  }
  addEventListener("themechange", () => waffles.forEach((w) => w.draw()));

  // =====================================================================
  // 1. Başlık: istek yazılır, alanlar puanlanır
  A.title = {
    init(s) {
      s._lines = Array.from(s.querySelectorAll(".reqcard .ln"));
      s._flds = Array.from(s.querySelectorAll(".reqcard .fld"));
      s._verdict = s.querySelector(".reqcard .verdict");
      s._flds.forEach((f) => { f.style.transition = "opacity .45s, transform .45s, background .5s"; });
      s._verdict.style.transition = "opacity .5s";
    },
    render(s, step, animate) {
      const g = newGen(s);
      const setZ = (f, t) => { const z = f.querySelector(".z"); const v = +z.dataset.z; z.textContent = tr(v * t, 2); };
      if (!animate) {
        s._lines.forEach((l) => (l.textContent = l.dataset.text));
        s._flds.forEach((f) => { f.style.opacity = 1; f.style.transform = "none"; setZ(f, 1); f.classList.toggle("hit", !!f.dataset.hit); });
        s._verdict.style.opacity = 1;
        return;
      }
      s._lines.forEach((l) => (l.textContent = " "));
      s._flds.forEach((f) => { f.style.opacity = 0; f.style.transform = "translateX(12px)"; f.classList.remove("hit"); });
      s._verdict.style.opacity = 0;
      let t = 250;
      s._lines.forEach((l) => {
        const txt = l.dataset.text, d = txt.length * 17;
        tween(s, g, d, (e, raw) => { l.textContent = txt.slice(0, Math.max(1, Math.round(raw * txt.length))); }, t);
        t += d + 120;
      });
      t += 150;
      s._flds.forEach((f, k) => {
        tween(s, g, 1, () => { f.style.opacity = 1; f.style.transform = "none"; }, t + k * 220);
        tween(s, g, 600, (e) => setZ(f, e), t + k * 220);
      });
      t += s._flds.length * 220 + 450;
      tween(s, g, 1, () => { s._flds.forEach((f) => f.classList.toggle("hit", !!f.dataset.hit)); }, t);
      tween(s, g, 1, () => { s._verdict.style.opacity = 1; }, t + 350);
    },
  };

  // =====================================================================
  // 2. Taban oranı: 10.000 istek, 77 saldırı
  A.base = {
    init(s) { s._w = Waffle(s.querySelector("canvas.waffle")); },
    render(s, step, animate) {
      const g = newGen(s);
      const states = [{ found: 77, missed: 0, fa: 0 }, { found: 76, missed: 1, fa: 99 }, { found: 76, missed: 1, fa: 39 }];
      s._w.set(states[Math.min(step, 2)], animate);
      const faTxt = s.querySelector(".fa-txt"), faN = s.querySelector(".fa-n"), prec = s.querySelector(".prec");
      if (step >= 2) {
        faTxt.textContent = "%0,39"; faN.textContent = "39";
        if (animate) tween(s, g, 900, (e) => { prec.textContent = "%" + Math.round(43 + 23 * e); }); else prec.textContent = "%66";
      } else {
        faTxt.textContent = "%1"; faN.textContent = "99"; prec.textContent = "%43";
      }
    },
  };

  // =====================================================================
  // 4. Mimari: iki şerit, paketler, VEYA
  A.arch = {
    init(s) {
      const svg = s.querySelector("svg.archsvg");
      const defs = S("defs", null, svg);
      ["http", "flow", "out", "plain"].forEach((k) => {
        const m = S("marker", { id: "ar-" + k, viewBox: "0 0 10 10", refX: 9, refY: 5, markerWidth: 7, markerHeight: 7, orient: "auto-start-reverse" }, defs);
        S("path", { d: "M0,0 L10,5 L0,10 z", fill: k === "http" ? "var(--http)" : k === "flow" ? "var(--flow)" : k === "out" ? "var(--gold)" : "var(--ink-3)" }, m);
      });
      const edges = S("g", null, svg);
      const pk = S("g", null, svg);
      const nodes = S("g", null, svg);
      const E = (d, cls, f) => { const p = S("path", { d, class: "edge " + cls + (f ? " f fade" : ""), "marker-end": `url(#ar-${cls})` }, edges); if (f) p.dataset.f = f; return p; };
      E("M230,262 C268,262 262,95 298,95", "http", 1);
      E("M570,95 L638,95", "http", 1);
      E("M930,95 L998,95", "http", 1);
      E("M230,298 C268,298 262,465 298,465", "flow", 2);
      E("M570,465 L638,465", "flow", 2);
      E("M1300,95 C1336,95 1330,262 1358,262", "out", 3);
      E("M1300,465 C1336,465 1330,298 1358,298", "out", 3);
      E("M1460,280 L1508,280", "out", 3);
      // paket yolları (görünmez)
      const P = (d) => S("path", { d, fill: "none", stroke: "none" }, svg);
      s._lanes = {
        http: { a: P("M230,262 C268,262 262,95 298,95 L1300,95"), b: P("M1300,95 C1336,95 1330,262 1360,280 L1600,280"), from: 1, dots: [] },
        flow: { a: P("M230,298 C268,298 262,465 298,465 L1300,465"), b: P("M1300,465 C1336,465 1330,298 1360,280 L1600,280"), from: 2, dots: [] },
      };
      for (const k in s._lanes) for (let i = 0; i < 3; i++) s._lanes[k].dots.push(S("circle", { r: 8, class: "pkt " + k, opacity: 0 }, pk));
      const N = (n) => {
        const g = S("g", { class: "nd " + (n.cls || "") + (n.f ? " f fade" : "") }, nodes);
        if (n.f) g.dataset.f = n.f;
        S("rect", { x: n.x, y: n.y, width: n.w, height: n.h, rx: 12 }, g);
        const cx = n.x + n.w / 2;
        S("text", { x: cx, y: n.y + (n.t2 || n.chips ? 38 : n.h / 2 + 9), "text-anchor": "middle", class: "t1" }, g, n.t1);
        (n.t2 || []).forEach((t, k) => S("text", { x: cx, y: n.y + 70 + k * 27, "text-anchor": "middle", class: "t2" }, g, t));
        if (n.chips) {
          const ws = n.chips.map((c) => 26 + c.length * 10.5), tot = ws.reduce((a, b) => a + b, 0) + 14 * (ws.length - 1);
          let x = cx - tot / 2;
          n.chips.forEach((c, k) => {
            const cg = S("g", { class: "chip" }, g);
            S("rect", { x, y: n.y + 58, width: ws[k], height: 40, rx: 20 }, cg);
            S("text", { x: x + ws[k] / 2, y: n.y + 84, "text-anchor": "middle" }, cg, c);
            x += ws[k] + 14;
          });
          S("text", { x: cx, y: n.y + 130, "text-anchor": "middle", class: "t2" }, g, "her uzman kendi ailesini aynı günlerin normal akışlarından ayırır");
        }
      };
      N({ x: 0, y: 225, w: 230, h: 110, t1: "Ağ trafiği", t2: ["PCAP ve akış kayıtları"] });
      N({ x: 300, y: 40, w: 270, h: 110, t1: "HTTP istekleri", t2: ["Zeek ile çıkarılır [26]"], cls: "http", f: 1 });
      N({ x: 640, y: 40, w: 290, h: 110, t1: "İstek ayırıcı", t2: ["(konum, ad, değer) alanları"], cls: "http", f: 1 });
      N({ x: 1000, y: 14, w: 300, h: 162, t1: "HTTP katmanı", t2: ["Efe'nin modeli v6 + iki kural", "Tuna'nın modeli, ortak model", "Z(istek) = max z(alan)"], cls: "http", f: 1 });
      N({ x: 300, y: 410, w: 270, h: 110, t1: "Akış özellikleri", t2: ["77 sayısal özellik"], cls: "flow", f: 2 });
      N({ x: 640, y: 384, w: 660, h: 162, t1: "Akış katmanı: 5 ikili uzman", chips: ["DDoS", "DoS", "Kaba kuvvet", "Botnet", "Sızma"], cls: "flow", f: 2 });
      N({ x: 1360, y: 230, w: 100, h: 100, t1: "VEYA", cls: "out", f: 3 });
      N({ x: 1510, y: 196, w: 186, h: 168, t1: "Çıktı", t2: ["akış başına", "karar ve alarmı", "veren alan"], cls: "out", f: 3 });
      s._archStep = 0;
    },
    render(s, step, animate) {
      const g = newGen(s);
      s._archStep = step;
      const lanes = s._lanes;
      for (const k in lanes) { lanes[k].la = lanes[k].a.getTotalLength(); lanes[k].lb = lanes[k].b.getTotalLength(); }
      const speed = 330;
      const loop = (now) => {
        if (s._gen !== g || document.body.classList.contains("print")) return;
        const t = now / 1000;
        for (const k in lanes) {
          const L = lanes[k], on = step >= L.from && !isOverview();
          const total = L.la + (step >= 3 ? L.lb : 0), cycle = total + 400;
          L.dots.forEach((d, i) => {
            if (!on) { d.setAttribute("opacity", 0); return; }
            const pos = (t * speed + (i * cycle) / 3 + (k === "flow" ? 170 : 0)) % cycle;
            if (pos > total) { d.setAttribute("opacity", 0); return; }
            const pt = pos <= L.la ? L.a.getPointAtLength(pos) : L.b.getPointAtLength(pos - L.la);
            d.setAttribute("cx", pt.x); d.setAttribute("cy", pt.y);
            const fade = Math.min(1, pos / 60, (total - pos) / 60);
            d.setAttribute("opacity", Math.max(0, fade));
          });
        }
        if (s.classList.contains("active")) requestAnimationFrame(loop);
      };
      requestAnimationFrame(loop);
    },
  };

  // =====================================================================
  // 5. Veri: site ayrımı ve saldırı değerleri hunisi
  A.data = {
    render(s, step) {
      s.querySelectorAll(".split div").forEach((d) => { d.style.width = step >= 1 ? (+d.dataset.w / 692) * 100 + "%" : "0"; });
      s.querySelectorAll(".funnel i").forEach((d, k) => { d.style.transitionDelay = k * 0.18 + "s"; d.style.width = step >= 2 ? (+d.dataset.w / 165575) * 100 + "%" : "0"; });
    },
  };

  // =====================================================================
  // 6. Enjeksiyon: saldırı alanlarının konumları ve eğitim verisinin bileşimi (v6 manifesti, Çizelge 3.2)
  A.inject = {
    render(s, step) {
      s.querySelectorAll(".locbars i").forEach((d, k) => { d.style.transitionDelay = k * 0.08 + "s"; d.style.width = step >= 1 ? (+d.dataset.w / 44.2) * 100 + "%" : "0"; });
      s.querySelectorAll(".split div").forEach((d) => { d.style.width = step >= 3 ? (+d.dataset.w / 1809826) * 100 + "%" : "0"; });
    },
  };

  // =====================================================================
  // 7. İki eğitim ve beş tohum
  A.seeds = {
    init(s) {
      const svg = s.querySelector("svg.dumb");
      const x = lin(80, 100, 260, 830);
      [80, 85, 90, 95, 100].forEach((v) => {
        S("line", { x1: x(v), x2: x(v), y1: 34, y2: 196, stroke: "var(--grid)", "stroke-width": 1.5 }, svg);
        S("text", { x: x(v), y: 224, "text-anchor": "middle" }, svg, "%" + v);
      });
      const rows = [["Doğrulama tespiti", 98.45, 98.61, 2], ["ModSec-WP tespiti", 82.5, 91.9, 1]];
      s._rows = rows.map((r, k) => {
        const y = 82 + k * 80;
        S("text", { x: 240, y: y + 7, "text-anchor": "end", class: "lab" }, svg, r[0]);
        const ln = S("line", { x1: x(r[1]), x2: x(r[1]), y1: y, y2: y, stroke: "var(--ink-3)", "stroke-width": 4 }, svg);
        S("circle", { cx: x(r[1]), cy: y, r: 11, fill: "var(--paper)", stroke: "var(--ink-2)", "stroke-width": 3 }, svg);
        const d2 = S("circle", { cx: x(r[1]), cy: y, r: 11, fill: "var(--accent)", stroke: "var(--paper)", "stroke-width": 2 }, svg);
        S("text", { x: x(r[1]) - 18, y: y - 18, "text-anchor": "end" }, svg, pct(r[1], r[3]));
        const l2 = S("text", { x: x(r[2]) + 18, y: y - 18, "text-anchor": "start", class: "val", opacity: 0 }, svg, pct(r[2], r[3]));
        tip(d2, `<b>${r[0]}</b><br>1. eğitim: ${pct(r[1], r[3])}<br>2. eğitim: ${pct(r[2], r[3])}`);
        return { ln, d2, l2, a: x(r[1]), b: x(r[2]) };
      });
      const lg = S("g", null, svg);
      S("circle", { cx: 270, cy: 10, r: 8, fill: "var(--paper)", stroke: "var(--ink-2)", "stroke-width": 3 }, lg);
      S("text", { x: 286, y: 17 }, lg, "1. eğitim");
      S("circle", { cx: 420, cy: 10, r: 8, fill: "var(--accent)" }, lg);
      S("text", { x: 436, y: 17 }, lg, "2. eğitim (aynı ayarlar)");
    },
    render(s, step, animate) {
      const g = newGen(s);
      s._rows.forEach((r, k) => {
        const set = (t) => { const xb = r.a + (r.b - r.a) * t; r.ln.setAttribute("x2", xb); r.d2.setAttribute("cx", xb); r.l2.setAttribute("opacity", t > 0.9 ? 1 : 0); };
        if (step >= 1) { if (animate && step === 1) { set(0); tween(s, g, 1100, set, 300 + k * 250); } else set(1); } else set(0);
      });
      const sds = s.querySelectorAll(".seeds .sd");
      sds.forEach((d, k) => {
        d.style.transition = "opacity .4s, transform .4s";
        if (step >= 2 && animate && step === 2) { d.style.opacity = 0; d.style.transform = "scale(.6)"; tween(s, g, 1, () => { d.style.opacity = 1; d.style.transform = "none"; }, 200 + k * 170); }
        else { d.style.opacity = 1; d.style.transform = "none"; }
      });
    },
  };

  // =====================================================================
  // 8. n-gram ve hashing (sütunlar scikit-learn HashingVectorizer ile hesaplandı)
  const NGRAMS = [["a", 354738], ["d", 595059], ["m", 276572], ["i", 364501], ["n", 927572], ["ad", 417195], ["dm", 46385], ["mi", 315843], ["in", 828689], ["adm", 134998], ["dmi", 352294], ["min", 688902], ["admi", 807137], ["dmin", 516510], ["admin", 385366]];
  A.ngram = {
    init(s) {
      const rows = s.querySelector(".ng .rows");
      s._chips = [];
      s._rows = [];
      for (let n = 1; n <= 5; n++) {
        const row = document.createElement("div");
        row.className = "row";
        row.innerHTML = `<span class="n">${n}-gram</span>`;
        NGRAMS.filter((g) => g[0].length === n).forEach((g) => {
          const w = document.createElement("span");
          w.className = "gw";
          w.innerHTML = `<span class="g">${g[0]}</span><span class="col">${g[1].toLocaleString("tr-TR")}</span>`;
          row.appendChild(w);
          s._chips.push(w);
        });
        row.style.transition = "opacity .45s, transform .45s";
        rows.appendChild(row);
        s._rows.push(row);
      }
      const svg = s.querySelector("svg.hashbar");
      const x = lin(0, 1048576, 10, 710);
      S("rect", { x: 10, y: 46, width: 700, height: 30, rx: 4, fill: "var(--grid)", stroke: "var(--ink-3)", "stroke-width": 1.2 }, svg);
      S("text", { x: 10, y: 108 }, svg, "0");
      S("text", { x: 710, y: 108, "text-anchor": "end" }, svg, "1.048.575");
      S("text", { x: 360, y: 108, "text-anchor": "middle" }, svg, "sütun numarası");
      s._ticks = NGRAMS.map((g) => {
        const t = S("line", { x1: x(g[1]), x2: x(g[1]), y1: 38, y2: 84, stroke: "var(--s1)", "stroke-width": 3, opacity: 0 }, svg);
        const hit = S("rect", { x: x(g[1]) - 7, y: 30, width: 14, height: 60, fill: "transparent" }, svg);
        tip(hit, `<code>${g[0]}</code> → sütun ${g[1].toLocaleString("tr-TR")}`);
        return t;
      });
    },
    render(s, step, animate) {
      const g = newGen(s);
      s._rows.forEach((r, k) => {
        const on = step >= 1;
        if (on && animate && step === 1) { r.style.opacity = 0; r.style.transform = "translateX(-14px)"; tween(s, g, 1, () => { r.style.opacity = 1; r.style.transform = "none"; }, 120 + k * 260); }
        else { r.style.opacity = on ? 1 : 0; r.style.transform = on ? "none" : "translateX(-14px)"; }
      });
      s._chips.forEach((c, k) => {
        const on = step >= 2;
        if (on && animate && step === 2) { c.classList.remove("show"); c.querySelector(".g").classList.remove("lit"); tween(s, g, 1, () => { c.classList.add("show"); c.querySelector(".g").classList.add("lit"); }, 200 + k * 90); }
        else { c.classList.toggle("show", on); c.querySelector(".g").classList.toggle("lit", on); }
      });
      s._ticks.forEach((t, k) => {
        const on = step >= 2;
        if (on && animate && step === 2) { t.setAttribute("opacity", 0); tween(s, g, 450, (e) => { t.setAttribute("opacity", e); t.setAttribute("y1", 38 - 30 * (1 - e)); t.setAttribute("y2", 84 - 30 * (1 - e)); }, 260 + k * 90); }
        else { t.setAttribute("opacity", on ? 1 : 0); t.setAttribute("y1", 38); t.setAttribute("y2", 84); }
      });
    },
  };

  // =====================================================================
  // 9. Sigmoid, eşik ve puanın parçaları (Şekil 4.2 ve 4.3)
  A.score = {
    init(s) {
      const xz = lin(-4, 18, 190, 880);
      s._xz = xz;
      // sigmoid
      const a = s.querySelector("svg.sig");
      const yp = lin(0, 1, 228, 18);
      s._yp = yp;
      [0, 0.5, 1].forEach((p) => { S("line", { x1: 190, x2: 880, y1: yp(p), y2: yp(p), stroke: "var(--grid)", "stroke-width": 1.5 }, a); S("text", { x: 178, y: yp(p) + 7, "text-anchor": "end" }, a, tr(p, p === 0.5 ? 1 : 0)); });
      S("text", { x: 20, y: 30 }, a, "p = σ(z)");
      let d = "";
      for (let z = -4; z <= 18.001; z += 0.1) d += (d ? "L" : "M") + xz(z).toFixed(1) + "," + yp(sig(z)).toFixed(1);
      s._curve = S("path", { d, fill: "none", stroke: "var(--ink)", "stroke-width": 3.5 }, a);
      S("line", { x1: 190, x2: 880, y1: 228, y2: 228, stroke: "var(--ink-3)", "stroke-width": 1.5 }, a);
      [-4, 0, 4, 8, 12, 16].forEach((z) => S("text", { x: xz(z), y: 258, "text-anchor": "middle" }, a, tr(z, 0)));
      const thrA = S("g", { class: "f fade" }, a); thrA.dataset.f = 1;
      S("line", { x1: xz(1.2164), x2: xz(1.2164), y1: 8, y2: 236, class: "thr" }, thrA);
      S("line", { x1: 190, x2: xz(1.2164), y1: yp(0.77), y2: yp(0.77), stroke: "var(--crit)", "stroke-width": 1.5, "stroke-dasharray": "2 5" }, thrA);
      S("text", { x: xz(1.2164) + 14, y: yp(0.3), class: "thr-lab" }, thrA, "eşik z = 1,2164 (p ≈ 0,77)");
      const dot = (z, lab, f) => { const gg = S("g", { class: "f fade" }, a); gg.dataset.f = f; S("circle", { cx: xz(z), cy: yp(sig(z)), r: 10, fill: "var(--ink)", stroke: "var(--paper)", "stroke-width": 3 }, gg); S("text", { x: xz(z) + (z > 10 ? -14 : 14), y: yp(sig(z)) + (z > 10 ? 34 : 32), "text-anchor": z > 10 ? "end" : "start", class: "val" }, gg, lab); return gg; };
      dot(1.75, "admin · 1,75", 2);
      dot(12.47, "SQLi · 12,47", 3);
      // şelale
      const w = s.querySelector("svg.wf");
      S("line", { x1: xz(0), x2: xz(0), y1: 0, y2: 330, stroke: "var(--ink-3)", "stroke-width": 1.5 }, w);
      const thrW = S("line", { x1: xz(1.2164), x2: xz(1.2164), y1: 0, y2: 330, class: "thr f fade" }, w); thrW.dataset.f = 1;
      const groups = [
        { ttl: "username = admin", y: 14, parts: [["n-gram katkısı", 5.23], ["ek özellikler", -0.26], ["sabit terim", -3.22]], total: 1.75, f: 2 },
        { ttl: "id = 1' OR '1'='1' --", y: 184, parts: [["n-gram katkısı", 15.74], ["ek özellikler", -0.05], ["sabit terim", -3.22]], total: 12.47, f: 3 },
      ];
      s._wf = groups.map((G) => {
        const gg = S("g", null, w);
        const title = S("text", { x: 0, y: G.y + 4, class: "ttl", style: "font-family:'Lorica Mono';font-size:20px" }, gg, G.ttl);
        let c = 0, y = G.y + 14;
        const items = [];
        G.parts.forEach((p) => {
          S("text", { x: 170, y: y + 21, "text-anchor": "end" }, gg, p[0]);
          const bar = hbar(gg, y, 28, p[1] > 0 ? "var(--s2)" : "var(--s1)");
          const a0 = xz(c), b0 = xz(c + p[1]);
          const lab = S("text", { x: Math.max(a0, b0) + 10, y: y + 21, class: "val", opacity: 0 }, gg, sgn(p[1]));
          items.push({ bar, a: a0, b: b0, lab });
          c += p[1]; y += 36;
        });
        S("text", { x: 170, y: y + 21, "text-anchor": "end", class: "lab", style: "font-weight:650" }, gg, "puan z");
        const tb = hbar(gg, y + 8, 12, "var(--ink-2)");
        const tl = S("text", { x: xz(G.total) + 22, y: y + 21, class: "val", opacity: 0 }, gg, tr(G.total, 2) + (G.total > 1.2164 ? "  → alarm" : ""));
        items.push({ bar: tb, a: xz(0), b: xz(G.total), lab: tl });
        tip(gg, `<b>${G.ttl}</b><br>` + G.parts.map((p) => `${p[0]}: ${sgn(p[1])}`).join("<br>") + `<br><b>z = ${tr(G.total, 2)}</b> (eşik 1,2164)`);
        return { items, f: G.f, title };
      });
    },
    render(s, step, animate) {
      const g = newGen(s);
      const L = s._curve.getTotalLength();
      if (animate && step === 0) { s._curve.style.strokeDasharray = L; tween(s, g, 1300, (e) => { s._curve.style.strokeDashoffset = L * (1 - e); }); }
      else { s._curve.style.strokeDasharray = "none"; s._curve.style.strokeDashoffset = 0; }
      s._wf.forEach((G) => {
        G.title.setAttribute("opacity", step >= G.f ? 1 : 0);
        if (step >= G.f) growBars(s, g, G.items, animate && step === G.f, 480, 400);
        else hideBars(G.items);
      });
    },
  };

  // =====================================================================
  // 10. v1 → v6 tespit oranları (Şekil 4.1 verisi)
  const VERS = ["v1", "v2", "v3", "v4", "v5", "v6"];
  const VSER = [
    ["CSIC 2010", "--s1", [8.5, 15.2, 24.3, 24.5, 24.6, 28.7]],
    ["SR-BH 2020 (X-WAD)", "--s2", [8.9, 33.2, 74.0, 43.5, 44.0, 52.1]],
    ["ECML/PKDD 2007", "--s3", [65.2, 85.5, 93.1, 92.8, 93.0, 92.6]],
    ["ModSec-WP", "--s4", [74.2, 78.4, 91.9, 93.0, 93.2, 92.7]],
    ["ATRDF", "--s5", [26.6, 32.7, 37.7, 39.0, 39.0, 46.1]],
    ["ModSecurity kayıtları", "--s6", [5.0, 8.3, 91.5, 91.8, 91.2, 92.5]],
  ];
  const VEMPH = { 1: [1, 2], 2: [3, 5], 3: [1], 5: [0, 4, 5] };
  A.versions = {
    init(s) {
      s.querySelector(".vlegend").innerHTML = VSER.map((r) => `<span><i style="background:var(${r[1]})"></i>${r[0]}</span>`).join("");
      const svg = s.querySelector("svg.vchart");
      const W = 1000, H = 560, l = 70, r = 24, t = 16, b = 56;
      const x = lin(0, 5, l + 40, W - r - 40), y = lin(0, 100, H - b, t);
      s._vx = x;
      const grid = S("g", { class: "grid" }, svg);
      [0, 20, 40, 60, 80, 100].forEach((v) => { S("line", { x1: l, x2: W - r, y1: y(v), y2: y(v) }, grid); S("text", { x: l - 12, y: y(v) + 7, "text-anchor": "end" }, svg, "%" + v); });
      S("line", { x1: l, x2: W - r, y1: y(0), y2: y(0), stroke: "var(--ink-3)", "stroke-width": 1.5 }, svg);
      VERS.forEach((v, i) => S("text", { x: x(i), y: H - b + 34, "text-anchor": "middle", class: "lab", style: "font-weight:600" }, svg, v));
      const defs = S("defs", null, svg);
      const cp = S("clipPath", { id: "vclip" }, defs);
      s._clip = S("rect", { x: 0, y: 0, width: 0, height: H }, cp);
      const body = S("g", { "clip-path": "url(#vclip)" }, svg);
      s._series = VSER.map((ser) => {
        const gg = S("g", { style: "transition: opacity .45s" }, body);
        const d = ser[2].map((v, i) => (i ? "L" : "M") + x(i) + "," + y(v)).join("");
        S("path", { d, class: "line", stroke: `var(${ser[1]})` }, gg);
        ser[2].forEach((v, i) => S("circle", { cx: x(i), cy: y(v), r: 7, class: "dot", fill: `var(${ser[1]})` }, gg));
        return gg;
      });
      // gezinme çizgisi ve ipucu
      const cross = S("line", { y1: t, y2: H - b, stroke: "var(--ink-3)", "stroke-width": 1.5, "stroke-dasharray": "4 4", opacity: 0 }, svg);
      const hit = S("rect", { x: l, y: t, width: W - l - r, height: H - t - b, fill: "transparent" }, svg);
      hit.addEventListener("mousemove", (ev) => {
        const pt = svg.createSVGPoint(); pt.x = ev.clientX; pt.y = ev.clientY;
        const p = pt.matrixTransform(svg.getScreenCTM().inverse());
        let i = Math.round(lin(l + 40, W - r - 40, 0, 5)(p.x)); i = Math.max(0, Math.min(s._vstep || 0, i));
        cross.setAttribute("x1", x(i)); cross.setAttribute("x2", x(i)); cross.setAttribute("opacity", 1);
        window.TIP && window.TIP.show(`<b>${VERS[i]}</b><br>` + VSER.map((r) => `${swatch(r[1])}${r[0]}: <b>${pct(r[2][i])}</b>`).join("<br>"), ev);
      });
      hit.addEventListener("mouseleave", () => { cross.setAttribute("opacity", 0); window.TIP && window.TIP.hide(); });
    },
    render(s, step, animate) {
      const g = newGen(s);
      s._vstep = step;
      const target = s._vx(step) + 24;
      const cur = +s._clip.getAttribute("width");
      if (animate) tween(s, g, step === 0 ? 700 : 1000, (e) => s._clip.setAttribute("width", (step === 0 ? 0 : cur) + (target - (step === 0 ? 0 : cur)) * e));
      else s._clip.setAttribute("width", target);
      const em = VEMPH[step];
      s._series.forEach((gg, k) => (gg.style.opacity = !em || em.includes(k) ? 1 : 0.22));
      s.querySelectorAll(".vc").forEach((c) => c.classList.toggle("past", c.dataset.v === "0" && step > 0));
      const v0 = s.querySelector('.vc[data-v="0"]'); if (v0) v0.style.opacity = step > 0 ? 0.38 : 1;
    },
  };

  // =====================================================================
  // 11. Ana sistem (Çizelge 5.1)
  A.main = {
    init(s) {
      const svg = s.querySelector("svg.mainchart");
      const rows = [["Doğrulama (80 site)", 98.8, 1.85], ["Enjekte test (81 yeni site)", 99.2, 1.65, "model %0,39"], ["CSIC 2010", 28.7, 0.03], ["SR-BH 2020 (X-WAD)", 52.1, 0.55], ["ECML/PKDD 2007", 92.6, 12.18], ["ModSec-WP", 92.7, 0.47], ["ATRDF", 66.8, 1.78], ["ModSecurity kayıtları", 92.5, null]];
      const xd = lin(0, 100, 345, 690), xf = lin(0, 13, 790, 950);
      S("text", { x: 345, y: 22, class: "ttl" }, svg, "Tespit");
      S("text", { x: 790, y: 22, class: "ttl" }, svg, "Yanlış alarm");
      const gd = S("g", { class: "grid" }, svg);
      [0, 50, 100].forEach((v) => { S("line", { x1: xd(v), x2: xd(v), y1: 40, y2: 552 }, gd); S("text", { x: xd(v), y: 578, "text-anchor": "middle" }, svg, "%" + v); });
      [0, 5, 10].forEach((v) => { S("line", { x1: xf(v), x2: xf(v), y1: 40, y2: 552 }, gd); S("text", { x: xf(v), y: 578, "text-anchor": "middle" }, svg, "%" + v); });
      const rh = 64;
      s._items = [];
      rows.forEach((r, k) => {
        const y = 48 + k * rh;
        if (k === 1) S("rect", { x: 0, y: y - 6, width: 1000, height: rh - 4, rx: 8, fill: "var(--accent-soft)" }, svg, null).parentNode.insertBefore(svg.lastChild, svg.firstChild);
        S("text", { x: 330, y: y + 27, "text-anchor": "end", class: "lab" }, svg, r[0]);
        const bd = hbar(svg, y + 6, 30, "var(--s1)");
        const ld = S("text", { x: xd(r[1]) + 8, y: y + 28, class: "val", opacity: 0 }, svg, pct(r[1]));
        s._items.push({ bar: bd, a: xd(0), b: xd(r[1]), lab: ld });
        if (r[2] != null) {
          const bf = hbar(svg, y + 6, 30, "var(--s2)");
          const lf = S("text", { x: xf(r[2]) + 8, y: y + 28, class: "val", opacity: 0 }, svg, pct(r[2], 2) + (r[3] ? `  (${r[3]})` : ""));
          s._items.push({ bar: bf, a: xf(0), b: xf(r[2]), lab: lf });
        } else S("text", { x: xf(0) + 8, y: y + 28 }, svg, "– (yalnız saldırı)");
        const hit = S("rect", { x: 0, y: y - 4, width: 1000, height: rh - 6, fill: "transparent" }, svg);
        tip(hit, `<b>${r[0]}</b><br>Tespit: ${pct(r[1])}<br>Yanlış alarm: ${r[2] != null ? pct(r[2], 2) : "–"}`);
      });
    },
    render(s, step, animate) {
      const g = newGen(s);
      if (step === 0) growBars(s, g, s._items, animate, 900, 70);
      else growBars(s, g, s._items, false);
    },
  };

  // =====================================================================
  // 12. Tuna: 535 site (Çizelge 4.5)
  A.tuna = {
    init(s) {
      const svg = s.querySelector("svg.tchart");
      const rows = [["6b · doğrulama eşiği", 3.8, 0.24, 51, "--s1"], ["6b · sitenin kendi %1 eşiği", 1.8, 0.93, 39, "--s1"], ["6d · 100 istekle öğrenme", 15.3, 4.0, 242, "--s2"], ["6d · 1.000 istekle öğrenme", 6.1, 1.3, 133, "--s2"], ["6d · ilk yarının tamamı", 4.5, 1.2, 125, "--s2"]];
      const x1 = lin(0, 16, 345, 570), x3 = lin(0, 250, 780, 870);
      S("text", { x: 345, y: 22, class: "ttl" }, svg, "Bütün istekler");
      S("text", { x: 680, y: 22, class: "ttl", "text-anchor": "middle" }, svg, "Ortanca site");
      S("text", { x: 780, y: 22, class: "ttl" }, svg, "%5'i aşan site");
      const gd = S("g", { class: "grid" }, svg);
      [0, 5, 10, 15].forEach((v) => { S("line", { x1: x1(v), x2: x1(v), y1: 40, y2: 420 }, gd); S("text", { x: x1(v), y: 444, "text-anchor": "middle" }, svg, "%" + v); });
      [0, 250].forEach((v) => { S("line", { x1: x3(v), x2: x3(v), y1: 40, y2: 420 }, gd); S("text", { x: x3(v), y: 444, "text-anchor": "middle" }, svg, String(v)); });
      s._items = [];
      rows.forEach((r, k) => {
        const y = 52 + k * 74;
        if (k === 1) { const band = S("rect", { x: 0, y: y - 8, width: 900, height: 66, rx: 8, fill: "var(--accent-soft)" }, null); svg.insertBefore(band, svg.firstChild); }
        S("text", { x: 330, y: y + 27, "text-anchor": "end", class: "lab", style: k === 1 ? "font-weight:650" : "" }, svg, r[0]);
        const b1 = hbar(svg, y + 6, 30, `var(${r[4]})`);
        const l1 = S("text", { x: x1(r[1]) + 8, y: y + 28, class: "val", opacity: 0 }, svg, pct(r[1]));
        S("text", { x: 680, y: y + 28, "text-anchor": "middle" }, svg, pct(r[2], r[2] < 1 ? 2 : 1));
        const b3 = hbar(svg, y + 6, 30, `var(${r[4]})`);
        const l3 = S("text", { x: x3(r[3]) + 8, y: y + 28, class: "val", opacity: 0 }, svg, String(r[3]));
        s._items.push({ bar: b1, a: x1(0), b: x1(r[1]), lab: l1 }, { bar: b3, a: x3(0), b: x3(r[3]), lab: l3 });
        const hit = S("rect", { x: 0, y: y - 6, width: 900, height: 64, fill: "transparent" }, svg);
        tip(hit, `<b>${r[0]}</b><br>Bütün istekler: ${pct(r[1])}<br>Ortanca site: ${pct(r[2], r[2] < 1 ? 2 : 1)}<br>%5'i aşan site: ${r[3]}`);
      });
    },
    render(s, step, animate) {
      const g = newGen(s);
      if (step >= 1) growBars(s, g, s._items, animate && step === 1, 900, 80);
      else hideBars(s._items);
    },
  };

  // =====================================================================
  // 13. Üç HTTP modeli (Çizelge 5.3) ve 10.000 istekte yanlış alarm
  A.joint = {
    init(s) {
      const svg = s.querySelector("svg.jchart");
      const sets = ["Enjekte test (yalnız model)", "SR-BH 2020 (X-WAD)", "ECML/PKDD 2007", "ModSec-WP", "ATRDF", "CSIC 2010"];
      const M = [["Efe'nin modeli (v6)", "--s1", [99.09, 50.28, 92.15, 92.82, 66.28, 28.07], [0.41, 0.47, 13.15, 0.37, 1.37, 0.03]],
        ["Tuna'nın modeli", "--s2", [96.82, 61.09, 82.6, 82.07, 72.29, 25.03], [1.48, 0.98, 6.74, 0.74, 0.0, 0.0]],
        ["Ortak model", "--s3", [99.7, 65.91, 97.45, 85.9, 79.31, 26.81], [1.57, 1.15, 21.67, 4.25, 0.0, 0.0]]];
      const x = lin(0, 100, 300, 900);
      const gd = S("g", { class: "grid" }, svg);
      [0, 25, 50, 75, 100].forEach((v) => { S("line", { x1: x(v), x2: x(v), y1: 6, y2: 512 }, gd); S("text", { x: x(v), y: 538, "text-anchor": "middle" }, svg, "%" + v); });
      s._items = [];
      sets.forEach((name, k) => {
        const y = 10 + k * 84;
        S("text", { x: 285, y: y + 40, "text-anchor": "end", class: "lab" }, svg, name);
        M.forEach((m, j) => {
          const yy = y + j * 24;
          const bar = hbar(svg, yy, 21, `var(${m[1]})`);
          const lab = S("text", { x: x(m[2][k]) + 8, y: yy + 17, class: "val", opacity: 0, style: "font-size:17px" }, svg, tr(m[2][k], 2));
          s._items.push({ bar, a: x(0), b: x(m[2][k]), lab });
          const hit = S("rect", { x: 290, y: yy - 1, width: 700, height: 23, fill: "transparent" }, svg);
          tip(hit, `${swatch(m[1])}<b>${m[0]}</b> · ${name}<br>Tespit: ${pct(m[2][k], 2)}<br>Yanlış alarm: ${pct(m[3][k], 2)}`);
        });
      });
      s._wv = Waffle(s.querySelector('canvas[data-mode="joint-v6"]'));
      s._wj = Waffle(s.querySelector('canvas[data-mode="joint-j"]'));
    },
    render(s, step, animate) {
      const g = newGen(s);
      if (step === 0) growBars(s, g, s._items, animate, 800, 35); else growBars(s, g, s._items, false);
      if (step >= 1) {
        const an = animate && step === 1;
        if (an) { s._wv.set({ found: 77, missed: 0, fa: 0 }, false); s._wj.set({ found: 77, missed: 0, fa: 0 }, false); }
        s._wv.set({ found: 76, missed: 1, fa: 41 }, an);
        s._wj.set({ found: 77, missed: 0, fa: 156 }, an);
      } else { s._wv.set({ found: 77, missed: 0, fa: 0 }, false); s._wj.set({ found: 77, missed: 0, fa: 0 }, false); }
    },
  };

  // =====================================================================
  // 14. Hacim taraması (Çizelge 4.7)
  A.volume = {
    init(s) {
      const svg = s.querySelector("svg.volchart");
      const W = 900, H = 520, l = 84, r = 150, t = 16, b = 74;
      const xs = [1000, 5000, 25000, 75000, 250000];
      const x = (v) => lin(Math.log10(1000), Math.log10(250000), l + 24, W - r - 10)(Math.log10(v));
      const y = lin(0.4, 1.0, H - b, t);
      const gd = S("g", { class: "grid" }, svg);
      [0.4, 0.5, 0.6, 0.7, 0.8, 0.9, 1.0].forEach((v) => { S("line", { x1: l, x2: W - r, y1: y(v), y2: y(v) }, gd); S("text", { x: l - 12, y: y(v) + 7, "text-anchor": "end" }, svg, tr(v, 1)); });
      xs.forEach((v) => S("text", { x: x(v), y: H - b + 32, "text-anchor": "middle" }, svg, v.toLocaleString("tr-TR")));
      S("text", { x: (l + W - r) / 2, y: H - 8, "text-anchor": "middle" }, svg, "pozitif sayısı (logaritmik)");
      S("text", { x: 22, y: (t + H - b) / 2, "text-anchor": "middle", transform: `rotate(-90 22 ${(t + H - b) / 2})` }, svg, "ROC AUC");
      S("line", { x1: l, x2: W - r, y1: y(0.5), y2: y(0.5), stroke: "var(--ink-3)", "stroke-width": 2, "stroke-dasharray": "6 6" }, svg);
      S("text", { x: l + 10, y: y(0.5) - 10 }, svg, "rastgele sıralama (0,5)");
      const SER = [["Rastgele orman", "--s1", [0.9933, 0.9787, 0.9806, 0.4998, 0.4998], "RF"], ["HistGradientBoosting", "--s2", [0.7443, 0.9998, 0.9998, 0.9993, 0.9996], "HistGB"], ["Lojistik regresyon", "--s3", [0.986, 0.9316, 0.9813, 0.9765, 0.8609], "LR"]];
      s._lines = SER.map((ser) => {
        const gg = S("g", null, svg);
        const d = ser[2].map((v, i) => (i ? "L" : "M") + x(xs[i]) + "," + y(v)).join("");
        const p = S("path", { d, class: "line", stroke: `var(${ser[1]})` }, gg);
        const dots = ser[2].map((v, i) => {
          const c = S("circle", { cx: x(xs[i]), cy: y(v), r: 7, class: "dot", fill: `var(${ser[1]})`, opacity: 0 }, gg);
          const hit = S("circle", { cx: x(xs[i]), cy: y(v), r: 16, fill: "transparent" }, gg);
          tip(hit, `${swatch(ser[1])}<b>${ser[0]}</b><br>${xs[i].toLocaleString("tr-TR")} pozitif: AUC ${tr(v, 4)}`);
          return c;
        });
        const last = ser[2][4];
        const lab = S("text", { x: W - r + 16, y: y(last) + 7, class: "val", opacity: 0 }, gg, `${ser[3]} ${tr(last, 4)}`);
        return { p, dots, lab };
      });
    },
    render(s, step, animate) {
      const g = newGen(s);
      const on = step >= 4, an = animate && step === 4;
      s._lines.forEach((L, k) => {
        const len = L.p.getTotalLength();
        const set = (e) => { L.p.style.strokeDasharray = len; L.p.style.strokeDashoffset = len * (1 - e); L.dots.forEach((d, i) => d.setAttribute("opacity", e >= i / 4 - 0.001 ? 1 : 0)); L.lab.setAttribute("opacity", e > 0.98 ? 1 : 0); };
        if (!on) set(0); else if (an) { set(0); tween(s, g, 1600, set, 250 + k * 300); } else set(1);
      });
    },
  };

  // =====================================================================
  // 15. Kalibrasyon düzeltmesi ve işletim noktası (Çizelge 5.8)
  A.oppoint = {
    init(s) {
      const c = s.querySelector("svg.calib");
      const x = lin(0, 100, 230, 760);
      [0, 50, 100].forEach((v) => S("line", { x1: x(v), x2: x(v), y1: 10, y2: 140, stroke: "var(--grid)", "stroke-width": 1.5 }, c));
      s._cal = [["DoS", 13.6, 63.1], ["SSH kaba kuvvet", 0, 96.7]].map((r, k) => {
        const y = 40 + k * 70;
        S("text", { x: 210, y: y + 7, "text-anchor": "end", class: "lab" }, c, r[0]);
        const ln = S("line", { x1: x(r[1]), x2: x(r[1]), y1: y, y2: y, stroke: "var(--ink-3)", "stroke-width": 4 }, c);
        S("circle", { cx: x(r[1]), cy: y, r: 10, fill: "var(--paper)", stroke: "var(--ink-2)", "stroke-width": 3 }, c);
        S("text", { x: x(r[1]), y: y + 34, "text-anchor": "middle" }, c, pct(r[1]));
        const d = S("circle", { cx: x(r[1]), cy: y, r: 10, fill: "var(--flow)", stroke: "var(--paper)", "stroke-width": 2 }, c);
        const l = S("text", { x: x(r[2]), y: y + 34, "text-anchor": "middle", class: "val", opacity: 0 }, c, pct(r[2]));
        return { ln, d, l, a: x(r[1]), b: x(r[2]) };
      });
      const o = s.querySelector("svg.opchart");
      const xf = lin(0, 3, 305, 520);
      S("text", { x: 305, y: 22, class: "ttl" }, o, "Günlük FPR");
      S("text", { x: 700, y: 22, class: "ttl", "text-anchor": "end" }, o, "Cuma");
      S("text", { x: 815, y: 22, class: "ttl", "text-anchor": "end" }, o, "Perşembe");
      const gd = S("g", { class: "grid" }, o);
      [0, 1, 2, 3].forEach((v) => { S("line", { x1: xf(v), x2: xf(v), y1: 40, y2: 300 }, gd); S("text", { x: xf(v), y: 326, "text-anchor": "middle" }, o, "%" + v); });
      const rows = [["0,5 · bütün uzmanlar", 2.27, 2.8, "%99,6", "%63,5"], ["+ sızma eşiği 0,997", 1.4, 2.12, "%99,1", "—"], ["+ 60 sn'de 3 alarm (nihai)", 1.21, 1.8, "%99,0", "%58,7"]];
      s._ops = [];
      rows.forEach((r, k) => {
        const y = 54 + k * 84;
        if (k === 2) o.insertBefore(S("rect", { x: 0, y: y - 8, width: 820, height: 66, rx: 8, fill: "var(--accent-soft)" }), o.firstChild);
        S("text", { x: 290, y: y + 27, "text-anchor": "end", class: "lab", style: k === 2 ? "font-weight:650" : "" }, o, r[0]);
        const bar = hbar(o, y + 6, 30, "var(--flow)");
        const lab = S("text", { x: xf(r[2]) + 10, y: y + 28, class: "val", opacity: 0 }, o, `%${tr(r[1], 2)}–${tr(r[2], 2)}`);
        S("text", { x: 700, y: y + 28, "text-anchor": "end" }, o, r[3]);
        S("text", { x: 815, y: y + 28, "text-anchor": "end" }, o, r[4]);
        s._ops.push({ bar, a: xf(r[1]), b: xf(r[2]), lab });
      });
    },
    render(s, step, animate) {
      const g = newGen(s);
      s._cal.forEach((r, k) => {
        const set = (t) => { const xb = r.a + (r.b - r.a) * t; r.ln.setAttribute("x2", xb); r.d.setAttribute("cx", xb); r.l.setAttribute("opacity", t > 0.9 ? 1 : 0); };
        if (step >= 1) { if (animate && step === 1) { set(0); tween(s, g, 1100, set, 250 + k * 250); } else set(1); } else set(0);
      });
      if (step >= 2) growBars(s, g, s._ops, animate && step === 2, 700, 420); else hideBars(s._ops);
    },
  };

  // =====================================================================
  // 16. Katmanların tamamlayıcılığı (Çizelge 5.9)
  A.layers = {
    init(s) {
      const svg = s.querySelector("svg.lchart");
      const xf = lin(0, 100, 630, 1090), xh = lin(0, 100, 1190, 1650);
      S("text", { x: 630, y: 22, class: "ttl" }, svg, "Akış katmanı");
      S("text", { x: 1190, y: 22, class: "ttl" }, svg, "HTTP katmanı ve füzyon");
      const gd = S("g", { class: "grid" }, svg);
      [0, 50, 100].forEach((v) => { [xf, xh].forEach((x) => { S("line", { x1: x(v), x2: x(v), y1: 38, y2: 446 }, gd); S("text", { x: x(v), y: 470, "text-anchor": "middle" }, svg, "%" + v); }); });
      const rows = [
        ["Perşembe · başarılı web saldırıları", "104", [9, 8.7], [101, 97.1]],
        ["Perşembe · XSS + SQL enjeksiyonu", "31", [0, 0], [29, 93.5]],
        ["Perşembe · web kaba kuvvet *", "73", [0, 0], [72, 98.6]],
        ["Cuma · DDoS", "95.144", [95122, 99.98], "HTTP sessiz"],
        ["Salı · FTP ve SSH kaba kuvvet", "6.972", [null, 41.4], "HTTP yok"],
        ["Çarşamba · DoS", "177.067", [null, 60.7], "HTTP yok"],
      ];
      s._flow = []; s._http = []; s._httpTxt = [];
      rows.forEach((r, k) => {
        const y = 46 + k * 68;
        if (k === 2) { s._band = S("rect", { x: 0, y: y - 6, width: 1696, height: 62, rx: 8, fill: "var(--gold-soft)", opacity: 0 }); svg.insertBefore(s._band, svg.firstChild); }
        S("text", { x: 600, y: y + 27, "text-anchor": "end", class: "lab" }, svg, `${r[0]} (${r[1]})`);
        const mk = (x, v, fill, arr) => {
          const bar = hbar(svg, y + 6, 32, fill);
          const inside = v[1] > 60;
          const p = pct(v[1], v[1] % 1 && v[1] > 99 ? 2 : 1);
          const txt = v[0] != null ? v[0].toLocaleString("tr-TR") + " (" + p + ")" : p;
          const lab = S("text", { x: inside ? x(v[1]) - 12 : x(v[1]) + 10, y: y + 29, "text-anchor": inside ? "end" : "start", class: inside ? "" : "val", style: inside ? "fill:#fff;font-weight:650" : "", opacity: 0 }, svg, txt);
          arr.push({ bar, a: x(0), b: x(v[1]), lab });
        };
        mk(xf, r[2], "var(--flow)", s._flow);
        if (Array.isArray(r[3])) mk(xh, r[3], "var(--http)", s._http);
        else s._httpTxt.push(S("text", { x: xh(0) + 8, y: y + 29, style: "font-style:italic", opacity: 0 }, svg, r[3]));
      });
    },
    render(s, step, animate) {
      const g = newGen(s);
      if (step >= 1) growBars(s, g, s._flow, animate && step === 1, 900, 120); else hideBars(s._flow);
      if (step >= 2) { growBars(s, g, s._http, animate && step === 2, 900, 120); s._httpTxt.forEach((t) => t.setAttribute("opacity", 1)); }
      else { hideBars(s._http); s._httpTxt.forEach((t) => t.setAttribute("opacity", 0)); }
      s._band.setAttribute("opacity", step >= 3 ? 1 : 0);
    },
  };

  // =====================================================================
  // 17. Sınıf bazında tespit (Çizelge 5.7) ve düşük satırların nedenleri
  A.classes = {
    init(s) {
      const svg = s.querySelector("svg.cchart");
      const rows = [
        ["Salı", "SSH-Patator", 2961, 96.7], ["Salı", "FTP-Patator", 3972, 0.0],
        ["Çarşamba", "DoS Hulk", 158449, 61.5], ["Çarşamba", "DoS GoldenEye", 7567, 90.1], ["Çarşamba", "DoS Slowloris", 3592, 38.6], ["Çarşamba", "DoS Slowhttptest", 1730, 53.4],
        ["Perşembe", "Infiltration - Portscan", 4738, 83.9], ["Perşembe", "Infiltration", 36, 41.7], ["Perşembe", "Web brute force", 73, 98.6, 1], ["Perşembe", "XSS", 18, 100.0, 1], ["Perşembe", "SQL enjeksiyonu", 13, 84.6, 1],
        ["Cuma", "DDoS", 95144, 99.98], ["Cuma", "Portscan", 1572, 96.4], ["Cuma", "Botnet", 736, 2.2], ["Cuma", "Botnet - Attempted", 1183, 85.7],
      ];
      // Her adımda vurgulanan satırlar: 1 veri, 2 agregasyon, 3 eşik
      s._reasons = [null, [1], [13, 4, 5], [7, 2]];
      const top = 34, rh = 38, x = lin(0, 100, 470, 880), bottom = top + rows.length * rh;
      const val = (v) => pct(v, v === 99.98 ? 2 : 1);
      S("text", { x: 0, y: 20, class: "ttl" }, svg, "Gün");
      S("text", { x: 120, y: 20, class: "ttl" }, svg, "Sınıf");
      S("text", { x: 440, y: 20, class: "ttl", "text-anchor": "end" }, svg, "Akış");
      S("text", { x: 470, y: 20, class: "ttl" }, svg, "Tespit");
      const bands = S("g", null, svg);
      const gd = S("g", { class: "grid" }, svg);
      [0, 50, 100].forEach((v) => { S("line", { x1: x(v), x2: x(v), y1: top, y2: bottom }, gd); S("text", { x: x(v), y: bottom + 26, "text-anchor": "middle" }, svg, "%" + v); });
      s._rows = []; s._items = []; s._marks = [];
      rows.forEach((r, k) => {
        const y = top + k * rh;
        const newDay = !k || r[0] !== rows[k - 1][0];
        const band = S("rect", { x: 0, y: y + 1, width: 1040, height: rh - 2, rx: 6, fill: "var(--gold-soft)", opacity: 0, style: "transition: opacity .4s" }, bands);
        if (k && newDay) S("line", { x1: 0, x2: 1040, y1: y, y2: y, stroke: "var(--rule)", "stroke-width": 1.5 }, svg);
        const g = S("g", { style: "transition: opacity .4s" }, svg);
        if (newDay) S("text", { x: 0, y: y + 26, class: "lab", style: "font-weight:600" }, g, r[0]);
        S("text", { x: 120, y: y + 26, class: "lab" }, g, r[1]);
        S("text", { x: 440, y: y + 26, "text-anchor": "end", style: "font-variant-numeric:tabular-nums" }, g, r[2].toLocaleString("tr-TR"));
        const bar = hbar(g, y + 7, 24, r[4] ? "var(--http)" : "var(--flow)");
        const lab = S("text", { x: x(r[3]) + 10, y: y + 27, class: "val", opacity: 0 }, g, val(r[3]));
        s._items.push({ bar, a: x(0), b: x(r[3]), lab });
        tip(g, `<b>${r[1]}</b><br>${r[0]} · ${r[2].toLocaleString("tr-TR")} akış<br>tespit ${val(r[3])}`);
        s._rows.push({ g, band });
      });
      s._reasons.forEach((ids, f) => {
        if (!ids) return;
        ids.forEach((k) => {
          const y = top + k * rh + rh / 2;
          const m = S("g", { opacity: 0, style: "transition: opacity .4s" }, svg);
          S("circle", { cx: 1018, cy: y, r: 15, fill: "var(--gold)" }, m);
          S("text", { x: 1018, y: y + 6, "text-anchor": "middle", style: "fill:var(--paper);font-weight:700;font-size:17px" }, m, String(f));
          s._marks.push({ m, f });
        });
      });
    },
    render(s, step, animate) {
      const g = newGen(s);
      growBars(s, g, s._items, animate && step === 0, 700, 55);
      const cur = step >= 1 ? s._reasons[Math.min(step, 3)] : null;
      s._rows.forEach((r, k) => {
        const on = !!cur && cur.includes(k);
        r.g.setAttribute("opacity", !cur || on ? 1 : 0.38);
        r.band.setAttribute("opacity", on ? 1 : 0);
      });
      s._marks.forEach((o) => o.m.setAttribute("opacity", step >= o.f ? 1 : 0));
    },
  };
})();
