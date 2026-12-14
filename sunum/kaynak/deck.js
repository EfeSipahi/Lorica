/* Lorica sunum motoru: slayt geçişi, parçalı gösterim, durum çubuğu (metro hattı), süre ölçer,
   konuşmacı penceresi, genel görünüm, tema ve yazdırma. Dış kütüphane kullanmaz. */
(function () {
  "use strict";

  const CHAPTERS = ["Giriş", "Tasarım", "Geliştirme", "Test ve arayüz", "Sonuç"];
  const TOTAL_LIMIT = 20 * 60;           // sunum sınırı, saniye
  const stage = document.getElementById("stage");
  const slides = Array.from(stage.querySelectorAll(".slide"));
  const N = slides.length;
  const params = new URLSearchParams(location.search);
  const MODE = { all: params.has("all"), print: params.has("print"), presenter: params.has("presenter") };
  window.ANIMS = window.ANIMS || {};

  // ---------- slayt bilgileri ----------
  const plan = [];
  let acc = 0;
  slides.forEach((s, i) => {
    const t = +s.dataset.time || 60;
    plan.push({ start: acc, dur: t, who: s.dataset.who || "", ch: +s.dataset.ch || 0 });
    acc += t;
    let k = 0;
    s.querySelectorAll(".f").forEach((f) => { if (!f.dataset.f) f.dataset.f = ++k; else k = Math.max(k, +f.dataset.f); });
    const pf = document.createElement("div");
    pf.className = "pfoot";
    pf.innerHTML = `<span>Lorica · BIL4107 Makine Öğrenmesi</span><span>${i + 1} / ${N}</span>`;
    s.appendChild(pf);
  });
  const PLANNED = acc;

  // ---------- animasyon yardımcıları ----------
  function anim(s) { return window.ANIMS[s.dataset.anim]; }
  function ensureInit(s) { const a = anim(s); if (a && !s._init) { s._init = true; a.init && a.init(s); } }
  function render(s, step, animate) { const a = anim(s); if (a) { ensureInit(s); a.render && a.render(s, step, animate); } }

  // ---------- ölçekleme ----------
  function fit() {
    let W = innerWidth, H = innerHeight, ox = 0, oy = 0;
    if (MODE.presenter) { W = innerWidth * 0.58 - 36; H = (innerHeight - 190); ox = 24; oy = 24; }
    const sc = Math.min(W / 1920, H / 1080);
    stage.style.transform = `scale(${sc})`;
    stage.style.left = (MODE.presenter ? ox : (innerWidth - 1920 * sc) / 2) + "px";
    stage.style.top = (MODE.presenter ? oy : (innerHeight - 1080 * sc) / 2) + "px";
    stage._scale = sc;
    if (MODE.presenter) {
      const nx = document.querySelector("#pv .next");
      nx.style.top = (oy + 1080 * sc + 18) + "px";
    }
  }
  if (!MODE.print) { stage.style.position = "absolute"; stage.style.transformOrigin = "0 0"; addEventListener("resize", fit); }

  // ---------- durum ----------
  let cur = 0, step = 0, overview = false;
  const timer = { acc: 0, t0: 0, running: false };
  function elapsed() { return timer.acc + (timer.running ? (Date.now() - timer.t0) / 1000 : 0); }
  function startTimer() { if (!timer.running) { timer.t0 = Date.now(); timer.running = true; send({ type: "timer", timer }); } }

  function show(i, st, opts = {}) {
    i = Math.max(0, Math.min(N - 1, i));
    const prev = cur;
    if (i !== prev || opts.force) {
      slides.forEach((s, k) => {
        s.classList.toggle("active", k === i);
        s.classList.toggle("before", k < i);
      });
    }
    cur = i;
    const s = slides[i];
    step = st === "end" ? s._max : Math.max(0, Math.min(s._max, st || 0));
    applyFragments(s, step);
    if (i !== prev || opts.force) render(s, step, !opts.instant);
    else render(s, step, !opts.instant);
    if (!opts.silent) send({ type: "nav", i: cur, step });
    if (!MODE.print) history.replaceState(null, "", location.pathname + location.search + "#" + (cur + 1) + (step ? "." + step : ""));
    updateBar();
    if (MODE.presenter) updatePresenter();
  }
  function applyFragments(s, st) {
    s.querySelectorAll("[data-f]").forEach((f) => {
      const k = +f.dataset.f;
      f.classList.toggle("on", k <= st);
      f.classList.toggle("past", k < st);
      if (f.dataset.until) f.classList.toggle("on", k <= st && st < +f.dataset.until);
    });
  }
  function next() {
    if (overview) return;
    if (cur === 0 && step === 0) startTimer();
    const s = slides[cur];
    if (step < s._max) show(cur, step + 1);
    else if (cur < N - 1) show(cur + 1, 0);
  }
  function prev() {
    if (overview) return;
    if (step > 0) show(cur, step - 1, { instant: true });
    else if (cur > 0) show(cur - 1, "end", { instant: true });
  }

  // ---------- metro hattı ----------
  const metro = document.getElementById("metro");
  const NS = "http://www.w3.org/2000/svg";
  let mW = 0, x0 = 22, x1 = 0;
  const el = (tag, attrs, parent) => { const e = document.createElementNS(NS, tag); for (const k in attrs) e.setAttribute(k, attrs[k]); if (parent) parent.appendChild(e); return e; };
  const xOf = (t) => x0 + (x1 - x0) * Math.min(1, t / PLANNED);
  let mDone, mTrain, mNow, mNowLab, mSt = [], mLab = [];
  function buildMetro() {
    if (!metro) return;
    mW = metro.clientWidth || 980; x1 = mW - 22;
    metro.setAttribute("viewBox", `0 0 ${mW} 96`);
    metro.innerHTML = "";
    const y = 36;
    el("line", { class: "track", x1: x0, y1: y, x2: x1, y2: y }, metro);
    mDone = el("line", { class: "done", x1: x0, y1: y, x2: x0, y2: y }, metro);
    plan.forEach((p, i) => { if (i) el("line", { class: "tick", x1: xOf(p.start), y1: y - 3, x2: xOf(p.start), y2: y + 3 }, metro); });
    CHAPTERS.forEach((c, k) => {
      const first = plan.findIndex((p) => p.ch === k);
      if (first < 0) return;
      const x = xOf(plan[first].start);
      mSt[k] = el("circle", { class: "st", cx: x, cy: y, r: 10 }, metro);
      const t = el("text", { x, y: y + 42, "text-anchor": k === 0 ? "start" : "middle" }, metro);
      if (k === 0) t.setAttribute("x", x - 10);
      t.textContent = c;
      mLab[k] = t;
    });
    const end = el("text", { x: x1 + 10, y: y + 42, "text-anchor": "end" }, metro);
    end.textContent = Math.round(PLANNED / 60) + " dk";
    mNow = el("line", { class: "now", x1: x0, y1: y - 22, x2: x0, y2: y + 22, opacity: 0 }, metro);
    mTrain = el("circle", { class: "train", cx: x0, cy: y, r: 12 }, metro);
  }
  function updateBar() {
    if (!metro || !mTrain) return;
    const p = plan[cur], s = slides[cur];
    const frac = s._max ? step / s._max : 0;
    const tx = xOf(p.start + p.dur * frac * 0.9);
    mTrain.setAttribute("cx", tx);
    mDone.setAttribute("x2", tx);
    CHAPTERS.forEach((c, k) => {
      if (!mSt[k]) return;
      const first = plan.findIndex((q) => q.ch === k);
      mSt[k].classList.toggle("passed", first < cur && p.ch > k);
      mSt[k].classList.toggle("cur", p.ch === k);
      mLab[k].classList.toggle("cur", p.ch === k);
    });
    const who = document.querySelector("#bar .who");
    if (who) who.innerHTML = `Sunan<br><b>${p.who}</b>`;
    const pg = document.querySelector("#bar .pg");
    if (pg) pg.innerHTML = `<b>${cur + 1}</b> / ${N}`;
    tick();
  }
  const fmt = (sec) => { const s = Math.max(0, Math.round(Math.abs(sec))); return String(Math.floor(s / 60)).padStart(2, "0") + ":" + String(s % 60).padStart(2, "0"); };
  function paceInfo() {
    const e = elapsed(), p = plan[cur];
    if (!timer.running && timer.acc === 0) return { cls: "", txt: "Süre ilk geçişte başlar" };
    if (e > TOTAL_LIMIT) return { cls: "over", txt: "■ 20 dakika doldu" };
    const late = e - (p.start + p.dur), early = p.start - e;
    if (late > 60) return { cls: "over", txt: "▲ " + fmt(late) + " geride" };
    if (late > 10) return { cls: "late", txt: "▲ " + fmt(late) + " geride" };
    if (early > 10) return { cls: "ok", txt: "● " + fmt(early) + " önde" };
    return { cls: "ok", txt: "● planda" };
  }
  function tick() {
    const e = elapsed();
    const t = document.querySelector("#bar .clock .t");
    if (t) t.innerHTML = fmt(e) + " <small>/ 20:00</small>";
    const pc = document.querySelector("#bar .clock .pace");
    if (pc) { const q = paceInfo(); pc.className = "pace " + q.cls; pc.textContent = q.txt; }
    if (mNow) {
      const on = timer.running || timer.acc > 0;
      mNow.setAttribute("opacity", on ? 1 : 0);
      const x = xOf(e);
      mNow.setAttribute("x1", x); mNow.setAttribute("x2", x);
    }
    const tc = document.getElementById("topclock");
    if (tc) { const d = new Date(); tc.textContent = String(d.getHours()).padStart(2, "0") + ":" + String(d.getMinutes()).padStart(2, "0"); }
    if (MODE.presenter) updatePresenterTimers();
  }

  // ---------- konuşmacı penceresi ----------
  const chan = ("BroadcastChannel" in window) ? new BroadcastChannel("lorica-sunum") : null;
  function send(msg) { if (chan) try { chan.postMessage(JSON.parse(JSON.stringify(msg))); } catch (e) { /* yok say */ } }
  if (chan) chan.onmessage = (ev) => {
    const m = ev.data;
    if (m.type === "nav") show(m.i, m.step, { silent: true, instant: m.i === cur ? false : true });
    else if (m.type === "timer") { Object.assign(timer, m.timer); tick(); }
    else if (m.type === "hello") { send({ type: "nav", i: cur, step }); send({ type: "timer", timer }); }
    else if (m.type === "theme") setTheme(m.dark, true);
  };
  function updatePresenter() {
    const s = slides[cur];
    const notes = s.querySelector(".notes");
    const box = document.querySelector("#pv .notes");
    const ttl = (x) => (x.querySelector("h2, h1") || {}).textContent || "";
    box.innerHTML = `<h4>Slayt ${cur + 1} / ${N} · ${plan[cur].who} · ${fmt(plan[cur].dur)}</h4><div class="ttl">${ttl(s)}</div>` + (notes ? notes.innerHTML : "<p>Not yok.</p>");
    const nx = document.querySelector("#pv .next");
    const ns = slides[cur + 1];
    const stepTxt = s._max ? `Bu slaytta adım ${step} / ${s._max}` : "Bu slaytta adım yok";
    nx.innerHTML = `${stepTxt} · Sonraki: <b>${ns ? (cur + 2) + ". " + ttl(ns) + (ns.dataset.who !== s.dataset.who ? " (sunan: " + ns.dataset.who + ")" : "") : "Son slayt"}</b>`;
    updatePresenterTimers();
  }
  function updatePresenterTimers() {
    const e = elapsed(), p = plan[cur];
    const set = (id, v) => { const x = document.getElementById(id); if (x) x.textContent = v; };
    set("pv-el", fmt(e));
    set("pv-plan", fmt(p.start) + "–" + fmt(p.start + p.dur));
    set("pv-left", fmt(TOTAL_LIMIT - e));
    const d = new Date();
    set("pv-clock", String(d.getHours()).padStart(2, "0") + ":" + String(d.getMinutes()).padStart(2, "0"));
    const q = paceInfo();
    const pc = document.getElementById("pv-pace"); if (pc) { pc.textContent = q.txt; pc.className = "v pace " + q.cls; }
  }

  // ---------- genel görünüm ----------
  function setOverview(on) {
    overview = on;
    stage.classList.toggle("overview", on);
    if (on) {
      const cols = 5, sc = 0.182, gx = 24, gy = 24;
      const w = 1920 * sc, h = 1080 * sc;
      const left = (1920 - (cols * w + (cols - 1) * gx)) / 2;
      slides.forEach((s, k) => {
        const r = Math.floor(k / cols), c = k % cols;
        s.style.transform = `translate(${left + c * (w + gx)}px, ${40 + r * (h + gy)}px) scale(${sc})`;
        s.style.width = "1920px"; s.style.height = "1080px";
        render(s, s._max, false);
        applyFragments(s, s._max);
      });
    } else {
      slides.forEach((s) => { s.style.transform = ""; s.style.width = ""; s.style.height = ""; applyFragments(s, 0); });
      show(cur, step, { force: true, instant: true });
    }
  }
  slides.forEach((s, k) => s.addEventListener("click", () => { if (overview) { cur = k; setOverview(false); show(k, 0, { force: true }); } }));

  // ---------- tema ----------
  function setTheme(dark, silent) {
    document.documentElement.dataset.theme = dark ? "dark" : "light";
    try { localStorage.setItem("lorica-theme", dark ? "dark" : "light"); } catch (e) { /* yok */ }
    window.dispatchEvent(new Event("themechange"));
    if (!silent) send({ type: "theme", dark });
  }
  let th = params.get("theme");
  if (!th) try { th = localStorage.getItem("lorica-theme"); } catch (e) { th = null; }
  if (th === "dark") document.documentElement.dataset.theme = "dark";

  // ---------- klavye ve dokunma ----------
  let numBuf = "", numT = 0;
  addEventListener("keydown", (e) => {
    if (e.altKey || e.ctrlKey || e.metaKey) return;
    const k = e.key;
    if (/^[0-9]$/.test(k)) { numBuf += k; clearTimeout(numT); numT = setTimeout(() => (numBuf = ""), 1500); return; }
    if (k === "Enter" && numBuf) { show(+numBuf - 1, 0, { force: true }); numBuf = ""; return; }
    switch (k) {
      case "ArrowRight": case "ArrowDown": case "PageDown": case " ": case "Enter": case "n": next(); break;
      case "ArrowLeft": case "ArrowUp": case "PageUp": case "Backspace": case "p": prev(); break;
      case "Home": show(0, 0, { force: true }); break;
      case "End": show(N - 1, 0, { force: true }); break;
      case "f": case "F": if (!document.fullscreenElement) document.documentElement.requestFullscreen().catch(() => {}); else document.exitFullscreen(); break;
      case "o": case "O": case "Escape": if (k === "Escape" && !overview) { document.getElementById("help").classList.remove("on"); break; } setOverview(!overview); break;
      case "t": case "T": setTheme(document.documentElement.dataset.theme !== "dark"); break;
      case "b": case "B": case ".": document.getElementById("black").classList.toggle("on"); break;
      case "s": case "S": window.open(location.pathname + "?presenter#" + (cur + 1), "lorica-konusmaci", "width=1400,height=860"); break;
      case "z": case "Z": if (timer.running) { timer.acc = elapsed(); timer.running = false; } else startTimer(); send({ type: "timer", timer }); tick(); break;
      case "r": case "R": timer.acc = 0; timer.running = false; send({ type: "timer", timer }); tick(); break;
      case "h": case "H": case "?": document.getElementById("help").classList.toggle("on"); break;
      default: return;
    }
    e.preventDefault();
  });
  let tx0 = null;
  addEventListener("touchstart", (e) => { tx0 = e.touches[0].clientX; }, { passive: true });
  addEventListener("touchend", (e) => { if (tx0 === null) return; const dx = e.changedTouches[0].clientX - tx0; if (Math.abs(dx) > 50) (dx < 0 ? next : prev)(); tx0 = null; });

  // ---------- ipucu (tooltip) ----------
  const tip = document.getElementById("tip");
  window.TIP = {
    show(html, ev) {
      if (!tip) return;
      tip.innerHTML = html; tip.classList.add("on");
      const r = stage.getBoundingClientRect(), sc = stage._scale || 1;
      let x = (ev.clientX - r.left) / sc + 18, y = (ev.clientY - r.top) / sc + 18;
      const w = tip.offsetWidth, h = tip.offsetHeight;
      if (x + w > 1900) x -= w + 36; if (y + h > 1060) y -= h + 36;
      tip.style.left = x + "px"; tip.style.top = y + "px";
    },
    hide() { if (tip) tip.classList.remove("on"); },
  };

  // ---------- başlangıç ----------
  function parseHash() {
    const m = /^#(\d+)(?:\.(\d+))?/.exec(location.hash);
    return m ? [Math.max(0, +m[1] - 1), +(m[2] || 0)] : [0, 0];
  }
  function boot() {
    // grafikler önce çizilir, sonra her slaytın adım sayısı hesaplanır (SVG içindeki adımlar da sayılsın)
    slides.forEach((s) => { ensureInit(s); s._max = Math.max(0, ...Array.from(s.querySelectorAll("[data-f]")).map((f) => +f.dataset.f)); });
    if (MODE.print) {
      document.body.classList.add("print");
      slides.forEach((s) => { s.classList.add("active"); applyFragments(s, s._max); render(s, s._max, false); });
      const b = document.getElementById("bar"); if (b) b.remove();
      return;
    }
    if (MODE.presenter) document.body.classList.add("presenter");
    if (MODE.all) document.body.classList.add("still");
    fit();
    buildMetro();
    const [i, st] = parseHash();
    if (MODE.all) { show(i, "end", { force: true, instant: true, silent: true }); }
    else show(i, st, { force: true, silent: true });
    if (MODE.presenter) send({ type: "hello" });
    setInterval(tick, 500);
    tick();
  }
  if (document.fonts && document.fonts.ready) document.fonts.ready.then(boot); else addEventListener("load", boot);
  addEventListener("hashchange", () => { const [i, st] = parseHash(); if (i !== cur || st !== step) show(i, st, { force: true, instant: true }); });
})();
