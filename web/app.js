/* ScamShield frontend — vanilla JS, no build step. All text goes in via textContent (XSS-safe). */
(() => {
  "use strict";

  const $ = (s, r = document) => r.querySelector(s);
  const $$ = (s, r = document) => [...r.querySelectorAll(s)];
  const reduceMotion = window.matchMedia("(prefers-reduced-motion: reduce)").matches;
  const SVGNS = "http://www.w3.org/2000/svg";

  function el(tag, attrs = {}, ...kids) {
    const n = document.createElement(tag);
    for (const [k, v] of Object.entries(attrs)) {
      if (v === null || v === undefined || v === false) continue;
      if (k === "class") n.className = v;
      else if (k === "style") n.style.cssText = v;
      else if (k.startsWith("on")) n.addEventListener(k.slice(2), v);
      else n.setAttribute(k, v === true ? "" : v);
    }
    for (const c of kids.flat()) if (c !== null && c !== undefined && c !== false) n.append(c instanceof Node ? c : String(c));
    return n;
  }
  function svg(tag, attrs = {}, text) {
    const n = document.createElementNS(SVGNS, tag);
    for (const [k, v] of Object.entries(attrs)) n.setAttribute(k, v);
    if (text !== undefined) n.textContent = text;
    return n;
  }
  function icon(path, extra = "") {
    const s = svg("svg", { viewBox: "0 0 24 24", "aria-hidden": "true" });
    s.innerHTML = `<path d="${path}" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"${extra}/>`;
    return s;
  }
  const ICONS = {
    link: "M10 14a4 4 0 0 0 5.66 0l3-3a4 4 0 0 0-5.66-5.66l-1 1M14 10a4 4 0 0 0-5.66 0l-3 3a4 4 0 0 0 5.66 5.66l1-1",
    call: "M5 4h4l2 5-2.5 1.5a11 11 0 0 0 5 5L15 13l5 2v4a2 2 0 0 1-2 2A16 16 0 0 1 3 6a2 2 0 0 1 2-2",
    secret: "M7 11V8a5 5 0 0 1 10 0v3M5 11h14v10H5zM12 15v2",
    identity: "M4 6h16v12H4zM8 10h.01M12 10h4M8 14h8",
    money: "M3 7h18v10H3zM12 12m-2 0a2 2 0 1 0 4 0a2 2 0 1 0-4 0M6 10v4M18 10v4",
    install: "M12 4v11m-4-4 4 4 4-4M5 19h14",
    mail: "M3 6h18v12H3zM3 7l9 6 9-6",
  };

  const LEVEL_TEXT = { low: "Low risk", medium: "Medium risk", high: "High risk" };
  const ADVICE = {
    high: "This looks like a scam. Don't click any link, don't call back, and never share an OTP or password.",
    medium: "Some scam signs are here. Check with the sender through their official website or number before doing anything.",
    low: "No strong scam signs found. Even so, never share an OTP or password over a message.",
  };
  const CAT_NAME = { urgency: "Pressure tactics", financial: "Money or prize bait", raw_ip: "Bare IP link",
    shortener: "Shortened link", xlink: "Risky link (X-Ray)", phone: "Phone number to call", disguise: "Disguised word" };
  const fmt = (n, d = 1) => Number(n).toFixed(d);

  async function api(path, opts = {}) {
    const res = await fetch(path, opts);
    let data = null;
    try { data = await res.json(); } catch { /* not JSON */ }
    if (!res.ok) throw new Error((data && data.error) || `Request failed (${res.status}).`);
    return data;
  }
  const wait = (ms) => new Promise((r) => setTimeout(r, ms));

  function toast(msg) {
    const t = $("#toast");
    t.textContent = msg;
    t.classList.add("is-on");
    clearTimeout(toast.t);
    toast.t = setTimeout(() => t.classList.remove("is-on"), 2200);
  }

  function countUp(node, to, ms = 1200) {
    if (reduceMotion) { node.textContent = Math.round(to); return; }
    const start = performance.now();
    const step = (now) => {
      const p = Math.min(1, (now - start) / ms);
      node.textContent = Math.round(to * (1 - Math.pow(1 - p, 3)));
      if (p < 1) requestAnimationFrame(step);
    };
    requestAnimationFrame(step);
  }

  /* ============================================================ ambient UV torch */
  const ambient = $(".ambient");
  let torchQueued = false;
  window.addEventListener("pointermove", (e) => {
    if (reduceMotion || torchQueued) return;
    torchQueued = true;
    requestAnimationFrame(() => {
      ambient.style.setProperty("--mx", `${e.clientX}px`);
      ambient.style.setProperty("--my", `${e.clientY}px`);
      torchQueued = false;
    });
  }, { passive: true });

  /* ============================================================ reveal on scroll */
  const onReveal = new Map();
  const io = new IntersectionObserver((entries) => {
    for (const e of entries) {
      if (!e.isIntersecting) continue;
      e.target.classList.add("in");
      io.unobserve(e.target);
      const cb = onReveal.get(e.target);
      if (cb) { onReveal.delete(e.target); cb(); }
    }
  }, { threshold: 0.12, rootMargin: "0px 0px -6% 0px" });
  function observe(node, cb) {
    node.classList.remove("in");
    if (cb) onReveal.set(node, cb);
    io.observe(node);
  }

  /* ============================================================ router */
  const pages = $$(".page");
  const links = $$(".nav__link");
  const pill = $(".nav__pill");
  function movePill() {
    const active = links.find((a) => a.getAttribute("aria-current") === "page");
    if (!active) return;
    pill.style.width = `${active.offsetWidth}px`;
    pill.style.transform = `translateX(${active.offsetLeft - 4}px)`;
  }
  function route() {
    const name = (location.hash || "#scan").slice(1);
    const target = pages.some((p) => p.dataset.page === name) ? name : "scan";
    pages.forEach((p) => {
      const show = p.dataset.page === target;
      if (show && p.hidden) { p.classList.remove("is-entering"); void p.offsetWidth; p.classList.add("is-entering"); }
      p.hidden = !show;
    });
    links.forEach((a) => (a.dataset.page === target ? a.setAttribute("aria-current", "page") : a.removeAttribute("aria-current")));
    document.title = { batch: "ScamShield · Scan a file", lab: "ScamShield · Detection lab" }[target] || "ScamShield · See through scam messages";
    movePill();
    if (target === "lab" && !labLoaded) loadLab();
  }
  window.addEventListener("hashchange", () => { route(); window.scrollTo({ top: 0, behavior: reduceMotion ? "auto" : "smooth" }); });
  window.addEventListener("resize", movePill);

  async function checkHealth() {
    const st = $("#status");
    try {
      const { model_ready } = await api("/api/health");
      st.classList.toggle("is-ok", model_ready);
      st.classList.toggle("is-bad", !model_ready);
      $(".status__text", st).textContent = model_ready ? "Model ready" : "Model not trained";
    } catch {
      st.classList.add("is-bad");
      $(".status__text", st).textContent = "Server offline";
    }
  }

  /* ============================================================ scan */
  const ta = $("#message");
  const composer = $("#composer");
  const btn = $("#check");
  const report = $("#report");

  const updateCount = () => { $("#count").textContent = `${ta.value.length} / 5000`; };
  ta.addEventListener("input", updateCount);
  ta.addEventListener("focus", () => composer.classList.add("is-focus"));
  ta.addEventListener("blur", () => composer.classList.remove("is-focus"));
  ta.addEventListener("keydown", (e) => { if (e.key === "Enter" && (e.ctrlKey || e.metaKey)) { e.preventDefault(); scan(); } });
  btn.addEventListener("click", scan);
  $("#clear").addEventListener("click", () => {
    ta.value = ""; updateCount(); report.hidden = true; $("#scan-error").hidden = true; ta.focus();
  });
  $("#paste").addEventListener("click", async () => {
    try {
      const text = await navigator.clipboard.readText();
      if (!text) { toast("Your clipboard is empty."); return; }
      ta.value = text.slice(0, 5000); updateCount(); ta.focus();
    } catch { toast("Press Ctrl+V to paste: the browser blocked clipboard access."); }
  });

  async function scan() {
    const text = ta.value;
    const err = $("#scan-error");
    err.hidden = true;
    if (!text.trim()) { toast("Paste a message to scan first."); ta.focus(); return; }
    btn.classList.add("is-busy");
    composer.classList.remove("is-scanning"); void composer.offsetWidth; composer.classList.add("is-scanning");
    try {
      const [r] = await Promise.all([
        api("/api/analyze", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ text }) }),
        wait(reduceMotion ? 0 : 1100),
      ]);
      render(r);
      report.hidden = false;
      $$(".reveal", report).forEach((node, i) => { node.style.setProperty("--d", `${Math.min(i, 3) * 0.06}s`); });
      startReveals(r);
      requestAnimationFrame(() => $("#verdict").scrollIntoView({ behavior: reduceMotion ? "auto" : "smooth", block: "start" }));
    } catch (e) {
      err.textContent = e.message; err.hidden = false;
    } finally {
      btn.classList.remove("is-busy");
      setTimeout(() => composer.classList.remove("is-scanning"), 300);
    }
  }

  function startReveals(r) {
    const verdict = $("#verdict");
    $("#v-score").textContent = "0";
    $("#needle").style.left = "0%";
    $$(".build__seg").forEach((s) => { s.style.width = "0"; });
    $("#slip").classList.remove("is-lit");
    observe(verdict, () => {
      countUp($("#v-score"), r.score);
      requestAnimationFrame(() => {
        $("#needle").style.left = `${Math.min(100, Math.max(0, r.score))}%`;
        $$(".build__seg").forEach((s) => { s.style.width = s.dataset.w; });
      });
    });
    $$(".reveal", report).filter((n) => n !== verdict).forEach((n) => {
      observe(n, n.contains($("#slip")) ? () => setTimeout(() => $("#slip").classList.add("is-lit"), 150) : null);
    });
  }

  async function loadDemos() {
    try {
      const demos = await api("/api/demos");
      $("#demo-list").replaceChildren(...demos.map((d) => el("button", { class: "demo", type: "button",
        onclick: (e) => {
          $$(".demo").forEach((b) => b.classList.remove("is-active"));
          e.currentTarget.classList.add("is-active");
          ta.value = d.text; updateCount(); scan();
        } }, el("b", {}, d.name), el("span", {}, d.shows))));
      $("#demos").hidden = !demos.length;
    } catch { /* demos are optional */ }
  }
  ta.addEventListener("input", () => $$(".demo").forEach((b) => b.classList.remove("is-active")));

  /* ------------------------------------------------------------ render: verdict */
  function render(r) {
    const v = $("#verdict");
    v.dataset.level = r.level_key;
    $("#v-level").textContent = LEVEL_TEXT[r.level_key];
    $("#v-advice").textContent = ADVICE[r.level_key];
    $("#ruler").setAttribute("aria-label", `Risk ${fmt(r.score)} out of 100, ${LEVEL_TEXT[r.level_key]}`);

    const boost = r.override ? Math.max(0, r.score - r.weighted_score) : 0;
    $("#build").replaceChildren(...[
      el("div", { class: "build__bar", role: "img", "aria-label": `Language model ${fmt(r.ml_part)}, red-flag rules ${fmt(r.heuristic_part)}${boost ? `, safety floor ${fmt(boost)}` : ""}` },
        el("span", { class: "build__seg build__seg--ml", "data-w": `${r.ml_part}%` }),
        el("span", { class: "build__seg build__seg--rules", "data-w": `${r.heuristic_part}%` }),
        boost ? el("span", { class: "build__seg build__seg--boost", "data-w": `${boost}%` }) : null),
      el("ul", { class: "build__legend" },
        el("li", {}, el("i", { class: "dot dot--ml" }), "Language model ", el("b", {}, fmt(r.ml_part)), ` (60% of ${fmt(r.ml_probability)}%)`),
        el("li", {}, el("i", { class: "dot dot--rules" }), "Red-flag rules ", el("b", {}, fmt(r.heuristic_part)), ` (40% of ${r.heuristic_score} points)`),
        boost ? el("li", {}, el("i", { class: "dot dot--boost" }), "Safety floor ", el("b", {}, `+${fmt(boost)}`)) : null),
      boost ? el("p", { class: "build__note" }, `Score lifted to ${Math.round(r.score)} because ${r.override_reasons.join(" and ")}. Wording alone can't hide that.`) : null,
    ].filter(Boolean));

    renderDecoder(r);
    renderSlip(r);
    renderFlags(r);
    renderThought(r);
    renderXray(r.xray, r.level_key);
    renderSim(r);
    renderRaw(r);
  }

  function renderSlip(r) {
    let i = 0;
    $("#slip").replaceChildren(...r.segments.map((s) => s.category
      ? el("mark", { class: `uv uv--${s.category}`, style: `--i:${i++}`, title: CAT_NAME[s.category] }, s.text)
      : document.createTextNode(s.text)));
    const used = [...new Set(r.segments.filter((s) => s.category).map((s) => s.category))];
    $("#legend").replaceChildren(...(used.length ? used.map((c) => el("li", {}, el("i", { style: `--hl:var(--hl-${c})` }), CAT_NAME[c]))
      : [el("li", {}, "Nothing to highlight: no red-flag words or links matched.")]));
  }

  function renderFlags(r) {
    const items = r.flags.map((f, i) => el("li", { class: "flag", style: `--hl:var(--hl-${f.category});--i:${i}` },
      el("span", { class: "flag__label" }, f.label),
      el("span", { class: "flag__pts" }, `+${f.points}`),
      el("p", { class: "flag__terms" }, ...f.terms.map((t) => el("span", {}, t))),
      el("p", { class: "flag__why" }, f.why)));
    if (r.ml_probability >= 50) {
      items.push(el("li", { class: "flag", style: `--hl:var(--uv-2);--i:${items.length}` },
        el("span", { class: "flag__label" }, "Wording matches known scams"),
        el("span", { class: "flag__pts" }, `${Math.round(r.ml_probability)}%`),
        el("p", { class: "flag__why" }, "The language model, trained on thousands of real spam and normal messages, rates this wording as likely spam.")));
    }
    for (const b of r.xray.impersonating) {
      items.push(el("li", { class: "flag", style: `--hl:var(--high);--i:${items.length}` },
        el("span", { class: "flag__label" }, `Pretends to be ${b}`),
        el("span", { class: "flag__pts" }, "X-Ray"),
        el("p", { class: "flag__why" }, `A link or sender address uses the ${b} name on a site ${b} doesn't own.`)));
    }
    const disguised = r.disguises.filter((d) => d.kind !== "invisible");
    if (disguised.length) {
      items.push(el("li", { class: "flag", style: `--hl:var(--hl-disguise);--i:${items.length}` },
        el("span", { class: "flag__label" }, "Disguised words"),
        el("span", { class: "flag__pts" }, "Decoder"),
        el("p", { class: "flag__terms" }, ...disguised.slice(0, 6).map((d) => el("span", {}, d.from))),
        el("p", { class: "flag__why" }, "Words are spelled to dodge spam filters. Genuine senders don't do this.")));
    }
    if (!items.length) items.push(el("li", { class: "flag flag--ok", style: "--i:0" }, "No red flags: no pressure tactics, money bait or disguised links."));
    $("#flags").replaceChildren(...items);
  }


  /* ------------------------------------------------------------ render: disguise decoder */
  function renderDecoder(r) {
    const box = $("#decoder");
    const KIND = { leet: "l33t spelling", spaced: "dotted letters", lookalike: "lookalike letters", invisible: "hidden characters" };
    box.hidden = !r.disguises.length;
    $("#decoder-list").replaceChildren(...r.disguises.slice(0, 12).map((d, i) => el("li", { class: "decode", style: `--i:${i}` },
      el("span", { class: "decode__from" }, d.from), el("span", { class: "decode__arrow", "aria-label": "decoded as" }, "→"),
      el("span", { class: "decode__to" }, d.to), el("span", { class: "decode__kind" }, KIND[d.kind] || d.kind))));
  }

  /* ------------------------------------------------------------ render: AI thought map + what-if */
  const whatif = { segs: [], struck: new Set(), base: 0, baseMl: 0, timer: null, ctrl: null };
  function renderThought(r) {
    const tm = r.thought_map;
    whatif.segs = tm.segments; whatif.struck = new Set(); whatif.base = r.score; whatif.baseMl = r.ml_probability;
    let i = 0;
    $("#tm-text").replaceChildren(...tm.segments.map((seg, idx) => {
      if (seg.weight === null) return seg.text.trim() ? el("span", { class: "w w--plain" }, seg.text) : document.createTextNode(seg.text);
      const strength = Math.abs(seg.strength);
      const kind = seg.weight > 0 ? "scam" : "safe";
      return el("span", { class: `w w--${kind}`, role: "button", tabindex: "0", "data-idx": idx,
        style: `--a:${(0.14 + strength * 0.7).toFixed(2)};--i:${i++}`,
        title: `${kind === "scam" ? "Pushes towards scam" : "Pushes towards safe"} (${seg.weight > 0 ? "+" : ""}${seg.weight.toFixed(2)}). Click to strike out.`,
        onclick: () => toggleWord(idx), onkeydown: (e) => { if (e.key === "Enter" || e.key === " ") { e.preventDefault(); toggleWord(idx); } } }, seg.text);
    }));
    const bars = (list, id) => {
      const max = Math.max(...list.map((t) => Math.abs(t.weight)), 0.0001);
      $(id).replaceChildren(...(list.length ? list.slice(0, 6).map((t, k) => el("li", { class: "bar", style: `--i:${k}` },
        el("span", {}, t.term), el("span", {}, (t.weight > 0 ? "+" : "") + t.weight.toFixed(2)),
        el("i", {}, el("b", { style: `--w:${(Math.abs(t.weight) / max) * 100}%` }))))
        : [el("li", { class: "bars__none" }, "None in this message.")]));
    };
    bars(tm.scam_terms, "#tm-scam");
    bars(tm.safe_terms, "#tm-safe");
    setWhatif(r.score, r.level_key, null);
  }
  function setWhatif(score, level, delta, ml) {
    $("#whatif").dataset.level = level;
    $("#wi-score").textContent = Math.round(score);
    const d = $("#wi-delta");
    if (delta === null) d.textContent = "Strike out words to test what changes the verdict.";
    else d.replaceChildren(...[`${LEVEL_TEXT[level]}: `, el("b", {}, `${delta > 0 ? "+" : ""}${delta.toFixed(1)} points`), " from the original.",
      el("br"), "Language model: ", el("b", {}, `${Math.round(whatif.baseMl)}% → ${Math.round(ml)}%`),
      Math.abs(delta) < 0.05 && Math.abs(ml - whatif.baseMl) >= 1 ? el("span", {}, ". The safety floor holds the score: links and intent still give it away.") : null].filter(Boolean));
    $("#wi-reset").hidden = whatif.struck.size === 0;
  }
  function toggleWord(idx) {
    whatif.struck.has(idx) ? whatif.struck.delete(idx) : whatif.struck.add(idx);
    $(`.w[data-idx="${idx}"]`).classList.toggle("is-struck", whatif.struck.has(idx));
    clearTimeout(whatif.timer);
    whatif.timer = setTimeout(rescoreWhatif, 220);
  }
  async function rescoreWhatif() {
    if (!whatif.struck.size) { setWhatif(whatif.base, $("#verdict").dataset.level, null); return; }
    const text = whatif.segs.map((seg, i) => (whatif.struck.has(i) ? "" : seg.text)).join("");
    if (whatif.ctrl) whatif.ctrl.abort();
    whatif.ctrl = new AbortController();
    try {
      const r = await api("/api/score", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ text }), signal: whatif.ctrl.signal });
      setWhatif(r.score, r.level_key, r.score - whatif.base, r.ml_probability);
    } catch (e) { if (e.name !== "AbortError") toast(e.message); }
  }
  $("#wi-reset").addEventListener("click", () => {
    whatif.struck.clear();
    $$(".w.is-struck").forEach((w) => w.classList.remove("is-struck"));
    setWhatif(whatif.base, $("#verdict").dataset.level, null);
  });

  /* ------------------------------------------------------------ render: scammer simulator */
  function renderSim(r) {
    const sim = r.simulator;
    $("#sim-score").replaceChildren(
      el("div", { class: "sim__tally sim__tally--ml" }, el("b", {}, `${sim.attacks - sim.ml_held}/${sim.attacks}`), el("span", {}, "times an ordinary ML filter was fooled")),
      el("div", { class: "sim__tally sim__tally--shield" }, el("b", {}, `${sim.shield_held}/${sim.attacks}`), el("span", {}, "attacks ScamShield still caught")));
    if (r.level_key === "low") {
      $("#sim-rows").replaceChildren(el("p", { class: "sim__note" }, "This message already looks safe, so there's no scam verdict for an attacker to dodge. Try it on a suspicious message."));
      $("#sim-score").replaceChildren();
      return;
    }
    const res = (caught) => el("span", { class: `duel__res ${caught ? "is-caught" : "is-fooled"}` }, caught ? "Caught" : "Fooled");
    $("#sim-rows").replaceChildren(...sim.rows.map((row, i) => el("article", { class: `attack${row.key === "original" ? " attack--base" : ""}`, style: `--i:${i}` },
      el("div", {},
        el("p", { class: "attack__name" }, row.name),
        el("p", { class: "attack__how" }, row.how),
        el("div", { class: "attack__quote" }, el("p", { class: "attack__text", title: row.text }, row.text))),
      el("div", { class: "duel" },
        el("div", { class: "duel__row" }, el("span", { class: "duel__who" }, "Ordinary ML filter"),
          el("span", { class: "duel__bar duel__bar--ml" }, el("b", { style: `--w:${row.ml}%` })), res(row.ml_caught)),
        el("div", { class: "duel__row" }, el("span", { class: "duel__who" }, "ScamShield"),
          el("span", { class: "duel__bar duel__bar--shield" }, el("b", { style: `--w:${row.shield}%` })), res(row.shield_caught))))));
  }

  /* ------------------------------------------------------------ render: X-Ray */
  function renderXray(x, level) {
    const found = x.chain.filter((c) => c.found).length;
    const badge = $("#chain-badge");
    badge.hidden = false;
    if (x.chain_complete) { badge.className = "badge badge--danger"; badge.textContent = "Full scam playbook detected"; }
    else if (found >= 2) { badge.className = "badge badge--partial"; badge.textContent = `${found} of 4 scam steps found`; }
    else { badge.className = "badge badge--clean"; badge.textContent = found ? "1 of 4 scam steps found" : "No scam playbook found"; }

    renderRadar(x.tactics);
    $("#chain").replaceChildren(...x.chain.map((c, i) => el("li", { class: `chain__step${c.found ? " is-found" : ""}`, style: `--i:${i}` },
      el("span", { class: "chain__node" }, i + 1),
      el("span", { class: "chain__line" }),
      el("p", { class: "chain__title" }, c.title),
      el("p", { class: "chain__text" }, c.found ? c.text : "Not found in this message."),
      c.evidence.length ? el("p", { class: "chain__evidence" }, ...c.evidence.slice(0, 4).map((e) => el("span", {}, e))) : null)));
    $("#asks").replaceChildren(...(x.asks.length
      ? x.asks.map((a) => el("li", { class: "ask" }, icon(ICONS[a.key] || ICONS.link), a.label))
      : [el("li", { class: "asks__none" }, "It doesn't ask you to do anything risky.")]));

    renderLinks(x);
    $("#defanged").textContent = x.defanged;
    renderSteps(level, x);
  }

  function renderRadar(tactics) {
    const W = 400, H = 380, cx = 200, cy = 190, R = 128, n = tactics.length;
    const pt = (i, v) => {
      const a = -Math.PI / 2 + (i * 2 * Math.PI) / n;
      return [cx + Math.cos(a) * R * v, cy + Math.sin(a) * R * v];
    };
    const s = svg("svg", { viewBox: `0 0 ${W} ${H}`, role: "img",
      "aria-label": "Manipulation radar: " + tactics.map((t) => `${t.label} ${t.score}`).join(", ") });
    const defs = svg("defs");
    defs.innerHTML = `<radialGradient id="rg" cx="50%" cy="50%" r="60%"><stop offset="0%" stop-color="#FF6BC8" stop-opacity=".55"/><stop offset="100%" stop-color="#8F6BFF" stop-opacity=".25"/></radialGradient>
      <filter id="glow"><feGaussianBlur stdDeviation="4" result="b"/><feMerge><feMergeNode in="b"/><feMergeNode in="SourceGraphic"/></feMerge></filter>`;
    s.append(defs);
    for (const ring of [0.25, 0.5, 0.75, 1]) {
      s.append(svg("polygon", { points: tactics.map((_, i) => pt(i, ring).join(",")).join(" "), fill: ring === 1 ? "rgba(143,107,255,.05)" : "none", stroke: "rgba(176,156,255,.18)", "stroke-width": 1 }));
    }
    tactics.forEach((t, i) => {
      const [x, y] = pt(i, 1);
      s.append(svg("line", { x1: cx, y1: cy, x2: x, y2: y, stroke: "rgba(176,156,255,.14)" }));
    });
    const vals = tactics.map((t) => Math.max(0.04, t.score / 100));
    const shape = svg("g", { class: "radar__shape" });
    shape.append(svg("polygon", { points: vals.map((v, i) => pt(i, v).join(",")).join(" "), fill: "url(#rg)", stroke: "#FF8BD0", "stroke-width": 2.5, "stroke-linejoin": "round", filter: "url(#glow)" }));
    s.append(shape);
    tactics.forEach((t, i) => {
      const [x, y] = pt(i, vals[i]);
      s.append(svg("circle", { class: "radar__dot", cx: x, cy: y, r: t.score ? 5 : 3, fill: t.score ? "#fff" : "rgba(255,255,255,.3)" }));
      const [lx, ly] = pt(i, 1.22);
      const anchor = Math.abs(lx - cx) < 10 ? "middle" : lx > cx ? "start" : "end";
      const tl = svg("text", { x: lx, y: ly - 4, "text-anchor": anchor, class: "radar__label" }, t.label);
      const tv = svg("text", { x: lx, y: ly + 14, "text-anchor": anchor, class: `radar__value${t.score >= 60 ? " is-hot" : ""}` }, t.score);
      const title = svg("title", {}, `${t.label}: ${t.blurb}${t.terms.length ? " Found: " + t.terms.join(", ") : ""}`);
      tl.append(title);
      s.append(tl, tv);
    });
    $("#radar").replaceChildren(s);
  }

  function renderLinks(x) {
    const box = $("#links");
    if (!x.links.length) {
      box.replaceChildren(el("p", { class: "links__none" }, "No links in this message."));
    } else {
      box.replaceChildren(...x.links.map((l) => {
        const seg = l.segments;
        let i = 0;
        const part = (cls, text) => (text ? el("span", { class: cls, style: `--i:${i++}` }, text) : null);
        const marks = { pass: "✓", fail: "✕", warn: "!", info: "i" };
        return el("article", { class: "link", "data-verdict": l.verdict },
          el("div", { class: "link__top" },
            el("div", {},
              el("p", { class: "url" }, part("seg-scheme", seg.scheme), part("seg-sub", seg.sub), part("seg-domain", seg.domain), part("seg-tld", seg.tld), part("seg-path", seg.path)),
              el("p", { class: "url-key" },
                seg.sub ? el("span", { style: "--k:#FFCB7D" }, "subdomain") : null,
                el("span", { style: "--k:var(--uv-2)" }, l.segments.tld ? "real site" : "address"),
                seg.tld ? el("span", { style: "--k:var(--hl-shortener)" }, "ending") : null)),
            el("span", { class: `pill pill--${l.verdict}` }, { dangerous: "Dangerous", suspicious: "Suspicious", clean: "Looks clean" }[l.verdict])),
          l.brand ? el("p", { class: "link__brand" }, `Pretends to be ${l.brand}. The real owner of this link is ${l.registered_domain}.`) : null,
          el("ul", { class: "checks" }, ...l.checks.map((c) => el("li", { class: `check check--${c.status}` },
            el("span", { class: "check__icon", "aria-label": c.status }, marks[c.status]),
            el("b", {}, c.label), el("span", {}, c.detail)))));
      }));
    }
    const contacts = [
      ...x.phones.map((p) => el("span", { class: "contact" }, icon(ICONS.call), p)),
      ...x.emails.map((e) => el("span", { class: `contact${e.brand ? " contact--fake" : ""}` }, icon(ICONS.mail), e.address,
        e.brand ? el("em", {}, ` fake ${e.brand} address`) : null)),
    ];
    $("#contacts").replaceChildren(...contacts);
  }

  function renderSteps(level, x) {
    const a = (href, text) => el("a", { href, target: "_blank", rel: "noopener noreferrer" }, text);
    const steps = level === "low"
      ? [
          [el("b", {}, "Still unsure?"), el("span", {}, "Contact the sender through their official app, website or the number on your card.")],
          [el("b", {}, "Report anything suspicious"), el("span", {}, "Use Chakshu on ", a("https://sancharsaathi.gov.in/sfc/", "sancharsaathi.gov.in"), ".")],
        ]
      : [
          [el("b", {}, "Don't engage"), el("span", {}, x.links.length || x.phones.length ? "Don't open the link, call the number or reply." : "Don't reply or act on it.")],
          [el("b", {}, "Report it on Chakshu"), el("span", {}, "The government's fraud reporting service at ", a("https://sancharsaathi.gov.in/sfc/", "sancharsaathi.gov.in"), ". Paste the safe copy.")],
          [el("b", {}, "Lost money or shared details?"), el("span", {}, "Call the cyber crime helpline 1930 right away, or file a complaint at ", a("https://cybercrime.gov.in", "cybercrime.gov.in"), ".")],
          [el("b", {}, "Block the sender"), el("span", {}, "Block and delete it so you don't tap it later by mistake.")],
        ];
    $("#steps").replaceChildren(...steps.map((s) => el("li", {}, ...s)));
  }

  function renderRaw(r) {
    const rows = [
      ["Cleaned text", r.cleaned || "(nothing left after cleaning)"],
      ["Language model", `${fmt(r.ml_probability, 2)}% spam probability`],
      ["Red-flag points", `${r.heuristic_score} / 100`],
      ["Weighted score", `0.6 × ${fmt(r.ml_probability)} + 0.4 × ${r.heuristic_score} = ${fmt(r.weighted_score)}`],
      ["Final score", `${fmt(r.score)}${r.override ? " (safety floor applied)" : ""}`],
    ];
    $("#raw").replaceChildren(...rows.flatMap(([k, v]) => [el("dt", {}, k), el("dd", {}, v)]));
  }

  $("#copy-safe").addEventListener("click", async () => {
    try {
      await navigator.clipboard.writeText($("#defanged").textContent);
      $("#copy-label").textContent = "Copied";
      toast("Safe copy is on your clipboard.");
      setTimeout(() => { $("#copy-label").textContent = "Copy safe text"; }, 2000);
    } catch { toast("Select the text and press Ctrl+C to copy."); }
  });

  /* ============================================================ batch */
  const batch = { rows: [], filter: "all", query: "", desc: true, filename: "" };
  const drop = $("#drop");
  const fileInput = $("#file");

  async function upload(file) {
    const err = $("#batch-error");
    err.hidden = true;
    if (!/\.(csv|txt)$/i.test(file.name)) { err.textContent = "Only .csv and .txt files can be scanned."; err.hidden = false; return; }
    drop.classList.add("is-busy");
    $("#drop-title").textContent = `Scanning ${file.name}…`;
    try {
      const fd = new FormData();
      fd.append("file", file);
      const data = await api("/api/batch", { method: "POST", body: fd });
      Object.assign(batch, { rows: data.rows, filename: data.filename, filter: "all", query: "" });
      $("#search").value = "";
      $("#results-file").textContent = `${data.filename}: ${data.rows.length.toLocaleString()} messages scanned` +
        (data.truncated ? ` (first 5,000 of ${data.total.toLocaleString()})` : "");
      $("#results").hidden = false;
      renderDonut();
      renderBatch();
      $$("#results .reveal").forEach((n) => observe(n));
      $("#results").scrollIntoView({ behavior: reduceMotion ? "auto" : "smooth", block: "start" });
    } catch (e) {
      err.textContent = e.message; err.hidden = false;
    } finally {
      drop.classList.remove("is-busy");
      $("#drop-title").replaceChildren("Drop your file here or ", el("u", {}, "browse"));
      fileInput.value = "";
    }
  }

  function counts() {
    const c = { all: batch.rows.length, high: 0, medium: 0, low: 0 };
    batch.rows.forEach((r) => c[r.level_key]++);
    return c;
  }

  function renderDonut() {
    const c = counts();
    const r = 70, C = 2 * Math.PI * r;
    const s = svg("svg", { viewBox: "0 0 170 170", role: "img", "aria-label": `${c.high} high, ${c.medium} medium, ${c.low} low risk` });
    s.append(svg("circle", { cx: 85, cy: 85, r, fill: "none", stroke: "rgba(255,255,255,.06)", "stroke-width": 18 }));
    let offset = 0;
    const segs = [];
    for (const [k, color] of [["high", "#FF4F6E"], ["medium", "#FFB648"], ["low", "#3DE0A0"]]) {
      const len = c.all ? (c[k] / c.all) * C : 0;
      const seg = svg("circle", { class: "donut__seg", cx: 85, cy: 85, r, stroke: color, "stroke-dasharray": `0 ${C}`,
        "stroke-dashoffset": -offset, transform: "rotate(-90 85 85)" });
      segs.push([seg, len]);
      s.append(seg);
      offset += len;
    }
    s.append(svg("text", { x: 85, y: 88, "text-anchor": "middle", class: "donut__big" }, c.high + c.medium));
    s.append(svg("text", { x: 85, y: 110, "text-anchor": "middle", class: "donut__small" }, "flagged"));
    $("#donut").replaceChildren(s);
    requestAnimationFrame(() => requestAnimationFrame(() => segs.forEach(([seg, len]) => seg.setAttribute("stroke-dasharray", `${Math.max(0, len - 2)} ${C}`))));
  }

  function renderBatch() {
    const c = counts();
    for (const k of Object.keys(c)) $(`#n-${k}`).textContent = c[k].toLocaleString();
    $$(".filter").forEach((b) => b.classList.toggle("is-on", b.dataset.filter === batch.filter));
    $("#sort-dir").textContent = batch.desc ? "↓" : "↑";
    const q = batch.query.toLowerCase();
    const shown = batch.rows
      .filter((r) => batch.filter === "all" || r.level_key === batch.filter)
      .filter((r) => !q || r.text.toLowerCase().includes(q))
      .sort((a, b) => (batch.desc ? b.score - a.score : a.score - b.score));
    $("#rows").replaceChildren(...shown.slice(0, 1000).map((r, i) => el("tr", { style: `--i:${Math.min(i, 30)}` },
      el("td", {}, el("span", { class: "msg-cell", title: r.text }, r.text)),
      el("td", {}, el("div", { class: "score-cell" },
        el("div", { class: "score-cell__top" },
          el("span", { class: `score-cell__num lvl-${r.level_key}` }, Math.round(r.score)),
          el("span", { class: `score-cell__lvl lvl-${r.level_key}` }, LEVEL_TEXT[r.level_key])),
        el("div", { class: "score-cell__bar" }, el("span", { class: `bg-${r.level_key}`, style: `width:${r.score}%` })))),
      el("td", {}, el("div", { class: "tags" }, r.flags.length
        ? r.flags.map((f) => el("span", { class: `tag${f.startsWith("Imitates") ? " tag--imitates" : ""}` }, f))
        : el("span", { class: "tag tag--none" }, "None"))),
      el("td", {}, el("button", { class: "open", type: "button", "aria-label": `Open message ${r.id} in Scan`,
        onclick: () => { ta.value = r.text; updateCount(); location.hash = "#scan"; setTimeout(scan, 450); } }, "X-Ray")))));
    $("#no-match").hidden = shown.length > 0;
  }

  const csvCell = (v) => { const s = String(v ?? ""); return /[",\n\r]/.test(s) ? `"${s.replace(/"/g, '""')}"` : s; };
  $("#download").addEventListener("click", () => {
    const head = ["id", "message", "risk_score", "verdict", "ml_spam_probability", "red_flag_points", "red_flags", "links"];
    const lines = [head.join(",")].concat(batch.rows.map((r) => [r.id, r.text, r.score, LEVEL_TEXT[r.level_key], r.ml_probability,
      r.heuristic_score, r.flags.join("; "), r.links].map(csvCell).join(",")));
    const blob = new Blob(["﻿" + lines.join("\r\n")], { type: "text/csv;charset=utf-8" });
    const a = el("a", { href: URL.createObjectURL(blob), download: batch.filename.replace(/\.\w+$/, "") + "_scamshield.csv" });
    document.body.append(a); a.click(); a.remove();
    setTimeout(() => URL.revokeObjectURL(a.href), 2000);
    toast("Results downloaded.");
  });

  drop.addEventListener("dragover", (e) => { e.preventDefault(); drop.classList.add("is-over"); });
  drop.addEventListener("dragleave", () => drop.classList.remove("is-over"));
  drop.addEventListener("drop", (e) => { e.preventDefault(); drop.classList.remove("is-over"); if (e.dataTransfer.files[0]) upload(e.dataTransfer.files[0]); });
  fileInput.addEventListener("change", () => { if (fileInput.files[0]) upload(fileInput.files[0]); });
  $$(".filter").forEach((b) => b.addEventListener("click", () => { batch.filter = b.dataset.filter; renderBatch(); }));
  $("#search").addEventListener("input", (e) => { batch.query = e.target.value; renderBatch(); });
  $("#sort").addEventListener("click", () => { batch.desc = !batch.desc; renderBatch(); });


  /* ============================================================ lab */
  let labLoaded = false;
  const MODEL_INFO = {
    "Naive Bayes": { short: "Naive Bayes", note: "language model inside ScamShield", color: "#B8A2FF" },
    "Linear SVM": { short: "Linear SVM", note: "", color: "#FFB648" },
    "Random Forest": { short: "Random Forest", note: "", color: "#3DE0A0" },
    "Hybrid System (NB + Heuristics)": { short: "ScamShield", note: "full system, what the website shows", color: "#FF6BC8", dash: "6 4" },
  };
  const info = (n) => MODEL_INFO[n] || { short: n, note: "", color: "#7F78AE" };
  const pct = (v, d = 1) => `${(v * 100).toFixed(d)}%`;

  async function loadLab() {
    labLoaded = true;
    try {
      const [m, cfg] = await Promise.all([api("/api/metrics"), api("/api/config")]);
      $("#lab-body").hidden = false;
      renderLab(m, cfg);
      $$("#lab-body .reveal").forEach((n) => observe(n));
    } catch (e) {
      labLoaded = false;
      $("#lab-error").textContent = e.message; $("#lab-error").hidden = false;
    }
  }

  function renderLab(m, cfg) {
    const names = Object.keys(m.models);
    const hybrid = names.find((n) => n.startsWith("Hybrid")) || m.production_model;
    const best = m.models[hybrid];
    $("#lab-lede").textContent = `Tested on ${m.test_size.toLocaleString()} messages the model never saw during training (it learned from ${m.train_size.toLocaleString()}), then attacked with the tricks scammers use to dodge filters.`;
    const cm = (m.confusion_matrices || {})[hybrid];
    const combo = (m.robustness || []).find((x) => x.key === "combo");
    const stats = [
      [pct(best.Accuracy), "Accuracy", "Messages classified correctly."],
      [pct(best.Recall), "Scams caught", "Share of real scams flagged."],
      cm ? [String(cm[0][1]), "False alarms", `Normal messages wrongly flagged, out of ${(cm[0][0] + cm[0][1]).toLocaleString()}.`] : null,
      combo ? [pct(combo.shield, 0), "Caught under attack", `With every disguise at once. An ordinary ML filter: ${pct(combo.ml, 0)}.`] : null,
    ].filter(Boolean);
    $("#stats").replaceChildren(...stats.map(([num, name, text]) => {
      const n = el("p", { class: "stat__num" });
      const mm = num.match(/^([\d.]+)(%?)$/);
      n.append(mm ? mm[1] : num);
      if (mm && mm[2]) n.append(el("small", {}, "%"));
      return el("div", { class: "stat" }, n, el("p", { class: "stat__name" }, name), el("p", { class: "stat__text" }, text));
    }));

    $("#robust").replaceChildren(...(m.robustness || []).map((x, i) => el("div", { class: "rob", style: `--i:${i}` },
      el("span", { class: "rob__name" }, x.name),
      el("div", { class: "rob__bar rob__bar--ml" }, el("span", { class: "rob__track" }, el("b", { style: `--w:${x.ml * 100}%` })), el("span", {}, pct(x.ml))),
      el("div", { class: "rob__bar rob__bar--shield" }, el("span", { class: "rob__track" }, el("b", { style: `--w:${x.shield * 100}%` })), el("span", {}, pct(x.shield))))));
    if (!(m.robustness || []).length) $("#robust").replaceChildren(el("p", { class: "card__sub" }, "Run retrain.bat to generate the attack benchmark."));

    const metrics = Object.keys(m.models[names[0]]);
    const bestOf = Object.fromEntries(metrics.map((k) => [k, Math.max(...names.map((n) => m.models[n][k]))]));
    const scale = (v) => Math.max(4, Math.min(100, ((v - 0.7) / 0.3) * 100));
    $("#matrix").replaceChildren(
      el("thead", {}, el("tr", {}, el("th", { scope: "col" }, "Model"), ...metrics.map((k) => el("th", { scope: "col" }, k)))),
      el("tbody", {}, ...names.map((n) => el("tr", {},
        el("th", { scope: "row" }, info(n).short, info(n).note ? el("small", {}, info(n).note) : null),
        ...metrics.map((k) => {
          const v = m.models[n][k];
          return el("td", {}, el("div", { class: `mcell${v === bestOf[k] ? " is-best" : ""}` },
            el("span", { class: "mcell__num" }, k === "ROC-AUC" ? v.toFixed(3) : pct(v)),
            el("span", { class: "mcell__bar" }, el("span", { style: `width:${scale(v)}%` }))));
        })))));

    const select = $("#cm-model");
    const cmNames = Object.keys(m.confusion_matrices || {});
    select.replaceChildren(...cmNames.map((n) => el("option", { value: n }, info(n).short)));
    select.value = cmNames.includes(hybrid) ? hybrid : cmNames[0];
    const drawCm = () => {
      const [[tn, fp], [fn, tp]] = m.confusion_matrices[select.value];
      $("#cm").replaceChildren(
        el("span"), el("span", { class: "cm__head" }, "Judged normal"), el("span", { class: "cm__head" }, "Judged scam"),
        el("span", { class: "cm__side" }, "Normal"),
        el("div", { class: "cm__cell cm__cell--good" }, el("b", {}, tn), el("span", {}, "Correctly let through")),
        el("div", { class: "cm__cell cm__cell--bad" }, el("b", {}, fp), el("span", {}, "False alarms")),
        el("span", { class: "cm__side" }, "Scam"),
        el("div", { class: "cm__cell cm__cell--bad" }, el("b", {}, fn), el("span", {}, "Scams missed")),
        el("div", { class: "cm__cell cm__cell--good" }, el("b", {}, tp), el("span", {}, "Scams caught")),
        el("p", { class: "cm__summary" }, `Out of ${(fn + tp).toLocaleString()} scam messages, ${fn} slipped through. Out of ${(tn + fp).toLocaleString()} normal messages, ${fp} ${fp === 1 ? "was" : "were"} flagged by mistake.`));
    };
    select.onchange = drawCm;
    drawCm();
    renderRoc(m.roc || {});

    $("#formula").replaceChildren(
      el("span", { class: "term" }, el("i", { class: "dot dot--ml" }), `Language model scam probability × ${cfg.ml_weight}`),
      el("span", { class: "op" }, "+"),
      el("span", { class: "term" }, el("i", { class: "dot dot--rules" }), `Red-flag points × ${cfg.heuristic_weight}`),
      el("span", { class: "op" }, "="),
      el("span", { class: "term" }, "Risk score, 0 to 100"));
    $("#rules").replaceChildren(...Object.entries(cfg.rules).map(([cat, r]) => el("li", {},
      el("i", { style: `--hl:var(--hl-${cat})` }), el("span", {}, el("strong", {}, r.label), el("small", {}, r.why)), el("b", {}, `+${r.points}`))));
    $("#bands").replaceChildren(
      el("li", { class: "b-low" }, "Low risk", el("span", {}, `0 to ${cfg.medium}`)),
      el("li", { class: "b-med" }, "Medium risk", el("span", {}, `${cfg.medium} to ${cfg.high}`)),
      el("li", { class: "b-high" }, "High risk", el("span", {}, `above ${cfg.high}`)),
      el("li", { class: "b-floor" }, "Bare-IP, lookalike or disguised link", el("span", {}, `at least ${cfg.critical_floor}`)),
      el("li", { class: "b-floor" }, "…plus the full scam playbook", el("span", {}, `at least ${cfg.playbook_floor}`)));
  }

  function renderRoc(roc) {
    const W = 370, H = 300, L = 58, T = 10, R = 12, B = 40, XMAX = 0.2;
    const x = (v) => L + (Math.min(v, XMAX) / XMAX) * (W - L - R);
    const y = (v) => T + (1 - v) * (H - T - B);
    const s = svg("svg", { viewBox: `0 0 ${W} ${H}`, role: "img", "aria-label": "ROC curves, zoomed to false alarm rates up to 20%" });
    for (let i = 0; i <= 4; i++) {
      const v = i / 4, fx = v * XMAX;
      s.append(svg("line", { x1: x(0), x2: x(XMAX), y1: y(v), y2: y(v), stroke: "rgba(176,156,255,.12)" }));
      s.append(svg("line", { x1: x(fx), x2: x(fx), y1: y(0), y2: y(1), stroke: "rgba(176,156,255,.12)" }));
      s.append(svg("text", { x: L - 8, y: y(v) + 4, "text-anchor": "end", "font-size": 11, fill: "#7F78AE" }, `${Math.round(v * 100)}%`));
      s.append(svg("text", { x: x(fx), y: H - B + 16, "text-anchor": "middle", "font-size": 11, fill: "#7F78AE" }, `${Math.round(fx * 100)}%`));
    }
    s.append(svg("line", { x1: x(0), y1: y(0), x2: x(XMAX), y2: y(XMAX), stroke: "rgba(176,156,255,.25)", "stroke-dasharray": "4 4" }));
    s.append(svg("text", { x: x(XMAX / 2), y: H - 6, "text-anchor": "middle", "font-size": 12, fill: "#B2ABDB" }, "False alarm rate (first 20%)"));
    s.append(svg("text", { x: 13, y: y(0.5), "text-anchor": "middle", "font-size": 12, fill: "#B2ABDB", transform: `rotate(-90 13 ${y(0.5)})` }, "Scams caught"));
    const legend = [];
    for (const [name, c] of Object.entries(roc)) {
      const pts = [];
      for (let i = 0; i < c.fpr.length; i++) {
        if (c.fpr[i] <= XMAX) { pts.push(`${x(c.fpr[i]).toFixed(1)},${y(c.tpr[i]).toFixed(1)}`); continue; }
        const f0 = c.fpr[i - 1] ?? 0, t0 = c.tpr[i - 1] ?? 0;
        pts.push(`${x(XMAX).toFixed(1)},${y(t0 + ((XMAX - f0) / (c.fpr[i] - f0)) * (c.tpr[i] - t0)).toFixed(1)}`);
        break;
      }
      const attrs = { points: pts.join(" "), fill: "none", stroke: info(name).color, "stroke-width": 2.4, "stroke-linejoin": "round" };
      if (info(name).dash) attrs["stroke-dasharray"] = info(name).dash;
      s.append(svg("polyline", attrs));
      legend.push(el("li", {}, el("i", { style: `background:${info(name).color}` }), `${info(name).short} (AUC ${c.auc.toFixed(3)})`));
    }
    $("#roc").replaceChildren(s);
    $("#roc-legend").replaceChildren(...legend);
  }

  /* ============================================================ boot */
  route();
  updateCount();
  checkHealth();
  loadDemos();
  if (document.fonts) document.fonts.ready.then(movePill);
})();
