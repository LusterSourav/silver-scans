/* Silver Scan data layer for the 3D UI.
   Every dynamic string is written with textContent, never as markup, because scan data comes from untrusted APKs.
   The API key lives in sessionStorage for this tab only and is sent as the X-API-Key header, never in a URL. */
(() => {
  "use strict";

  const KEY_STORE = "silverscan.apikey";
  const SEEN_STORE = "silverscan.seenCritical";
  const REFRESH_MS = 15000;
  const POLL_MS = 3000;
  const POLL_SLOW_MS = 10000; // after two minutes
  const POLL_MAX_MS = 20 * 60 * 1000;
  const API_TIMEOUT_MS = 20000;
  const UPLOAD_TIMEOUT_MS = 30 * 60 * 1000;
  const MAX_UPLOAD_MB = 200; // same default as MAX_UPLOAD_MB in app/config.py, the server stays the authority (413)
  const UPLOAD_PATH = "/scan/upload";
  const MAX_TEXT = 300;
  const MAX_DUMP = 200000;
  const MAX_SIGNALS = 200;
  const MAX_MODULES = 60;
  const KEY_RE = /^[\x21-\x7e]{1,512}$/; // printable ASCII, a header value must be latin 1 anyway
  const JOB_ID_RE = /^[A-Za-z0-9_-]{1,128}$/; // no dots, so an id can never act as a path segment like ..
  const UUID_PREFIX = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}[_-]/i;
  const has = (o, k) => Object.prototype.hasOwnProperty.call(o, k);

  const PAGES = {
    suspicious: {
      eyebrow: "Page 01 · Dark",
      title: "Suspicious",
      lead: "Medium risk scans and scans without a score. Review these before you trust the app.",
      empty: "Nothing suspicious right now.",
    },
    clear: {
      eyebrow: "Page 02 · Light",
      title: "All clear",
      lead: "Completed scans with a low risk score. No strong malware signals were found.",
      empty: "No clear scans yet. Scan an APK to begin.",
    },
    critical: {
      eyebrow: "Page 03 · Crimson",
      title: "Deep threats",
      lead: "Serious findings. Spyware indicators, YARA hits, antivirus detections or a weak MobSF score pushed these to 70 or more.",
      empty: "No serious findings. The pit is quiet.",
    },
  };

  /* Pure helpers, also exported for node tests */
  function parseTime(v) {
    if (v == null || v === "") return null;
    let d;
    if (typeof v === "number") d = new Date(v * 1000);
    else {
      const s = String(v).slice(0, 64);
      d = new Date(/(Z|[+-]\d\d:?\d\d)$/.test(s) || !/T/.test(s) ? s : s + "Z");
    }
    return isNaN(d) ? null : d;
  }
  function relAge(v, now = Date.now()) {
    const d = parseTime(v);
    if (!d) return "";
    const sec = Math.max(0, Math.round((now - d.getTime()) / 1000));
    if (sec < 60) return "just now";
    if (sec < 3600) return `${Math.floor(sec / 60)}m ago`;
    if (sec < 86400) return `${Math.floor(sec / 3600)}h ago`;
    return `${Math.floor(sec / 86400)}d ago`;
  }
  function shortName(name) {
    const s = String(name || "").replace(UUID_PREFIX, "");
    return s || String(name || "");
  }
  function verdictFor(status, score) {
    if (status === "completed") {
      if (typeof score !== "number" || !isFinite(score)) return "suspicious";
      return score >= 70 ? "critical" : score >= 40 ? "suspicious" : "clear";
    }
    if (status === "failed" || status === "error" || status === "FAILURE") return "failed";
    return "pending";
  }
  const SCENE_INDEX = { suspicious: 0, failed: 0, clear: 1, critical: 2 };
  const sceneIndexFor = (verdict) => (typeof verdict === "string" && has(SCENE_INDEX, verdict) ? SCENE_INDEX[verdict] : 0);
  const fmtNum = (n) => (typeof n === "number" && isFinite(n) ? n.toLocaleString() : "n/a");
  const ok = (r) => !!(r && r.ok === true && r.data != null);
  const isObj = (v) => v !== null && typeof v === "object" && !Array.isArray(v);
  const clip = (v, n = MAX_TEXT) => {
    const s = String(v);
    return s.length > n ? s.slice(0, n - 1) + "…" : s;
  };
  const scoreOf = (v) => (typeof v === "number" && isFinite(v) ? Math.round(Math.min(100, Math.max(0, v))) : null);
  const countOf = (v, k) => {
    const n = isObj(v) ? Number(v[k]) : 0;
    return isFinite(n) && n > 0 ? Math.floor(n) : 0;
  };
  const textOf = (v) => (typeof v === "string" || typeof v === "number" || typeof v === "boolean" ? String(v) : "");
  const pageTitle = (v) => (typeof v === "string" && has(PAGES, v) ? PAGES[v].title : textOf(v));

  if (typeof document === "undefined") {
    module.exports = { parseTime, relAge, shortName, verdictFor, sceneIndexFor };
    return;
  }

  const $ = (id) => document.getElementById(id);
  const UNSAFE_ATTR = /^(on|style$|href$|src$|srcdoc$|formaction$|xlink:href$)/i;
  function el(tag, opts = {}, kids = []) {
    const n = document.createElement(tag);
    if (opts.class) n.className = opts.class;
    if (opts.text != null) n.textContent = String(opts.text);
    if (opts.attrs) {
      for (const [k, v] of Object.entries(opts.attrs)) {
        if (UNSAFE_ATTR.test(k)) throw new Error("Refusing to set attribute " + k);
        n.setAttribute(k, v);
      }
    }
    for (const c of [].concat(kids)) if (c) n.append(c);
    return n;
  }
  const ui = () => window.ssUI;

  // sessionStorage can throw (blocked storage, quota), the UI must still work without it
  const store = {
    get(k) { try { return sessionStorage.getItem(k) || ""; } catch (e) { return ""; } },
    set(k, v) { try { sessionStorage.setItem(k, v); } catch (e) { /* keep going in memory */ } },
    del(k) { try { sessionStorage.removeItem(k); } catch (e) { /* ignore */ } },
  };

  let apiKey = store.get(KEY_STORE);
  if (!KEY_RE.test(apiKey)) { apiKey = ""; store.del(KEY_STORE); }
  let keyGen = 0; // bumps whenever the key is dropped, so replies for the old key are ignored
  let overview = null;
  let loading = false;
  let firstLoad = true;
  let failures = 0;
  let nextAllowed = 0; // background refresh waits until this time
  const blockedUntil = { api: 0, upload: 0 }; // set by 429 Retry-After
  const inflight = new Set();

  class AuthError extends Error {}
  class NetError extends Error {}
  class HttpError extends Error {
    constructor(status, message) { super(message); this.status = status; }
  }
  class RateLimitError extends Error {
    constructor(ms, detail) {
      const s = Math.max(1, Math.ceil(ms / 1000));
      super(`${detail ? detail + ". " : "Too many requests. "}Try again in ${s < 120 ? s + " s" : Math.ceil(s / 60) + " min"}.`);
      this.ms = ms;
    }
  }
  const isAbort = (e) => !!e && e.name === "AbortError";

  function parseRetryAfter(h) {
    let s = NaN;
    if (h && /^\d+$/.test(h.trim())) s = parseInt(h, 10);
    else if (h) s = (Date.parse(h) - Date.now()) / 1000;
    if (!isFinite(s)) s = 30;
    return Math.min(3600, Math.max(1, Math.ceil(s)));
  }

  async function detailOf(resp) {
    try {
      const j = await resp.json();
      return isObj(j) && typeof j.detail === "string" ? clip(j.detail, 200) : "";
    } catch (e) { return ""; }
  }

  function httpMessage(status, detail) {
    if (status === 403) return "You are not allowed to do that (403).";
    if (status === 404) return "Not found. It may have expired.";
    if (status === 413) return detail || `That file is larger than the server accepts (${MAX_UPLOAD_MB} MB by default).`;
    if (status === 503) return "The service is not ready (503). " + (detail ? detail + "." : "Authentication or the database may be unavailable.");
    if (status >= 500) return `Server error (${status}). ${detail}`.trim();
    return `${status} ${detail || "Request failed"}`;
  }

  /* One door for every request. Adds the key header, a timeout, abort support, and turns the
     status codes the server uses (401, 403, 413, 429, 503) into errors with a readable message. */
  async function api(path, init = {}) {
    if (!apiKey) throw new AuthError("An API key is required");
    const bucket = path === UPLOAD_PATH ? "upload" : "api";
    const wait = blockedUntil[bucket] - Date.now();
    if (wait > 0) throw new RateLimitError(wait);
    if (navigator.onLine === false) throw new NetError("You appear to be offline.");
    const ctl = new AbortController();
    let timedOut = false;
    const timer = setTimeout(() => { timedOut = true; ctl.abort(); }, init.timeoutMs || API_TIMEOUT_MS);
    const outer = init.signal;
    const relay = () => ctl.abort();
    if (outer) { if (outer.aborted) ctl.abort(); else outer.addEventListener("abort", relay, { once: true }); }
    inflight.add(ctl);
    const stopped = () => (timedOut ? new NetError("The server took too long to answer.") : new DOMException("Request cancelled", "AbortError"));
    try {
      let resp;
      try {
        resp = await fetch(path, {
          method: init.method || "GET", body: init.body, headers: { "X-API-Key": apiKey },
          credentials: "same-origin", cache: "no-store", signal: ctl.signal,
        });
      } catch (e) {
        if (ctl.signal.aborted) throw stopped();
        throw new NetError("Could not reach the API.");
      }
      if (resp.status === 401) throw new AuthError("That API key was rejected");
      if (resp.status === 429) {
        const secs = parseRetryAfter(resp.headers.get("Retry-After"));
        blockedUntil[bucket] = Date.now() + secs * 1000;
        throw new RateLimitError(secs * 1000, await detailOf(resp));
      }
      if (!resp.ok) throw new HttpError(resp.status, httpMessage(resp.status, await detailOf(resp)));
      try {
        return await resp.json();
      } catch (e) {
        if (ctl.signal.aborted) throw stopped();
        throw new Error("The server sent a reply that is not valid JSON.");
      }
    } finally {
      clearTimeout(timer);
      inflight.delete(ctl);
      if (outer) outer.removeEventListener("abort", relay);
    }
  }

  function needKey(message) {
    apiKey = "";
    keyGen++;
    store.del(KEY_STORE);
    for (const c of inflight) c.abort();
    // do not leave scan data on screen or in memory once the key is gone
    overview = null;
    results = {};
    $("resultsBody").replaceChildren();
    $("detailBody").replaceChildren();
    const dlg = $("keyDialog");
    dlg.querySelector(".modal__err").textContent = message || "";
    if (!dlg.open) ui().openDialog("keyDialog");
  }

  // Background errors are shown once, not on every refresh
  let lastNotice = "";
  function notify(msg) {
    if (msg === lastNotice) return;
    lastNotice = msg;
    ui().toast(msg, 4200);
  }

  const verdictCounts = () => {
    const s = overview && isObj(overview.scans) ? overview.scans.stats : null;
    return ok(s) && isObj(s.data) && isObj(s.data.verdicts) ? s.data.verdicts : null;
  };

  /* Page selector counts. Service health lives in the menu Services sheet. */
  function renderStatus() {
    const v = verdictCounts() || {};
    for (const node of document.querySelectorAll("[data-count]")) node.textContent = fmtNum(Number(v[node.dataset.count]) || 0);
  }

  const currentVerdict = () => ui().scenes[ui().current()].verdict;

  async function load() {
    if (loading) return;
    if (!apiKey) { needKey(""); return; }
    const gen = keyGen;
    loading = true;
    try {
      const ov = await api("/api/dashboard/overview?recent=0");
      if (gen !== keyGen) return;
      overview = isObj(ov) ? ov : {};
      failures = 0;
      nextAllowed = 0;
      lastNotice = "";
      renderStatus();
      if (firstLoad) { firstLoad = false; routeOnFirstLoad(); }
      ui().refreshSheet();
    } catch (e) {
      if (isAbort(e) || gen !== keyGen) return;
      if (e instanceof AuthError) needKey(e.message);
      else {
        failures++;
        // back off 30 s, 60 s, up to 2 min, or exactly as long as the server asked
        nextAllowed = Date.now() + (e instanceof RateLimitError ? e.ms : Math.min(120000, REFRESH_MS * 2 ** failures));
        notify(e instanceof RateLimitError ? e.message : "Could not refresh. " + e.message);
      }
    } finally {
      loading = false;
    }
  }

  // Open the crimson page once when new serious findings appeared since the last visit
  function routeOnFirstLoad() {
    const crit = countOf(verdictCounts(), "critical");
    const seen = Number(store.get(SEEN_STORE)) || 0;
    if (crit > seen) {
      ui().toast(`${fmtNum(crit)} deep ${crit === 1 ? "threat" : "threats"} found`);
      ui().setScene(2, "alert");
    }
    store.set(SEEN_STORE, String(crit));
  }

  /* Page change. Remember the serious findings the user has now seen. */
  window.addEventListener("page-enter", (e) => {
    if (overview && e.detail.scene.verdict === "critical") store.set(SEEN_STORE, String(countOf(verdictCounts(), "critical")));
  });

  function signalsOf(v) {
    return (Array.isArray(v) ? v : [])
      .map((g) => (typeof g === "string" ? { module: "", text: g }
        : isObj(g) ? { module: typeof g.module === "string" ? g.module : "", text: g.text == null ? "" : textOf(g.text) } : null))
      .filter((g) => g && g.text);
  }

  function dump(data) {
    let s;
    try { s = JSON.stringify(data, null, 2); } catch (e) { return "[could not be shown]"; }
    if (s === undefined) return "–";
    return s.length > MAX_DUMP ? s.slice(0, MAX_DUMP) + `\n… cut off, ${fmtNum(s.length - MAX_DUMP)} more characters` : s;
  }

  function failBox(e, cls) {
    return el("p", { class: cls || "modal__err", text: e && e.message ? e.message : "Something went wrong." });
  }

  /* Scan detail. Opening another one, or closing the dialog, cancels the request still in flight. */
  let detailCtl = null;
  async function openDetail(jobId) {
    if (detailCtl) detailCtl.abort();
    const ctl = (detailCtl = new AbortController());
    const body = $("detailBody");
    body.setAttribute("aria-busy", "true");
    body.replaceChildren(el("p", { class: "muted", text: "Loading…", attrs: { role: "status" } }));
    $("detailTitle").textContent = "Scan";
    $("detail").dataset.verdict = "";
    ui().openDialog("detail");
    try {
      if (typeof jobId !== "string" || !JOB_ID_RE.test(jobId)) throw new Error("This scan has no valid id, so it cannot be opened.");
      const r = await api(`/api/dashboard/scans/${encodeURIComponent(jobId)}`, { signal: ctl.signal });
      if (ctl !== detailCtl) return;
      const summary = isObj(r) && isObj(r.summary) ? r.summary : {};
      const doc = isObj(r) && isObj(r.document) ? r.document : {};
      const result = isObj(doc.result) ? doc.result : {};
      const modules = isObj(summary.modules) ? summary.modules : {};
      const verdict = typeof summary.verdict === "string" && has(PAGES, summary.verdict) ? summary.verdict : "";
      $("detailTitle").textContent = clip(shortName(textOf(summary.filename) || textOf(summary.job_id) || "Scan"), 120);
      $("detail").dataset.verdict = verdict;
      const kv = el("dl", { class: "kv" });
      const add = (k, v) => kv.append(el("dt", { text: k }), el("dd", { text: v == null || v === "" ? "–" : clip(v, 1000) }));
      const score = scoreOf(summary.risk_score);
      const when = parseTime(summary.updated_at);
      add("Verdict", verdict ? pageTitle(verdict) : textOf(summary.verdict));
      add("Risk score", score == null ? null : `${score} of 100`);
      add("SHA 256", textOf(summary.sha256));
      add("Size", typeof summary.size === "number" && isFinite(summary.size) ? `${fmtNum(summary.size)} bytes` : null);
      add("Status", textOf(summary.status));
      add("Job", textOf(summary.job_id));
      add("Updated", when ? when.toLocaleString() : null);
      if (summary.error) add("Error", textOf(summary.error) || "see the module output");
      const nodes = [kv];
      const sigs = signalsOf(summary.signals);
      if (sigs.length) {
        const shown = sigs.slice(0, MAX_SIGNALS).map((g) => el("li", { text: clip(g.text, 600) }));
        if (sigs.length > MAX_SIGNALS) shown.push(el("li", { text: `and ${fmtNum(sigs.length - MAX_SIGNALS)} more` }));
        nodes.push(el("h3", { class: "detail__h", text: "Why" }), el("ul", { class: "detail__signals" }, shown));
      }
      nodes.push(el("h3", { class: "detail__h", text: "Modules" }));
      const entries = Object.entries(isObj(result.scans) ? result.scans : {});
      if (!entries.length) nodes.push(el("p", { class: "muted", text: "No module output." }));
      for (const [name, data] of entries.slice(0, MAX_MODULES)) {
        const state = has(modules, name) ? clip(textOf(modules[name]) || "ok", 40) : "ok";
        nodes.push(el("details", {}, [
          el("summary", { text: `${clip(name, 60)} · ${state}` }),
          el("pre", { text: dump(data) }),
        ]));
      }
      if (entries.length > MAX_MODULES) nodes.push(el("p", { class: "muted", text: `${fmtNum(entries.length - MAX_MODULES)} more modules not shown.` }));
      if (result.threat_intel != null) {
        nodes.push(el("details", {}, [el("summary", { text: "threat intelligence" }), el("pre", { text: dump(result.threat_intel) })]));
      }
      body.replaceChildren(...nodes);
    } catch (e) {
      if (isAbort(e) || ctl !== detailCtl) return;
      if (e instanceof AuthError) { $("detail").close(); needKey(e.message); return; }
      body.replaceChildren(failBox(e));
    } finally {
      if (ctl === detailCtl) body.removeAttribute("aria-busy");
    }
  }
  $("detail").addEventListener("close", () => {
    if (detailCtl) detailCtl.abort();
    detailCtl = null;
  });

  /* Results. The Results button opens every scan of the current page as a grid of tiles.
     Each group is one verdict and its lead line is the rule that puts a scan there, the same
     thresholds the API uses (app/dashboard.py scan_verdict). */
  const RESULTS_PAGE = 24;
  const GROUPS = {
    critical: { title: "Deep threats", rule: "Risk score 70 or more. Spyware indicators, YARA hits, antivirus detections or a weak MobSF score pushed these up." },
    suspicious: { title: "Suspicious", rule: "Risk score 40 to 69, or no score at all. Review these before you trust the app." },
    failed: { title: "Could not finish", rule: "The scan stopped with an error before it could score the app." },
    clear: { title: "All clear", rule: "Risk score under 40. No strong malware signals were found." },
  };
  const PAGE_GROUPS = { suspicious: ["suspicious", "failed"], clear: ["clear"], critical: ["critical"] };
  const MODULE_ORDER = ["mvt", "yara", "virustotal", "mobsf", "ghidra", "static"];
  const SVG_NS = "http://www.w3.org/2000/svg";
  let results = {};
  let resultsCtl = null;

  function svgEl(tag, attrs, text) {
    const n = document.createElementNS(SVG_NS, tag);
    for (const [k, v] of Object.entries(attrs || {})) n.setAttribute(k, String(v));
    if (text != null) n.textContent = String(text);
    return n;
  }

  // The tile's picture is a line drawing. A ring is filled to the risk score, the score sits in the middle,
  // and one mark per module is solid when that module raised a signal.
  function riskArt(score, failed, sigs) {
    const svg = svgEl("svg", { viewBox: "0 0 100 100", "aria-hidden": "true" });
    svg.append(svgEl("circle", { class: "ring", cx: 50, cy: 50, r: 44 }));
    if (score != null && score > 0) {
      svg.append(svgEl("circle", { class: "arc", cx: 50, cy: 50, r: 44, pathLength: 100,
        "stroke-dasharray": `${score} 100`, transform: "rotate(-90 50 50)" }));
    }
    for (const t of [0, 40, 70]) {
      const a = (t / 100) * 2 * Math.PI - Math.PI / 2;
      svg.append(svgEl("line", { class: "tick", x1: 50 + 39 * Math.cos(a), y1: 50 + 39 * Math.sin(a), x2: 50 + 35 * Math.cos(a), y2: 50 + 35 * Math.sin(a) }));
    }
    svg.append(svgEl("text", { class: "score", x: 50, y: 55, "text-anchor": "middle" }, failed ? "×" : score == null ? "–" : score));
    svg.append(svgEl("text", { class: "unit", x: 50, y: 65, "text-anchor": "middle" }, failed ? "FAILED" : "RISK"));
    const hit = new Set(sigs.map((g) => g.module));
    MODULE_ORDER.forEach((m, i) => {
      const x = 50 + (i - (MODULE_ORDER.length - 1) / 2) * 6;
      svg.append(svgEl("circle", { class: hit.has(m) ? "mod on" : "mod", cx: x, cy: 76, r: 1.6 }));
    });
    return svg;
  }

  function resultTile(s) {
    const failed = s.verdict === "failed";
    const score = scoreOf(s.risk_score);
    const full = clip(textOf(s.filename) || textOf(s.job_id), 300);
    const name = clip(shortName(full), 120);
    const sigs = signalsOf(s.signals);
    const reasons = sigs.map((g) => clip(g.text, 160));
    const why = failed && s.error ? clip(textOf(s.error), 140)
      : reasons.length ? reasons.slice(0, 3).join(". ") + (reasons.length > 3 ? ` and ${reasons.length - 3} more.` : ".")
      : s.verdict === "clear" ? "No strong malware signals." : "No signals recorded.";
    const sha = textOf(s.sha256);
    const meta = [score == null ? "no score" : `risk ${score}`, relAge(s.updated_at || s.created_at), sha ? "sha " + sha.slice(0, 8) : ""]
      .filter(Boolean).join(" · ");
    const tile = el("button", { class: "rtile", attrs: { type: "button", title: [full, clip(sha, 64)].filter(Boolean).join("\n"),
      "aria-label": clip(`${name}, ${score == null ? "not scored" : "risk " + score + " of 100"}. ${why} Open details.`, 500) } }, [
      el("span", { class: "rtile__art" }, [riskArt(score, failed, sigs)]),
      el("span", { class: "rtile__cap", text: name, attrs: { "aria-hidden": "true" } }),
      el("span", { class: "rtile__more", attrs: { "aria-hidden": "true" } }, [
        el("span", { class: "name", text: name }),
        el("span", { class: "line", text: why }),
        el("span", { class: "also", text: meta }),
      ]),
    ]);
    const id = s.job_id;
    tile.addEventListener("click", () => openDetail(id));
    return tile;
  }

  async function loadResults(verdict, append, signal) {
    const st = results[verdict] || (results[verdict] = { items: [], more: false });
    const skip = append ? st.items.length : 0;
    const r = await api(`/api/dashboard/scans?verdict=${encodeURIComponent(verdict)}&limit=${RESULTS_PAGE}&skip=${skip}`, { signal });
    if (!has(results, verdict)) return; // the key was dropped meanwhile
    const raw = isObj(r) && Array.isArray(r.items) ? r.items : [];
    const items = raw.filter(isObj);
    if (!append) { st.items = items; st.more = raw.length === RESULTS_PAGE; return; }
    // a scan finishing between pages shifts the offsets, so drop repeats by job id
    const seen = new Set(st.items.map((x) => x.job_id).filter((x) => typeof x === "string"));
    const fresh = items.filter((x) => typeof x.job_id !== "string" || !seen.has(x.job_id));
    st.items = st.items.concat(fresh);
    st.more = raw.length === RESULTS_PAGE && fresh.length > 0;
  }

  function renderGroup(verdict, counts) {
    const g = GROUPS[verdict];
    const st = results[verdict] || { items: [], more: false };
    const id = "rg-" + verdict;
    const total = counts && counts[verdict] != null ? counts[verdict] : st.items.length;
    const section = el("section", { class: "rgroup", attrs: { "aria-labelledby": id, "data-group": verdict } }, [
      el("h2", { class: "rgroup-h", attrs: { id } }, [el("span", { class: "t", text: g.title }), " ", el("span", { class: "n", text: fmtNum(total) })]),
      el("p", { class: "rgroup-l", text: g.rule }),
    ]);
    if (!st.items.length) section.append(el("p", { class: "rgroup-empty", text: "Nothing here yet." }));
    else section.append(el("div", { class: "rtiles" }, st.items.map(resultTile)));
    if (st.more) {
      const btn = el("button", { text: "Show more", attrs: { type: "button" } });
      btn.addEventListener("click", async () => {
        const ctl = resultsCtl;
        const before = st.items.length;
        btn.disabled = true;
        btn.textContent = "Loading…";
        try {
          await loadResults(verdict, true, ctl && ctl.signal);
          if (ctl !== resultsCtl) return;
          renderResults();
          const tiles = document.querySelectorAll(`#resultsBody [data-group="${verdict}"] .rtile`);
          if (tiles[before]) tiles[before].focus();
        } catch (e) {
          if (isAbort(e) || ctl !== resultsCtl) return;
          if (e instanceof AuthError) { $("results").close(); needKey(e.message); }
          else { btn.disabled = false; btn.textContent = "Show more"; ui().toast("Could not load more. " + e.message); }
        }
      });
      section.append(el("div", { class: "rmore" }, [btn]));
    }
    return section;
  }

  function renderResults() {
    const verdict = $("results").dataset.verdict;
    if (!has(PAGE_GROUPS, verdict)) return;
    const counts = verdictCounts() || {};
    const body = $("resultsBody");
    const y = $("results").scrollTop;
    body.replaceChildren(...PAGE_GROUPS[verdict].map((v) => renderGroup(v, counts)));
    $("results").scrollTop = y;
  }

  async function openResults() {
    if (!apiKey) { needKey("Connect to see results."); return; }
    if (resultsCtl) resultsCtl.abort();
    const ctl = (resultsCtl = new AbortController());
    const verdict = currentVerdict();
    const dlg = $("results");
    dlg.dataset.verdict = verdict;
    $("resultsTitle").textContent = `${PAGES[verdict].title} results`;
    $("resultsBody").setAttribute("aria-busy", "true");
    $("resultsBody").replaceChildren(el("p", { class: "rgroup-empty", text: "Loading…", attrs: { role: "status" } }));
    ui().openDialog("results");
    dlg.scrollTop = 0;
    try {
      await Promise.all(PAGE_GROUPS[verdict].map((v) => loadResults(v, false, ctl.signal)));
      if (ctl !== resultsCtl) return;
      renderResults();
    } catch (e) {
      if (isAbort(e) || ctl !== resultsCtl) return;
      if (e instanceof AuthError) { dlg.close(); needKey(e.message); return; }
      $("resultsBody").replaceChildren(failBox(new Error("Could not load results. " + e.message), "results__err"));
    } finally {
      if (ctl === resultsCtl) $("resultsBody").removeAttribute("aria-busy");
    }
  }
  $("resultsBtn").addEventListener("click", openResults);
  $("results").addEventListener("close", () => {
    if (resultsCtl) resultsCtl.abort();
    resultsCtl = null;
  });

  /* Key dialog */
  $("keyForm").addEventListener("submit", (e) => {
    if (e.submitter && e.submitter.value === "close") return;
    e.preventDefault();
    const input = e.target.key;
    const key = input.value.trim();
    const errBox = e.target.querySelector(".modal__err");
    if (!key) { errBox.textContent = "Enter your API key."; return; }
    if (!KEY_RE.test(key)) { errBox.textContent = "A key uses printable characters only, no spaces, and is at most 512 long."; return; }
    apiKey = key;
    input.value = "";
    store.set(KEY_STORE, key);
    errBox.textContent = "";
    $("keyDialog").close();
    firstLoad = true;
    failures = 0;
    nextAllowed = 0;
    load();
  });

  /* Upload */
  const form = $("uploadForm");
  const fileInput = $("apkFile");
  const drop = $("drop");
  const err = form.querySelector(".modal__err");
  const submit = form.querySelector('button[type="submit"]');
  const dialogUpload = $("upload");
  const DROP_HINT = "Drop an .apk here or click to choose";
  const MAX_BYTES = MAX_UPLOAD_MB * 1048576;
  let busy = false;
  let uploadCtl = null;

  function pickedFile() { return fileInput.files && fileInput.files[0]; }
  function setStep(step) {
    const steps = ["upload", "queue", "scan", "done"];
    const at = steps.indexOf(step);
    $("progress").hidden = at < 0;
    for (const li of $("progress").children) {
      const n = steps.indexOf(li.dataset.step);
      li.classList.toggle("is-done", n < at);
      li.classList.toggle("is-now", n === at);
      if (n === at) li.setAttribute("aria-current", "step"); else li.removeAttribute("aria-current");
    }
  }
  // Same rules as the server (app/main.py): .apk name, not empty, at most MAX_UPLOAD_MB, zip header
  function checkFile(f) {
    if (!f) return "Choose an .apk file first.";
    if (!/\.apk$/i.test(f.name)) return "Only .apk files can be scanned.";
    if (f.size === 0) return "That file is empty.";
    if (f.size > MAX_BYTES) return `That file is ${(f.size / 1048576).toFixed(1)} MB. The limit is ${MAX_UPLOAD_MB} MB.`;
    return "";
  }
  async function looksLikeZip(f) {
    let b;
    try { b = new Uint8Array(await f.slice(0, 4).arrayBuffer()); } catch (e) { throw new Error("Could not read that file."); }
    return b.length === 4 && b[0] === 0x50 && b[1] === 0x4b && b[2] === 3 && b[3] === 4;
  }
  function resetForm(keepError) {
    form.reset();
    setStep("");
    $("dropText").textContent = DROP_HINT;
    if (!keepError) err.textContent = "";
  }

  fileInput.addEventListener("change", () => {
    const f = pickedFile();
    $("dropText").textContent = f ? `${clip(f.name, 120)} · ${(f.size / 1048576).toFixed(1)} MB` : DROP_HINT;
    err.textContent = f ? checkFile(f) : "";
  });
  ["dragenter", "dragover"].forEach((t) => drop.addEventListener(t, (e) => { e.preventDefault(); if (!busy) drop.classList.add("is-over"); }));
  ["dragleave", "drop"].forEach((t) => drop.addEventListener(t, () => drop.classList.remove("is-over")));
  drop.addEventListener("drop", (e) => {
    e.preventDefault();
    if (busy) return;
    const files = e.dataTransfer && e.dataTransfer.files;
    if (files && files.length) {
      fileInput.files = files;
      fileInput.dispatchEvent(new Event("change"));
      if (files.length > 1) err.textContent = "Only one file at a time, the first one is used.";
    }
  });

  function sleep(ms, signal) {
    return new Promise((resolve, reject) => {
      if (signal.aborted) { reject(new DOMException("Cancelled", "AbortError")); return; }
      const t = setTimeout(() => { signal.removeEventListener("abort", onAbort); resolve(); }, ms);
      const onAbort = () => { clearTimeout(t); reject(new DOMException("Cancelled", "AbortError")); };
      signal.addEventListener("abort", onAbort, { once: true });
    });
  }

  async function waitForResult(jobId, signal) {
    const t0 = Date.now();
    let misses = 0;
    while (Date.now() - t0 < POLL_MAX_MS) {
      await sleep(Date.now() - t0 > 120000 ? POLL_SLOW_MS : POLL_MS, signal);
      const secs = Math.round((Date.now() - t0) / 1000);
      submit.textContent = `Scanning… ${Math.floor(secs / 60)}:${String(secs % 60).padStart(2, "0")}`;
      try {
        const r = await api(`/scan/${encodeURIComponent(jobId)}`, { signal });
        misses = 0;
        const status = isObj(r) ? r.status : "";
        if (status === "STARTED") setStep("scan");
        if (status === "SUCCESS" || status === "FAILURE") return r;
      } catch (e) {
        if (isAbort(e) || e instanceof AuthError) throw e;
        if (e instanceof RateLimitError) { await sleep(e.ms + 250, signal); continue; } // wait as long as the server asked
        if (e instanceof HttpError && e.status !== 503 && e.status < 500) throw e;
        if (++misses >= 5) throw e; // a few failed polls in a row are tolerated
      }
    }
    throw new Error("The scan is still running after 20 minutes. It will appear on its page when it finishes.");
  }

  form.addEventListener("submit", async (e) => {
    if (e.submitter && e.submitter.value === "close") return;
    e.preventDefault();
    if (busy) return; // no double submit
    const f = pickedFile();
    const bad = checkFile(f);
    if (bad) { err.textContent = bad; return; }
    if (!apiKey) { dialogUpload.close(); needKey("Connect first, then upload again."); return; }
    busy = true;
    const ctl = (uploadCtl = new AbortController());
    let jobId = "";
    err.textContent = "";
    submit.disabled = true;
    dialogUpload.dataset.busy = "1";
    submit.textContent = "Uploading…";
    setStep("upload");
    try {
      if (!(await looksLikeZip(f))) throw new Error("That file is not a valid APK (zip) archive.");
      const fd = new FormData();
      fd.append("file", f);
      const q = await api(UPLOAD_PATH, { method: "POST", body: fd, signal: ctl.signal, timeoutMs: UPLOAD_TIMEOUT_MS });
      if (!isObj(q) || typeof q.job_id !== "string" || !JOB_ID_RE.test(q.job_id)) throw new Error("The server did not return a job id.");
      jobId = q.job_id;
      setStep("queue");
      submit.textContent = "Scanning…";
      load();
      const r = await waitForResult(jobId, ctl.signal);
      setStep("done");
      const res = isObj(r.result) ? r.result : {};
      const score = scoreOf(res.risk_score);
      const verdict = r.status === "FAILURE" || res.error ? "failed" : verdictFor("completed", typeof res.risk_score === "number" ? res.risk_score : null);
      await load();
      dialogUpload.close();
      const label = verdict === "failed" ? "Scan failed" : `${pageTitle(verdict)} · ${score == null ? "no score" : "risk " + score}`;
      ui().toast(label, 4200);
      ui().setScene(sceneIndexFor(verdict), "result");
    } catch (e2) {
      if (isAbort(e2)) {
        ui().toast(jobId ? "Closed. The scan keeps running and will appear on its page." : "Upload cancelled.", 4200);
      } else if (e2 instanceof AuthError) { dialogUpload.close(); needKey(e2.message); }
      else {
        err.textContent = e2.message;
        // once the file is on the server, clear the form so the same file is not sent twice by accident
        if (jobId) resetForm(true);
      }
    } finally {
      busy = false;
      if (uploadCtl === ctl) uploadCtl = null;
      delete dialogUpload.dataset.busy;
      submit.disabled = false;
      submit.textContent = "Start scan";
    }
  });
  dialogUpload.addEventListener("close", () => {
    if (uploadCtl) uploadCtl.abort(); // closing the dialog cancels the upload or the wait
    resetForm(false);
  });

  /* Menu sheets */
  function dotRow(label, level, meta) {
    return el("li", { class: "row" }, [
      el("span", { class: "dot", attrs: { "data-level": level, "aria-hidden": "true" } }),
      el("span", { class: "row__label", text: clip(label, 60) }),
      el("span", { class: "row__meta", text: clip(meta || "", 60) }),
    ]);
  }
  const LEVELS = { up: "ok", degraded: "warn", down: "bad" };
  const levelOf = (s) => (typeof s === "string" && has(LEVELS, s) ? LEVELS[s] : "warn");

  function sheetServices(sheet) {
    sheet.append(el("h3", { text: "Services" }));
    if (!overview) { sheet.append(el("p", { class: "muted", text: "Connect to see service health." })); return; }
    const list = Array.isArray(overview.services) ? overview.services.filter(isObj) : [];
    if (!list.length) { sheet.append(el("p", { class: "muted", text: "No service data." })); return; }
    sheet.append(el("ul", { class: "rows" }, list.map((s) =>
      dotRow(textOf(s.label) || "service", levelOf(s.status),
        s.status === "up" ? `${typeof s.latency_ms === "number" ? Math.round(s.latency_ms) : "?"} ms` : (isObj(s.detail) && textOf(s.detail.error)) || textOf(s.status)))));
  }

  function sheetIntel(sheet) {
    sheet.append(el("h3", { text: "Threat intel" }));
    const intel = overview && isObj(overview.intel) ? overview.intel : null;
    if (!intel || !ok(intel.health)) {
      sheet.append(el("p", { class: "muted", text: intel && intel.error ? "Living Intel is not available. " + clip(textOf(intel.error), 200) : "Living Intel is not available." }));
      return;
    }
    const st = ok(intel.stats) && isObj(intel.stats.data) ? intel.stats.data : {};
    sheet.append(el("p", { class: "sheet__big" }, [el("b", { text: fmtNum(st.total) }), el("span", { text: " indicators, " + fmtNum(st.recent_24h) + " in the last day" })]));
    const src = (Array.isArray(st.by_source) ? st.by_source.filter(isObj) : []).slice(0, 6);
    if (src.length) sheet.append(el("ul", { class: "rows" }, src.map((r) => dotRow(textOf(r.source) || "unknown", "ok", fmtNum(r.count)))));
    const feeds = [];
    for (const key of ["feeds", "live_feeds"]) {
      if (!ok(intel[key]) || !isObj(intel[key].data)) continue;
      for (const [name, f] of Object.entries(intel[key].data)) if (isObj(f)) feeds.push([name, f]);
    }
    if (feeds.length) {
      sheet.append(el("h4", { text: "Feeds" }));
      sheet.append(el("ul", { class: "rows" }, feeds.map(([name, f]) => {
        const errors = Number(f.error_count) || 0;
        const level = !f.enabled ? "off" : errors ? "warn" : "ok";
        const meta = !f.enabled ? (f.disabled_reason ? "off, not configured" : "off") : errors ? `${fmtNum(errors)} errors` : relAge(f.last_update) || "waiting";
        return dotRow(name, level, meta);
      })));
    }
  }

  function sheetPrivacy(sheet) {
    sheet.append(el("h3", { text: "Privacy" }));
    sheet.append(el("ul", { class: "plain" }, [
      "APKs are analysed on this machine by local tools.",
      "Sample upload to outside services is off unless SHARE_SAMPLES_EXTERNALLY is true.",
      "Hash lookups are off unless HASH_LOOKUPS_ENABLED is true.",
      "Uploads are deleted after each scan and results expire after the retention period.",
      "This page loads nothing from other sites and sets no cookies.",
      "Your access key is kept only in this browser tab.",
    ].map((t) => el("li", { text: t }))));
    sheet.append(el("p", { class: "muted", text: "Full details are in docs/privacy.md." }));
  }

  function sheetAccess(sheet) {
    sheet.append(el("h3", { text: "Access key" }));
    sheet.append(el("p", { class: "muted", text: apiKey ? "Connected for this tab." : "Not connected." }));
    const change = el("button", { class: "chip", text: apiKey ? "Change key" : "Connect", attrs: { type: "button" } });
    change.addEventListener("click", () => needKey(""));
    const forget = el("button", { class: "chip chip--danger", text: "Forget key", attrs: { type: "button" } });
    forget.addEventListener("click", () => { needKey("Key removed from this tab."); });
    sheet.append(el("div", { class: "sheet__actions" }, apiKey ? [change, forget] : [change]));
  }

  const SHEETS = { services: sheetServices, intel: sheetIntel, privacy: sheetPrivacy, access: sheetAccess };
  window.addEventListener("menu-sheet", (e) => {
    const n = e.detail.name;
    if (typeof n === "string" && has(SHEETS, n)) SHEETS[n](e.detail.sheet);
  });

  /* Robot poke text follows the page */
  window.ssApp = {
    pokeText() {
      const v = verdictCounts();
      if (!v) return "Connect me and I will start watching.";
      const verdict = currentVerdict();
      const n = countOf(v, verdict);
      if (verdict === "critical") return n ? `${fmtNum(n)} serious ${n === 1 ? "finding" : "findings"}. Open one to see why.` : "Nothing serious. I keep watching.";
      if (verdict === "suspicious") return n ? `${fmtNum(n)} to review.` : "Nothing suspicious here.";
      return n ? `${fmtNum(n)} clean ${n === 1 ? "scan" : "scans"}.` : "Drop me an APK.";
    },
  };

  /* Refresh every 15 s, but not while hidden, offline, behind a dialog, or inside a back off or Retry-After window */
  const mayRefresh = () => !document.hidden && navigator.onLine !== false && Date.now() >= nextAllowed;
  setInterval(() => { if (mayRefresh() && !document.querySelector("dialog[open]")) load(); }, REFRESH_MS);
  document.addEventListener("visibilitychange", () => { if (mayRefresh()) load(); });
  window.addEventListener("offline", () => ui().toast("You are offline. Updates are paused.", 4200));
  window.addEventListener("online", () => {
    ui().toast("Back online.");
    failures = 0;
    nextAllowed = Math.max(0, blockedUntil.api);
    lastNotice = "";
    if (Date.now() >= nextAllowed) load();
  });
  load();
})();
