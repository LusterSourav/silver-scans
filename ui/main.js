(() => {
  "use strict";

  /* Visual shell. Viewport sizing, page (scene) switching, menu, dialogs and toasts.
     All scanner data and requests live in app.js, which talks to this file through window.ssUI. */

  const reduceMotion = matchMedia("(prefers-reduced-motion: reduce)").matches;

  // sessionStorage can throw (blocked storage), the page must still work without it
  const store = {
    get(k) { try { return sessionStorage.getItem(k); } catch (e) { return null; } },
    set(k, v) { try { sessionStorage.setItem(k, v); } catch (e) { /* keep going in memory */ } },
  };

  /* Viewport helpers
     tz scales touch controls back up when a phone renders the desktop site zoomed out.
     vh is 1 percent of the visible height for browsers without dvh support. */
  const root = document.documentElement;
  const coarse = matchMedia("(pointer: coarse)");
  const noDvh = !(window.CSS && CSS.supports && CSS.supports("height", "100dvh"));
  function syncViewport() {
    const landscape = matchMedia("(orientation: landscape)").matches;
    const sw = landscape ? Math.max(screen.width, screen.height) : Math.min(screen.width, screen.height);
    const lw = root.clientWidth || window.innerWidth;
    const tz = coarse.matches && sw > 0 && lw > sw * 1.15 ? Math.min(3, lw / sw) : 1;
    root.style.setProperty("--tz", tz.toFixed(3));
    root.classList.toggle("is-desktop-mode", tz > 1);
    if (noDvh) root.style.setProperty("--vh", (window.innerHeight * 0.01).toFixed(3) + "px");
  }
  syncViewport();
  let vpRaf = 0;
  const onViewport = () => { cancelAnimationFrame(vpRaf); vpRaf = requestAnimationFrame(syncViewport); };
  window.addEventListener("resize", onViewport);
  window.addEventListener("orientationchange", () => setTimeout(syncViewport, 250));
  if (coarse.addEventListener) coarse.addEventListener("change", onViewport);
  const $ = (sel, scope = document) => scope.querySelector(sel);
  const $$ = (sel, scope = document) => [...scope.querySelectorAll(sel)];

  /* Toast */
  const toastEl = $(".toast");
  let toastTimer = 0;
  function toast(msg, ms = 2800) {
    toastEl.textContent = msg;
    toastEl.classList.add("is-on");
    clearTimeout(toastTimer);
    toastTimer = setTimeout(() => toastEl.classList.remove("is-on"), ms);
  }

  /* Pages
     Scene 0 is dark and lists suspicious scans, scene 1 is light and lists clear scans,
     scene 2 is crimson and lists deep threats. */
  const SCENES = [
    { name: "dark", verdict: "suspicious", label: "Suspicious" },
    { name: "light", verdict: "clear", label: "Clear" },
    { name: "crimson", verdict: "critical", label: "Threats" },
  ];
  const PAGE_STORE = "silverscan.page";
  const touchUI = () => matchMedia("(hover: none)").matches;
  const HINTS_MOUSE = { crimson: ["Move to summon", "Click the ghost", "Drag the droid"], dark: ["Drag to spin", "Click the robot", ""], light: ["Drag to spin", "Click the robot", ""] };
  const HINTS_TOUCH = { crimson: ["Touch to summon", "Tap the ghost", "Drag the droid"], dark: ["Drag to spin", "Tap the robot", ""], light: ["Drag to spin", "Tap the robot", ""] };
  const HINTS = new Proxy({}, { get: (_, k) => (touchUI() ? HINTS_TOUCH : HINTS_MOUSE)[k] });
  const thumbs = $$(".scenes__thumb");
  const poster = document.getElementById("posterFallback");
  const savedRaw = store.get(PAGE_STORE);
  const saved = savedRaw === null ? NaN : Number(savedRaw);
  let current = Number.isInteger(saved) && saved >= 0 && saved < SCENES.length ? saved : 1;
  let webgl = true;

  function markActive() {
    thumbs.forEach((t, n) => {
      t.classList.toggle("is-active", n === current);
      t.setAttribute("aria-pressed", String(n === current));
    });
    $$("[data-scene-btn]").forEach((b) => b.classList.toggle("is-active", Number(b.dataset.sceneBtn) === current));
  }

  function setScene(i, why) {
    const next = (i + SCENES.length) % SCENES.length;
    if (next === current) return;
    current = next;
    store.set(PAGE_STORE, String(current));
    markActive();
    const swapAt = webgl && !reduceMotion ? 420 : 0;
    // the scene dips to black and swaps at the midpoint, the page ink and board follow at the same moment
    window.dispatchEvent(new CustomEvent("page-leave", { detail: { index: current, scene: SCENES[current], why } }));
    setTimeout(() => {
      root.dataset.scene = SCENES[current].name;
      if (!webgl) showFallback();
      window.dispatchEvent(new CustomEvent("page-enter", { detail: { index: current, scene: SCENES[current], why } }));
    }, swapAt);
    window.dispatchEvent(new CustomEvent("scene-change", { detail: { index: current } }));
    setHints(SCENES[current].name);
  }

  function setHints(name, third) {
    const spans = $$(".hint span"), t = HINTS[name] || HINTS.dark;
    spans.forEach((sp, i) => { sp.textContent = third && i === 1 ? third : t[i]; sp.hidden = !sp.textContent; });
  }
  setHints(SCENES[current].name);
  window.addEventListener("crimson-shatter", (e) => { const v = touchUI() ? "Tap" : "Click"; setHints("crimson", e.detail.on ? v + " the ghost to recall" : v + " the ghost to shatter"); });
  thumbs.forEach((t, n) => t.addEventListener("click", () => setScene(n, "user")));
  $$(".scenes__arrow").forEach((b) => b.addEventListener("click", () => setScene(current + Number(b.dataset.dir), "user")));
  $$("[data-scene-btn]").forEach((b) => b.addEventListener("click", () => setScene(Number(b.dataset.sceneBtn), "user")));
  markActive();

  // arrows switch pages when no dialog or menu is open and focus is not in a field
  document.addEventListener("keydown", (e) => {
    if (e.altKey || e.ctrlKey || e.metaKey || e.shiftKey) return; // Alt+Arrow is the browser's back and forward
    if (document.querySelector("dialog[open]") || !menu.hidden) return;
    const a = document.activeElement;
    if (a && (/^(INPUT|SELECT|TEXTAREA)$/.test(a.tagName) || a.isContentEditable)) return;
    if (e.key === "ArrowRight") setScene(current + 1, "user");
    if (e.key === "ArrowLeft") setScene(current - 1, "user");
  });

  // horizontal swipe on the page selector
  let swipeX = null;
  $(".scenes").addEventListener("touchstart", (e) => (swipeX = e.touches[0].clientX), { passive: true });
  $(".scenes").addEventListener("touchend", (e) => {
    if (swipeX === null) return;
    const dx = e.changedTouches[0].clientX - swipeX;
    if (Math.abs(dx) > 40) setScene(current + (dx < 0 ? 1 : -1), "user");
    swipeX = null;
  });

  // Without WebGL the crimson page shows the poster and the others a plain themed background
  function showFallback() {
    const on = SCENES[current].name === "crimson";
    poster.hidden = !on;
    if (on) requestAnimationFrame(() => poster.classList.add("is-ready"));
  }
  window.addEventListener("scene-fail", () => {
    webgl = false;
    showFallback();
    $(".hint").hidden = true;
  });

  window.addEventListener("robot-poke", () => {
    const text = window.ssApp && window.ssApp.pokeText ? window.ssApp.pokeText() : "Beep.";
    toast(text);
    $(".hint").classList.add("is-done");
  });

  /* Intro replay */
  function replayIntro() {
    document.body.classList.add("is-loading");
    window.dispatchEvent(new CustomEvent("hero-replay"));
    requestAnimationFrame(() => setTimeout(() => document.body.classList.remove("is-loading"), 60));
  }

  /* Menu, the sheet content is rendered by app.js */
  const menuBtn = $(".btn-menu");
  const menu = $("#menu");
  const sheet = $(".menu__sheet", menu);
  let sheetName = null;
  function openMenu() {
    menu.hidden = false;
    requestAnimationFrame(() => menu.classList.add("is-open"));
    menuBtn.setAttribute("aria-expanded", "true");
    menuBtn.setAttribute("aria-label", "Close menu");
    $("a", menu).focus({ preventScroll: true });
  }
  function closeMenu() {
    if (menu.hidden) return;
    menu.classList.remove("is-open");
    menuBtn.setAttribute("aria-expanded", "false");
    menuBtn.setAttribute("aria-label", "Open menu");
    setTimeout(() => { if (!menu.classList.contains("is-open")) menu.hidden = true; }, reduceMotion ? 0 : 450);
  }
  function showSheet(name) {
    sheetName = name;
    $$("[data-sheet]", menu).forEach((x) => x.classList.toggle("is-active", x.dataset.sheet === name));
    sheet.replaceChildren();
    window.dispatchEvent(new CustomEvent("menu-sheet", { detail: { name, sheet } }));
    sheet.classList.remove("is-in"); void sheet.offsetWidth; sheet.classList.add("is-in");
  }
  menuBtn.addEventListener("click", () => (menu.hidden ? openMenu() : closeMenu()));
  document.addEventListener("keydown", (e) => { if (e.key === "Escape" && !menu.hidden) { closeMenu(); menuBtn.focus(); } });
  document.addEventListener("pointerdown", (e) => {
    if (!menu.hidden && !menu.contains(e.target) && !menuBtn.contains(e.target)) closeMenu();
  });
  $$("[data-sheet]", menu).forEach((a) => a.addEventListener("click", (e) => { e.preventDefault(); showSheet(a.dataset.sheet); }));
  $("[data-replay]", menu).addEventListener("click", () => { closeMenu(); replayIntro(); });

  /* Dialogs
     showModal() makes the rest of the page inert and Escape closes the dialog. Focus goes to the first control
     inside, and back to the control that opened it when the dialog closes. */
  const openers = new WeakMap();
  function openDialog(id) {
    closeMenu();
    const d = document.getElementById(id);
    if (!d.open) {
      openers.set(d, document.activeElement);
      d.showModal();
    }
    return d;
  }
  $$("[data-open]").forEach((a) => a.addEventListener("click", (e) => { e.preventDefault(); openDialog(a.dataset.open); }));
  $$("dialog").forEach((d) => {
    // a click on the backdrop closes a dialog, except the full screen results view, which has no backdrop to click.
    // The press must also have started on the backdrop, so dragging a text selection out of a field does not close it,
    // and a dialog marked busy (an upload in progress) ignores stray backdrop clicks.
    let pressedBackdrop = false;
    if (!d.classList.contains("results")) {
      d.addEventListener("pointerdown", (e) => { pressedBackdrop = e.target === d; });
      d.addEventListener("click", (e) => { if (e.target === d && pressedBackdrop && !d.dataset.busy) d.close(); pressedBackdrop = false; });
    }
    $$("[data-close]", d).forEach((b) => b.addEventListener("click", () => d.close()));
    d.addEventListener("close", () => {
      const from = openers.get(d);
      openers.delete(d);
      if (!from || from === document.body || !from.isConnected) return;
      const target = menu.contains(from) ? menuBtn : from; // the menu closes when a dialog opens
      if (typeof target.focus === "function") target.focus({ preventScroll: true });
    });
  });

  window.ssUI = {
    toast,
    setScene,
    openDialog,
    closeMenu,
    showSheet,
    refreshSheet: () => { if (!menu.hidden && sheetName) showSheet(sheetName); },
    current: () => current,
    scenes: SCENES,
    reduceMotion,
  };

  /* Boot */
  function start() {
    document.body.classList.remove("is-loading");
    window.__heroStarted = true;
    window.dispatchEvent(new CustomEvent("hero-start"));
    window.dispatchEvent(new CustomEvent("page-enter", { detail: { index: current, scene: SCENES[current], why: "boot" } }));
  }

  root.dataset.scene = SCENES[current].name;
  const fontsReady = document.fonts ? document.fonts.ready : Promise.resolve();
  Promise.race([fontsReady, new Promise((r) => setTimeout(r, 1500))]).then(() =>
    requestAnimationFrame(() => setTimeout(start, 150))
  );
})();
