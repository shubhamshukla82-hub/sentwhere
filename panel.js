import { eventsSince, allFindings, setDismissed, clearAll } from "./src/store.js";
import { siteOf, hostOf } from "./src/detect.js";
import { facts, summarize, answer, prompt, HEADLINE, SYSTEM } from "./src/summary.js";

const $ = (id) => document.getElementById(id);
const DAY = 864e5;
let page = "", events = [], findings = [], tokens = [], view = "site", scope = "site", last = "";

// All text is set with textContent: addresses and names come from websites.
function el(tag, props = {}, ...kids) {
  const e = document.createElement(tag);
  for (const [k, v] of Object.entries(props)) k === "class" ? (e.className = v) : k.startsWith("on") ? e.addEventListener(k.slice(2), v) : (e[k] = v);
  e.append(...kids.filter((x) => x != null));
  return e;
}
const time = (t) => new Date(t).toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" });
const when = (t) => new Date(t).toLocaleString([], { day: "numeric", month: "short", hour: "2-digit", minute: "2-digit" });
const times = (c) => (c === 1 ? "1 request" : `${c} requests`);

async function load(force) {
  const [tab] = await chrome.tabs.query({ active: true, lastFocusedWindow: true });
  const url = tab?.url || "";
  if (/^https?:/.test(url)) page = siteOf(hostOf(url));
  else if (!url.startsWith(location.origin)) page = "";
  [events, findings, { tokens = [] }] = await Promise.all([eventsSince(Date.now() - DAY), allFindings(), chrome.storage.session.get("tokens")]);
  const stamp = JSON.stringify([page, events.length, events.at(-1)?.id, findings.map((f) => [f.key, f.count, f.dismissed]), tokens.map((t) => t.id + t.t)]);
  if (force || stamp !== last) { last = stamp; render(); }
}

const current = (p = page) => facts(events, findings.filter((f) => f.t > Date.now() - DAY), p);

function render() {
  if (view === "site") renderSite();
  if (view === "history") renderHistory();
  if (view === "tokens") renderTokens();
}

function findingItem(f) {
  return el("article", { class: `item ${f.severity}` },
    el("h3", { textContent: f.title }), el("p", { textContent: f.detail }), el("p", { class: "muted", textContent: f.advice }),
    el("div", { class: "foot" }, el("span", { class: "muted", textContent: `${f.count > 1 ? `${f.count} times, last ` : ""}${when(f.t)}` }),
      el("button", { class: "quiet", type: "button", textContent: "This is expected", onclick: async () => { await setDismissed(f.key, true); load(true); } })));
}

function renderSite() {
  const box = $("site");
  if (!page) {
    const elsewhere = current("").findings.filter((f) => f.severity !== "info");
    box.replaceChildren(el("div", { class: "verdict" }, el("strong", { textContent: "Open a website to check it" }), el("p", { textContent: "SentWhere watches pages as you visit them and explains where your data goes." })),
      ...(elsewhere.length ? [el("h2", { textContent: "Alerts from the last 24 hours" }), ...elsewhere.map(findingItem)] : []));
    return;
  }
  const f = current();
  const alerts = f.findings.filter((x) => x.severity !== "info"), notes = f.findings.filter((x) => x.severity === "info");
  const hidden = findings.filter((x) => x.dismissed && x.page === page);
  box.replaceChildren(...[
    el("div", { class: `verdict ${f.level}` }, el("span", { class: "host", textContent: page }), el("strong", { textContent: HEADLINE[f.level] }), el("p", { textContent: summarize(f) })),
    alerts.length ? el("h2", { textContent: "Needs your attention" }) : null, ...alerts.map(findingItem),
    f.others.length ? el("h2", { textContent: "Other sites contacted" }) : null,
    f.others.length ? el("ul", { class: "sites" }, ...f.others.slice(0, 15).map(([s, c]) => el("li", {}, el("span", { textContent: s + (f.trackers.includes(s) ? " (tracker)" : "") }), el("span", { textContent: times(c) })))) : null,
    f.others.length > 15 ? el("p", { class: "muted", textContent: `And ${f.others.length - 15} more in History.` }) : null,
    notes.length ? el("h2", { textContent: "Good to know" }) : null, ...notes.map(findingItem),
    hidden.length ? el("button", { class: "quiet", type: "button", textContent: `Show ${hidden.length} marked as expected`, onclick: async () => { for (const h of hidden) await setDismissed(h.key, false); load(true); } }) : null,
  ].filter(Boolean));
}

function renderHistory() {
  const q = $("filter").value.trim().toLowerCase();
  const found = events.filter((e) => (!$("only-other").checked || e.other) && (!q || `${e.page} ${e.host}${e.path}`.toLowerCase().includes(q))).reverse();
  $("history-count").textContent = found.length ? `${times(found.length)} in the last 24 hours${found.length > 200 ? ", showing the newest 200" : ""}` : "No matching requests in the last 24 hours.";
  $("rows").replaceChildren(...found.slice(0, 200).map((e) => el("div", { class: "row" }, el("b", { textContent: e.host }), document.createTextNode(e.path),
    el("div", { class: "meta", textContent: [time(e.t), e.method, e.type.replace(/_/g, " "), e.page !== e.site ? `from ${e.page}` : "", e.tracker ? "tracker" : "", e.plain ? "not encrypted" : ""].filter(Boolean).join(" · ") }))));
}

function renderTokens() {
  $("token-list").replaceChildren(...(tokens.length ? tokens.map((t) => el("div", { class: "item" },
    el("h3", { textContent: t.kind === "saml" ? "SAML message" : "JWT" }), el("p", { class: "muted", textContent: `${t.page} to ${t.host}, in the ${t.where}, ${when(t.t)}` }),
    el("button", { type: "button", textContent: "Inspect", onclick: () => openDebugger(t.id) }))) : [el("p", { textContent: "No tokens seen yet. Sign in to a site, or paste one below." })]));
}
const openDebugger = (id) => chrome.tabs.create({ url: chrome.runtime.getURL(`debugger/index.html${id ? `#t=${id}` : ""}`) });

// ---------- Ask ----------
const AI = { expectedInputs: [{ type: "text", languages: ["en"] }], expectedOutputs: [{ type: "text", languages: ["en"] }] };
let ai = "unavailable";
async function checkAi() {
  // Chrome can take a while to answer, or never answer, so don't leave the user waiting.
  const slow = new Promise((r) => setTimeout(r, 4000, "unavailable"));
  try { ai = "LanguageModel" in self ? await Promise.race([LanguageModel.availability(AI), slow]) : "unavailable"; } catch { ai = "unavailable"; }
  const text = {
    available: "Answers come from Chrome's on-device AI. Nothing you ask leaves this device.",
    downloading: "Chrome is downloading its on-device AI. Built-in answers are used until it's ready.",
    downloadable: "Using built-in answers. Chrome can also run an AI model on this device; it's a large download and needs about 22 GB free.",
    unavailable: "Using built-in answers. Chrome's on-device AI isn't available right now.",
  }[ai];
  $("ai-status").replaceChildren(el("p", { textContent: text }), ...(ai === "downloadable" ? [el("button", { type: "button", textContent: "Turn on on-device AI", onclick: enableAi })] : []));
}
async function enableAi() {
  const p = el("p", { textContent: "Starting the download…" });
  $("ai-status").replaceChildren(p);
  try {
    const s = await LanguageModel.create({ ...AI, monitor: (m) => m.addEventListener("downloadprogress", (e) => { p.textContent = `Downloading: ${Math.round(e.loaded * 100)}%`; }) });
    s.destroy();
    checkAi();
  } catch (e) { p.textContent = `Chrome couldn't set up on-device AI (${e.message}). Built-in answers still work.`; }
}
async function ask(question) {
  await load();
  if (scope === "site" && !page) { $("chat").append(el("p", { class: "q", textContent: question }), el("p", { class: "a", textContent: "Open a website first, or switch to Everything today." })); return; }
  const f = current(scope === "site" ? page : "");
  const a = el("p", { class: "a", textContent: "Looking…" }), by = el("p", { class: "muted" });
  $("chat").append(el("p", { class: "q", textContent: question }), a, by);
  by.scrollIntoView({ block: "nearest" });
  if (ai === "available" && f.total) {
    let s;
    try {
      s = await LanguageModel.create({ ...AI, initialPrompts: [{ role: "system", content: SYSTEM }] });
      a.textContent = (await s.prompt(prompt(question, f), { signal: AbortSignal.timeout(45000) })).trim();
      by.textContent = `On-device AI, can be wrong. Verdict from SentWhere rules: ${HEADLINE[f.level]}.`;
      return;
    } catch (e) { console.warn("On-device AI failed", e); } finally { s?.destroy(); }
  }
  a.textContent = answer(question, f);
  by.textContent = "Built-in answer";
}

// ---------- Controls ----------
const tabs = [...document.querySelectorAll("[role=tab]")];
function show(tab) {
  for (const t of tabs) { const on = t === tab; t.setAttribute("aria-selected", on); t.tabIndex = on ? 0 : -1; $(t.getAttribute("aria-controls")).hidden = !on; }
  view = tab.getAttribute("aria-controls");
  if (view === "ask") checkAi();
  load(true).catch(console.error);
}
tabs.forEach((t, i) => {
  t.addEventListener("click", () => show(t));
  t.addEventListener("keydown", (e) => { const d = { ArrowRight: 1, ArrowLeft: -1 }[e.key]; if (d) { const n = tabs.at((i + d) % tabs.length); show(n); n.focus(); } });
});
$("filter").addEventListener("input", renderHistory);
$("only-other").addEventListener("change", renderHistory);
$("open-debugger").addEventListener("click", () => openDebugger());
for (const s of ["site", "all"]) $(`scope-${s}`).addEventListener("click", () => { scope = s; for (const x of ["site", "all"]) $(`scope-${x}`).setAttribute("aria-pressed", x === s); });
$("chips").addEventListener("click", (e) => e.target.matches("button") && ask(e.target.textContent));
$("ask-form").addEventListener("submit", (e) => { e.preventDefault(); const q = $("question").value.trim(); if (q) { $("question").value = ""; ask(q); } });

const s = await chrome.storage.local.get({ agreed: false, paused: false, keepTokens: true });
const showApp = () => { $("welcome").hidden = s.agreed; $("app").hidden = !s.agreed; };
showApp();
$("agree").addEventListener("click", async () => { s.agreed = true; await chrome.storage.local.set({ agreed: true }); showApp(); load(true); });
const showPause = () => { $("pause").textContent = s.paused ? "Paused. Resume" : "Pause"; };
showPause();
$("pause").addEventListener("click", async () => { s.paused = !s.paused; await chrome.storage.local.set({ paused: s.paused }); showPause(); });
$("keep-tokens").checked = s.keepTokens;
$("keep-tokens").addEventListener("change", async (e) => {
  await chrome.storage.local.set({ keepTokens: e.target.checked });
  if (!e.target.checked) await chrome.storage.session.remove("tokens");
  load(true);
});
let armed;
$("clear").addEventListener("click", async (e) => {
  if (!armed) { e.target.textContent = "Click again to delete"; armed = setTimeout(() => { armed = null; e.target.textContent = "Delete all data"; }, 3000); return; }
  clearTimeout(armed); armed = null; e.target.textContent = "Delete all data";
  await Promise.all([clearAll(), chrome.storage.session.remove("tokens")]);
  $("chat").replaceChildren();
  load(true);
});
chrome.tabs.onActivated.addListener(() => load().catch(console.error));
document.addEventListener("visibilitychange", () => document.visibilityState === "visible" && load().catch(console.error));
await load(true);
setInterval(() => document.visibilityState === "visible" && load().catch(console.error), 1500);
