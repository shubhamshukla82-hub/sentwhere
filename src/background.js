import { analyze, analyzeLoadedPage, hostOf } from "./detect.js";
import { save, prune } from "./store.js";

const ALL = { urls: ["http://*/*", "https://*/*"] };
const MAX_TOKENS = 20;
const pages = new Map(); // tabId -> host of the page in that tab
let queue = { events: [], findings: [], tabs: new Map() }, timer, saves = 0;

// Listeners must be registered straight away, so events wait for settings instead.
const settings = { agreed: false, paused: false, keepTokens: true }; // nothing is recorded until agreed is true
const ready = chrome.storage.local.get(settings).then((s) => Object.assign(settings, s));
chrome.storage.onChanged.addListener((changes, area) => {
  if (area === "local") for (const k of Object.keys(settings)) if (changes[k]) settings[k] = changes[k].newValue;
});
chrome.sidePanel.setPanelBehavior({ openPanelOnActionClick: true }).catch(console.error);
chrome.runtime.onInstalled.addListener(() => prune().catch(console.error));
chrome.runtime.onStartup.addListener(() => prune().catch(console.error));

async function pageHost(tabId) {
  if (tabId < 0) return "";
  if (!pages.has(tabId)) pages.set(tabId, hostOf((await chrome.tabs.get(tabId).catch(() => null))?.url || ""));
  return pages.get(tabId);
}

async function handle(d, extra) {
  await ready;
  if (!settings.agreed || settings.paused || d.initiator?.startsWith("chrome-extension://")) return;
  const r = analyze({ url: d.url, method: d.method, type: d.type, initiator: d.initiator === "null" ? "" : d.initiator, pageHost: await pageHost(d.tabId), t: Date.now(), ...extra });
  if (extra.requestBody !== undefined) queue.events.push(r.event);
  add(r.findings, d.tabId);
  if (settings.keepTokens && r.tokens.length) keepTokens(r.tokens);
  flushSoon();
}

function add(findings, tabId) {
  for (const f of findings) { queue.findings.push(f); queue.tabs.set(f.key, tabId); }
}

function flushSoon() { timer ||= setTimeout(flush, 400); }

async function flush() {
  timer = null;
  const { events, findings, tabs } = queue;
  queue = { events: [], findings: [], tabs: new Map() };
  try {
    const fresh = await save(events, findings);
    for (const f of findings) {
      if (f.severity === "info") continue;
      const tabId = tabs.get(f.key);
      if (tabId >= 0) badge(tabId, f.severity);
      if (f.severity === "high" && fresh.includes(f.key)) {
        fresh.splice(fresh.indexOf(f.key), 1);
        chrome.notifications.create({ type: "basic", iconUrl: chrome.runtime.getURL("icons/128.png"), title: f.title, message: `${f.detail} ${f.advice}` });
      }
    }
    if (++saves % 200 === 0) await prune();
  } catch (e) { console.error("SentWhere could not save", e); }
}

const levels = new Map();
function badge(tabId, severity) {
  if (levels.get(tabId) === "high") return;
  levels.set(tabId, severity);
  chrome.action.setBadgeBackgroundColor({ tabId, color: severity === "high" ? "#c9302c" : "#a15c00" }).catch(() => {});
  chrome.action.setBadgeText({ tabId, text: "!" }).catch(() => {});
}

// Tokens live only in session storage: in memory, gone when the browser closes.
let tokenWork = Promise.resolve();
function keepTokens(found) {
  tokenWork = tokenWork.then(async () => {
    const { tokens = [] } = await chrome.storage.session.get("tokens");
    for (const f of found) {
      if (f.value.length > 200000) continue;
      const i = tokens.findIndex((x) => x.value === f.value);
      const old = i >= 0 ? tokens.splice(i, 1)[0] : null;
      tokens.unshift({ ...f, id: old?.id || crypto.randomUUID() });
    }
    await chrome.storage.session.set({ tokens: tokens.slice(0, MAX_TOKENS) });
  }).catch(console.error);
}

chrome.webRequest.onBeforeRequest.addListener((d) => {
  if (d.type === "main_frame") {
    pages.set(d.tabId, hostOf(d.url));
    levels.delete(d.tabId);
    chrome.action.setBadgeText({ tabId: d.tabId, text: "" }).catch(() => {});
  }
  handle(d, { requestBody: d.requestBody || null });
}, ALL, ["requestBody"]);

chrome.webRequest.onSendHeaders.addListener((d) => {
  const authorization = d.requestHeaders?.find((h) => h.name.toLowerCase() === "authorization")?.value;
  if (authorization) handle(d, { authorization });
}, ALL, ["requestHeaders", "extraHeaders"]);

chrome.webRequest.onCompleted.addListener(async (d) => {
  await ready;
  if (!settings.agreed || settings.paused) return;
  const found = analyzeLoadedPage({ url: d.url, statusCode: d.statusCode, t: Date.now() });
  if (found.length) { add(found, d.tabId); flushSoon(); }
}, { ...ALL, types: ["main_frame"] });

chrome.tabs.onRemoved.addListener((id) => { pages.delete(id); levels.delete(id); });
