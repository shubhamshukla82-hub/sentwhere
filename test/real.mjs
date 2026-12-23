// Visits public pages in a throwaway profile and lists what would be flagged. Usage: node test/real.mjs url...
import { spawn } from "node:child_process"; import { mkdtempSync, rmSync } from "node:fs"; import { tmpdir } from "node:os"; import { join, resolve } from "node:path";
const tmp = mkdtempSync(join(tmpdir(), "real-")), sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const c = spawn(process.env.CHROME || "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome", ["--headless=new", "--remote-debugging-pipe", "--enable-unsafe-extension-debugging", `--user-data-dir=${tmp}`, "--no-first-run", "about:blank"], { stdio: ["ignore", "ignore", "ignore", "pipe", "pipe"] });
let q = 0, b = ""; const w = new Map(); c.stdio[4].on("data", (d) => { b += d; let i; while ((i = b.indexOf("\0")) >= 0) { const m = JSON.parse(b.slice(0, i)); b = b.slice(i + 1); if (m.id) { w.get(m.id)(m); w.delete(m.id); } } });
const cdp = (method, params = {}, sessionId) => new Promise((ok) => { w.set(++q, (m) => m.error ? (console.log(method, m.error.message), ok({})) : ok(m.result)); c.stdio[3].write(JSON.stringify({ id: q, method, params, sessionId }) + "\0"); });
const end = () => { c.kill("SIGKILL"); setTimeout(() => { rmSync(tmp, { recursive: true, force: true, maxRetries: 3 }); process.exit(); }, 400); }; setTimeout(end, 50000);
const { id } = await cdp("Extensions.loadUnpacked", { path: process.env.EXT || resolve(import.meta.dirname, "..") }); await sleep(500);
const { targetId } = await cdp("Target.createTarget", { url: `chrome-extension://${id}/panel.html` }); const { sessionId } = await cdp("Target.attachToTarget", { targetId, flatten: true }); await sleep(500);
const js = async (expression) => (await cdp("Runtime.evaluate", { expression, awaitPromise: true, returnByValue: true }, sessionId)).result?.value;
await js("chrome.storage.local.set({agreed:true})"); await sleep(300);
const urls = process.argv.slice(2); for (let i = 0; i < urls.length; i += 4) { const t = await Promise.all(urls.slice(i, i + 4).map((url) => cdp("Target.createTarget", { url }))); await sleep(8000); await Promise.all(t.map((x) => cdp("Target.closeTarget", x))); }
await sleep(800);
const r = JSON.parse(await js("(async()=>{const m=await import('/src/store.js');return JSON.stringify([await m.eventsSince(0),await m.allFindings()])})()"));
const by = {}; for (const e of r[0]) { (by[e.page] ||= [0, new Set()])[0]++; if (e.tracker) by[e.page][1].add(e.site); }
console.log("requests/trackers:", Object.entries(by).map(([k, v]) => `${k} ${v[0]}/${v[1].size}`).join(", ")); for (const f of r[1]) console.log(f.severity.toUpperCase(), f.page, "|", f.code, "|", f.host, "x" + f.count); if (!r[1].length) console.log("no findings"); end();
