// Pure detection logic: no browser APIs, so it can be tested in Node.
// Nothing returned in `event` or `findings` contains a password, token, email or card number.

const MULTI_SUFFIX = new Set(("co.uk org.uk ac.uk gov.uk co.in org.in net.in gov.in ac.in com.au net.au org.au co.nz co.jp or.jp ne.jp co.kr " +
  "com.br com.mx com.ar com.sg com.hk com.tw com.cn com.tr com.my com.ph co.za co.id co.th co.il com.sa com.eg com.ng com.pk com.bd " +
  "github.io gitlab.io vercel.app netlify.app pages.dev workers.dev web.app firebaseapp.com herokuapp.com onrender.com fly.dev " +
  "azurewebsites.net cloudfront.net blogspot.com appspot.com").split(" "));

const TRACKERS = new Set(("google-analytics.com googletagmanager.com doubleclick.net googlesyndication.com googleadservices.com facebook.net " +
  "facebook.com hotjar.com hotjar.io clarity.ms segment.io segment.com mixpanel.com amplitude.com fullstory.com heap.io heapanalytics.com " +
  "licdn.com criteo.com criteo.net taboola.com outbrain.com scorecardresearch.com quantserve.com adnxs.com rubiconproject.com pubmatic.com " +
  "openx.net adsrvr.org branch.io appsflyer.com nr-data.net mouseflow.com crazyegg.com tiktok.com bluekai.com demdex.net moatads.com " +
  "amazon-adsystem.com yandex.ru snapchat.com").split(" "));

const PAYMENTS = new Set(("stripe.com paypal.com braintreegateway.com braintree-api.com adyen.com razorpay.com squareup.com square.com " +
  "checkout.com worldpay.com authorize.net payu.in cashfree.com ccavenue.com shopifycs.com paytm.in").split(" "));

const JWT = /\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]*/;
const EMAIL = /^[^\s@]{1,64}@[^\s@]+\.[a-z]{2,}$/i;
const IPV4 = /^\d{1,3}(\.\d{1,3}){3}$/;

export function siteOf(host) {
  if (!host) return "";
  host = host.toLowerCase().replace(/\.$/, "");
  if (IPV4.test(host) || host.startsWith("[")) return host;
  const p = host.split(".");
  if (p.length <= 2) return host;
  return p.slice(MULTI_SUFFIX.has(p.slice(-2).join(".")) ? -3 : -2).join(".");
}

export function hostOf(url) {
  try { return new URL(url).hostname; } catch { return ""; }
}

export function isLocal(host) {
  if (/^(localhost|\[::1\])$/.test(host) || host.endsWith(".localhost") || host.endsWith(".local")) return true;
  if (!IPV4.test(host)) return false;
  const [a, b] = host.split(".").map(Number);
  return a === 127 || a === 10 || (a === 192 && b === 168) || (a === 172 && b >= 16 && b <= 31);
}

export const isTracker = (site) => TRACKERS.has(site);

export function safePath(pathname) {
  return pathname.split("/").map((s) => {
    let d = s;
    try { d = decodeURIComponent(s); } catch { /* keep as is */ }
    return d.includes("@") || JWT.test(d) || (d.length >= 20 && /\d/.test(d)) || d.length > 60 ? "…" : s;
  }).join("/").slice(0, 200);
}

const words = (name) => name.replace(/([a-z0-9])([A-Z])/g, "$1_$2").toLowerCase().split(/[^a-z0-9]+/).filter(Boolean);
const isFlag = (v) => v.length < 4 || /^(true|false|null|undefined|none)$/i.test(v);

function luhn(v) {
  const d = v.replace(/[ -]/g, "");
  if (!/^[2-6]\d{12,18}$/.test(d)) return false;
  let sum = 0;
  [...d].reverse().forEach((c, i) => { let n = +c; if (i % 2) { n *= 2; if (n > 9) n -= 9; } sum += n; });
  return sum % 10 === 0;
}

// What kind of sensitive value is this field? Returns null for ordinary fields.
export function classify(name, value) {
  const v = String(value ?? "").trim();
  if (!v) return null;
  const w = words(name);
  const last = (w[w.length - 1] || "").replace(/\d+$/, "");
  const joined = w.join("_");
  if (/^saml_?(response|request)$/.test(joined)) return v.length > 40 ? "saml" : null;
  if (/^(password|passwd|pwd|passphrase)$/.test(last) && !isFlag(v)) return "password";
  if (JWT.test(v)) return "jwt";
  if (/(^|_)(access_token|refresh_token|id_token|auth_token|client_secret|session_id|sessionid)$/.test(joined) && v.length >= 12) return "token";
  if (/card|(^|_)(cc|pan)(_|$)|number/.test(joined) && luhn(v)) return "card";
  if (EMAIL.test(v)) return "email";
  return null;
}

function flatten(value, name = "", out = [], depth = 0) {
  if (out.length >= 300 || depth > 6 || value == null) return out;
  if (typeof value === "object") {
    for (const [k, v] of Object.entries(value)) flatten(v, Array.isArray(value) ? name : k, out, depth + 1);
  } else out.push([name, String(value)]);
  return out;
}

// Accepts Chrome's webRequest requestBody. Returns { fields: [[name, value]], size }.
export function readBody(requestBody) {
  if (!requestBody) return { fields: [], size: 0 };
  if (requestBody.formData) {
    const fields = Object.entries(requestBody.formData).flatMap(([k, vs]) => vs.map((v) => [k, typeof v === "string" ? v : ""]));
    return { fields, size: fields.reduce((n, [k, v]) => n + k.length + v.length, 0) };
  }
  const parts = (requestBody.raw || []).filter((r) => r.bytes);
  const size = parts.reduce((n, r) => n + r.bytes.byteLength, 0);
  if (!size || size > 512 * 1024) return { fields: [], size };
  const all = new Uint8Array(size);
  let at = 0;
  for (const r of parts) { all.set(new Uint8Array(r.bytes), at); at += r.bytes.byteLength; }
  const text = new TextDecoder().decode(all).trim();
  try {
    if (/^[[{]/.test(text)) return { fields: flatten(JSON.parse(text)), size };
  } catch { return { fields: [], size }; }
  if (/^[\w.%+\-[\]]+=/.test(text) && !/\s/.test(text)) return { fields: [...new URLSearchParams(text)].slice(0, 300), size };
  return { fields: [], size };
}

const TEXT = {
  "password-http": ["high", "Password sent without encryption", (c) => `A password went to ${c.host} over plain HTTP. Anyone on the same network could read it.`, "Change that password, and anywhere else you use it. Avoid signing in on this site until it uses HTTPS."],
  "password-url": ["high", "Password put in a web address", (c) => `A password was part of a web address sent to ${c.host}. Addresses are saved in browser history and server logs.`, "Change that password, and tell the site's owner."],
  "password-other": ["medium", "Password sent to a different site", (c) => `${c.from} sent a password to ${c.host}. This is normal if the site uses a sign-in provider, but not otherwise.`, "Check that you recognise the receiving site. If you don't, change the password."],
  "token-http": ["high", "Sign-in token sent without encryption", (c) => `A sign-in token went to ${c.host} over plain HTTP. Someone who copies it could act as you.`, "Sign out of the site, which usually cancels the token."],
  "token-url-other": ["medium", "Sign-in token in an address sent to another site", (c) => `${c.from} put a sign-in token in a web address sent to ${c.host}, where it can end up in logs.`, "Fine for some sign-in flows. If you weren't signing in, sign out and back in."],
  "token-url": ["info", "Sign-in token in a web address", (c) => `${c.host} received a sign-in token in its web address. Addresses can be saved in history and logs.`, "Don't share links copied from this page."],
  "token-other": ["info", "Sign-in token sent to another site", (c) => `${c.from} sent a sign-in token to ${c.host}. Many sites do this to reach their own services.`, "Usually fine. Check that the receiving site makes sense."],
  "card-http": ["high", "Card number sent without encryption", (c) => `A card number went to ${c.host} over plain HTTP.`, "Contact your bank and ask about replacing the card."],
  "card-other": ["medium", "Card number sent to a site that isn't a known payment provider", (c) => `${c.from} sent a card number to ${c.host}, which isn't on our short list of payment providers.`, "If you don't recognise it, watch your statements and contact your bank."],
  "email-tracker": ["medium", "Email address shared with a tracker", (c) => `${c.from} sent an email address to ${c.host}, a known advertising or analytics service.`, "You can ask the site to stop, or use an email alias there."],
  "email-other": ["info", "Email address sent to another site", (c) => `${c.from} sent an email address to ${c.host}.`, "Common for sign-in, support and newsletter tools."],
  "big-upload": ["info", "Large upload to another site", (c) => `${c.from} sent ${c.mb} MB to ${c.host}.`, "Expected if you just uploaded a file."],
  "page-http": ["medium", "This page isn't encrypted", (c) => `${c.host} was loaded over plain HTTP, so others on the network could read or change it.`, "Don't type passwords or personal details here."],
  "page-ip": ["medium", "Address is a number, not a name", (c) => `This page is at ${c.host}. Real services rarely ask you to sign in at a numeric address.`, "Leave unless you know exactly what this is."],
  "page-punycode": ["medium", "Address uses look-alike characters", (c) => `The real address of this page is ${c.host}. Special characters can imitate a well-known site.`, "Check the address before you type anything."],
};

function finding(code, ctx) {
  const [severity, title, detail, advice] = TEXT[code];
  return { key: `${code}|${ctx.page}|${ctx.host}`, code, severity, title, detail: detail(ctx), advice, page: ctx.page, host: ctx.host, t: ctx.t };
}

// r: { url, method, type, initiator, pageHost, requestBody, authorization, t }
export function analyze(r) {
  const u = new URL(r.url);
  const host = u.hostname;
  const site = siteOf(host);
  const mainFrame = r.type === "main_frame";
  const fromHost = hostOf(r.initiator || "") || (mainFrame ? host : r.pageHost) || host;
  const from = siteOf(fromHost);
  const page = mainFrame ? site : siteOf(r.pageHost) || from;
  const other = from !== site;
  const plain = u.protocol === "http:" && !isLocal(host);
  const ctx = { host, from, page, t: r.t };
  const codes = new Set();
  const tokens = [];

  const { fields: bodyFields, size } = readBody(r.requestBody);
  const all = [...[...u.searchParams].map(([k, v]) => [k, v, "address"]), ...bodyFields.map(([k, v]) => [k, v, "body"])];
  if (r.authorization) {
    const m = /^(\w+)\s+(.+)$/.exec(r.authorization.trim());
    if (m && /^bearer$/i.test(m[1])) all.push([JWT.test(m[2]) ? "jwt" : "access_token", m[2], "header"]);
    else if (m && /^basic$/i.test(m[1]) && plain) codes.add("password-http");
  }

  for (const [name, value, where] of all) {
    const kind = classify(name, value);
    if (!kind) continue;
    if (kind === "password") {
      if (plain) codes.add("password-http");
      if (where === "address") codes.add("password-url");
      else if (other) codes.add("password-other");
    } else if (kind === "jwt" || kind === "token") {
      if (plain) codes.add("token-http");
      else if (where === "address") codes.add(other ? "token-url-other" : "token-url");
      else if (other) codes.add("token-other");
    } else if (kind === "card") {
      if (plain) codes.add("card-http");
      else if (other && !PAYMENTS.has(site)) codes.add("card-other");
    } else if (kind === "email" && other) codes.add(isTracker(site) ? "email-tracker" : "email-other");
    if (kind === "jwt") tokens.push({ kind: "jwt", value: JWT.exec(value)[0], where });
    if (kind === "saml") tokens.push({ kind: "saml", value, where });
  }
  if (other && size > 1024 * 1024) { ctx.mb = (size / 1048576).toFixed(1); codes.add("big-upload"); }
  if (mainFrame && !isLocal(host)) {
    if (IPV4.test(host) || host.startsWith("[")) codes.add("page-ip");
    if (/(^|\.)xn--/.test(host)) codes.add("page-punycode");
  }
  return {
    event: { t: r.t, page, from, host, site, path: safePath(u.pathname), method: r.method, type: r.type, other, tracker: other && isTracker(site), plain, size },
    findings: [...codes].map((c) => finding(c, ctx)),
    tokens: tokens.map((x) => ({ ...x, page, host, t: r.t })),
  };
}

// Only once a page has really loaded, so http addresses that redirect to https aren't flagged.
export function analyzeLoadedPage({ url, statusCode, t }) {
  const u = new URL(url);
  if (u.protocol !== "http:" || isLocal(u.hostname) || (statusCode >= 300 && statusCode < 400)) return [];
  return [finding("page-http", { host: u.hostname, page: siteOf(u.hostname), t })];
}
