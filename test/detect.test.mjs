import test from "node:test";
import assert from "node:assert/strict";
import { analyze, analyzeLoadedPage, classify, siteOf, safePath, isLocal } from "../src/detect.js";
import { facts, summarize, answer, prompt } from "../src/summary.js";
const enc = (o) => ({ raw: [{ bytes: new TextEncoder().encode(typeof o === "string" ? o : JSON.stringify(o)).buffer }] });
const JWT = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.c2lnbmF0dXJl";
const run = (o) => analyze({ method: "POST", type: "xmlhttprequest", initiator: "https://shop.example", pageHost: "shop.example", t: 1, ...o });
const codes = (o) => run(o).findings.map((f) => f.code).sort();

test("sites", () => {
  assert.equal(siteOf("a.b.example.co.uk"), "example.co.uk"); assert.equal(siteOf("api.example.com"), "example.com");
  assert.notEqual(siteOf("a.vercel.app"), siteOf("b.vercel.app")); assert.equal(siteOf("10.0.0.1"), "10.0.0.1");
  assert.ok(isLocal("127.0.0.1") && isLocal("192.168.1.4") && !isLocal("8.8.8.8") && !isLocal("172.40.0.1"));
});
test("field names", () => {
  for (const k of ["password", "user[password]", "newPassword", "password2", "login_pwd"]) assert.equal(classify(k, "hunter22"), "password", k);
  for (const [k, v] of [["forgotPassword", "true"], ["password_reset", "abcdefgh"], ["passwordless", "abcdefgh"], ["compass", "northwest"], ["password", ""]]) assert.notEqual(classify(k, v), "password", k);
  assert.equal(classify("cardNumber", "4242 4242 4242 4242"), "card"); assert.equal(classify("cardNumber", "4242424242424241"), null);
  assert.equal(classify("order_id", "4242424242424242"), null);
});
test("passwords", () => {
  assert.deepEqual(codes({ url: "https://shop.example/login", requestBody: { formData: { password: ["hunter22"] } } }), []);
  assert.deepEqual(codes({ url: "https://api.shop.example/login", requestBody: enc({ user: { password: "hunter22" } }) }), []);
  assert.deepEqual(codes({ url: "http://shop.example/login", initiator: "http://shop.example", requestBody: enc("u=a&password=hunter22") }), ["password-http"]);
  assert.deepEqual(codes({ url: "https://evil.example/c", requestBody: enc({ password: "hunter22" }) }), ["password-other"]);
  assert.deepEqual(codes({ url: "https://shop.example/login?password=hunter22" }), ["password-url"]);
  assert.deepEqual(codes({ url: "http://localhost:3000/login", initiator: "http://localhost:3000", requestBody: enc({ password: "hunter22" }) }), []);
});
test("tokens", () => {
  assert.deepEqual(codes({ url: "https://shop.example/a", authorization: `Bearer ${JWT}` }), []);
  assert.deepEqual(codes({ url: "https://api.other.example/a", authorization: `Bearer ${JWT}` }), ["token-other"]);
  assert.deepEqual(codes({ url: "http://shop.example/a", authorization: "Bearer opaque-token-123456" }), ["token-http"]);
  assert.deepEqual(codes({ url: `https://other.example/?id_token=${JWT}` }), ["token-url-other"]);
  assert.deepEqual(codes({ url: `https://shop.example/?t=${JWT}` }), ["token-url"]);
  assert.equal(run({ url: "https://shop.example/a", authorization: `Bearer ${JWT}` }).tokens[0].value, JWT);
  assert.equal(run({ url: "https://sp.example/acs", requestBody: { formData: { SAMLResponse: ["P".repeat(80)] } } }).tokens[0].kind, "saml");
});
test("cards and email", () => {
  const card = enc({ card_number: "4242424242424242" });
  assert.deepEqual(codes({ url: "https://api.stripe.com/v1", requestBody: card }), []);
  assert.deepEqual(codes({ url: "https://skim.example/x", requestBody: card }), ["card-other"]);
  assert.deepEqual(codes({ url: "https://www.google-analytics.com/c?ep=a%40b.com" }), ["email-tracker"]);
});
test("pages", () => {
  const page = (url) => analyze({ url, method: "GET", type: "main_frame", t: 1 }).findings.map((f) => f.code);
  assert.deepEqual(page("https://example.com/"), []); assert.deepEqual(page("https://8.8.8.8/"), ["page-ip"]);
  assert.deepEqual(page("https://xn--pypal-4ve.com/"), ["page-punycode"]); assert.deepEqual(page("http://192.168.1.1/"), []);
  assert.equal(analyzeLoadedPage({ url: "http://a.com/", statusCode: 301, t: 1 }).length, 0);
  assert.equal(analyzeLoadedPage({ url: "http://a.com/", statusCode: 200, t: 1 }).length, 1);
});
test("secrets never reach history or the AI prompt", () => {
  const secrets = ["hunter22", JWT, "me@mail.com", "4242424242424242"];
  const r = run({ url: `http://bad.example/u/me@mail.com/${JWT}?password=hunter22&t=${JWT}&e=me@mail.com`, requestBody: enc({ password: "hunter22", card_number: "4242424242424242" }), authorization: `Bearer ${JWT}` });
  const f = facts([r.event], r.findings.map((x) => ({ ...x, count: 1 })), "shop.example");
  const text = JSON.stringify([r.event, r.findings]) + prompt("what?", f) + summarize(f) + answer("password", f) + answer("token", f);
  for (const s of secrets) assert.ok(!text.includes(s), s);
  assert.equal(f.level, "high");
  assert.equal(safePath("/reset/abcdef1234567890abcdef"), "/reset/…");
});
test("odd input doesn't throw", () => {
  for (const b of [enc("{bad"), enc(""), {}, { raw: [{ file: "x" }] }, { formData: {} }, enc("[1,null,{\"a\":[]}]"), { error: "x" }]) run({ url: "https://x.example/%E0%A4%A", requestBody: b });
});
test("answers", () => {
  const r = run({ url: "https://evil.example/c", requestBody: enc({ password: "hunter22" }) });
  const f = facts([r.event], r.findings, "shop.example");
  assert.match(answer("Did my password leak?", f), /evil\.example/); assert.match(answer("Who got my data?", f), /evil\.example \(1 request\)/);
  const none = facts([], [], "x.com"); assert.match(answer("safe?", none), /Reload/);
  assert.match(answer("is this safe?", facts([{ page: "a", other: false }], [], "a")), /doesn't prove/);
});
