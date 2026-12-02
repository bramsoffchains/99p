"use strict";
const test = require("node:test");
const assert = require("node:assert");
const P99 = require("../lib.js");

const f = (type, extra = {}) => ({ type, autocomplete: "", name: "", id: "", visible: true, value: "", ...extra });

test("siteFromUrl takes host and origin, web pages only", () => {
  assert.deepStrictEqual(P99.siteFromUrl("https://GitHub.com/login?x=1"), { host: "github.com", origin: "https://github.com" });
  assert.deepStrictEqual(P99.siteFromUrl("https://example.com:443/"), { host: "example.com", origin: "https://example.com" });
  assert.deepStrictEqual(P99.siteFromUrl("https://example.com:8443/login"), { host: "example.com", origin: "https://example.com:8443" });
  for (const u of ["https://example.com./", "http://example.com/", "https://example.com:0/",
    "https://user:pw@example.com/", "chrome://settings", "file:///etc/passwd",
    "javascript:alert(1)", "data:text/html,x", "not a url"]) {
    assert.strictEqual(P99.siteFromUrl(u), null, u);
  }
});

const form = (type, ...fields) => ({ type, fields: fields.map(t => { const [type, sub] = t.split("/"); return { type, sub: sub || null }; }) });

test("plan: login fills the username before the first password", () => {
  const p = P99.plan(form("login", "email", "username", "password"));
  assert.deepStrictEqual(p, { mode: "login", passwords: [2], otp: null, username: 1, hiddenUsername: null, identity: [{ i: 0, key: "email" }] });
  // Two-step login: only a hidden username next to the password.
  assert.strictEqual(P99.plan(form("login", "username-hidden", "password")).hiddenUsername, 0);
});

test("plan: signup fills every password field", () => {
  const p = P99.plan(form("register", "identity/id:firstname", "email", "new-password", "new-password"));
  assert.strictEqual(p.mode, "signup");
  assert.deepStrictEqual(p.passwords, [2, 3]);
  assert.strictEqual(p.username, 1);
  assert.deepStrictEqual(p.identity, [{ i: 0, key: "given" }, { i: 1, key: "email" }]);
  // New password fields outside a recognised form are a signup too.
  assert.strictEqual(P99.plan(form("noop", "email", "new-password")).mode, "signup");
});

test("plan: change password fills only the current password", () => {
  const p = P99.plan(form("password-change", "password", "new-password", "new-password"));
  assert.deepStrictEqual([p.mode, p.passwords], ["change", [0]]);
});

test("plan: codes, identities and nothing", () => {
  assert.deepStrictEqual([P99.plan(form("noop", "otp")).mode, P99.plan(form("noop", "otp")).otp], ["totp", 0]);
  const id = P99.plan(form("noop", "identity/id:fullname", "email", "identity/id:zipcode", "identity/id:org"));
  assert.strictEqual(id.mode, "identity");
  assert.strictEqual(id.username, null);
  assert.deepStrictEqual(id.identity.map(x => x.key), ["name", "email", "postcode"]);
  assert.strictEqual(P99.plan(form("noop", "email")).mode, "identity"); // a lone email (newsletter) fills from an identity
  assert.strictEqual(P99.plan(form("recovery", "email")).mode, null);
  assert.strictEqual(P99.plan(form("recovery", "email")).username, null);
});

test("fillRequest and acceptFill", () => {
  const site = { host: "github.com", origin: "https://github.com" };
  assert.deepStrictEqual(P99.fillRequest("r1", "login", site, null, null),
    { v: 1, type: "fill_request", req_id: "r1", mode: "login", host: "github.com", origin: "https://github.com" });
  assert.strictEqual(P99.fillRequest("r1", "signup", site, "a", "AAA").favicon_png, "AAA");
  const ok = { v: 1, type: "fill", req_id: "r1", host: "github.com", password: "x" };
  assert.ok(P99.acceptFill(ok, "r1", P99.siteFromUrl("https://github.com")));
  assert.ok(!P99.acceptFill({ ...ok, req_id: "r2" }, "r1", P99.siteFromUrl("https://github.com")));
  assert.ok(!P99.acceptFill({ ...ok, host: "github.com.evil.net" }, "r1", P99.siteFromUrl("https://github.com")));
  assert.ok(!P99.acceptFill({ ...ok, type: "cancel" }, "r1", P99.siteFromUrl("https://github.com")));
  assert.ok(!P99.acceptFill(null, "r1", P99.siteFromUrl("https://github.com")));
});

test("isFaviconPng checks signature, 32x32 and size", () => {
  const png = new Uint8Array(64);
  png.set([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a, 0, 0, 0, 13, 0x49, 0x48, 0x44, 0x52, 0, 0, 0, 32, 0, 0, 0, 32]);
  assert.ok(P99.isFaviconPng(png));
  const big = png.slice(); big[19] = 64;
  assert.ok(!P99.isFaviconPng(big));
  const bad = png.slice(); bad[0] = 0;
  assert.ok(!P99.isFaviconPng(bad));
  const huge = new Uint8Array(P99.MAX_FAVICON + 1); huge.set(png.subarray(0, 24));
  assert.ok(!P99.isFaviconPng(huge));
  assert.strictEqual(P99.base64(new Uint8Array([104, 105])), "aGk=");
});

test("has_match: request carries the site; reply must answer it", () => {
  const site = P99.siteFromUrl("https://github.com");
  assert.deepStrictEqual(P99.hasMatchRequest("m1", site), { v: 1, type: "has_match", req_id: "m1", host: "github.com", origin: site.origin });
  assert.deepStrictEqual(P99.acceptHasMatch({ v: 1, type: "has_match", req_id: "m1", match: true, locked: false }, "m1", site),
    { match: true, locked: false, ok: true, logins: [], identities: [] });
  const r = P99.acceptHasMatch({ v: 1, type: "has_match", req_id: "m1", match: true, logins: [
    { id: "12", name: "GitHub", username: "alice", password: "leak" }, { id: "x", name: "bad id" },
    { id: "13", name: "" }, { id: "14", name: "Work" }] }, "m1", site);
  assert.deepStrictEqual(r.logins, [{ id: "12", name: "GitHub", username: "alice" }, { id: "14", name: "Work", username: null }]);
  const ids = P99.acceptHasMatch({ v: 1, type: "has_match", req_id: "m1", identities: [
    { id: "20", name: "Ada Lovelace", email: "ada@example.com" }, { id: "y", name: "bad id" }, { id: "21", name: "" }] }, "m1", site);
  assert.deepStrictEqual(ids.identities, [{ id: "20", name: "Ada Lovelace" }]);
  assert.strictEqual(P99.fillRequest("r1", "identity", { host: "a.com", origin: "https://a.com" }, null, null, "20").entry_id, "20");
  assert.strictEqual(P99.fillRequest("r1", "login", { host: "a.com", origin: "https://a.com" }, null, null, "12").entry_id, "12");
  assert.strictEqual(P99.fillRequest("r1", "login", { host: "a.com", origin: "https://a.com" }, null, null, "1; x").entry_id, undefined);
  assert.strictEqual(P99.acceptHasMatch({ v: 1, type: "has_match", req_id: "other", match: true }, "m1", site).match, false);
  assert.strictEqual(P99.acceptHasMatch({ v: 1, type: "has_match", req_id: "m1", match: "yes" }, "m1", site).match, false);
  assert.strictEqual(P99.acceptHasMatch({ v: 1, type: "error", code: "app_unavailable" }, "m1", site).ok, false);
  assert.strictEqual(P99.acceptHasMatch(null, "m1", site).ok, false);
});

test("identityKey (fallback for fields Proton leaves untyped): autocomplete, then hints", () => {
  assert.strictEqual(P99.identityKey(f("text", { autocomplete: "shipping given-name" })), "given");
  assert.strictEqual(P99.identityKey(f("text", { autocomplete: "section-a billing address-level2" })), "city");
  assert.strictEqual(P99.identityKey(f("text", { name: "billing_zip" })), "postcode");
  assert.strictEqual(P99.identityKey(f("text", { placeholder: "Last name" })), "family");
  assert.strictEqual(P99.identityKey(f("text", { label: "Email address" })), "email");
  assert.strictEqual(P99.identityKey(f("tel")), "tel");
  assert.strictEqual(P99.identityKey(f("select-one", { id: "country" })), "country");
  assert.strictEqual(P99.identityKey(f("text", { autocomplete: "username", name: "email" })), null);
  assert.strictEqual(P99.identityKey(f("password", { name: "email" })), null);
  assert.strictEqual(P99.identityKey(f("text", { name: "q" })), null);
});

test("identityValue: names and address lines", () => {
  const id = { first_name: "Ada", last_name: "Lovelace", street: "1 Analytical Way\nFlat 2", country: "GB" };
  assert.strictEqual(P99.identityValue(id, "name"), "Ada Lovelace");
  assert.strictEqual(P99.identityValue(id, "line1"), "1 Analytical Way");
  assert.strictEqual(P99.identityValue(id, "line2"), "Flat 2");
  assert.strictEqual(P99.identityValue(id, "street"), "1 Analytical Way, Flat 2");
  assert.strictEqual(P99.identityValue(id, "tel"), null);
});

test("fillRequest sends a typed password only for signup (Save new login)", () => {
  const site = { host: "a.com", origin: "https://a.com" };
  assert.strictEqual(P99.fillRequest("r1", "signup", site, "u", null, undefined, "typed").password, "typed");
  assert.strictEqual(P99.fillRequest("r1", "login", site, "u", null, undefined, "typed").password, undefined);
});

test("generate: the app's password, only if it answers this request", () => {
  assert.deepStrictEqual(P99.generateRequest("g1"), { v: 1, type: "generate", req_id: "g1" });
  assert.strictEqual(P99.acceptGenerate({ v: 1, type: "generate", req_id: "g1", password: "Pw-1" }, "g1"), "Pw-1");
  assert.strictEqual(P99.acceptGenerate({ v: 1, type: "generate", req_id: "other", password: "Pw-1" }, "g1"), null);
  assert.strictEqual(P99.acceptGenerate({ v: 1, type: "generate", req_id: "g1", password: "" }, "g1"), null);
  assert.strictEqual(P99.acceptGenerate({ v: 1, type: "error", code: "unavailable" }, "g1"), null);
  assert.strictEqual(P99.acceptGenerate(null, "g1"), null);
});

test("fill_preview: Create Login's new password, only for this request and host", () => {
  const m = { v: 1, type: "fill_preview", req_id: "r1", host: "a.com", password: "Pw-2" };
  assert.strictEqual(P99.acceptPreview(m, "r1", P99.siteFromUrl("https://a.com")), "Pw-2");
  assert.strictEqual(P99.acceptPreview(m, "r2", P99.siteFromUrl("https://a.com")), null);
  assert.strictEqual(P99.acceptPreview(m, "r1", P99.siteFromUrl("https://b.com")), null);
  assert.strictEqual(P99.acceptPreview({ ...m, type: "fill" }, "r1", P99.siteFromUrl("https://a.com")), null);
  assert.strictEqual(P99.acceptPreview({ ...m, password: "" }, "r1", P99.siteFromUrl("https://a.com")), null);
  assert.strictEqual(P99.acceptPreview(null, "r1", P99.siteFromUrl("https://a.com")), null);
});

test("non-default ports require the exact origin on every reply", () => {
  const site = P99.siteFromUrl("https://example.com:8443");
  const base = { v: 1, req_id: "test", host: site.host, password: "fixture", match: true };
  for (const origin of [undefined, "https://example.com", "https://example.com:8444", site.origin]) {
    const correct = origin === site.origin;
    assert.equal(P99.acceptFill({ ...base, origin, type: "fill" }, "test", site), correct);
    assert.equal(P99.acceptPreview({ ...base, origin, type: "fill_preview" }, "test", site), correct ? "fixture" : null);
    assert.equal(P99.acceptHasMatch({ ...base, origin, type: "has_match" }, "test", site).match, correct);
  }
});
