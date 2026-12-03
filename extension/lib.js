// Pure helpers shared by the service worker and the injected page script.
// No DOM or chrome.* access here, so it can be unit-tested with `node --test`.
"use strict";

const P99 = (() => {
  const MAX_FAVICON = 8 * 1024;

  // Host and origin for a tab URL, or null for anything that is not a web page.
  function siteFromUrl(url) {
    let u;
    try { u = new URL(url); } catch { return null; }
    if (u.protocol !== "https:" || u.port === "0" || u.username || u.password || u.hostname.endsWith(".")) return null;
    const host = u.hostname.toLowerCase();
    if (!host) return null;
    return { host, origin: u.origin };
  }

  // Legacy apps omit the origin in replies. That is safe only on port 443.
  function sameOrigin(reply, site) {
    return reply.origin === site.origin ||
      (reply.origin === undefined && site.origin === `https://${site.host}`);
  }

  // What to do with one form found by Proton's detection (vendor/autofill.js).
  // form: { type: "login"|"register"|"password-change"|"recovery"|"noop",
  // fields: [{ type, sub }] in DOM order }. Returns the fill mode ("login",
  // "signup", "change", "totp", "identity" or null) and field indexes.
  function plan(form) {
    const idx = pred => form.fields.map((f, i) => (pred(f) ? i : -1)).filter(i => i >= 0);
    const current = idx(f => f.type === "password");
    const fresh = idx(f => f.type === "new-password");
    const otp = idx(f => f.type === "otp");
    const users = idx(f => f.type === "username" || f.type === "email");
    const hidden = idx(f => f.type === "username-hidden");
    const identity = form.fields.map((f, i) => ({ i, key: f.type === "email" ? "email" : SUB_KEYS[f.sub] }))
      .filter(x => x.key);
    let mode = null;
    if (form.type === "register") mode = "signup";
    else if (form.type === "password-change") mode = "change";
    else if (form.type === "login") mode = "login";
    else if (form.type === "noop") {
      // Fields outside a recognised form: go by what they are.
      if (fresh.length) mode = "signup";
      else if (current.length) mode = "login";
      else if (otp.length) mode = "totp";
      else if (identity.length >= 2 || (identity.length === 1 && identity[0].key === "email")) mode = "identity";
    }
    if ((mode === "login" || mode === null) && !current.length && !fresh.length && !otp.length &&
        users.some(i => form.fields[i].type === "username")) mode = "username";
    const pws = mode === "signup" ? [...current, ...fresh].sort((a, b) => a - b)
      : mode === "login" ? [...current, ...fresh].slice(0, 1) : mode === "change" ? current.slice(0, 1) : [];
    // The username is the last one before the password (login), else the first.
    const before = users.filter(i => !pws.length || i < pws[0]);
    let user = null;
    if (mode === "signup") user = users.length ? users[0] : null;
    else if (mode === "username") user = users.find(i => form.fields[i].type === "username") ?? null;
    else if (mode === "login" || mode === "change") user = before.length ? before[before.length - 1] : users.length ? users[0] : null;
    return {
      mode, passwords: pws, otp: otp.length ? otp[0] : null,
      username: user, hiddenUsername: user === null && mode && hidden.length ? hidden[0] : null,
      identity,
    };
  }

  // ---- Identity (name, email, phone, address) autofill ----

  // Autocomplete tokens (WHATWG) to identity keys.
  const AC_KEYS = {
    "given-name": "given", "family-name": "family", "name": "name", "email": "email", "tel": "tel",
    "tel-national": "tel", "street-address": "street", "address-line1": "line1", "address-line2": "line2",
    "address-level2": "city", "postal-code": "postcode", "address-level1": "region",
    "country": "country", "country-name": "country",
  };
  // Proton identity field subtypes to identity keys.
  const SUB_KEYS = {
    "id:fullname": "name", "id:firstname": "given", "id:lastname": "family", "id:email": "email",
    "id:tel": "tel", "id:address": "street", "id:city": "city", "id:zipcode": "postcode",
    "id:state": "region", "id:country": "country",
  };
  // Fallback for the fields Proton does not type (select, textarea, address
  // line 2, placeholder-only labels): name/id/placeholder/label hints, most
  // specific first.
  const HINTS = [
    ["email", /e-?mail/],
    ["given", /first.?name|given.?name|fname|prenom|vorname/],
    ["family", /last.?name|family.?name|surname|lname|nom.?de.?famille|nachname/],
    ["line2", /address.?(line)?.?2|addr.?2|apartment|suite/],
    ["line1", /address.?(line)?.?1|addr.?1/],
    ["postcode", /zip|postal|post.?code|postcode|plz/],
    ["city", /city|town|locality|ville/],
    ["region", /state|province|region|county/],
    ["country", /country|pays/],
    ["street", /street|address|adresse/],
    ["tel", /phone|mobile|^tel/],
    ["name", /full.?name|^name$|your.?name/],
  ];

  // f: { type, autocomplete, name, id, placeholder, label }. Returns a key or null.
  function identityKey(f) {
    if (["password", "hidden", "search", "number", "date", "url"].includes(f.type)) return null;
    const tokens = (f.autocomplete || "").toLowerCase().split(/\s+/);
    for (const t of tokens) if (AC_KEYS[t]) return AC_KEYS[t];
    if (tokens.some(t => ["username", "one-time-code", "new-password", "current-password"].includes(t))) return null;
    if (f.type === "email") return "email";
    if (f.type === "tel") return "tel";
    const h = [f.name, f.id, f.placeholder, f.label].map(x => (x || "").toLowerCase().trim());
    for (const [key, re] of HINTS) if (h.some(x => re.test(x))) return key;
    return null;
  }

  // id: { first_name, last_name, email, phone, street, city, postcode, region, country }.
  function identityValue(id, key) {
    const lines = (id.street || "").split("\n").map(l => l.trim()).filter(Boolean);
    switch (key) {
      case "given": return id.first_name || null;
      case "family": return id.last_name || null;
      case "name": return [id.first_name, id.last_name].filter(Boolean).join(" ") || null;
      case "email": return id.email || null;
      case "tel": return id.phone || null;
      case "street": return lines.join(", ") || null;
      case "line1": return lines[0] || null;
      case "line2": return lines.slice(1).join(", ") || null;
      case "city": return id.city || null;
      case "postcode": return id.postcode || null;
      case "region": return id.region || null;
      case "country": return id.country || null;
      default: return null;
    }
  }

  // entryId: the login the user picked in the field dropdown (the app checks
  // it matches the host, then fills without showing the panel).
  // password: "Save new login" sends what the user typed (signup mode only).
  function fillRequest(reqId, mode, site, username, faviconPng, entryId, password) {
    const m = { v: 1, type: "fill_request", req_id: reqId, mode, host: site.host, origin: site.origin };
    if (isEntryId(entryId)) m.entry_id = entryId;
    if (mode === "signup" && typeof password === "string" && password && password.length <= 1024) m.password = password;
    if (username) m.username = username;
    if (faviconPng) m.favicon_png = faviconPng;
    return m;
  }

  // Create Login's password changed before "Fill & Save": the new password,
  // only for this request and host.
  function acceptPreview(msg, reqId, site) {
    const ok = msg && msg.v === 1 && msg.type === "fill_preview" && msg.req_id === reqId && msg.host === site.host && sameOrigin(msg, site) &&
      typeof msg.password === "string" && msg.password && msg.password.length <= 1024;
    return ok ? msg.password : null;
  }

  // A reply is only used if it answers this request for this host.
  function acceptFill(reply, reqId, site) {
    return !!reply && reply.v === 1 && reply.type === "fill" && reply.req_id === reqId && reply.host === site.host && sameOrigin(reply, site);
  }

  // "Does the vault have a login for this host?" Reveals nothing else, and
  // the app answers false while locked.
  function hasMatchRequest(reqId, site) {
    return { v: 1, type: "has_match", req_id: reqId, host: site.host, origin: site.origin };
  }

  const isEntryId = id => typeof id === "string" && /^[0-9]{1,20}$/.test(id);
  const MAX_LOGINS = 20;

  // logins: names and usernames only (no secrets), for the field dropdown.
  function acceptHasMatch(reply, reqId, site) {
    if (!reply || reply.v !== 1 || reply.type !== "has_match" || reply.req_id !== reqId || !sameOrigin(reply, site)) {
      return { match: false, locked: false, ok: false, logins: [], identities: [] };
    }
    const str = (v, n) => typeof v === "string" && v ? v.slice(0, n) : null;
    const logins = (Array.isArray(reply.logins) ? reply.logins : [])
      .filter(l => l && isEntryId(l.id) && str(l.name, 200))
      .slice(0, MAX_LOGINS)
      .map(l => ({ id: l.id, name: str(l.name, 200), username: str(l.username, 200) }));
    // identities: names only (the full name), for identity fields.
    const identities = (Array.isArray(reply.identities) ? reply.identities : [])
      .filter(l => l && isEntryId(l.id) && str(l.name, 200))
      .slice(0, MAX_LOGINS)
      .map(l => ({ id: l.id, name: str(l.name, 200) }));
    return { match: reply.match === true, locked: reply.locked === true, ok: true, logins, identities };
  }

  // "Generate a strong password": the app generates it with its own
  // generator settings; the reply must answer this request.
  function generateRequest(reqId) {
    return { v: 1, type: "generate", req_id: reqId };
  }
  function acceptGenerate(reply, reqId) {
    const ok = reply && reply.v === 1 && reply.type === "generate" && reply.req_id === reqId &&
      typeof reply.password === "string" && reply.password && reply.password.length <= 1024;
    return ok ? reply.password : null;
  }

  function base64(bytes) {
    let s = "";
    for (let i = 0; i < bytes.length; i += 0x8000) s += String.fromCharCode(...bytes.subarray(i, i + 0x8000));
    return btoa(s);
  }

  // PNG signature and 32x32 IHDR (SPEC §10).
  function isFaviconPng(bytes) {
    if (bytes.length < 24 || bytes.length > MAX_FAVICON) return false;
    const sig = [0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a];
    if (!sig.every((b, i) => bytes[i] === b)) return false;
    const dv = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
    return dv.getUint32(16) === 32 && dv.getUint32(20) === 32;
  }

  return { siteFromUrl, plan, identityKey, identityValue, fillRequest, acceptFill, acceptPreview,
    hasMatchRequest, acceptHasMatch, isEntryId, generateRequest, acceptGenerate, base64, isFaviconPng, MAX_FAVICON };
})();

if (typeof module !== "undefined") module.exports = P99;
