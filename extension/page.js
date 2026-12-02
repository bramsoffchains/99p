// Injected into the page's top frame (isolated world) by the service worker,
// or loaded as an optional content script. Finds fields with Proton's
// detection engine (vendor/autofill.js) and fills them.
"use strict";

if (!globalThis.__p99) {
  const visible = el => {
    const r = el.getBoundingClientRect();
    const st = getComputedStyle(el);
    return r.width > 0 && r.height > 0 && st.visibility !== "hidden" && st.display !== "none" && !el.disabled && !el.readOnly;
  };
  const labelOf = el => (el.labels && el.labels[0] ? el.labels[0].textContent : "") || el.getAttribute("aria-label") || "";
  const setAny = (el, value) => {
    if (el instanceof HTMLSelectElement) {
      const v = value.trim().toLowerCase();
      const opt = [...el.options].find(o => o.value.toLowerCase() === v || o.text.trim().toLowerCase() === v);
      if (!opt) return;
      el.value = opt.value;
    } else {
      // Use the native setter so frameworks (React etc.) notice the change.
      const proto = el instanceof HTMLTextAreaElement ? HTMLTextAreaElement.prototype : HTMLInputElement.prototype;
      Object.getOwnPropertyDescriptor(proto, "value").set.call(el, value);
    }
    el.dispatchEvent(new Event("input", { bubbles: true }));
    el.dispatchEvent(new Event("change", { bubbles: true }));
  };

  // Detection runs again when the page has changed (fields added or
  // removed) or after a second; hover and focus reuse the last result.
  let last = null;
  const stale = () => !last || Date.now() - last.at > 1000 ||
    last.n !== document.querySelectorAll("input, select, textarea").length ||
    last.forms.some(f => f.fields.some(x => !x.el.isConnected));
  const detect = () => {
    if (stale()) {
      const n = document.querySelectorAll("input, select, textarea").length;
      let forms = [];
      try { forms = globalThis.P99Detect ? P99Detect.run() : []; } catch { /* never break the page */ }
      last = { n, at: Date.now(), forms: forms.map(f => ({ ...f, plan: P99.plan(f) })) };
    }
    return last.forms;
  };
  const formOf = el => el && detect().find(f => f.fields.some(x => x.el === el));
  // A visible password field the engine did not type still gets a login fill.
  const bare = el => ({ form: el.form, type: "login", fields: [{ el, type: "password" }],
    plan: { mode: "login", passwords: [0], otp: null, username: null, hiddenUsername: null, identity: [] } });
  const usernameField = el => ["text", "email"].includes(el.type) && (
    (el.getAttribute("autocomplete") || "").toLowerCase().split(/\s+/).includes("username") ||
    [el.name, el.id, el.placeholder, labelOf(el)].some(s => /^user[ _-]?name$/i.test((s || "").trim()))
  );
  const looseForm = el => {
    if (!(el instanceof HTMLInputElement) || !visible(el)) return null;
    if (el.type === "password") return bare(el);
    if (!usernameField(el)) return null;
    const fields = [{ el, type: "username" }];
    return { form: el.form, type: "noop", fields, plan: P99.plan({ type: "noop", fields }) };
  };
  const targetOf = el => {
    const detected = formOf(el);
    if (detected?.plan.mode && !(detected.plan.mode === "identity" && usernameField(el))) return detected;
    return looseForm(el) || detected;
  };

  // The form to fill: the one holding the focused field, else the first
  // login, signup, change or code form, else an identity form.
  const targets = new Map();
  let selection;
  const formDestination = form => {
    if (!form) return "";
    const actions = [form.action, ...Array.from(form.elements)
      .filter(el => el.hasAttribute("formaction")).map(el => el.formAction)];
    return actions.every(action => {
      try { return new URL(action, location.href).origin === location.origin; }
      catch { return false; }
    }) ? JSON.stringify([form.method, actions]) : null;
  };
  const pick = () => {
    const el = document.activeElement;
    const own = targetOf(el);
    if (own && own.plan.mode) return own;
    const forms = detect();
    const pw = [...document.querySelectorAll("input[type=password]")].find(visible);
    return forms.find(f => ["login", "signup", "change", "totp", "username"].includes(f.plan.mode)) ||
      (pw && bare(pw)) ||
      [...document.querySelectorAll("input")].filter(usernameField).map(looseForm).find(Boolean) ||
      forms.find(f => f.plan.mode === "identity") || null;
  };
  const els = (f, list) => list.map(i => f.fields[i].el);

  // Identity fields of `f`: the engine's, then hints for the fields it left
  // untyped in the same form (selects, textareas, address line 2...).
  const identityTargets = f => {
    const out = f.plan.identity.map(({ i, key }) => ({ el: f.fields[i].el, key }));
    const typed = new Set(f.fields.map(x => x.el));
    const scope = f.form || document;
    for (const el of scope.querySelectorAll("input, select, textarea")) {
      if (typed.has(el) || !visible(el)) continue;
      if (["hidden", "submit", "button", "checkbox", "radio", "file", "image", "reset"].includes(el.type)) continue;
      const key = P99.identityKey({ type: el.type, autocomplete: el.getAttribute("autocomplete") || "", name: el.name,
        id: el.id, placeholder: el.placeholder || "", label: labelOf(el) });
      if (key) out.push({ el, key });
    }
    return out;
  };

  globalThis.__p99 = {
    // What the field is for: { mode, hasPassword, role: "username"|"password"|"otp"|"identity"|null }.
    // A change-password form reads as a login (fill the current password).
    roleOf(el) {
      const f = targetOf(el);
      if (!f) return { mode: null, hasPassword: false, role: null };
      const p = f.plan;
      const i = f.fields.findIndex(x => x.el === el);
      // An email field fills from an identity, except the username of a login.
      const email = i >= 0 && f.fields[i].type === "email" && !["login", "change", "username"].includes(p.mode);
      const role = email ? "identity" : i === p.username ? "username" : p.passwords.includes(i) ? "password" :
        i === p.otp ? "otp" : p.identity.some(x => x.i === i) ? "identity" : null;
      return { mode: p.mode === "change" ? "login" : p.mode, hasPassword: p.passwords.length > 0, role };
    },
    // force: "signup" (generate), "save" (save what was typed, password
    // included) or "identity" (fill an identity).
    select(id, field) {
      selection = { id, field, owner: field.form, type: field.type, url: location.href };
    },
    probe(id, origin, force, selected) {
      if (location.origin !== origin || document.prerendering) return null;
      let target;
      if (selected) {
        if (selection?.id !== id) return null;
        const { field, owner, type, url } = selection;
        selection = null;
        if (!field.isConnected || field.form !== owner || field.type !== type || location.href !== url) return null;
        target = targetOf(field);
      } else {
        target = pick();
      }
      if (!target?.plan.mode) return null;
      const destination = formDestination(target.form);
      if (destination === null) return null;
      const fields = [...new Set([...target.fields.map(f => f.el), ...identityTargets(target).map(f => f.el)])]
        .map(el => ({ el, owner: el.form, type: el.type }));
      targets.set(id, { target, destination, fields, url: location.href });
      const p = target.plan;
      const userEl = p && (p.username !== null ? target.fields[p.username].el : p.hiddenUsername !== null ? target.fields[p.hiddenUsername].el : null);
      const username = userEl && userEl.value ? userEl.value : null;
      if (force === "save") {
        const pw = p ? els(target, p.passwords).map(el => el.value).find(Boolean) || null : null;
        return { mode: "signup", username, password: pw };
      }
      if (force === "signup" && p && p.passwords.length && p.mode !== "change") return { mode: "signup", username };
      if (force === "identity" && p && p.identity.length) return { mode: "identity", username: null };
      const mode = p.mode === "login" && userEl && visible(userEl) && !els(target, p.passwords).some(visible) && p.otp === null
        ? "username" : p.mode === "change" ? "login" : p.mode;
      return { mode, username: mode === "identity" ? null : username };
    },
    cancel(id) { targets.delete(id); },
    fill(id, origin, creds, final) {
      const bound = targets.get(id);
      if (final) targets.delete(id);
      if (!bound || location.origin !== origin || location.href !== bound.url || document.prerendering) return false;
      const { target: f, destination, fields } = bound;
      const valid = () => location.href === bound.url && (!f.form || f.form.isConnected) && formDestination(f.form) === destination &&
        fields.every(({ el, owner, type }) => el.isConnected && el.form === owner && el.type === type);
      if (!valid()) return false;
      const write = (el, value) => {
        if (valid() && fields.some(field => field.el === el) && visible(el)) setAny(el, value);
      };
      const p = f.plan;
      if (creds.identity) {
        for (const { el, key } of identityTargets(f)) {
          const v = P99.identityValue(creds.identity, key);
          if (v && !el.value) write(el, v);
        }
        return true;
      }
      if (creds.username && p.username !== null && !f.fields[p.username].el.value) write(f.fields[p.username].el, creds.username);
      // A signup fills every password field of the form (password and confirmation).
      const all = f.fields.map((x, i) => i).filter(i => ["password", "new-password"].includes(f.fields[i].type));
      if (creds.password) for (const el of els(f, creds.signup ? all : p.passwords)) write(el, creds.password);
      if (creds.totp && p.otp !== null) write(f.fields[p.otp].el, creds.totp);
      return true;
    },
  };
}
