// Service worker: the only part of the extension that talks to the app.
// Host and origin always come from the browser (tab.url), never from the page.
"use strict";
importScripts("lib.js");

const HOST_NAME = "app.99passwords.bridge";
const TIMEOUT_MS = 3 * 60 * 1000; // the user may need to unlock and touch the key
const MATCH_TIMEOUT_MS = 8000; // the bridge may launch the app first

let port = null;
const pending = new Map(); // req_id -> { resolve, timer, type }
const previews = new Map(); // req_id -> fn(msg): fill_preview for a pending signup

function settle(reqId, reply) {
  const p = pending.get(reqId);
  if (!p) return;
  clearTimeout(p.timer);
  pending.delete(reqId);
  p.resolve(reply);
}

function getPort() {
  if (port) return port;
  port = chrome.runtime.connectNative(HOST_NAME);
  port.onMessage.addListener(msg => {
    if (msg && msg.type === "fill_preview") { const f = previews.get(msg.req_id); if (f) f(msg); }
    else if (msg && typeof msg.req_id === "string") settle(msg.req_id, msg);
    else if (msg && msg.type === "error") {
      for (const [id, p] of pending) {
        if (msg.code !== "unknown_type" || p.type === "open") settle(id, msg);
      }
    }
  });
  port.onDisconnect.addListener(() => {
    const err = chrome.runtime.lastError;
    // Chrome's reason (host not found, forbidden, crashed) is only visible here.
    if (err) console.warn("99passwords: native host:", err.message);
    port = null;
    for (const id of [...pending.keys()]) settle(id, { v: 1, type: "error", code: "disconnected", detail: err && err.message });
  });
  port.postMessage({ v: 1, type: "hello", ext_version: chrome.runtime.getManifest().version });
  return port;
}

function request(msg, timeoutMs = TIMEOUT_MS) {
  return new Promise(resolve => {
    const timer = setTimeout(() => {
      settle(msg.req_id, { v: 1, type: "error", req_id: msg.req_id, code: "timeout" });
      if (port && msg.type === "fill_request") port.postMessage({ v: 1, type: "cancel", req_id: msg.req_id });
    }, timeoutMs);
    pending.set(msg.req_id, { resolve, timer, type: msg.type });
    try { getPort().postMessage(msg); } catch (e) { settle(msg.req_id, { v: 1, type: "error", code: "disconnected" }); }
  });
}

async function openApp() {
  const reqId = crypto.randomUUID();
  const reply = await request({ v: 1, type: "open", req_id: reqId }, MATCH_TIMEOUT_MS);
  if (reply?.v === 1 && reply.type === "opened" && reply.req_id === reqId) return { ok: true };
  return { ok: false, update: reply?.code === "unknown_type" };
}

async function favicon(pageUrl) {
  try {
    const u = new URL(chrome.runtime.getURL("/_favicon/"));
    u.searchParams.set("pageUrl", pageUrl);
    u.searchParams.set("size", "32");
    const img = await createImageBitmap(await (await fetch(u)).blob());
    const canvas = new OffscreenCanvas(32, 32);
    canvas.getContext("2d").drawImage(img, 0, 0, 32, 32);
    const bytes = new Uint8Array(await (await canvas.convertToBlob({ type: "image/png" })).arrayBuffer());
    return P99.isFaviconPng(bytes) ? P99.base64(bytes) : null;
  } catch {
    return null;
  }
}

async function probeDocument(tabId, documentId, reqId, origin, force, selected) {
  const target = documentId ? { tabId, documentIds: [documentId] } : { tabId, frameIds: [0] };
  const [installed] = await chrome.scripting.executeScript({ target, files: ["vendor/autofill.js", "lib.js", "page.js"] });
  if (!installed || installed.frameId !== 0 || !installed.documentId) return null;
  const bound = { tabId, documentIds: [installed.documentId] };
  const [probed] = await chrome.scripting.executeScript({
    target: bound, func: (id, o, f, s) => __p99.probe(id, o, f, s), args: [reqId, origin, force || null, selected],
  });
  return probed?.result ? { bound, probe: probed.result } : null;
}

async function fillDocument(target, reqId, origin, credentials, final) {
  const [filled] = await chrome.scripting.executeScript({
    target, func: (id, o, c, f) => __p99.fill(id, o, c, f), args: [reqId, origin, credentials, final],
  });
  return filled?.result === true;
}

const busy = new Set(); // one request per tab at a time

async function startFill(tab, entryId, force, documentId, senderUrl, selection) {
  const site = tab && P99.siteFromUrl(senderUrl || tab.url);
  if (!site || busy.has(tab.id)) return;
  busy.add(tab.id);
  const reqId = selection || crypto.randomUUID();
  let target;
  let probe;
  let reply;
  let preview = Promise.resolve();
  try {
    const destination = await probeDocument(tab.id, documentId, reqId, site.origin, force, !!selection);
    if (!destination) return;
    ({ bound: target, probe } = destination);
    if (probe.mode === "identity" && site.origin !== `https://${site.host}`) return;

    if (force === "signup" && probe.mode === "signup") {
      const genId = crypto.randomUUID();
      const generated = await request(P99.generateRequest(genId), MATCH_TIMEOUT_MS);
      const password = P99.acceptGenerate(generated, genId);
      if (generated) generated.password = null;
      if (password) {
        if (!await fillDocument(target, reqId, site.origin, { password, signup: true }, false)) return;
        probe.password = password;
      }
    }
    if (probe.mode === "signup") {
      previews.set(reqId, msg => {
        const password = P99.acceptPreview(msg, reqId, site);
        msg.password = null;
        if (password) preview = preview.then(() =>
          fillDocument(target, reqId, site.origin, { password, signup: true }, false)).catch(() => {});
      });
    }

    reply = await request(P99.fillRequest(reqId, probe.mode, site, probe.username, await favicon(site.origin), entryId, probe.password));
    await preview;
    if (!P99.acceptFill(reply, reqId, site)) {
      if (reply?.type === "error") console.warn("99passwords:", reply.code);
      return;
    }
    await fillDocument(target, reqId, site.origin, {
      username: reply.username || null, password: probe.mode === "username" ? null : reply.password || null,
      totp: probe.mode === "username" ? null : reply.totp || null,
      identity: probe.mode === "identity" ? reply.identity || null : null, signup: probe.mode === "signup",
    }, true);
  } catch {
    // The tab or the specific document may have closed while the prompt was open.
  } finally {
    if (probe) probe.password = null;
    if (reply) reply.password = reply.totp = reply.username = reply.identity = null;
    previews.delete(reqId);
    if (target) await chrome.scripting.executeScript({
      target, func: id => __p99.cancel(id), args: [reqId],
    }).catch(() => {});
    busy.delete(tab.id);
    checkTab(tab.id, true);
  }
}

// Toolbar dot: red when the unlocked vault has a login for the tab's site.
const DEFAULT_ICON = { 16: "icons/16.png", 32: "icons/32.png" };
let dotIcon = null;

async function makeDotIcon() {
  const out = {};
  for (const size of [16, 32]) {
    const img = await createImageBitmap(await (await fetch(chrome.runtime.getURL(DEFAULT_ICON[size]))).blob());
    const c = new OffscreenCanvas(size, size);
    const g = c.getContext("2d");
    g.drawImage(img, 0, 0, size, size);
    const r = size * 0.19;
    g.beginPath();
    g.arc(size - r - size * 0.02, r + size * 0.02, r, 0, 2 * Math.PI);
    g.fillStyle = "#e5262b";
    g.fill();
    g.lineWidth = size / 16;
    g.strokeStyle = "#fff";
    g.stroke();
    out[size] = g.getImageData(0, 0, size, size);
  }
  return out;
}

const matchCache = new Map(); // origin -> { at, result }

async function hasMatch(site, fresh) {
  const hit = matchCache.get(site.origin);
  if (!fresh && hit && Date.now() - hit.at < 5000) return hit.result;
  const reqId = crypto.randomUUID();
  const result = P99.acceptHasMatch(await request(P99.hasMatchRequest(reqId, site), MATCH_TIMEOUT_MS), reqId, site);
  matchCache.set(site.origin, { at: Date.now(), result });
  return result;
}

async function setDot(tabId, on) {
  try {
    if (on) {
      dotIcon = dotIcon || await makeDotIcon();
      await chrome.action.setIcon({ tabId, imageData: dotIcon });
    } else {
      await chrome.action.setIcon({ tabId, path: DEFAULT_ICON });
    }
  } catch { /* tab closed */ }
}

async function checkTab(tabId, fresh = false, senderOrigin) {
  let tab;
  try { tab = await chrome.tabs.get(tabId); } catch { return { match: false, locked: false }; }
  const site = P99.siteFromUrl(tab.url);
  if (senderOrigin && site?.origin !== senderOrigin) return { match: false, locked: false };
  if (!site) { setDot(tabId, false); return { match: false, locked: false }; }
  const r = await hasMatch(site, fresh);
  // Only paint if the tab is still on that site.
  const now = await chrome.tabs.get(tabId).catch(() => null);
  const still = now && P99.siteFromUrl(now.url);
  if (still && still.origin === site.origin) {
    setDot(tabId, r.match);
    return r;
  }
  return { match: false, locked: false };
}

chrome.tabs.onActivated.addListener(({ tabId }) => { checkTab(tabId); });
chrome.tabs.onUpdated.addListener((tabId, info, tab) => {
  if (info.url) setDot(tabId, false);
  if (info.status === "complete" && tab.active) checkTab(tabId);
});
// Coming back to Chrome (e.g. after unlocking in the menu bar): look again.
chrome.windows.onFocusChanged.addListener(async winId => {
  if (winId === chrome.windows.WINDOW_ID_NONE) return;
  const [tab] = await chrome.tabs.query({ active: true, windowId: winId });
  if (tab) checkTab(tab.id, true);
});

chrome.action.onClicked.addListener(tab => { startFill(tab); });
chrome.commands.onCommand.addListener((cmd, tab) => { if (cmd === "fill") startFill(tab); });
// From content.js in the top frame: the host always comes from sender.tab.url.
chrome.runtime.onMessage.addListener((msg, sender, sendResponse) => {
  if (sender.id !== chrome.runtime.id || !sender.tab || sender.frameId !== 0 || !msg) return;
  if (msg.type === "p99_fill") {
    if (!sender.documentId || !sender.url) return;
    const selection = typeof msg.selection === "string" && /^[0-9a-f-]{36}$/.test(msg.selection) ? msg.selection : undefined;
    startFill(sender.tab, P99.isEntryId(msg.entry_id) ? msg.entry_id : undefined,
      ["signup", "save", "identity"].includes(msg.mode) ? msg.mode : undefined, sender.documentId, sender.url, selection);
  }
  if (msg.type === "p99_open" && sender.documentId && sender.url?.startsWith("https://")) {
    openApp().then(sendResponse);
    return true;
  }
  if (msg.type === "p99_has_match") {
    const site = P99.siteFromUrl(sender.url);
    if (!site || !sender.documentId) return;
    checkTab(sender.tab.id, false, site.origin).then(r => sendResponse({ match: r.match, locked: r.locked, logins: r.logins || [], identities: r.identities || [] }));
    return true;
  }
});
