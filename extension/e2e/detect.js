// Field detection on realistic pages, in Chromium: vendor/autofill.js
// (Proton's engine) + lib.js + page.js, no app or bridge.
// Usage: node extension/e2e/detect.js
"use strict";
const fs = require("node:fs");
const path = require("node:path");
const assert = require("node:assert");
const { chromium } = require("playwright");

const EXT = path.resolve(__dirname, "..");
const SRC = ["vendor/autofill.js", "lib.js", "page.js"].map(f => fs.readFileSync(path.join(EXT, f), "utf8")).join("\n");

// Each page: html, then the expected roleOf for some fields (by id).
const PAGES = {
  login: [`<h1>Welcome back</h1><form><input id="u" name="fld1" placeholder="Email or phone">` +
    `<input id="p" type="password" name="fld2"><button>Sign in</button><a href="#">Forgot password?</a></form>`,
  { u: ["login", "username"], p: ["login", "password"] }],
  formless: [`<div><h2>Log in</h2><input id="u" placeholder="Username"><input id="p" type="password" placeholder="Password"><button>Log in</button></div>`,
    { u: ["login", "username"], p: ["login", "password"] }],
  signup: [`<h1>Create your account</h1><form><input id="fn" name="first_name" placeholder="First name"><input id="e" type="email" placeholder="Email">` +
    `<input id="p" type="password" placeholder="Password"><label><input type="checkbox"> I agree to the terms</label><button>Create account</button></form>`,
  { fn: ["signup", "identity"], e: ["signup", "username"], p: ["signup", "password"] }],
  change: [`<form><h2>Change password</h2><input id="a" type="password" placeholder="Current password">` +
    `<input id="b" type="password" placeholder="New password"><input id="c" type="password" placeholder="Confirm new password"><button>Update</button></form>`,
  { a: ["login", "password"], b: ["login", null] }],
  otp: [`<form><h2>Two-step verification</h2><p>Enter the 6-digit code from your app</p>` +
    `<input id="c" name="code" inputmode="numeric" autocomplete="one-time-code" maxlength="6"><button>Verify</button></form>`,
  { c: ["totp", "otp"] }],
  checkout: [`<form><h2>Shipping</h2><input id="n" name="fullname" placeholder="Full name"><input id="c" name="city" placeholder="City">` +
    `<input id="z" name="zip" placeholder="ZIP"><input id="t" type="tel" name="phone"><button>Continue</button></form>`,
  { n: ["identity", "identity"], z: ["identity", "identity"] }],
  search: [`<form><input id="q" type="search" name="q" placeholder="Search"><button>Go</button></form>`, { q: [null, null] }],
};

async function main() {
  const browser = await chromium.launch();
  try {
    const page = await browser.newPage();
    for (const [name, [html, want]] of Object.entries(PAGES)) {
      await page.setContent(`<!doctype html><body><header><a href="/">Example</a></header><main>${html}</main><footer>Example Inc.</footer></body>`);
      await page.addScriptTag({ content: SRC });
      const got = await page.evaluate(ids => Object.fromEntries(ids.map(id => {
        const r = __p99.roleOf(document.getElementById(id));
        return [id, [r.mode, r.role]];
      })), Object.keys(want));
      assert.deepStrictEqual(got, want, name);
    }
    console.log(`detect ok: ${Object.keys(PAGES).length} pages`);
  } finally {
    await browser.close();
  }
}

main().catch(e => { console.error(e); process.exit(1); });
