# 99passwords Chrome extension

Vanilla JS, no npm dependencies, no popup. All UI is the menu bar app's panel.
Field detection is Proton Pass's engine, vendored as one file in
[`vendor/`](vendor/README.md) (MPL-2.0).

- `sw.js`: service worker. Takes host and origin from `tab.url`, asks the app
  over native messaging (`app.99passwords.bridge`), fills the answer into the
  top frame if it is still on the same origin, then drops it. Also asks the app
  `has_match` for the active tab and paints a red dot on the toolbar icon when
  the unlocked vault has a login for the site.
- `lib.js`: pure helpers (URL to site, what to fill in a detected form, message checks).
- `page.js`: finds fields with `vendor/autofill.js` (login, signup, change
  password, one-time code and identity forms, inside or outside `<form>`) and
  fills them. A visible password field the engine misses still gets a login fill.
- `content.js`: the 99passwords icon in login and identity fields (on focus or hover) and a dropdown under the
  field: the site's saved logins by name and username (pick one with the mouse
  or arrow keys and Enter to fill it), "Generate a strong password" (fills it at once, then opens Create Login to save it) on
  signup forms, or your identities by full name on name, email, phone and address fields. Clicking the field icon
  opens the full menu: logins, Generate, Save new login (sends what you typed
  to the app's Create Login) and Open 99passwords.
- `icons/`: the app logo (cropped from `macos/AppIcon.icns`).

Trigger: field icon, toolbar icon or Cmd+Shift+L (change it at `chrome://extensions/shortcuts`).

Load it unpacked from this folder at `chrome://extensions` (it asks for access
to all sites, for the field icon and the toolbar dot). The `key` in
`manifest.json` pins the extension id to `bjppeeoihhidakjbpmbpmhcddcebiieg`
wherever the folder lives (it is the e2e test key in `e2e/test-key.txt`; the
extension is never packed with a private key). The app allows that id and writes the native host manifest for
it at launch.

Tests: `node --test extension/test/*.test.js`. Detection on sample pages in
Chromium: `node extension/e2e/detect.js`. End-to-end in Chromium, with the
real bridge and a fake app: `cargo build -p p99-bridge && node extension/e2e/run.js`.
