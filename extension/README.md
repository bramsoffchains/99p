# 99passwords Chrome extension

Vanilla JS, no npm dependencies, no popup. All UI is the menu bar app's panel.
Field detection is Proton Pass's engine, vendored as one file in
[`vendor/`](vendor/README.md) (MPL-2.0).

- `sw.js` gets the browser-supplied sender URL and document ID for inline
  requests. Toolbar and browser shortcuts use the tab URL and bind to the
  top-frame document when probing it. The worker talks to the app over
  native messaging (`app.99passwords.bridge`) and targets that document for
  the reply. It also requests matches for the active site to set the toolbar dot.
- `lib.js`: pure helpers (URL to site, what to fill in a detected form, message checks).
- `page.js`: finds fields with `vendor/autofill.js` (login, signup, change
  password, one-time code and identity forms, inside or outside `<form>`) and
  fills eligible fields in the selected form. The fill checks the original URL,
  field ownership and types, and the form method and submission destinations.
  A declared cross-origin action or `formaction` prevents a fill. The same
  checks apply to generated passwords and previews.
- `content.js`: the 99passwords icon in login and identity fields (on focus or hover) and a dropdown under the
  field: the site's saved logins by name and username (pick one with the mouse
  or arrow keys and Enter to fill it), "Generate a strong password" (fills it at once, then opens Create Login to save it) on
  signup forms, or your identities by full name on name, email, phone and address fields. Clicking the field icon
  opens the full menu: logins, Generate, Save new login (sends what you typed
  to the app's Create Login) and Open 99passwords. Open shows the desktop
  panel on HTTPS pages, including pages on a non-default HTTPS port.
- `icons/`: the app logo (cropped from `macos/AppIcon.icns`).

Trigger: field icon, toolbar icon or Cmd+Shift+L (change it at `chrome://extensions/shortcuts`).

Load it unpacked from this folder at `chrome://extensions` or, on Windows,
`edge://extensions`. Update the desktop app from the same checkout, reload
the extension and refresh open login pages. The manifest requests access to
HTTPS sites for the inline controls and toolbar dot. Autofill itself uses
the top frame on HTTPS. For logins and one-time codes, save the exact
hostname for port 443 or the full origin for another port, such as
`https://example.com:8443`, in the entry's **Website** field. Hidden
**Bitwarden URI** fields do not grant fill access. On multi-step sign-ins,
choose the login on the username step, continue on the site, then choose
it again for the password. Add `www.` and subdomain variants separately.
The `key` in
`manifest.json` pins the extension id to `bjppeeoihhidakjbpmbpmhcddcebiieg`
wherever the folder lives (it is the e2e test key in `e2e/test-key.txt`; the
extension is never packed with a private key). The app allows that id and writes the native host manifest for
it at launch.

See the [v0.1.5 release notes](../docs/releases/v0.1.5.md).

Tests: `node --test extension/test/*.test.js`. Detection on sample pages in
Chromium: `node extension/e2e/detect.js`. End-to-end in Chromium, with the
real bridge and a fake app: `cargo build -p p99-bridge && node extension/e2e/run.js`.
