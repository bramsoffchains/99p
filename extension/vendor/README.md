# vendor/autofill.js

Proton Pass's form and field detection engine, bundled into one classic
script so the extension keeps no build step and no npm dependencies.

- Source: the npm packages `@protontech/autofill`, `@protontech/fathom` (Proton's
  fork of [Mozilla Fathom](https://github.com/mozilla/fathom)) and
  `@protontech/ml-inference`, version `0.0.42001045`. They hold the rules,
  the features and the trained random-forest models Proton Pass uses.
- License: MPL-2.0 ([LICENSE-MPL-2.0.txt](LICENSE-MPL-2.0.txt)). It covers
  `autofill.js`; the rest of the extension stays MIT. The original sources
  are the npm packages above.
- `autofill-entry.js` is our adapter: it runs the engine and exposes
  `P99Detect.run()` (forms, form types, field types). `page.js` maps that to
  fills through `P99.plan` in `lib.js`.
- Rebuild (pinned versions, reproducible): `extension/vendor/build.sh`. Do not
  edit `autofill.js` by hand. To update, change `VERSION` in `build.sh`,
  rebuild and run `scripts/check.sh`.

The bundle makes no network requests and uses no `chrome.*` APIs. It reads
the page's DOM, and like Proton Pass it sets the `data-protonpass-form`
attribute on groups of fields outside a `<form>` and honours
`data-protonpass-ignore`.
