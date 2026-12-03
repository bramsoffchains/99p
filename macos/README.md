# 99passwords menu bar app

SwiftUI + AppKit, linked to the Rust core through `crates/ffi/` (C ABI, `p99.h`).
A Swift package, no Xcode project.

```sh
macos/build-app.sh                 # builds "macos/build/99passwords.app"
open macos/build/99passwords.app
```

To cross-build the Apple silicon app on a supported Intel Mac, run
`macos/build-app.sh arm64`. The build verifies both the app and the native
messaging helper are ARM64. CI uses the hosted Intel runner for the cross-build
and runs Swift tests on the host.

- Click the 99passwords icon in the menu bar to open the panel; right-click for Lock and Quit.
  The footer shows when the vault was last changed and how full the key is.
- With a YubiKey 5 plugged in, "Set up this YubiKey" then "Create vault" provisions it (slot 0x82, new
  PIN and PIV management key: use a key whose PIV application you don't need).
- Chrome: load `extension/` unpacked. The app writes the native host manifest at
  launch and the bridge lives in `Contents/MacOS/99p-bridge`. Click the
  extension icon (or Cmd+Shift+L) on a login page.
- The gear in the footer opens **Settings**: auto-lock, **Clone my YubiKey**
  (clone the vault to an empty second YubiKey, sync one that is behind),
  encrypted `.99p` backup files with an optional recovery key, and plaintext
  CSV/JSON import and export (written 0600 behind a warning).
- Every multi-APDU operation (unlock, save, clone, sync, import) runs in one
  PC/SC transaction per card, so other apps cannot interleave with it.
- Locks on: the lock button, idle time (5 min by default, set in Settings),
  sleep, screen lock, and YubiKey removal.
  Copied secrets are marked concealed and cleared after 30 s.
- Tests of the Swift wrapper and the bridge server: `cargo build -p p99-ffi --release && scripts/swift-tests.sh`.

## Vault storage

Choose **A/B** or **Single bank** on the **Create your vault** screen, or
unlock an existing vault and open **Settings → Vault storage**. Select the
new mode and click **Change storage mode** to write the change.

A/B is the default. It allows recovery from an interrupted save and holds
up to 23 KiB of ciphertext. Single bank holds up to 47 KiB, subject to
available key storage. An interrupted single-bank save can make the vault
unreadable. Save an encrypted backup before changing modes and keep the
YubiKey connected until the operation finishes. A vault that exceeds the
A/B layout stays in single-bank mode if you request A/B.
