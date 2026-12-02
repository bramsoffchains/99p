<p align="center"><img src="docs/logo.png" width="128" alt="99passwords logo"></p>

<p align="center">
  <a href="https://github.com/bramsoffchains/99p/actions/workflows/ci.yml"><img src="https://github.com/bramsoffchains/99p/actions/workflows/ci.yml/badge.svg" alt="CI"></a>
  <a href="https://github.com/bramsoffchains/99p/releases/latest"><img src="https://img.shields.io/github/v/release/bramsoffchains/99p" alt="Latest release"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-MIT-blue.svg" alt="License: MIT"></a>
  <img src="https://img.shields.io/badge/platform-macOS%2014%2B%20%7C%20Windows%2010%2B-lightgrey.svg" alt="Platform: macOS 14+, Windows 10+">
</p>

# 99passwords

> "I got 99passwords, but a breach ain't one."

A password manager for macOS and Windows whose vault lives **only on your
YubiKey**. No cloud, no account, no vault file on your computer. To unlock it you type your master
password and touch the key.

## Sneak peek

<p align="center">
  <img src="docs/screens/unlock.webp" height="220" alt="Unlock: the 99passwords panel asks you to touch your YubiKey">
  <img src="docs/screens/browse.webp" height="220" alt="Browse: the vault item list in the menu bar panel">
  <img src="docs/screens/fill.webp" height="220" alt="Fill: the 99passwords menu in a login field offers the saved login">
</p>

## Why

I started this after the recent 1Password breach. It made me ask why I had to
give my information to a company at all, and why a copy of my vault had to
sit on someone else's servers.

The main worry is simple: an encrypted vault that can be copied can be stolen
today and broken later. Quantum computers and AI-assisted attacks are making
that risk grow every year, and an encrypted file that leaks now could be
opened years from now. The safest vault is one that is never in the cloud and
never on a device's disk, so there is no copy sitting around to be stolen
and cracked later. To even get the encrypted data, someone needs your key in
hand, or code running on your computer while the key is plugged in.

Most people who care about security already own a YubiKey. It is built to
keep secrets safe, it has room for a password vault, and it keeps doing
everything else it already does for you. So 99passwords puts the vault there.

## What you get

- A menu bar app for macOS and a tray app for Windows (x64 and ARM64) to
  browse, search, add and edit logins, cards, secure notes and identities,
  with one-time (TOTP) codes and a password generator.
- A Chrome extension (Edge works too on Windows) that fills logins on the
  right site, through the app.
- Clone your vault to a second YubiKey, or export an encrypted backup file.
- CSV/JSON import and export, including plain or password-protected Bitwarden login JSON.
- Choose A/B or single-bank storage during setup or under **Settings → Vault
  storage**. A/B is the default and can recover from interrupted saves.
  Single bank increases the ciphertext limit from 23 KiB to 47 KiB, subject
  to available space on the key. Save an encrypted backup before changing
  modes.

## How it works

- Your vault is encrypted and stored in the YubiKey's memory, nowhere else.
- Opening it needs two things at once: your master password and a touch of
  the key. Someone with only one of them gets nothing.
- The YubiKey enforces the failed password limit. Choose 1–255 attempts
  during setup or when cloning to a fresh key. Setup defaults to 255.
- **Reset YubiKey PIV** erases the selected key's vault and other user PIV
  data. Verify any backups you need and type the key's serial as shown
  before erasing it. Setup can then start afresh.
- The vault is encrypted with ChaCha20-Poly1305, a widely used standard
  (RFC 8439) that also protects TLS 1.3 and WireGuard. It is fast and safe
  on any CPU.
- The app locks itself when you step away, lock or sleep the computer, or
  pull out the key, and clears copied passwords from the clipboard after 30 seconds.

The full technical design is in [`docs/SPEC.md`](docs/SPEC.md).

## Install

You need a Mac with macOS 14 or later and a YubiKey 5.

### 1. The app

Download `99passwords-…-macos-arm64.zip` from the
[latest release](https://github.com/bramsoffchains/99p/releases/latest)
(Apple silicon), unzip it and move `99passwords.app` into Applications. The
app is not signed with an Apple Developer ID, so the first time macOS blocks
it: open it once, then click **Open Anyway** in System Settings → Privacy &
Security. The release notes have the details.

Or build it from source, with Rust (stable) and the Xcode Command Line Tools
(Xcode itself is not needed):

```sh
git clone https://github.com/bramsoffchains/99p.git && cd 99p
macos/build-app.sh
open macos/build/99passwords.app
```

The app appears in the menu bar. Plug in your YubiKey and follow the setup.
**Setting up a YubiKey takes over its PIV application** (the smart card part
used for certificates): it gets a new PIN and management key that only
99passwords knows. Its other features, like OTP, FIDO2 and passkeys, keep
working as before. If you already use PIV certificates on a key, use another
one.

To have it start with your Mac, put `99passwords.app` in Applications and add
it in System Settings → General → Login Items.

### 1b. The app on Windows

You need Windows 10 or 11 (x64 or ARM64) and a YubiKey 5. Download
`99passwords-…-windows-x64.zip` or `…-windows-arm64.zip` from the
[latest release](https://github.com/bramsoffchains/99p/releases/latest), unzip
it somewhere that stays put (for example `%LOCALAPPDATA%\Programs\99passwords`)
and run `99passwords.exe`. It is not code-signed yet, so SmartScreen may warn
the first time: click **More info**, then **Run anyway**. The app lives in the
notification area (tray); click its icon to open the panel. Or build it from
source with Rust, the Visual Studio C++ build tools and the .NET 8 SDK:
`windows\build.ps1`. Details in [`windows/README.md`](windows/README.md).

To have it start with Windows, put a shortcut to `99passwords.exe` in
`shell:startup`.

### 2. The Chrome extension

The extension is only a bridge to the app: it stores nothing and never sees
your vault, only the one login it is filling. It asks the app for the login
of the site you are on and fills the form, so it is just a convenient way to
fill in logins and forms. Everything else happens in the app, which works
fine without it.

> A release on the Chrome Web Store is coming soon. Until then, load it by
> hand; it takes a minute.

1. Open `chrome://extensions` in Chrome (`edge://extensions` in Edge).
2. Turn on **Developer mode** (top right).
3. Click **Load unpacked** and pick the `extension` folder of this repository,
   or the unzipped `99passwords-extension-….zip` from the release (the
   Windows zip also holds it, in its `extension` folder).
4. Optional: click the puzzle icon in the toolbar and pin 99passwords.

That's it: the app connects Chrome to your vault by itself every time it
starts, so there is nothing else to set up. Keep the app running, unlock it,
and on a login page click the 99passwords icon in the field (or press
Cmd+Shift+L, Ctrl+Shift+L on Windows) to fill. Save an exact hostname
for standard HTTPS. For a non-default port, save the full HTTPS origin,
for example `https://example.com:8443`. Update every app that writes the vault
before using custom-port Websites.

More details: [`macos/README.md`](macos/README.md) and
[`windows/README.md`](windows/README.md) for the apps and
[`extension/README.md`](extension/README.md) for the extension.

## Repository layout

```
crates/
  core/     p99-core: model, TLV, crypto, container, PIV APDU client, A/B
            storage, session, merge, .99p and CSV/JSON export, TOTP, generator,
            MockYubiKey (in-memory YubiKey 5 used by the tests)
  pcsc/     p99-pcsc: PC/SC transport and removal watcher (macOS PCSC.framework,
            Windows WinSCard)
  ffi/      p99-ffi: plain C ABI (staticlib, and a DLL for Windows), include/p99.h
  cli/      99p: small admin CLI for a real YubiKey (info, piv-reset)
  bridge/   99p-bridge: Chrome native messaging host <-> app socket (named pipe
            on Windows)
macos/      the menu bar app (Swift package); BridgeServer/ is the app-side
            socket server for the browser bridge
windows/    the tray app (C# WPF over the C ABI); VaultKit/ wraps the C ABI and
            serves the browser bridge's named pipe
extension/  Chrome MV3 extension, vanilla JS, no npm dependencies (vendors Proton's field detection)
docs/       SPEC.md: format, crypto, protocol and threat model
scripts/    checks (run locally and in CI)
```

## Build and test

```sh
scripts/check.sh                                      # any OS: Rust, C header, dependency policy, extension
cargo test -p p99-pcsc && scripts/swift-tests.sh  # macOS only
scripts\check.ps1; windows\build.ps1               # Windows only
```

GitHub Actions runs the same checks on every push and pull request (Linux
macOS and Windows, with an ARM64 cross-build); tests that need a real
YubiKey are skipped there. Pushing a `v*`
tag builds the apps and the extension and publishes a release. See
[`CONTRIBUTING.md`](CONTRIBUTING.md).

## Contributing and security

- How to contribute: [`CONTRIBUTING.md`](CONTRIBUTING.md). Coding agents
  should read [`AGENTS.md`](AGENTS.md).
- Found a vulnerability? Please report it privately, see [`SECURITY.md`](SECURITY.md).
- Code of conduct: [`CODE_OF_CONDUCT.md`](CODE_OF_CONDUCT.md).

## License

MIT, see [`LICENSE`](LICENSE). The bundled EFF Large Wordlist
(`crates/core/data/eff_large_wordlist.txt`) is by the Electronic Frontier
Foundation under CC BY 3.0 US, see [`crates/core/data/README.md`](crates/core/data/README.md).
The extension's field detection (`extension/vendor/autofill.js`) is Proton
Pass's engine, based on Mozilla Fathom, under MPL-2.0, see
[`extension/vendor/README.md`](extension/vendor/README.md).
YubiKey is a trademark of Yubico AB; this project is not affiliated with Yubico.
