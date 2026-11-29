# AGENTS.md

Guidance for coding agents (and humans) working in this repository.

## What this is

99passwords: a macOS and Windows password manager whose encrypted vault is
stored only on a YubiKey 5 (PIV data objects). Rust core, C ABI, Swift menu
bar app, C# (WPF) Windows tray app, Chrome MV3 extension talking to the app
through a native messaging bridge.
`docs/SPEC.md` is the source of truth for formats, crypto and protocol.

## Layout

| Path | What | Language |
|---|---|---|
| `crates/core` | `p99-core`: model, TLV codec, crypto, container, PIV APDU client, A/B bank storage, session, merge, `.99p` / CSV / JSON, TOTP, generator, `MockYubiKey` | Rust |
| `crates/pcsc` | `p99-pcsc`: PC/SC transport (PCSC.framework on macOS, WinSCard on Windows), card removal watcher (stubs elsewhere) | Rust |
| `crates/ffi` | `p99-ffi`: hand-written C ABI (staticlib, and `p99_ffi.dll` for Windows); header `crates/ffi/include/p99.h` | Rust, C |
| `crates/cli` | `p99-cli`, binary `99p`: admin CLI (`info`, `piv-reset`) | Rust |
| `crates/bridge` | `p99-bridge`, binary `99p-bridge`: Chrome native messaging host, relays to the app's Unix socket (named pipe on Windows) | Rust |
| `macos/` | Swift package: `VaultKit` (Swift wrapper over the C ABI), `NinetyNinePasswords` (the app) | Swift |
| `macos/BridgeServer` | App-side socket server, peer check, message router, native host manifest | Swift |
| `windows/` | `VaultKit` (C# P/Invoke wrapper over the C ABI, named pipe bridge server, native host registration), `App` (WPF tray app), `Tests` (console test runner), `build.ps1` | C# |
| `extension/` | Chrome extension: `sw.js` service worker, `content.js` field UI, `page.js` fill, `lib.js` pure helpers | JS |
| `scripts/` | `check.sh` (all portable checks), `swift-tests.sh` (macOS), `check.ps1` (Windows) | sh, PowerShell |
| `.github/workflows/` | `ci.yml` (checks), `release.yml` (tag -> GitHub release) | YAML |

Data flow: Chrome tab -> `extension/sw.js` -> native messaging ->
`99p-bridge` -> Unix socket -> `BridgeServer` in the app -> `VaultKit` ->
C ABI -> `p99-core` -> `p99-pcsc` -> YubiKey.

## Commands

```sh
scripts/check.sh                      # build + all Rust tests, C header smoke test, dependency deny list, extension unit (+ e2e if playwright)
cargo test -p p99-core            # core only, fastest loop
cargo test -p p99-core --test session   # one integration test file
node --test extension/test/*.test.js  # extension unit tests
cargo build -p p99-bridge && node extension/e2e/run.js   # extension e2e (needs playwright)
# macOS only:
cargo test -p p99-pcsc
cargo build -p p99-ffi --release && scripts/swift-tests.sh
macos/build-app.sh                    # -> macos/build/99passwords.app
open macos/build/99passwords.app     # needs a YubiKey 5
# Windows only (PowerShell):
scripts\check.ps1                     # Rust (incl. WinSCard, named pipe bridge), C# tests, extension unit
windows\build.ps1 -Arch x64           # or arm64 -> windows\build\99passwords-<arch>\99passwords.exe
```

GitHub Actions (`.github/workflows/ci.yml`) runs these on Linux, macOS and
Windows (x64, plus an ARM64 cross-build)
for every push and PR. Still run `scripts/check.sh` before you finish, and
the macOS commands too if you changed Swift, `crates/pcsc` or `crates/ffi`,
and `scripts\check.ps1` if you changed `windows/`, `crates/pcsc`, `crates/ffi`
or `crates/bridge`; if you cannot, the macOS and Windows CI jobs cover them. Releases: add
`docs/releases/vX.Y.Z.md`, then push the tag `vX.Y.Z`
(`.github/workflows/release.yml`).

## Rules

- **Security first.** This handles passwords. Do not log, print or persist
  secrets. Keep secret buffers in the zeroizing types the core already uses
  (`secret.rs`). Nothing but the documented files may be written to disk
  (SPEC §1).
- **Minimal dependencies.** The core is offline by construction: no async
  runtime, no HTTP/TLS, no sockets, no proc-macros, no build scripts, no serde.
  `scripts/check.sh` fails on forbidden crates. Ask before adding any crate.
- **Format changes need the spec.** Any change to the on-card layout, payload
  TLV tags, crypto, `.99p`, FFI or bridge messages must update `docs/SPEC.md`
  and stay backward compatible with existing vaults, or bump the version
  explicitly.
- **C ABI.** `crates/ffi/include/p99.h` is hand-written; keep it in sync
  with `crates/ffi/src/lib.rs` and `windows/VaultKit/Native.cs`. The smoke test in `check.sh` compiles against it.
- **Tests use `MockYubiKey`.** Never require a real YubiKey for a test. The
  app has no demo mode; the mock is for tests only. Use
  `example.com` addresses and made-up names in fixtures.
- **Extension** stays vanilla JS with no npm dependencies and no popup. The
  one vendored file is `extension/vendor/autofill.js` (Proton's field
  detection, MPL-2.0); rebuild it with `extension/vendor/build.sh`, never edit it.
- Keep changes small and simple. Match the surrounding style (the code is not
  run through `cargo fmt`; do not reformat files you are not changing).
