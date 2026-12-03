# 99passwords for Windows

A tray app for Windows 10 and 11, on x64 and ARM64. It is the Windows twin of
the macOS menu bar app: the same Rust core through the same C ABI
(`crates/ffi/include/p99.h`, built as `p99_ffi.dll`), the YubiKey reached
through WinSCard (`crates/pcsc`), and the Chrome extension talking to it
through `99p-bridge.exe` over a named pipe.

| Path | What |
|---|---|
| `VaultKit/` | C# wrapper over the C ABI (`Native.cs` P/Invokes, `Vault.cs`), and the app side of the browser bridge: `Bridge/BridgeServer.cs` (named pipe server), `Bridge/Messages.cs` (SPEC §12.2), `Bridge/NativeHost.cs` (Chrome/Edge native messaging registration) |
| `App/` | The tray app (WPF, plus WinForms for the notification-area icon): `App.cs` (tray, single instance, bridge handler), `AppModel.cs` (state, a port of the Swift `AppModel`), `PanelWindow.cs`, `Views.cs`, `EditViews.cs` |
| `Tests/` | Console test runner (no NuGet): the C ABI over mock YubiKeys, bridge messages, the pipe server end to end through the real `99p-bridge.exe`, and the native host registration |
| `build.ps1` | Builds a self-contained app folder (and optionally a zip) for `x64` or `arm64` |

No NuGet packages: only the .NET 8 SDK and Windows.

## Build and run

You need Rust (stable, MSVC toolchain), the Visual Studio 2022 Build Tools
with the C++ workload (x64 and ARM64 tools) and the .NET 8 SDK.

```powershell
windows\build.ps1                 # this machine's architecture
windows\build.ps1 -Arch x64       # or -Arch arm64; cross-builds work both ways
windows\build.ps1 -Arch arm64 -Zip
windows\build\99passwords-arm64\99passwords.exe
```

The output folder holds `99passwords.exe` (self-contained, no .NET install
needed), `p99_ffi.dll`, `99p-bridge.exe` and `extension\` for Chrome's "Load
unpacked". It needs no installer and no admin rights: unzip it anywhere and
run it.

Tests:

```powershell
scripts\check.ps1                 # Rust workspace, dependency policy, C# tests, extension unit tests
cargo test -p p99-pcsc -- --ignored   # with a YubiKey plugged in (read-only)
```

For UI work, a debug build can run on in-memory YubiKeys (the core's
`MockYubiKey`, never in a release build): `cargo rustc -p p99-ffi --crate-type cdylib`,
`dotnet build windows\App`, then set `P99_MOCK=1` before starting
`windows\App\bin\Debug\net8.0-windows\99passwords.exe`. Demo passphrase:
"correct horse battery staple". Adding `P99_SNAPSHOT=<folder>` walks through
the screens, saves each as a PNG and quits.

## How it maps to the macOS app

| macOS | Windows |
|---|---|
| Menu bar item and floating panel | Notification-area icon and a borderless panel above it; it hides when it loses focus. Right-click the icon for Open, Lock, Quit |
| PCSC.framework | WinSCard (`winscard.dll`), same `p99-pcsc` API |
| Unix socket `~/Library/Application Support/99Passwords/bridge.sock`, peer uid check | Named pipe `\\.\pipe\99passwords-bridge-<user>`: the pipe's ACL admits only the current user, the app checks the client's user SID, and the bridge checks the server's (SPEC §12.1) |
| Native host manifest in `~/Library/Application Support/Google/Chrome/NativeMessagingHosts` | `%LOCALAPPDATA%\99Passwords\app.99passwords.bridge.json`, registered under `HKCU\Software\Google\Chrome\NativeMessagingHosts` and `HKCU\Software\Microsoft\Edge\NativeMessagingHosts`. The app rewrites both at launch |
| `open -b app.99passwords` from the bridge | The bridge starts `99passwords.exe --background` from its own folder |
| Locks on sleep, screen lock, session switch | Locks on suspend, workstation lock and remote/console disconnect |
| Clipboard cleared after 30 s | Same, and copied secrets are marked to stay out of clipboard history and cloud clipboard |
| Favicon cache `~/Library/Caches/app.99passwords/favicons` | `%LOCALAPPDATA%\99Passwords\favicons` (same encryption, SPEC §10) |
| `UserDefaults` | `%LOCALAPPDATA%\99Passwords\settings.json` (auto-lock, generator options, extra extension ids; no vault data) |
| mlock | VirtualLock |

The app is not code-signed yet, so SmartScreen warns on first run (More info,
Run anyway).

## Vault storage

Choose **A/B** or **Single bank** on the **Create your vault** screen, or
unlock an existing vault and open **Settings → Vault storage**. Select the
new mode and confirm the change to write it to the YubiKey.

A/B is the default. It allows recovery from an interrupted save and holds
up to 23 KiB of ciphertext. Single bank holds up to 47 KiB, subject to
available key storage. An interrupted single-bank save can make the vault
unreadable. Save an encrypted backup before changing modes and keep the
YubiKey connected until the operation finishes. A vault that exceeds the
A/B layout stays in single-bank mode if you request A/B.
