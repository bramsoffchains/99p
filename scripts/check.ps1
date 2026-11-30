# Windows checks, run locally and by CI. From the repo root: scripts\check.ps1
# The Rust workspace (including WinSCard and the named pipe bridge), the
# dependency deny list, the C# VaultKit tests over mock YubiKeys and the real
# bridge, and the extension unit tests if node is installed. The C header
# smoke test and the extension e2e run in the Linux and macOS jobs.
$ErrorActionPreference = 'Stop'
function Invoke-Step($what, [scriptblock] $cmd) {
    Write-Host "== $what"
    & $cmd
    if ($LASTEXITCODE) { throw "$what failed ($LASTEXITCODE)" }
}

Invoke-Step 'cargo build' { cargo build --workspace --locked }
# The macOS app and the C header smoke test (Linux, macOS) link the static library.
if (-not (Test-Path target\debug\p99_ffi.lib)) { throw 'p99-ffi no longer builds a static library' }
Invoke-Step 'cargo test' { cargo test --workspace --locked }
Invoke-Step 'p99_ffi.dll' { cargo rustc --locked -p p99-ffi --crate-type cdylib }

Write-Host '== Offline, minimal dependency policy (SPEC section 1)'
$forbidden = cargo tree --workspace -e normal,build --prefix none |
    Select-String -Pattern '^(tokio|async-std|hyper|reqwest|ureq|rustls|openssl|native-tls|ring|cc|bindgen|syn|proc-macro2|serde_derive|uniffi) '
if ($forbidden) { $forbidden; throw 'forbidden dependency found' }

Invoke-Step 'VaultKit tests (C# over p99_ffi.dll and 99p-bridge.exe)' { dotnet run --project windows\Tests -c Release }

if (Get-Command node -ErrorAction SilentlyContinue) {
    Invoke-Step 'Extension unit tests' { node --test (Get-ChildItem extension\test\*.test.js).FullName }
} else {
    Write-Host '== Skipping extension tests (node not installed)'
}
