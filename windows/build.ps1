# Builds 99passwords for Windows into windows\build\99passwords-<arch>\:
# the tray app (self-contained .NET), p99_ffi.dll, 99p-bridge.exe and the
# extension folder for "Load unpacked". Works on x64 and ARM64 hosts, and
# cross-builds the other architecture.
#   windows\build.ps1               # this machine's architecture
#   windows\build.ps1 -Arch x64     # or arm64
#   windows\build.ps1 -Zip          # also windows\build\99passwords-<version>-windows-<arch>.zip
param(
    [ValidateSet('x64', 'arm64')] [string] $Arch = $(if ($env:PROCESSOR_ARCHITECTURE -eq 'ARM64') { 'arm64' } else { 'x64' }),
    [switch] $Zip
)
$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
$triple = @{ x64 = 'x86_64-pc-windows-msvc'; arm64 = 'aarch64-pc-windows-msvc' }[$Arch]
$out = Join-Path $root "windows\build\99passwords-$Arch"

Push-Location $root
try {
    rustup target add $triple | Out-Null
    cargo build --release --locked --target $triple -p p99-bridge
    if ($LASTEXITCODE) { throw 'cargo build failed' }
    cargo rustc --release --locked --target $triple -p p99-ffi --crate-type cdylib
    if ($LASTEXITCODE) { throw 'cargo rustc (p99_ffi.dll) failed' }
    $native = Join-Path $root "target\$triple\release\"

    if (Test-Path $out) { Remove-Item -Recurse -Force $out }
    dotnet publish windows\App -c Release -r "win-$Arch" --self-contained true `
        -p:P99NativeDir=$native -p:DebugType=none -o $out
    if ($LASTEXITCODE) { throw 'dotnet publish failed' }
    foreach ($f in 'p99_ffi.dll', '99p-bridge.exe') {
        if (-not (Test-Path (Join-Path $out $f))) { throw "$f missing from the build" }
    }

    # The extension, for chrome://extensions > Load unpacked.
    $ext = Join-Path $out 'extension'
    Copy-Item -Recurse extension $ext
    foreach ($d in 'test', 'e2e', 'node_modules') { Remove-Item -Recurse -Force (Join-Path $ext $d) -ErrorAction SilentlyContinue }

    if ($Zip) {
        $version = (Select-String -Path Cargo.toml -Pattern '^version = "(.+)"').Matches[0].Groups[1].Value
        $zipPath = Join-Path $root "windows\build\99passwords-$version-windows-$Arch.zip"
        if (Test-Path $zipPath) { Remove-Item $zipPath }
        Compress-Archive -Path $out -DestinationPath $zipPath
        Write-Host "== $zipPath"
    }
    Write-Host "== $out\99passwords.exe"
}
finally { Pop-Location }
