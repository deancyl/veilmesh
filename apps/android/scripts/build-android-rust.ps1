[CmdletBinding()]
param(
    [string]$Target = "aarch64-linux-android",
    [string]$ApiLevel = "26",
    [switch]$Release,
    [switch]$CheckOnly
)

$ErrorActionPreference = "Stop"
$ScriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$AndroidDir = Split-Path -Parent $ScriptDir
$RepoDir = Split-Path -Parent (Split-Path -Parent $AndroidDir)
$ManifestPath = Join-Path $RepoDir "crates\core-ffi\Cargo.toml"
$OutDir = Join-Path $AndroidDir "src\main\jniLibs\arm64-v8a"

$env:PATH = "$env:USERPROFILE\.cargo\bin;$env:PATH"
if (-not $env:CARGO_TARGET_DIR) {
    $env:CARGO_TARGET_DIR = "$env:LOCALAPPDATA\veilmesh-target-ffi"
}

Push-Location $AndroidDir
try {
    $installedTargets = (& rustup target list --installed 2>&1) -join "`n"
    if ($installedTargets -notmatch [regex]::Escape($Target)) {
        Write-Warning "Rust target '$Target' is not installed. Run: rustup target add $Target"
        exit 1
    }
    Write-Output "Rust target '$Target' is installed."

    $ndkRoot = $env:ANDROID_NDK_HOME
    if ([string]::IsNullOrWhiteSpace($ndkRoot)) {
        $ndkRoot = $env:ANDROID_NDK_ROOT
    }
    if ([string]::IsNullOrWhiteSpace($ndkRoot) -or -not (Test-Path -LiteralPath $ndkRoot)) {
        Write-Warning "Android NDK is not configured (set ANDROID_NDK_HOME or ANDROID_NDK_ROOT). Skipping native .so link step."
        if ($CheckOnly) {
            exit 0
        }
        exit 0
    }

    $linker = Join-Path $ndkRoot "toolchains\llvm\prebuilt\windows-x86_64\bin\aarch64-linux-android$ApiLevel-clang.cmd"
    if (-not (Test-Path -LiteralPath $linker)) {
        Write-Warning "NDK linker not found at expected path: $linker"
        exit 1
    }

    if ($CheckOnly) {
        Write-Output "Android NDK detected at $ndkRoot (linker: $linker)."
        exit 0
    }

    $env:CARGO_TARGET_AARCH64_LINUX_ANDROID_LINKER = $linker
    $profileArgs = @("build", "--manifest-path", $ManifestPath, "--target", $Target)
    if ($Release) { $profileArgs += "--release" }

    & cargo @profileArgs
    if ($LASTEXITCODE -ne 0) {
        exit $LASTEXITCODE
    }

    $profileDir = if ($Release) { "release" } else { "debug" }
    $builtSo = Join-Path $env:CARGO_TARGET_DIR "$Target\$profileDir\libveilmesh_ffi.so"
    if (-not (Test-Path -LiteralPath $builtSo)) {
        Write-Error "Expected shared library not found: $builtSo"
        exit 1
    }

    New-Item -ItemType Directory -Path $OutDir -Force | Out-Null
    Copy-Item -LiteralPath $builtSo -Destination (Join-Path $OutDir "libveilmesh_ffi.so") -Force
    Write-Output "Copied libveilmesh_ffi.so to $OutDir"
} finally {
    Pop-Location
}
