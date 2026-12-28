[CmdletBinding()]
param(
    [int]$Port = 18920,
    [int]$ProbeTimeoutSec = 3,
    [string]$DataDir = "",
    [switch]$DryRun,
    [switch]$NoLaunchDaemon
)

$ErrorActionPreference = "Stop"
$ScriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path

if ([string]::IsNullOrWhiteSpace($DataDir)) {
    $DataDir = Join-Path $ScriptDir "data"
}
$ProfileDir = Join-Path $DataDir "browser-profile"
$HealthUrl = "http://127.0.0.1:$Port/api/health"
$AppUrl = "http://127.0.0.1:$Port"

function Test-VeilMeshHealth {
    param(
        [string]$Url,
        [int]$TimeoutSec
    )
    try {
        $resp = Invoke-WebRequest -Uri $Url -Method Get -TimeoutSec $TimeoutSec -UseBasicParsing -ErrorAction Stop
        if ($resp.StatusCode -ne 200) {
            return [pscustomobject]@{ Healthy = $false; Reason = "HTTP $($resp.StatusCode)" }
        }
        $payload = $resp.Content | ConvertFrom-Json -ErrorAction Stop
        $sig = $payload.app
        if ([string]::IsNullOrWhiteSpace($sig)) {
            $sig = $payload.service
        }
        if ($sig -eq "veilmesh") {
            return [pscustomobject]@{ Healthy = $true; Reason = "OK (app=veilmesh)" }
        }
        return [pscustomobject]@{ Healthy = $false; Reason = "Unexpected app signature: $sig" }
    } catch {
        return [pscustomobject]@{ Healthy = $false; Reason = $_.Exception.Message }
    }
}

function Find-AppBrowser {
    $candidates = @(
        (Join-Path ${env:ProgramFiles(x86)} "Microsoft\Edge\Application\msedge.exe"),
        (Join-Path $env:ProgramFiles "Microsoft\Edge\Application\msedge.exe"),
        (Join-Path $env:LOCALAPPDATA "Microsoft\Edge\Application\msedge.exe"),
        (Join-Path ${env:ProgramFiles(x86)} "Google\Chrome\Application\chrome.exe"),
        (Join-Path $env:ProgramFiles "Google\Chrome\Application\chrome.exe"),
        (Join-Path $env:LOCALAPPDATA "Google\Chrome\Application\chrome.exe")
    )
    foreach ($path in $candidates) {
        if (-not [string]::IsNullOrWhiteSpace($path) -and (Test-Path -LiteralPath $path -PathType Leaf)) {
            return (Resolve-Path -LiteralPath $path).Path
        }
    }
    return $null
}

Push-Location $ScriptDir
try {
    $browserExe = Find-AppBrowser
    $browserArgs = @(
        "--app=$AppUrl",
        "--user-data-dir=$ProfileDir",
        "--no-first-run",
        "--no-default-browser-check"
    )

    if ($DryRun) {
        $result = [pscustomobject]@{
            dry_run      = $true
            script_dir   = $ScriptDir
            data_dir     = $DataDir
            profile_dir  = $ProfileDir
            health_url   = $HealthUrl
            app_url      = $AppUrl
            browser_exe  = if ($browserExe) { $browserExe } else { "<default-browser-fallback>" }
            browser_args = $browserArgs
            window_style = "Normal (SW_SHOWNORMAL)"
        }
        $result | ConvertTo-Json -Depth 4
        exit 0
    }

    if (-not (Test-Path -LiteralPath $DataDir)) {
        New-Item -ItemType Directory -Path $DataDir -Force | Out-Null
    }
    if (-not (Test-Path -LiteralPath $ProfileDir)) {
        New-Item -ItemType Directory -Path $ProfileDir -Force | Out-Null
    }

    $probe = Test-VeilMeshHealth -Url $HealthUrl -TimeoutSec $ProbeTimeoutSec
    if (-not $probe.Healthy -and -not $NoLaunchDaemon) {
        $daemonExe = Join-Path $ScriptDir "veilmesh-daemon.exe"
        if (Test-Path -LiteralPath $daemonExe -PathType Leaf) {
            # Start console daemon without a visible window; record PID for stop.ps1.
            $dProc = Start-Process -FilePath $daemonExe `
                -ArgumentList @("--listen", "127.0.0.1:$Port", "--data-dir", $DataDir) `
                -WindowStyle Hidden `
                -PassThru
            $pidFile = Join-Path $DataDir "daemon.pid"
            Set-Content -LiteralPath $pidFile -Value $dProc.Id -Encoding Ascii

            for ($i = 0; $i -lt 10; $i++) {
                Start-Sleep -Milliseconds 300
                $probe = Test-VeilMeshHealth -Url $HealthUrl -TimeoutSec $ProbeTimeoutSec
                if ($probe.Healthy) { break }
            }
        }
    }

    if (-not $probe.Healthy) {
        Write-Error "VeilMesh health probe failed at $HealthUrl ($($probe.Reason)). Browser will not be launched."
        exit 1
    }

    if ($browserExe) {
        # Never pass CREATE_NO_WINDOW to a GUI browser host; explicitly use Normal (SW_SHOWNORMAL).
        $psi = New-Object System.Diagnostics.ProcessStartInfo
        $psi.FileName = $browserExe
        $psi.Arguments = ($browserArgs | ForEach-Object {
            if ($_ -match '\s') { "`"$_`"" } else { $_ }
        }) -join " "
        $psi.UseShellExecute = $false
        $psi.WindowStyle = [System.Diagnostics.ProcessWindowStyle]::Normal
        [void][System.Diagnostics.Process]::Start($psi)
    } else {
        # Fallback to system default browser.
        Start-Process -FilePath $AppUrl
    }
} finally {
    Pop-Location
}
