[CmdletBinding()]
param(
    [ValidateSet("admin", "client")]
    [string]$Mode = "client",
    [int]$Port = 18920,
    [int]$ProbeTimeoutSec = 3,
    [string]$DataDir = "",
    [string]$PanelDir = "",
    [string]$ClientDir = "",
    [ValidateSet("auto", "mock", "api-only")]
    [string]$TunMode = "auto",
    [string]$MeshCidrV4 = "10.196.0.0/16",
    [string]$JoinUri = "",
    [string]$ExitPeer = "",
    [switch]$ApplyExitRoutes,
    [ValidateSet("openwrt-passthrough", "builtin-split")]
    [string]$ExitMode = "openwrt-passthrough",
    [string]$SoMark = "0x564D",
    [switch]$DryRun,
    [switch]$NoLaunchDaemon
)

$ErrorActionPreference = "Stop"
$ScriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path

if ([string]::IsNullOrWhiteSpace($DataDir)) {
    $DataDir = Join-Path $ScriptDir "data"
}
if ([string]::IsNullOrWhiteSpace($PanelDir)) {
    $defaultPanel = Join-Path (Split-Path -Parent $ScriptDir) "panel-web"
    if (Test-Path -LiteralPath $defaultPanel -PathType Container) {
        $PanelDir = (Resolve-Path -LiteralPath $defaultPanel).Path
    }
}
if ([string]::IsNullOrWhiteSpace($ClientDir)) {
    $defaultClient = Join-Path (Split-Path -Parent $ScriptDir) "client-web"
    if (Test-Path -LiteralPath $defaultClient -PathType Container) {
        $ClientDir = (Resolve-Path -LiteralPath $defaultClient).Path
    }
}
$ProfileDir = Join-Path $DataDir "browser-profile"
$HealthUrl = "http://127.0.0.1:$Port/api/health"
$AppUrl = if ($Mode -eq "admin") {
    "http://127.0.0.1:$Port/#admin"
} else {
    "http://127.0.0.1:$Port/#client"
}

# Align strictly with crates/node-daemon/src/config.rs CLI flags.
$DaemonArgs = @(
    "--api-listen", "127.0.0.1:$Port",
    "--data-dir", $DataDir,
    "--tun-mode", $TunMode,
    "--mesh-cidr-v4", $MeshCidrV4,
    "--exit-mode", $ExitMode,
    "--so-mark", $SoMark
)
if (-not [string]::IsNullOrWhiteSpace($PanelDir) -and (Test-Path -LiteralPath $PanelDir -PathType Container)) {
    $DaemonArgs += @("--panel-dir", $PanelDir)
}
if (-not [string]::IsNullOrWhiteSpace($ClientDir) -and (Test-Path -LiteralPath $ClientDir -PathType Container)) {
    $DaemonArgs += @("--client-dir", $ClientDir)
}
if (-not [string]::IsNullOrWhiteSpace($JoinUri)) {
    $DaemonArgs += @("--join-uri", $JoinUri)
}
if (-not [string]::IsNullOrWhiteSpace($ExitPeer)) {
    $DaemonArgs += @("--exit-peer", $ExitPeer)
}
if ($ApplyExitRoutes) {
    $DaemonArgs += "--apply-exit-routes"
}

function Test-IsAdministrator {
    try {
        $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
        $principal = New-Object Security.Principal.WindowsPrincipal($identity)
        return $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
    } catch {
        return $false
    }
}

function Get-CompetingProxyTunRoutes {
    try {
        $routes = Get-NetRoute -AddressFamily IPv4 -ErrorAction Stop | Where-Object {
            $_.DestinationPrefix -eq "198.18.0.0/15" -or
            $_.NextHop -match '^198\.(18|19)\.' -or
            $_.NextHop -match '^100\.(6[4-9]|[7-9]\d|1[01]\d|12[0-7])\.' -or
            ($_.DestinationPrefix -match '/([3-9]|10)$' -and ($_.NextHop -match '^198\.(18|19)\.' -or $_.NextHop -match '^100\.(6[4-9]|[7-9]\d|1[01]\d|12[0-7])\.'))
        } | ForEach-Object {
            if ([string]::IsNullOrWhiteSpace($_.NextHop) -or $_.NextHop -eq "0.0.0.0") {
                $_.DestinationPrefix
            } else {
                "$($_.DestinationPrefix) via $($_.NextHop)"
            }
        } | Sort-Object -Unique | Select-Object -First 8
        return @($routes)
    } catch {
        return @()
    }
}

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

function Find-DaemonExe {
    $candidates = @(
        (Join-Path $ScriptDir "veilmesh-daemon.exe"),
        (Join-Path $env:LOCALAPPDATA "veilmesh-runtime\veilmesh-daemon.exe"),
        (Join-Path $env:LOCALAPPDATA "veilmesh-target\release\veilmesh-daemon.exe")
    )
    foreach ($path in $candidates) {
        if (-not [string]::IsNullOrWhiteSpace($path) -and (Test-Path -LiteralPath $path -PathType Leaf)) {
            return (Resolve-Path -LiteralPath $path).Path
        }
    }
    return $null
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
    $isAdmin = Test-IsAdministrator
    $competingRoutes = Get-CompetingProxyTunRoutes
    $competingTunDetected = ($competingRoutes.Count -gt 0)
    $coexistenceMode = if (-not $competingTunDetected) {
        "clean"
    } elseif ($ApplyExitRoutes) {
        "exit_conflict"
    } else {
        "mesh_coexist_ok"
    }
    $prelaunchWarnings = @()

    if (-not $isAdmin -and ($TunMode -eq "auto" -or $ApplyExitRoutes)) {
        $prelaunchWarnings += "当前未以管理员身份运行：创建 Windows 虚拟网卡 (WinTUN) 与安装全局出口路由需要管理员权限；无权限时程序将自动退回仅 API 模式。如需真实组网，请右键以管理员身份运行。"
    }
    if ($competingTunDetected) {
        $routeText = ($competingRoutes | Select-Object -First 4) -join ", "
        if ($ApplyExitRoutes) {
            $prelaunchWarnings += "检测到冲突的本机代理 TUN 路由（$routeText）。全流量走路由器出口时，对方更精细路由会覆盖 VeilMesh 的 /1 出口路由，请先暂停其他代理的 TUN 模式。"
        } else {
            $prelaunchWarnings += "检测到其他代理 TUN 路由（$routeText）。当前「仅组网」模式可与 Clash / Mihomo / sing-box 和平共存，无需关闭原有代理；仅在需要全流量走路由器出口时才需暂停其他代理 TUN。"
        }
    }

    $daemonExe = Find-DaemonExe
    $browserExe = Find-AppBrowser
    $browserArgs = @(
        "--app=$AppUrl",
        "--user-data-dir=$ProfileDir",
        "--no-first-run",
        "--no-default-browser-check"
    )

    if ($DryRun) {
        $result = [pscustomobject]@{
            dry_run                = $true
            mode                   = $Mode
            tun_mode               = $TunMode
            mesh_cidr_v4           = $MeshCidrV4
            apply_exit_routes      = [bool]$ApplyExitRoutes
            is_admin               = $isAdmin
            competing_tun_detected = $competingTunDetected
            competing_tun_routes   = $competingRoutes
            coexistence_mode       = $coexistenceMode
            warnings               = $prelaunchWarnings
            script_dir             = $ScriptDir
            data_dir               = $DataDir
            panel_dir              = $PanelDir
            client_dir             = $ClientDir
            profile_dir            = $ProfileDir
            health_url             = $HealthUrl
            app_url                = $AppUrl
            daemon_exe             = if ($daemonExe) { $daemonExe } else { "" }
            daemon_args            = $DaemonArgs
            browser_exe            = if ($browserExe) { $browserExe } else { "<default-browser-fallback>" }
            browser_args           = $browserArgs
            window_style           = "Normal (SW_SHOWNORMAL)"
        }
        $result | ConvertTo-Json -Depth 4
        exit 0
    }

    foreach ($warnMsg in $prelaunchWarnings) {
        Write-Warning $warnMsg
    }

    if (-not (Test-Path -LiteralPath $DataDir)) {
        New-Item -ItemType Directory -Path $DataDir -Force | Out-Null
    }
    if (-not (Test-Path -LiteralPath $ProfileDir)) {
        New-Item -ItemType Directory -Path $ProfileDir -Force | Out-Null
    }

    $probe = Test-VeilMeshHealth -Url $HealthUrl -TimeoutSec $ProbeTimeoutSec
    if (-not $probe.Healthy -and -not $NoLaunchDaemon) {
        if ($daemonExe -and (Test-Path -LiteralPath $daemonExe -PathType Leaf)) {
            $daemonArgsQuoted = $DaemonArgs | ForEach-Object {
                if ($_ -match '\s') { "`"$_`"" } else { $_ }
            }
            # Start console daemon without a visible window; record PID for stop.ps1.
            $dProc = Start-Process -FilePath $daemonExe `
                -ArgumentList $daemonArgsQuoted `
                -WorkingDirectory (Split-Path -Parent $daemonExe) `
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
