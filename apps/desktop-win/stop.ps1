[CmdletBinding()]
param(
    [string]$DataDir = "",
    [int]$WaitSeconds = 5,
    [switch]$DryRun
)

$ErrorActionPreference = "Stop"
$ScriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path

if ([string]::IsNullOrWhiteSpace($DataDir)) {
    $DataDir = Join-Path $ScriptDir "data"
}
$PidFile = Join-Path $DataDir "daemon.pid"

function Remove-StaleExitRoutes {
    param(
        [string]$TunName = "vm0",
        [switch]$DryRun
    )
    $targets = @("0.0.0.0/1", "128.0.0.0/1")
    if (Get-Command Get-NetRoute -ErrorAction SilentlyContinue) {
        try {
            $stale = @(Get-NetRoute -AddressFamily IPv4 -InterfaceAlias $TunName -ErrorAction SilentlyContinue |
                Where-Object { $targets -contains $_.DestinationPrefix })
            foreach ($r in $stale) {
                if ($DryRun) {
                    Write-Output "[dry-run] Would remove stale route $($r.DestinationPrefix) on $TunName."
                } else {
                    Remove-NetRoute -DestinationPrefix $r.DestinationPrefix -InterfaceAlias $TunName -Confirm:$false -ErrorAction SilentlyContinue
                    Write-Output "Removed stale route $($r.DestinationPrefix) on $TunName."
                }
            }
            return
        } catch {
            # Fall back to netsh if NetTCPIP cmdlet is unavailable or fails.
        }
    }
    if (-not $DryRun) {
        foreach ($prefix in $targets) {
            & netsh interface ipv4 delete route $prefix $TunName store=active 2>$null | Out-Null
        }
    }
}

Push-Location $ScriptDir
try {
    if (-not (Test-Path -LiteralPath $PidFile -PathType Leaf)) {
        Write-Output "No daemon PID file found at $PidFile. Nothing to stop."
        Remove-StaleExitRoutes -TunName "vm0" -DryRun:$DryRun
        exit 0
    }

    $rawPid = (Get-Content -LiteralPath $PidFile -Raw -Encoding Ascii).Trim()
    $daemonPid = 0
    if (-not [int]::TryParse($rawPid, [ref]$daemonPid) -or $daemonPid -le 0) {
        Write-Warning "Invalid PID value '$rawPid' in $PidFile."
        exit 1
    }

    $proc = Get-Process -Id $daemonPid -ErrorAction SilentlyContinue
    if (-not $proc) {
        Write-Output "Process $daemonPid is not running."
        if (-not $DryRun) {
            Remove-Item -LiteralPath $PidFile -Force -ErrorAction SilentlyContinue
        }
        Remove-StaleExitRoutes -TunName "vm0" -DryRun:$DryRun
        exit 0
    }

    # Verify process identity to avoid stopping an unrelated reused PID.
    $isVeilMesh = $proc.ProcessName -match "veilmesh"
    if (-not $isVeilMesh) {
        try {
            $cim = Get-CimInstance Win32_Process -Filter "ProcessId = $daemonPid" -ErrorAction Stop
            if ($cim -and $cim.CommandLine -match "veilmesh") {
                $isVeilMesh = $true
            }
        } catch {
            # Keep strict guard if CIM query is unavailable.
        }
    }

    if (-not $isVeilMesh) {
        Write-Error "Refusing to stop PID $daemonPid ($($proc.ProcessName)): process does not match veilmesh."
        exit 1
    }

    if ($DryRun) {
        [pscustomobject]@{
            dry_run      = $true
            pid_file     = $PidFile
            target_pid   = $daemonPid
            process_name = $proc.ProcessName
            action       = "would-stop"
        } | ConvertTo-Json -Depth 3
        Remove-StaleExitRoutes -TunName "vm0" -DryRun:$DryRun
        exit 0
    }

    Stop-Process -Id $daemonPid -ErrorAction Stop
    $deadline = (Get-Date).AddSeconds($WaitSeconds)
    while ((Get-Date) -lt $deadline) {
        if (-not (Get-Process -Id $daemonPid -ErrorAction SilentlyContinue)) {
            Remove-Item -LiteralPath $PidFile -Force -ErrorAction SilentlyContinue
            Remove-StaleExitRoutes -TunName "vm0"
            Write-Output "Stopped VeilMesh daemon (PID $daemonPid)."
            exit 0
        }
        Start-Sleep -Milliseconds 200
    }

    Write-Error "Daemon PID $daemonPid did not exit within $WaitSeconds seconds."
    exit 1
} finally {
    Pop-Location
}
