<#
.SYNOPSIS
    Live Windows daemon HTTP/security/lifecycle probe for veilmesh-daemon.exe.
.DESCRIPTION
    Starts the real veilmesh-daemon.exe against a temporary data-dir and ephemeral port,
    probes /api/health, /api/status, /api/doctor, /api/routes, /index.html,
    path traversal rejection, foreign Origin 403 rejection, then stops the daemon
    and asserts zero orphan process remains.
#>
param(
    [string]$DaemonExe = ""
)

$ErrorActionPreference = "Stop"
$RepoRoot = Split-Path -Parent $PSScriptRoot
$PanelDir = Join-Path $RepoRoot "apps\panel-web"
$Pass = 0
$Fail = 0

function Report-Pass([string]$Msg) {
    $script:Pass++
    Write-Host "[PASS] $Msg" -ForegroundColor Green
}

function Report-Fail([string]$Msg) {
    $script:Fail++
    Write-Host "[FAIL] $Msg" -ForegroundColor Red
}

function Invoke-Http([string]$Method, [string]$Url, [hashtable]$Headers = @{}, [string]$Body = $null) {
    $req = [System.Net.HttpWebRequest]::Create($Url)
    $req.Method = $Method
    $req.Timeout = 4000
    $req.AllowAutoRedirect = $false
    foreach ($k in $Headers.Keys) {
        if ($k -ieq "Content-Type") {
            $req.ContentType = $Headers[$k]
        } else {
            $req.Headers.Add($k, $Headers[$k])
        }
    }
    if ($Method -ne "GET" -and -not [string]::IsNullOrEmpty($Body)) {
        $bytes = [System.Text.Encoding]::UTF8.GetBytes($Body)
        $req.ContentLength = $bytes.Length
        $rs = $req.GetRequestStream()
        $rs.Write($bytes, 0, $bytes.Length)
        $rs.Close()
    }
    try {
        $resp = $req.GetResponse()
        $code = [int]$resp.StatusCode
        $acao = $resp.Headers["Access-Control-Allow-Origin"]
        $sr = New-Object System.IO.StreamReader($resp.GetResponseStream())
        $respBody = $sr.ReadToEnd()
        $sr.Close()
        $resp.Close()
        return @{ Status = $code; Body = $respBody; Acao = $acao }
    } catch [System.Net.WebException] {
        if ($_.Exception.Response) {
            $resp = $_.Exception.Response
            $code = [int]$resp.StatusCode
            $acao = $resp.Headers["Access-Control-Allow-Origin"]
            $sr = New-Object System.IO.StreamReader($resp.GetResponseStream())
            $respBody = $sr.ReadToEnd()
            $sr.Close()
            $resp.Close()
            return @{ Status = $code; Body = $respBody; Acao = $acao }
        }
        throw
    }
}

function Get-HttpStatus([string]$Url, [hashtable]$Headers = @{}) {
    return Invoke-Http "GET" $Url $Headers $null
}

function Get-FreeTcpPort {
    $listener = New-Object System.Net.Sockets.TcpListener([System.Net.IPAddress]::Loopback, 0)
    $listener.Start()
    $port = ([System.Net.IPEndPoint]$listener.LocalEndpoint).Port
    $listener.Stop()
    return $port
}

# Locate or build veilmesh-daemon.exe
if (-not $DaemonExe) {
    $candidates = @(
        (Join-Path $env:LOCALAPPDATA "veilmesh-target-routing\debug\veilmesh-daemon.exe"),
        (Join-Path $env:LOCALAPPDATA "veilmesh-target-sandbox\debug\veilmesh-daemon.exe"),
        (Join-Path $RepoRoot "target\debug\veilmesh-daemon.exe")
    )
    foreach ($c in $candidates) {
        if (Test-Path $c) {
            $DaemonExe = $c
            break
        }
    }
}

if (-not $DaemonExe -or -not (Test-Path $DaemonExe)) {
    Write-Host "[INFO] Building veilmesh-daemon.exe into $env:LOCALAPPDATA\veilmesh-target-sandbox ..."
    $env:PATH = "$env:USERPROFILE\.cargo\bin;$env:PATH"
    $env:CARGO_TARGET_DIR = Join-Path $env:LOCALAPPDATA "veilmesh-target-sandbox"
    & cargo build --manifest-path (Join-Path $RepoRoot "Cargo.toml") -p node-daemon --bin veilmesh-daemon
    if ($LASTEXITCODE -ne 0) {
        throw "cargo build failed with exit code $LASTEXITCODE"
    }
    $DaemonExe = Join-Path $env:LOCALAPPDATA "veilmesh-target-sandbox\debug\veilmesh-daemon.exe"
}

Write-Host "=== VeilMesh Windows Live Daemon Probe ==="
Write-Host "DaemonExe: $DaemonExe"

$Port = Get-FreeTcpPort
$BaseUrl = "http://127.0.0.1:$Port"
$DataDir = Join-Path ([System.IO.Path]::GetTempPath()) ("veilmesh-live-qa-" + [Guid]::NewGuid().ToString("N"))
New-Item -ItemType Directory -Path $DataDir -Force | Out-Null

$StdoutLog = Join-Path $DataDir "daemon.out.log"
$StderrLog = Join-Path $DataDir "daemon.err.log"
$Proc = $null

try {
    $argList = @(
        "--data-dir", $DataDir,
        "--panel-dir", $PanelDir,
        "--api-listen", "127.0.0.1:$Port"
    )
    $Proc = Start-Process -FilePath $DaemonExe -ArgumentList $argList -PassThru -WindowStyle Hidden `
        -RedirectStandardOutput $StdoutLog -RedirectStandardError $StderrLog
    $DaemonPid = $Proc.Id
    Report-Pass "Started veilmesh-daemon.exe (PID=$DaemonPid, listen=127.0.0.1:$Port)"

    # Wait up to 10s for /api/health
    $ready = $false
    for ($i = 0; $i -lt 40; $i++) {
        Start-Sleep -Milliseconds 250
        if ($Proc.HasExited) {
            $err = if (Test-Path $StderrLog) { Get-Content $StderrLog -Raw } else { "" }
            throw "Daemon exited prematurely with code $($Proc.ExitCode): $err"
        }
        try {
            $h = Get-HttpStatus "$BaseUrl/api/health"
            if ($h.Status -eq 200) {
                $ready = $true
                break
            }
        } catch {}
    }
    if (-not $ready) {
        throw "Daemon did not become healthy within 10s"
    }

    # 1. GET /api/health
    $r = Get-HttpStatus "$BaseUrl/api/health"
    if ($r.Status -eq 200) { Report-Pass "GET /api/health -> 200 ($($r.Body.Trim()))" }
    else { Report-Fail "GET /api/health -> $($r.Status)" }

    # 2. GET /api/status
    $r = Get-HttpStatus "$BaseUrl/api/status"
    if ($r.Status -eq 200) { Report-Pass "GET /api/status -> 200" }
    else { Report-Fail "GET /api/status -> $($r.Status)" }

    # 3. GET /api/doctor
    $r = Get-HttpStatus "$BaseUrl/api/doctor"
    if ($r.Status -eq 200) { Report-Pass "GET /api/doctor -> 200" }
    else { Report-Fail "GET /api/doctor -> $($r.Status) ($($r.Body))" }

    # 4. GET /api/routes
    $r = Get-HttpStatus "$BaseUrl/api/routes"
    if ($r.Status -eq 200) { Report-Pass "GET /api/routes -> 200" }
    else { Report-Fail "GET /api/routes -> $($r.Status) ($($r.Body))" }

    # 5. GET /index.html
    $r = Get-HttpStatus "$BaseUrl/index.html"
    if ($r.Status -eq 200 -and $r.Body -match "VeilMesh") { Report-Pass "GET /index.html -> 200 (contains VeilMesh)" }
    else { Report-Fail "GET /index.html -> $($r.Status)" }

    # 6. Path traversal rejection (use raw TCP so HttpWebRequest doesn't normalize /../)
    foreach ($badPath in @("/../Cargo.toml", "/%2e%2e/Cargo.toml", "/..\\Cargo.toml")) {
        $tcp = New-Object System.Net.Sockets.TcpClient("127.0.0.1", $Port)
        $stream = $tcp.GetStream()
        $reqText = "GET $badPath HTTP/1.1`r`nHost: 127.0.0.1:$Port`r`nConnection: close`r`n`r`n"
        $bytes = [System.Text.Encoding]::ASCII.GetBytes($reqText)
        $stream.Write($bytes, 0, $bytes.Length)
        $reader = New-Object System.IO.StreamReader($stream)
        $firstLine = $reader.ReadLine()
        $reader.Close()
        $tcp.Close()
        if ($firstLine -match "HTTP/1\.\d (400|403|404)") {
            Report-Pass "Path traversal '$badPath' rejected -> $firstLine"
        } else {
            Report-Fail "Path traversal '$badPath' NOT rejected -> $firstLine"
        }
    }

    # 7. Foreign Origin rejection on mutating endpoint (POST /api/client/join -> 403)
    $rPost = Invoke-Http "POST" "$BaseUrl/api/client/join" @{
        "Origin" = "https://evil.example"
        "Content-Type" = "application/json"
    } '{"join_uri":"veilmesh://join?invalid=1"}'
    if ($rPost.Status -eq 403) {
        Report-Pass "Foreign Origin 'https://evil.example' on POST /api/client/join -> 403"
    } else {
        Report-Fail "Foreign Origin 'https://evil.example' on POST /api/client/join -> $($rPost.Status) (expected 403)"
    }

    # 8. Foreign Origin on read-only GET /api/status (must not echo ACAO; note whether 403 or 200)
    $rGet = Get-HttpStatus "$BaseUrl/api/status" @{ "Origin" = "https://evil.example" }
    if ($rGet.Status -eq 403) {
        Report-Pass "Foreign Origin 'https://evil.example' on GET /api/status -> 403"
    } elseif ($rGet.Status -eq 200 -and [string]::IsNullOrEmpty($rGet.Acao)) {
        Report-Pass "Foreign Origin 'https://evil.example' on GET /api/status -> 200 with NO Access-Control-Allow-Origin header (CORS blocked; mutating routes enforce 403)"
    } else {
        Report-Fail "Foreign Origin 'https://evil.example' on GET /api/status -> $($rGet.Status) ACAO='$($rGet.Acao)'"
    }
}
finally {
    if ($Proc -and -not $Proc.HasExited) {
        Stop-Process -Id $Proc.Id -Force -ErrorAction SilentlyContinue
        Start-Sleep -Milliseconds 300
    }
    if ($Proc) {
        $stillAlive = Get-Process -Id $Proc.Id -ErrorAction SilentlyContinue
        if ($stillAlive) {
            Report-Fail "Orphan daemon process PID=$($Proc.Id) still alive!"
        } else {
            Report-Pass "Daemon PID=$($Proc.Id) terminated cleanly (zero orphan process)"
        }
    }
    Remove-Item -Path $DataDir -Recurse -Force -ErrorAction SilentlyContinue
}

Write-Host "SUMMARY: PASS=$Pass FAIL=$Fail"
if ($Fail -ne 0) { exit 1 }
