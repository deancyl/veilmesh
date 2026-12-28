<#
.SYNOPSIS
    Automated privacy and secret leak scanner for VeilMesh release gating.
.DESCRIPTION
    Scans repository files for personal emails, local absolute user paths,
    API/GitHub/AWS tokens, and private key blocks. Exits non-zero on any hit.
#>
[CmdletBinding()]
param(
    [string]$RootDir = ""
)

$ErrorActionPreference = "Stop"

if ([string]::IsNullOrWhiteSpace($RootDir)) {
    $RootDir = (Resolve-Path (Join-Path $PSScriptRoot "..")).Path
} else {
    $RootDir = (Resolve-Path $RootDir).Path
}

$ExcludedDirs = @(
    ".git",
    "target",
    "dist",
    "node_modules",
    ".venv",
    "venv",
    "__pycache__",
    "build",
    "Frameworks"
)

$ExcludedFiles = @(
    "privacy-scan.ps1",
    "ci.yml",
    "Cargo.lock"
)

$BinaryExtensions = @(
    ".png", ".jpg", ".jpeg", ".gif", ".ico", ".webp",
    ".exe", ".dll", ".so", ".dylib", ".a", ".lib",
    ".zip", ".gz", ".tar", ".ipk", ".pdf", ".woff", ".woff2"
)

$Patterns = @(
    @{ Name = "EmailAddress";    Regex = '[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}' },
    @{ Name = "WinUserPath";     Regex = '[A-Za-z]:\\Users\\[^\\/:*?"<>|\s]+' },
    @{ Name = "MacUserPath";     Regex = '/Users/[A-Za-z0-9._-]+/' },
    @{ Name = "LinuxHomePath";   Regex = '/home/[A-Za-z0-9._-]+/' },
    @{ Name = "PrivateKeyBlock"; Regex = '-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----' },
    @{ Name = "GitHubToken";     Regex = '(gh[pousr]_[A-Za-z0-9_]{36,}|github_pat_[A-Za-z0-9_]{22,})' },
    @{ Name = "AwsAccessKey";    Regex = 'AKIA[0-9A-Z]{16}' },
    @{ Name = "GoogleApiKey";    Regex = 'AIza[0-9A-Za-z\-_]{35}' }
)

$Hits = [System.Collections.Generic.List[string]]::new()

function Scan-Directory {
    param([string]$DirPath)

    $entries = Get-ChildItem -LiteralPath $DirPath -Force -ErrorAction SilentlyContinue
    foreach ($entry in $entries) {
        if ($entry.PSIsContainer) {
            if ($ExcludedDirs -contains $entry.Name) {
                continue
            }
            Scan-Directory -DirPath $entry.FullName
            continue
        }

        if ($ExcludedFiles -contains $entry.Name) {
            continue
        }
        $ext = $entry.Extension.ToLowerInvariant()
        if ($BinaryExtensions -contains $ext) {
            continue
        }
        # Skip files larger than 4 MiB to stay bounded.
        if ($entry.Length -gt 4194304) {
            continue
        }

        $rel = $entry.FullName.Substring($RootDir.Length).TrimStart('\', '/')
        $lines = $null
        try {
            $lines = [System.IO.File]::ReadAllLines($entry.FullName, [System.Text.Encoding]::UTF8)
        } catch {
            continue
        }

        for ($i = 0; $i -lt $lines.Count; $i++) {
            $line = $lines[$i]
            foreach ($p in $Patterns) {
                if ($line -match $p.Regex) {
                    $Hits.Add(("{0}:{1} [{2}] {3}" -f $rel, ($i + 1), $p.Name, $Matches[0]))
                }
            }
        }
    }
}

Scan-Directory -DirPath $RootDir

if ($Hits.Count -gt 0) {
    Write-Host ("PRIVACY_HITS={0}" -f $Hits.Count) -ForegroundColor Red
    foreach ($h in $Hits) {
        Write-Host ("  - {0}" -f $h) -ForegroundColor Red
    }
    exit 1
}

Write-Host "PRIVACY_HITS=0" -ForegroundColor Green
exit 0
