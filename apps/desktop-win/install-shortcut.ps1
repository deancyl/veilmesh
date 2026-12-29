[CmdletBinding()]
param(
    [switch]$Uninstall,
    [switch]$DryRun
)

$ErrorActionPreference = "Stop"
$ScriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$DesktopDir = Join-Path $env:USERPROFILE "Desktop"
$ShortcutPath = Join-Path $DesktopDir "VeilMesh.lnk"
$VbsPath = Join-Path $ScriptDir "run-gui.vbs"

Push-Location $ScriptDir
try {
    if ($Uninstall) {
        if ($DryRun) {
            Write-Output "DRYRUN_UNINSTALL=$ShortcutPath"
            exit 0
        }
        if (Test-Path -LiteralPath $ShortcutPath -PathType Leaf) {
            Remove-Item -LiteralPath $ShortcutPath -Force
        }
        Write-Output "SHORTCUT_REMOVED=$ShortcutPath"
        exit 0
    }

    if (-not (Test-Path -LiteralPath $VbsPath -PathType Leaf)) {
        Write-Error "Launcher script not found: $VbsPath"
        exit 1
    }

    $fso = New-Object -ComObject Scripting.FileSystemObject
    $vbsShortPath = $fso.GetFile($VbsPath).ShortPath
    $targetPath = Join-Path $env:SystemRoot "System32\wscript.exe"
    $arguments = "//B `"$vbsShortPath`""
    $iconLocation = Join-Path $env:SystemRoot "System32\shell32.dll,13"
    $description = "VeilMesh 去中心化隐蔽组网客户端"

    if ($DryRun) {
        [pscustomobject]@{
            dry_run           = $true
            shortcut_path     = $ShortcutPath
            target_path       = $targetPath
            arguments         = $arguments
            working_directory = $ScriptDir
            icon_location     = $iconLocation
            description       = $description
        } | ConvertTo-Json -Depth 3
        exit 0
    }

    if (-not (Test-Path -LiteralPath $DesktopDir -PathType Container)) {
        New-Item -ItemType Directory -Path $DesktopDir -Force | Out-Null
    }

    $wsh = New-Object -ComObject WScript.Shell
    $shortcut = $wsh.CreateShortcut($ShortcutPath)
    $shortcut.TargetPath = $targetPath
    $shortcut.Arguments = $arguments
    $shortcut.WorkingDirectory = $ScriptDir
    $shortcut.IconLocation = $iconLocation
    $shortcut.Description = $description
    $shortcut.Save()

    Write-Output "SHORTCUT_CREATED=$ShortcutPath"
} finally {
    Pop-Location
}
