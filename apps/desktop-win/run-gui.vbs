' VeilMesh Desktop Launcher (Pure ASCII, No UTF-8 BOM)
' Launches run.ps1 hidden via 8.3 ShortPath to avoid space/Unicode path issues.
Option Explicit

Dim fso, shell, scriptDir, psScript, psShort, cmd
Set fso = CreateObject("Scripting.FileSystemObject")
Set shell = CreateObject("WScript.Shell")

scriptDir = fso.GetParentFolderName(WScript.ScriptFullName)
psScript = fso.BuildPath(scriptDir, "run.ps1")

If Not fso.FileExists(psScript) Then
    MsgBox "VeilMesh launcher could not find run.ps1.", 16, "VeilMesh"
    WScript.Quit 1
End If

psShort = fso.GetFile(psScript).ShortPath
cmd = "powershell.exe -NoProfile -ExecutionPolicy Bypass -WindowStyle Hidden -File """ & psShort & """"

' WindowStyle 0 = hidden for PowerShell launcher; run.ps1 opens browser with SW_SHOWNORMAL.
shell.Run cmd, 0, False
