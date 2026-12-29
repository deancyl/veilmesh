' VeilMesh Desktop Launcher (Pure ASCII, No UTF-8 BOM)
' Launches native PySide6 GUI via pythonw.exe (zero console window) with 8.3 ShortPath.
' Falls back to run.ps1 if the isolated .venv or veilmesh_qt.py is unavailable.
Option Explicit

Dim fso, shell, scriptDir, pythonwPath, qtScript, psScript
Dim pythonwShort, qtShort, psShort, cmd

Set fso = CreateObject("Scripting.FileSystemObject")
Set shell = CreateObject("WScript.Shell")

scriptDir = fso.GetParentFolderName(WScript.ScriptFullName)
pythonwPath = fso.BuildPath(scriptDir, ".venv\Scripts\pythonw.exe")
qtScript = fso.BuildPath(scriptDir, "veilmesh_qt.py")
psScript = fso.BuildPath(scriptDir, "run.ps1")

If fso.FileExists(pythonwPath) And fso.FileExists(qtScript) Then
    pythonwShort = fso.GetFile(pythonwPath).ShortPath
    qtShort = fso.GetFile(qtScript).ShortPath
    cmd = """" & pythonwShort & """ """ & qtShort & """"
    shell.Run cmd, 0, False
    WScript.Quit 0
End If

If fso.FileExists(psScript) Then
    psShort = fso.GetFile(psScript).ShortPath
    cmd = "powershell.exe -NoProfile -ExecutionPolicy Bypass -WindowStyle Hidden -File """ & psShort & """"
    shell.Run cmd, 0, False
    WScript.Quit 0
End If

MsgBox "VeilMesh launcher could not find veilmesh_qt.py or run.ps1.", 16, "VeilMesh"
WScript.Quit 1
