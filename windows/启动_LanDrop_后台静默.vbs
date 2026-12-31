Option Explicit
Dim shell, fso, rootDir, pythonw
Set shell = CreateObject("WScript.Shell")
Set fso = CreateObject("Scripting.FileSystemObject")
rootDir = fso.GetParentFolderName(fso.GetParentFolderName(WScript.ScriptFullName))
shell.CurrentDirectory = rootDir
pythonw = fso.BuildPath(rootDir, ".venv-win\Scripts\pythonw.exe")
If Not fso.FileExists(pythonw) Then
    MsgBox "Missing .venv-win. Please use the regular BAT launcher or build LanDrop.exe first.", vbExclamation, "LanDrop"
    WScript.Quit 1
End If
shell.Run ".venv-win\Scripts\pythonw.exe -I windows\windows_gui.py", 1, False
