' Silent dev launcher — no console window flash.
' Runs the same `npm start` as LAUNCH.bat but fully hidden.
Dim shell, fso, dir
Set shell = CreateObject("WScript.Shell")
Set fso = CreateObject("Scripting.FileSystemObject")
dir = fso.GetParentFolderName(WScript.ScriptFullName)
shell.CurrentDirectory = dir
shell.Run "cmd /c npm start", 0, False
