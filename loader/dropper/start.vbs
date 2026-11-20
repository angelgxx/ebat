Set WshShell = CreateObject("WScript.Shell")
WshShell.Run "powershell.exe -ExecutionPolicy Bypass -File ""C:\Users\Administrator\AppData\Local\D3DSTemp\script.ps1""", 0, False
