' TEST FILE - CyberGuard AI Detection Test
' This VBScript contains suspicious patterns for testing

' Simulated malware patterns (safe - does nothing)
Dim strCommand
strCommand = "cmd.exe /c echo test"

' These strings trigger detection
' CreateObject("WScript.Shell")
' powershell -ExecutionPolicy Bypass
' HKEY_CURRENT_USER\Software\Microsoft\Windows\CurrentVersion\Run

WScript.Echo "CyberGuard AI Test - If you see this, the script ran"
