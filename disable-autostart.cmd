@echo off
"%SystemRoot%\System32\WindowsPowerShell\v1.0\powershell.exe" -NoProfile -ExecutionPolicy RemoteSigned -File "%~dp0autostart.ps1" Disable
if errorlevel 1 (
    pause
    exit /b 1
)
pause
