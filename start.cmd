@echo off
cd /d "%~dp0"
if not "%~1"=="" (
    python -E -s -B server.py %*
) else (
    "%SystemRoot%\System32\WindowsPowerShell\v1.0\powershell.exe" -NoProfile -ExecutionPolicy RemoteSigned -File "%~dp0autostart.ps1" Start
)
if errorlevel 1 pause
