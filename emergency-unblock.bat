@echo off
rem Emergency unblock: removes every website block Threatifier put on this computer.
rem Double-click it. It asks for administrator rights by itself.
net session >nul 2>&1
if %errorlevel% neq 0 (
    powershell -NoProfile -Command "Start-Process -FilePath '%~f0' -Verb RunAs"
    exit /b
)
powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0tools\emergency-unblock.ps1"
echo.
pause
