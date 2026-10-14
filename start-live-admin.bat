@echo off
REM ============================================================================
REM  Threatifier - backend ONLY, as Administrator (live-lite branch, live mode).
REM  Only needed if Live mode says it cannot open the interface (permission).
REM  On this laptop Npcap allows capture without admin (AdminOnly=0), so try
REM  the normal start.bat first.
REM
REM  How: 1. close the "Threatifier backend" window if it is open
REM       2. right-click this file -> Run as administrator
REM       3. double-click start.bat as usual: it sees the backend running and
REM          only starts the frontend.
REM  Live mode only LISTENS. It never sends packets. Only scan your own machine.
REM ============================================================================
setlocal EnableExtensions
cd /d "%~dp0"
net session >nul 2>&1
if errorlevel 1 (
  echo  This window is NOT running as Administrator.
  echo  Right-click start-live-admin.bat and choose "Run as administrator".
  pause
  exit /b 1
)
if not exist "backend\.venv\Scripts\python.exe" (
  echo  Run start.bat once first: it creates the Python environment.
  pause
  exit /b 1
)
curl -sf -o nul http://localhost:8000/api/health
if not errorlevel 1 (
  echo  A backend is already running on port 8000. Close its window first, then run this again.
  pause
  exit /b 1
)
title Threatifier backend (Administrator) - close to stop
cd backend
echo  Starting the backend as Administrator on http://localhost:8000 ...
".venv\Scripts\python.exe" -m uvicorn app.main:app --port 8000
pause
