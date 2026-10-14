@echo off
REM ============================================================================
REM  Threatifier - one-click start for Windows.
REM  First run: creates the Python 3.11 virtual environment and installs packages.
REM  Every run: starts the backend (port 8000) and frontend (port 5173) in two
REM  windows and opens the app in your browser. Close those windows to stop.
REM ============================================================================
setlocal EnableExtensions
cd /d "%~dp0"
title Threatifier launcher

echo.
echo  === Threatifier ===
echo.

REM ---- 1. Python 3.11 --------------------------------------------------------
REM We use the "py" launcher with -3.11 on purpose: this PC also has newer Python
REM versions, and some ML libraries are not available for them yet.
echo [1/5] Checking Python 3.11 ...
py -3.11 --version >nul 2>&1
if errorlevel 1 (
  echo   ERROR: Python 3.11 was not found through "py -3.11".
  echo   Install Python 3.11 from https://www.python.org/downloads/ and run this again.
  goto :fail
)
for /f "tokens=*" %%v in ('py -3.11 --version') do echo   Found %%v

REM ---- 2. Node.js 20+ --------------------------------------------------------
echo [2/5] Checking Node.js 20+ ...
where node >nul 2>&1
if errorlevel 1 (
  echo   ERROR: Node.js was not found. Install Node.js 20 LTS or newer from https://nodejs.org/
  goto :fail
)
for /f "tokens=1 delims=." %%v in ('node --version') do set "NODE_MAJOR=%%v"
set "NODE_MAJOR=%NODE_MAJOR:v=%"
if %NODE_MAJOR% LSS 20 (
  echo   ERROR: Node.js 20 or newer is required. Please update from https://nodejs.org/
  goto :fail
)
echo   Found Node.js major version %NODE_MAJOR%

REM ---- 3. Backend virtual environment and packages ---------------------------
echo [3/5] Preparing the backend ...
if not exist "backend\.venv\Scripts\python.exe" (
  echo   Creating the virtual environment with Python 3.11 ...
  py -3.11 -m venv "backend\.venv"
  if errorlevel 1 goto :fail
)
"backend\.venv\Scripts\python.exe" -c "import sys; sys.exit(0 if sys.version_info[:2] == (3, 11) else 1)"
if errorlevel 1 (
  echo   ERROR: backend\.venv was made with a different Python version.
  echo   Delete the folder backend\.venv and run start.bat again.
  goto :fail
)
REM Install packages only when requirements.txt changed since the last install.
fc /b "backend\requirements.txt" "backend\.venv\requirements.installed" >nul 2>&1
if errorlevel 1 (
  echo   Installing Python packages - the first time this takes a few minutes ...
  "backend\.venv\Scripts\python.exe" -m pip install --upgrade pip --quiet
  "backend\.venv\Scripts\python.exe" -m pip install -r "backend\requirements.txt"
  if errorlevel 1 goto :fail
  copy /y "backend\requirements.txt" "backend\.venv\requirements.installed" >nul
) else (
  echo   Python packages are up to date.
)
if not exist "backend\.env" copy "backend\.env.example" "backend\.env" >nul

REM ---- 4. Frontend packages ---------------------------------------------------
echo [4/5] Preparing the frontend ...
if not exist "frontend\node_modules" (
  echo   Installing frontend packages - the first time this takes a few minutes ...
  pushd frontend
  call npm install --no-fund --no-audit
  if errorlevel 1 (
    popd
    goto :fail
  )
  popd
) else (
  echo   Frontend packages are installed.
)

REM ---- 5. Start both servers ---------------------------------------------------
echo [5/5] Starting Threatifier ...
curl -sf -o nul http://localhost:8000/api/health
if errorlevel 1 (
  start "Threatifier backend - close to stop" /D "%~dp0backend" cmd /k ".venv\Scripts\python.exe -m uvicorn app.main:app --reload --reload-dir app --port 8000"
) else (
  echo   Backend is already running.
)
curl -sf -o nul http://localhost:5173
if errorlevel 1 (
  start "Threatifier frontend - close to stop" /D "%~dp0frontend" cmd /k "npm run dev"
) else (
  echo   Frontend is already running.
)

echo   Waiting for the backend ...
call :wait_for http://localhost:8000/api/health
echo   Waiting for the frontend ...
call :wait_for http://localhost:5173

start "" http://localhost:5173
echo.
echo  Threatifier is running at http://localhost:5173
echo  API docs: http://localhost:8000/docs
echo  To stop: close the "Threatifier backend" and "Threatifier frontend" windows.
echo.
exit /b 0

REM Wait up to 60 seconds until the URL answers.
:wait_for
set /a TRIES=0
:wait_loop
curl -sf -o nul %1
if not errorlevel 1 exit /b 0
set /a TRIES+=1
if %TRIES% GEQ 60 (
  echo   WARNING: %1 did not answer after 60 seconds. Check the server windows for errors.
  exit /b 1
)
REM ping is used as a 1-second sleep because it works in every kind of console.
ping -n 2 127.0.0.1 >nul
goto :wait_loop

:fail
echo.
echo  Start-up failed. Read the message above, fix it, and run start.bat again.
pause
exit /b 1
