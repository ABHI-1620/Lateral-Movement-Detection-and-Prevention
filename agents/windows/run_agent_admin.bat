@echo off
setlocal enabledelayedexpansion

:: ============================================================
::  Lateral Movement Detection - Windows Agent Launcher
::  Double-click OR Right-click -> Run as Administrator
::  Auto-elevates to Administrator via UAC if needed.
:: ============================================================

:: ── Step 1: Auto-elevate to Administrator ──────────────────
net session >nul 2>&1
if %errorLevel% neq 0 (
    echo [INFO] Not running as Administrator. Requesting elevation via UAC...
    powershell -Command "Start-Process -FilePath '%~f0' -Verb RunAs -WorkingDirectory '%~dp0'"
    exit /b
)

:: ── Running as Administrator from here ────────────────────
cls
echo ========================================
echo  XDR Lateral Movement Detection Agent
echo  Running as ADMINISTRATOR
echo ========================================
echo.

:: ── Step 2: Verify Python ──────────────────────────────────
python --version >nul 2>&1
if %errorLevel% neq 0 (
    echo [ERROR] Python not found in PATH.
    echo         Install Python 3.8+ from https://python.org
    echo         Make sure to tick "Add Python to PATH" during install.
    pause
    exit /b 1
)
for /f "tokens=*" %%v in ('python --version 2^>^&1') do echo [OK] %%v found.

:: ── Step 3: Install / verify Python dependencies ───────────
echo.
echo [INFO] Checking Python dependencies...
cd /d "%~dp0"

pip install -q -r requirements.txt 2>nul
if %errorLevel% neq 0 (
    echo [WARN] requirements.txt install failed. Installing packages individually...
    pip install pywin32 psutil requests --quiet
)

:: pywin32 needs a post-install step to register its COM objects
python -c "import win32evtlog" >nul 2>&1
if %errorLevel% neq 0 (
    echo [INFO] Completing pywin32 post-install registration...
    python -m pip install pywin32 --quiet
    python Scripts\pywin32_postinstall.py -install >nul 2>&1
    :: Fallback: direct post-install via pip scripts folder
    for /f "delims=" %%p in ('python -c "import sys; print(sys.prefix)"') do (
        python "%%p\Scripts\pywin32_postinstall.py" -install >nul 2>&1
    )
)

python -c "import win32evtlog, psutil, requests" >nul 2>&1
if %errorLevel% neq 0 (
    echo [ERROR] Required packages still missing after install attempt.
    echo         Run manually: pip install pywin32 psutil requests
    pause
    exit /b 1
)
echo [OK] All dependencies ready.

:: ── Step 4: Start the agent ────────────────────────────────
echo.
echo [INFO] Starting Windows Agent (V3 Forensic)...
echo [INFO] Backend: auto-discovers local (localhost:8001) or ngrok tunnel
echo [INFO] Press Ctrl+C to stop.
echo ========================================
echo.

cd /d "%~dp0src"
python agent_main.py

:: Agent exited (Ctrl+C or crash)
echo.
echo [INFO] Agent stopped.
pause
