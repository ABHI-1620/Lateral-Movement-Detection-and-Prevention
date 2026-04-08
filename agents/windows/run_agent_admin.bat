@echo off
echo ========================================
echo Lateral Movement Detection - Windows Agent
echo ========================================
echo.
echo Starting agent with Administrator privileges...
echo.

cd /d "%~dp0"
python -m src.agent_main

pause
