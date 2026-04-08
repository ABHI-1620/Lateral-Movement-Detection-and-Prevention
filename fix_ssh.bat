@echo off
echo ========================================
echo Installing Windows OpenSSH Client
echo ========================================
echo.
echo Running PowerShell install command with Administrative privileges...

:: Run the install command in an elevated prompt
powershell -Command "Start-Process powershell -ArgumentList 'Add-WindowsCapability -Online -Name OpenSSH.Client~~~~0.0.1.0' -Verb RunAs"

echo.
echo 🛡️ A new Window has popped up asking for permission. 
echo CLICK 'YES' to install the SSH and SCP tools.
echo.
echo Once the installation completes, please RESTART YOUR CURRENT terminal.
echo.
pause
