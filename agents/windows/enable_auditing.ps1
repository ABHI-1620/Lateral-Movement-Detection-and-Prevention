# enable_auditing.ps1
# Administrator PowerShell script to enable Process Creation Auditing (ID 4688) with Command Lines

if (-NOT ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole] "Administrator")) {
    Write-Warning "Please run this script as an Administrator!"
    exit
}

Write-Host "--- Configuring Advanced Auditing for Lateral Movement Detection (Agent V3) ---" -ForegroundColor Cyan

# 1. Enable Success/Failure auditing for 'Process Creation'
auditpol /set /subcategory:"Process Creation" /success:enable /failure:enable

# 2. Enable Command Line capture in Process Creation events via Registry
$registryPath = "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\Audit"
$name = "ProcessCreationIncludeCmdLine_Output"
$value = 1

if (-not (Test-Path $registryPath)) {
    New-Item -Path $registryPath -Force | Out-Null
}

New-ItemProperty -Path $registryPath -Name $name -Value $value -PropertyType DWORD -Force | Out-Null

Write-Host "✅ Audit Policy Set: Process Creation success/failure enabled." -ForegroundColor Green
Write-Host "✅ Registry Set: Process Command-Line logging enabled." -ForegroundColor Green

Write-Host "`n⚠️  RESTART REQUIRED for changes to take full effect." -ForegroundColor Yellow
Write-Host "After restart, Agent V3 will be able to detect T1059: Command and Scripting Interpreter." -ForegroundColor Gray
