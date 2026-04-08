# deploy_to_aws.ps1
# Deploy and start the full-featured Linux agent on multiple AWS VMs (PARALLEL)
# Usage: .\deploy_to_aws.ps1
# Usage: .\deploy_to_aws.ps1 -NgrokUrl "https://your-new-url.ngrok-free.app"

param(
    [string]$NgrokUrl = "https://critically-nontypographic-ruthie.ngrok-free.dev"
)

# ----------- CONFIGURATION ---------------------------------------------------
$PEM_PATH = "C:\Users\vakad\Downloads\xdr-key.pem"
$IPS      = @("13.217.240.44", "44.207.100.248", "44.207.147.255", "54.145.29.128")
$USER     = "ubuntu"
$SSH      = "C:\Windows\System32\OpenSSH\ssh.exe"
$SCP      = "C:\Windows\System32\OpenSSH\scp.exe"
# -----------------------------------------------------------------------------

$NgrokBase = $NgrokUrl.TrimEnd('/').Replace('/api/v1', '')
$NgrokApi  = "$NgrokBase/api/v1"

$ScriptDir = if ($PSScriptRoot -ne '') { $PSScriptRoot } else { Split-Path $MyInvocation.MyCommand.Path }
$AgentDir  = Join-Path $ScriptDir "agents\linux\src"

Write-Host ""
Write-Host "========================================" -ForegroundColor Cyan
Write-Host "  XDR Agent - Parallel Deploy Script" -ForegroundColor Cyan
Write-Host "========================================" -ForegroundColor Cyan
Write-Host "  PEM   : $PEM_PATH"
Write-Host "  VMs   : $($IPS -join ', ')"
Write-Host "  Ngrok : $NgrokApi"
Write-Host "  Agent : $AgentDir"
Write-Host ""

# ----------- Pre-flight checks -----------------------------------------------
if (-not (Test-Path $PEM_PATH)) {
    Write-Host "ERROR: PEM key not found: $PEM_PATH" -ForegroundColor Red; exit 1
}
if (-not (Test-Path "$AgentDir\agent_main.py")) {
    Write-Host "ERROR: agent_main.py not found: $AgentDir" -ForegroundColor Red; exit 1
}
if (-not (Test-Path "$AgentDir\enforcer.py")) {
    Write-Host "ERROR: enforcer.py not found: $AgentDir" -ForegroundColor Red; exit 1
}

# ----------- Build patch script (UTF-8, LF only — no BOM, no CRLF) -----------
# WriteAllLines on Windows uses CRLF → bash sees "set -e\r" → "invalid option".
# Join lines with "`n" and use WriteAllText to force Unix LF endings.
$PatchScript = Join-Path $env:TEMP "patch_agent.sh"
$PatchLines  = @(
    "#!/bin/bash",
    "FILE=/home/$USER/src/agent_main.py",
    "sed -i `"s|NGROK_URL = .*|NGROK_URL = \`"$NgrokApi\`"|g`" `$FILE",
    "sed -i `"s|BACKEND_URL = LOCAL_URL|BACKEND_URL = NGROK_URL|g`" `$FILE",
    "echo PATCH_OK"
)
$Utf8NoBom   = [System.Text.UTF8Encoding]::new($false)
[System.IO.File]::WriteAllText($PatchScript, ($PatchLines -join "`n") + "`n", $Utf8NoBom)

# ----------- Per-VM deploy scriptblock (runs in parallel) --------------------
$DeployBlock = {
    param($IP, $USER, $PEM_PATH, $SSH, $SCP, $AgentDir, $NgrokApi, $PatchScript)

    $log = @()
    function SSHRun([string]$Cmd) {
        return (& $SSH -i $PEM_PATH -o StrictHostKeyChecking=no -o ConnectTimeout=10 `
            "${USER}@${IP}" $Cmd 2>&1)
    }

    # 1 — Connectivity
    $log += "  [$IP] [1/5] Checking connectivity..."
    $ping = & $SSH -i $PEM_PATH -o StrictHostKeyChecking=no -o ConnectTimeout=8 `
        -o BatchMode=yes "${USER}@${IP}" "echo ALIVE" 2>&1
    if ($ping -notmatch "ALIVE") {
        $log += "  [$IP] SKIP: unreachable (check SG port 22 / PEM key)"
        return [PSCustomObject]@{ IP=$IP; Status="UNREACHABLE"; Log=$log }
    }
    $log += "  [$IP] [1/5] Reachable."

    # 2 — Create remote dir
    SSHRun "mkdir -p /home/$USER/src" | Out-Null
    $log += "  [$IP] [2/5] Remote directory ready."

    # 3 — Upload agent files
    $scpOut = & $SCP -i $PEM_PATH -o StrictHostKeyChecking=no -r `
        "$AgentDir/" "${USER}@${IP}:/home/$USER/src/" 2>&1
    if ($LASTEXITCODE -ne 0) {
        $log += "  [$IP] ERROR: SCP upload failed: $scpOut"
        return [PSCustomObject]@{ IP=$IP; Status="UPLOAD_FAILED"; Log=$log }
    }
    $log += "  [$IP] [3/5] Files uploaded."

    # 4 — Patch ngrok URL (SCP the pre-built LF-only script, then run it)
    & $SCP -i $PEM_PATH -o StrictHostKeyChecking=no `
        $PatchScript "${USER}@${IP}:/home/$USER/patch_agent.sh" 2>&1 | Out-Null
    $patchOut = SSHRun "bash /home/$USER/patch_agent.sh && rm -f /home/$USER/patch_agent.sh"
    if ($patchOut -match "PATCH_OK") {
        $log += "  [$IP] [4/5] URL patched OK -> $NgrokApi"
    } else {
        $log += "  [$IP] [4/5] WARN: patch output: $patchOut"
    }

    # 5 — Install deps (skip if already present), kill old, start fresh
    $depsOk = SSHRun "python3 -c 'import psutil,requests' 2>/dev/null && echo HAVE_DEPS"
    if ($depsOk -notmatch "HAVE_DEPS") {
        $log += "  [$IP] [5/5] Installing Python dependencies..."
        SSHRun "sudo apt-get install -y -qq python3-pip python3-psutil python3-requests 2>/dev/null; pip3 install -q requests psutil --break-system-packages 2>/dev/null || pip3 install -q requests psutil 2>/dev/null" | Out-Null
    } else {
        $log += "  [$IP] [5/5] Dependencies already installed, skipping."
    }

    SSHRun "sudo pkill -f agent_main.py 2>/dev/null; sleep 1" | Out-Null
    SSHRun "cd /home/$USER/src && sudo nohup python3 agent_main.py > /home/$USER/agent.log 2>&1 &" | Out-Null

    Start-Sleep -Seconds 3
    $check = SSHRun "pgrep -f agent_main.py > /dev/null 2>&1 && echo RUNNING || echo STOPPED"
    if ($check -match "RUNNING") {
        $log += "  [$IP] [5/5] Agent is RUNNING."
        return [PSCustomObject]@{ IP=$IP; Status="OK"; Log=$log }
    } else {
        $tail = SSHRun "tail -10 /home/$USER/agent.log 2>/dev/null || echo '(no log)'"
        $log += "  [$IP] [5/5] Agent did NOT start. Log: $tail"
        return [PSCustomObject]@{ IP=$IP; Status="START_FAILED"; Log=$log }
    }
}

# ----------- Launch all VMs in parallel with Start-Job ----------------------
Write-Host "  Deploying to all $($IPS.Count) VMs in parallel..." -ForegroundColor Cyan
Write-Host ""

$jobs = @()
foreach ($IP in $IPS) {
    $jobs += Start-Job -ScriptBlock $DeployBlock `
        -ArgumentList $IP, $USER, $PEM_PATH, $SSH, $SCP, $AgentDir, $NgrokApi, $PatchScript
}

# Wait for all jobs and stream output as each one finishes
$Results = @()
$jobs | ForEach-Object {
    $result = $_ | Wait-Job | Receive-Job
    foreach ($line in $result.Log) { Write-Host $line }
    Write-Host ""
    $Results += $result
}
$jobs | Remove-Job

# Cleanup temp patch script
if (Test-Path $PatchScript) { Remove-Item $PatchScript -Force }

# ----------- Summary ---------------------------------------------------------
Write-Host "========================================" -ForegroundColor Cyan
Write-Host "  Deployment Summary" -ForegroundColor Cyan
Write-Host "========================================" -ForegroundColor Cyan
foreach ($r in $Results) {
    $color = switch ($r.Status) {
        "OK"          { "Green"  }
        "UNREACHABLE" { "Red"    }
        default       { "Yellow" }
    }
    Write-Host ("  {0,-20} {1}" -f $r.IP, $r.Status) -ForegroundColor $color
}

$okCount = ($Results | Where-Object { $_.Status -eq "OK" }).Count
Write-Host ""
if ($okCount -eq $IPS.Count) {
    Write-Host "  All $okCount agents deployed successfully!" -ForegroundColor Green
} else {
    Write-Host "  $okCount / $($IPS.Count) agents deployed." -ForegroundColor Yellow
}

Write-Host ""
Write-Host "Useful commands:" -ForegroundColor Cyan
foreach ($IP in $IPS) {
    Write-Host "  Logs : ssh -i `"$PEM_PATH`" ${USER}@${IP} 'tail -f ~/agent.log'"
}
Write-Host ""
Write-Host "  Redeploy : .\deploy_to_aws.ps1 -NgrokUrl `"<url>`""
Write-Host "  Dashboard: http://localhost:5173"
Write-Host "  Agents appear within ~10s of startup."
Write-Host ""
