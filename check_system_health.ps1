# check_system_health.ps1
# Use this script right before your presentation to verify all 5 agents are active.

Write-Host "🕵️ Checking XDR System Health..." -ForegroundColor Cyan

# Check Backend
try {
    $hosts = Invoke-RestMethod -Uri http://localhost:8001/api/v1/hosts
    $count = $hosts.Count
    
    if ($count -ge 5) {
        Write-Host "✅ PERFECT: Found $count Active Agents reporting to Dashboard!" -ForegroundColor Green
    } elseif ($count -gt 0) {
        Write-Host "⚠️ WARNING: Only $count agents found. Expected 5 (4 AWS + 1 Windows)." -ForegroundColor Yellow
    } else {
        Write-Host "❌ ALERT: No agents found! Start your agents now." -ForegroundColor Red
    }
    
    # List them
    Write-Host "`n--- Agent Status ---" -ForegroundColor Gray
    foreach ($h in $hosts) {
        $lastSeen = $h.last_seen
        Write-Host "Host: $($h.hostname) | IP: $($h.ip_address) | Agent ID: $($h.id)" -ForegroundColor Cyan
    }
} catch {
    Write-Host "❌ ERROR: Backend is not running at localhost:8001" -ForegroundColor Red
}

Write-Host "`nReady for Presentation? Check http://localhost:5173" -ForegroundColor Gray
