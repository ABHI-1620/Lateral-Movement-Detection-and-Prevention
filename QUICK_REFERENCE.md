# Quick Reference Guide

## 🚀 Starting the System

### Option 1: Quick Start (Recommended)
```powershell
python start_services.py
```

### Option 2: Manual Start
```powershell
# Terminal 1: Backend
python -m uvicorn backend.main:app --port 8001

# Terminal 2: Detection Engine
python -m backend.detection

# Terminal 3: Orchestrator (optional)
python -m backend.orchestrator

# Terminal 4: Rollback Service (optional)
python -m backend.rollback_service

# Terminal 5: Frontend
cd frontend && npm run dev
```

### Option 3: Docker
```powershell
docker-compose up -d
```

---

## 🧪 Running Tests

### Full Evaluation Suite
```powershell
cd tests
python evaluation_suite.py
```

### Generate Report
```powershell
python report_generator.py evaluation_report_20260107_123456.json
```

### Unit Tests
```powershell
python test_graph.py
```

### Integration Tests
```powershell
python verify_phase1.py  # Detection only
python verify_phase2.py  # Detection + Enforcement
```

---

## 📊 Viewing Metrics

### Web Browser
- **API Docs**: http://localhost:8001/docs
- **Metrics (JSON)**: http://localhost:8001/api/v1/metrics
- **Prometheus Format**: http://localhost:8001/metrics
- **Dashboard**: http://localhost:5173

### Command Line
```powershell
# Health check
curl http://localhost:8001/health

# Metrics
curl http://localhost:8001/api/v1/metrics

# All alerts
curl http://localhost:8001/api/v1/alerts

# Attack graph
curl http://localhost:8001/api/v1/graph?minutes=60

# All hosts
curl http://localhost:8001/api/v1/hosts
```

---

## ⚙️ Configuration

### Edit Detection Rules
```powershell
notepad backend\detection_rules.yaml
# Then reload without restart (future feature)
```

### Add Allowlist Entry
```yaml
# In detection_rules.yaml
allowlists:
  jump_hosts:
    - hostname: YOUR-JUMPHOST
      ip: 10.0.0.100
```

### Adjust TTL for Rollback
```python
# In backend/orchestrator.py
cmd = Command(
    agent_id=target_agent,
    command_type="QUARANTINE_HOST",
    ttl_minutes=30  # Change from default 60
)
```

---

## 🔧 Troubleshooting

### Backend Won't Start
```powershell
# Check if port 8001 is in use
netstat -ano | findstr :8001

# Install dependencies
pip install -r backend/requirements.txt

# Initialize database
python -c "from backend.database import init_db; init_db()"
```

### No Alerts Generated
```powershell
# Check detection engine is running
ps | findstr python

# Check if events in database
sqlite3 lateral_movement.db "SELECT COUNT(*) FROM events;"

# Check detection logs
# Look for "ALERT GENERATED" in console output

# Manually trigger detection
curl -X POST http://localhost:8001/api/v1/debug/detect
```

### Agent Not Connecting
```powershell
# Windows: Must run as Administrator
# Right-click PowerShell → Run as Administrator

# Check backend is reachable
curl http://localhost:8001/health

# Check agent logs for errors
```

### Enforcement Not Working
```powershell
# Windows: Verify Administrator privileges
whoami /groups | findstr "S-1-5-32-544"

# Check firewall rules were applied
netsh advfirewall firewall show rule name=all | findstr LM_

# Linux: Verify root access
id

# Check iptables rules
sudo iptables -L -n | grep LM_
```

### Frontend Not Loading
```powershell
cd frontend

# Install dependencies
npm install

# Check if port 5173 is free
netstat -ano | findstr :5173

# Start dev server
npm run dev
```

---

## 📝 Common Tasks

### Inject Test Attack Pattern
```powershell
cd tests
python inject_demo.py
```

### Clear All Alerts
```powershell
sqlite3 lateral_movement.db "DELETE FROM alerts;"
```

### Reset Database
```powershell
rm lateral_movement.db
python -c "from backend.database import init_db; init_db()"
```

### View Last 10 Alerts
```powershell
sqlite3 lateral_movement.db "SELECT title, description, timestamp FROM alerts ORDER BY timestamp DESC LIMIT 10;"
```

### Check Rule Statistics
```powershell
curl http://localhost:8001/api/v1/metrics | python -m json.tool
```

---

## 🎓 Demo Preparation

### 1. Start Everything
```powershell
python start_services.py
# Wait 10 seconds for services to initialize
```

### 2. Open Dashboard
```
http://localhost:5173
```

### 3. Run Demo Attack
```powershell
# In new terminal
cd tests
python inject_demo.py
```

### 4. Show Results
- Dashboard shows live alert
- Attack graph updates with path
- Alert feed displays detection details

### 5. Show Enforcement
```powershell
# Check commands generated
curl http://localhost:8001/api/v1/commands/workstation-01

# Show rollback will occur after TTL
curl http://localhost:8001/api/v1/metrics
```

---

## 📋 Checklist for Review/Exam

**Before Presentation:**
- [ ] All services start without errors
- [ ] Dashboard loads correctly
- [ ] At least one test scenario passes
- [ ] Metrics endpoint returns data
- [ ] README.md is complete
- [ ] Evaluation report generated

**Be Prepared to Explain:**
- [ ] Graph-based detection model
- [ ] How 10 rules work
- [ ] Allowlist system purpose
- [ ] Enforcement rollback mechanism
- [ ] Why rule-based (vs ML)
- [ ] MITRE ATT&CK mapping
- [ ] Limitations and future work

**Demo Flow:**
1. Show architecture diagram
2. Start services
3. Explain rule configuration
4. Run test attack
5. Show detection in dashboard
6. Explain enforcement
7. Show metrics/performance
8. Discuss limitations
9. Present future work

---

## 🔗 Important File Locations

| Purpose | File Path |
|---------|-----------|
| Detection Rules | `backend/detection_rules.yaml` |
| Backend API | `backend/main.py` |
| Detection Engine | `backend/detection.py` |
| Rule Loader | `backend/rule_loader.py` |
| Orchestrator | `backend/orchestrator.py` |
| Rollback Service | `backend/rollback_service.py` |
| Metrics | `backend/metrics.py` |
| Windows Agent | `agents/windows/src/agent_main.py` |
| Windows Enforcer | `agents/windows/src/enforcer.py` |
| Linux Agent | `agents/linux/src/linux_agent.py` |
| Linux Enforcer | `agents/linux/src/linux_enforcer.py` |
| Evaluation Suite | `tests/evaluation_suite.py` |
| Report Generator | `tests/report_generator.py` |
| Database Schema | `backend/database.py` |
| Docker Compose | `docker-compose.yml` |
| Main README | `README.md` |

---

## 💡 Pro Tips

1. **Always run agents as Admin/root** for real enforcement
2. **Use allowlists** to reduce false positives
3. **Start with simulation mode** to test rules safely
4. **Check metrics** regularly for performance issues
5. **Generate reports** before presentations
6. **Keep TTL reasonable** (30-60 minutes)
7. **Test rollback** to ensure it works
8. **Document custom rules** for reproducibility

---

## 🆘 Getting Help

### Log Locations
- Backend: Console output (no file logging yet)
- Agents: Console output with timestamps
- Detection: Console with "[ALERT GENERATED]" markers

### Debug Mode
```powershell
# Set log level to DEBUG
# In backend/main.py, change:
logging.basicConfig(level=logging.DEBUG)
```

### Reset Everything
```powershell
# Stop all services
# Delete databases
rm *.db

# Reinstall dependencies
pip install -r backend/requirements.txt

# Start fresh
python start_services.py
```

---

**Quick Start Time:** 2 minutes
**Full Demo Preparation:** 10 minutes
**Evaluation Test Run:** 3 minutes

Good luck with your project review! 🎉
