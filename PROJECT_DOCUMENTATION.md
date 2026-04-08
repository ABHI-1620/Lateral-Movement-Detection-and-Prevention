# XDR Lateral Movement Detection Platform
## Complete Project Documentation

---

## Table of Contents

1. [Project Overview](#1-project-overview)
2. [How the Project Works](#2-how-the-project-works)
3. [Architecture Explained](#3-architecture-explained)
4. [Project Setup & Running Guide](#4-project-setup--running-guide)
5. [Agent Deep Dive](#5-agent-deep-dive)
6. [Dashboard Features Explained](#6-dashboard-features-explained)
7. [Detection Rules Explained](#7-detection-rules-explained)
8. [ML Behavioral Analysis](#8-ml-behavioral-analysis)
9. [Response & Enforcement](#9-response--enforcement)
10. [Complete Project Structure](#10-complete-project-structure)

---

## 1. Project Overview

This is an **Extended Detection and Response (XDR)** platform built to detect **lateral movement** attacks in real time across a multi-machine enterprise network. It monitors authentication events, network connections, and process activity on both Windows and Linux hosts, correlates them into attack chains, raises alerts, and can automatically isolate compromised hosts.

### What Problem Does It Solve?

Traditional security tools (antivirus, firewalls) detect threats on individual machines in isolation. An attacker who slowly hops from one machine to another — never triggering a single big alarm — can go undetected for weeks. This platform detects exactly that pattern: the **chain of lateral movement** from an initial breach all the way to Domain Controller compromise.

### Lab Environment

| Machine | Role | IP |
|---|---|---|
| VAKADA Laptop (Windows) | Backend Host + Windows Agent | localhost |
| VirtualBox Ubuntu | Attacker / Linux Agent | 10.0.2.15 (NAT) |
| AWS EC2 VM-01 | First Breach Target | 172.31.25.64 |
| AWS EC2 VM-02 | Pivot Target | 172.31.29.148 |
| AWS EC2 VM-03 | Internal Server | 172.31.19.204 |
| AWS EC2 VM-04 | Domain Controller | 172.31.23.254 |

---

## 2. How the Project Works

### End-to-End Flow

```
ATTACKER performs SSH login attempt
        ↓
Linux Agent on target VM reads auth.log
        ↓
Agent also scans TCP connections (psutil) — catches outgoing SSH from attacker
        ↓
Agent sends telemetry (JSON) → ngrok tunnel → FastAPI backend
        ↓
Backend normalizes event → stores in SQLite DB
        ↓
Detection Rules Engine scans event → fires alert (e.g. BF-001 Password Spray)
        ↓
Graph Engine adds directed edge: Attacker IP → Target VM
        ↓
ML Engine scores the behavioural pattern for anomaly
        ↓
Alert broadcast via WebSocket → React Dashboard updates in real time
        ↓
Operator sees alert + attack graph showing the hop chain
        ↓
Operator clicks "Isolate" → Command sent to agent
        ↓
Agent runs iptables DROP rules → host is isolated
        ↓
After 60 minutes → Rollback Service removes the firewall rules automatically
```

### Key Design Principles

- **Real agents on real machines** — not a simulation. Agents run on actual AWS EC2 VMs and collect real OS telemetry.
- **Dual detection** — both rule-based (40+ handcrafted rules) and ML-based (Isolation Forest anomaly detection) run in parallel.
- **Graph correlation** — individual events are connected into an attack chain visible as a directed graph.
- **Safe enforcement** — isolation is temporary (60-minute TTL), after which the host is automatically un-isolated. No permanent damage.
- **Real-time** — all detections reach the dashboard within 10 seconds of the event.

---

## 3. Architecture Explained

The platform has four distinct layers:

### Layer 1 — Endpoint Layer (Agents)

Agents are lightweight Python scripts running on each monitored host. They collect security telemetry and send it to the backend every 5 seconds.

**Windows Agent** (`agents/windows/src/agent_main.py`)
- Reads the **Windows Security Event Log** using Win32 API
- Scans **outgoing TCP connections** using psutil to detect outbound SSH/RDP/SMB/WinRM
- Requires Administrator privileges to read the Security log
- Auto-discovers backend (local first, ngrok fallback)

**Linux Agent** (`agents/linux/src/agent_main.py`)
- Reads `/var/log/auth.log` incrementally (tracks file position, handles log rotation)
- Scans **outgoing TCP connections** using psutil including TIME_WAIT state
- Requires root privileges to read auth.log
- On first run, reads the last 30 KB of auth.log to catch recent history

**Enforcers** (`enforcer.py` in each agent folder)
- Execute isolation commands received from the backend
- Windows: uses `netsh advfirewall` to create firewall rules
- Linux: uses `iptables -I INPUT -j DROP` to block ports
- Return ACK with rule IDs so the Rollback Service knows what to undo

### Layer 2 — Transport Layer

Agents reach the backend through different paths depending on their network location:

| Agent Location | Transport Method |
|---|---|
| AWS EC2 VMs | ngrok HTTPS tunnel (agent → internet → your laptop) |
| VirtualBox Ubuntu | NAT Bridge `10.0.2.2:8001` (VM → host Windows directly) |
| Windows Laptop | Direct `localhost:8001` |

The agent auto-discovers which path works at startup using a health check.

### Layer 3 — Backend (FastAPI)

The backend is the brain of the platform. It runs on your Windows laptop at port 8001.

**Telemetry Ingestion** (`POST /api/v1/telemetry`)
- Receives JSON payloads from all agents
- Normalizes events (fixes timestamps, resolves IPs)
- Creates or updates the host record in the database
- Stores auth events, network connections, process events

**SQLite Database** (`lateral_movement.db`)
- `hosts` table: one row per agent (hostname, IP, OS version, last seen, vulnerabilities)
- `events` table: every auth event and network connection (7-day retention)
- `alerts` table: every fired detection rule result (30-day retention)
- `commands` table: isolation/rollback commands and their status

**Detection Rules Engine** (`detection_rules.yaml` + `detection_rules.py`)
- Runs as a background thread every 10 seconds
- Evaluates 40+ YAML-defined rules against recent events
- Each rule has: conditions, severity, score, MITRE ATT&CK mapping

**Graph Engine** (`graph_engine.py`)
- Builds a NetworkX MultiDiGraph of host connections
- Each directed edge = one authentication event (source → target)
- Prunes edges older than 60 minutes to keep the graph current
- Used by the Attack Graph tab in the dashboard

**ML Anomaly Engine** (`ml_engine.py`)
- Trains an Isolation Forest model on historical auth event patterns
- Scores new events against the baseline
- Fires an anomaly alert when behaviour deviates significantly
- Retrains automatically every 24 hours

**Policy Orchestrator** (`orchestrator.py`)
- Runs every 10 seconds, checks recent alerts
- Calculates threat score per alert
- If score ≥ 60: creates a QUARANTINE_HOST command in the database

**Rollback Service** (`rollback_service.py`)
- Runs every 30 seconds, checks executed commands
- When TTL (default 60 minutes) expires: creates a ROLLBACK command
- Agents pick up the rollback command on their next poll cycle

**WebSocket** (`/api/v1/ws`)
- Broadcasts real-time notifications to all connected dashboard clients
- Triggered whenever a new alert or event is stored

### Layer 4 — SOC Dashboard (React)

Built with React + Vite + TailwindCSS, running at port 5173. It connects to the backend via both REST API polling (every 5 seconds) and WebSocket (instant push).

---

## 4. Project Setup & Running Guide

### Prerequisites

| Requirement | Version | Purpose |
|---|---|---|
| Python | 3.10+ | Backend + Agents |
| Node.js | 18+ | Frontend |
| ngrok | Any | Tunnel for AWS agents |
| OpenSSH | Built-in Win11 | Deploy agents to AWS |
| PEM Key | `xdr-key.pem` | SSH access to AWS VMs |

### Step 1 — Install Backend Dependencies

```bash
cd C:\Users\vakad\Downloads\lateral-movement-detection

# Create virtual environment (recommended)
python -m venv .venv
.venv\Scripts\activate

# Install all backend packages
pip install -r backend/requirements.txt
```

### Step 2 — Install Frontend Dependencies

```bash
cd frontend
npm install
```

### Step 3 — Start the Backend

```bash
# From project root
cd C:\Users\vakad\Downloads\lateral-movement-detection
python -m uvicorn backend.main:app --host 0.0.0.0 --port 8001
```

You should see:
```
INFO: Application startup complete.
INFO: Started Graph Detection Engine background worker.
INFO: Started Data Retention Manager background task.
INFO: Started ML training worker.
INFO: Uvicorn running on http://0.0.0.0:8001
```

Verify: open `http://localhost:8001/health` → should return `{"status":"healthy"}`

### Step 4 — Start ngrok (for AWS agents)

```bash
# From project root
.\ngrok.exe http 8001
```

Copy the `https://xxxx.ngrok-free.app` URL shown — you will need it in Step 6.

### Step 5 — Start the Frontend Dashboard

```bash
cd frontend
npm run dev
```

Open `http://localhost:5173` in your browser.

### Step 6 — Deploy Agents to AWS VMs

```powershell
# From project root (PowerShell)
.\deploy_to_aws.ps1 -NgrokUrl "https://your-ngrok-url.ngrok-free.app"
```

This script (in parallel, for all 4 VMs):
1. Checks SSH connectivity
2. Creates `/home/ubuntu/src/` directory
3. Uploads `agent_main.py`, `enforcer.py`, `__init__.py`
4. Patches the ngrok URL into the agent
5. Installs Python dependencies
6. Kills any old agent instance
7. Starts the agent with `sudo nohup python3 agent_main.py`
8. Verifies it is running

### Step 7 — Start the Windows Agent

```bat
# Double-click this file — it auto-elevates via UAC
agents\windows\run_agent_admin.bat
```

Or manually:
```powershell
# Run PowerShell as Administrator
cd agents\windows\src
python agent_main.py
```

### Step 8 — Start the VirtualBox Linux Agent

On your VirtualBox Ubuntu terminal:
```bash
# Copy files from shared folder or via SSH
scp -r /path/to/agents/linux/src/ ~/xdr-agent/

cd ~/xdr-agent
sudo python3 agent_main.py
```

### Step 9 — Verify All Agents Are Online

```powershell
# Quick health check script
.\check_system_health.ps1
```

Or check `http://localhost:5173` — you should see **5 green dots** in the dashboard (4 AWS VMs + 1 Windows laptop).

### Step 10 — Run the Attack Demo

**Option A: Fully Automated (all 15 attacks)**
```bash
# Reset DB first for a clean demo
curl -X DELETE http://localhost:8001/api/v1/reset

python tests\run_all_attacks.py --reset
```

**Option B: Chapter by Chapter**
```bash
python tests\run_all_attacks.py --chapter 1   # Breach
python tests\run_all_attacks.py --chapter 2   # Recon
python tests\run_all_attacks.py --chapter 3   # Lateral Expansion
python tests\run_all_attacks.py --chapter 4   # DC Domination
```

**Option C: Manual (from VirtualBox Ubuntu)**
Follow `ATTACK_DEMO_GUIDE.md` step by step.

### Reset Between Demos

```bash
curl -X DELETE http://localhost:8001/api/v1/reset
```
Or click the **Reset DB** button in the dashboard (top right).

---

## 5. Agent Deep Dive

### What the Windows Agent Collects

The Windows agent reads the **Security Event Log** — the same source used by enterprise SIEM tools — using the Win32 API (`win32evtlog`).

| Event ID | Name | What it means |
|---|---|---|
| 4624 | Successful Logon | Someone successfully logged into this machine |
| 4625 | Failed Logon | A login attempt failed (wrong password/user) |
| 4648 | Explicit Credential Usage | RunAs / WMI / network access with different credentials |
| 4672 | Special Privileges Assigned | Admin-level logon (SeDebugPrivilege, etc.) |
| 4688 | Process Creation | A new process was launched (catches cmd.exe, powershell.exe spawned by WMI) |
| 4698 | Scheduled Task Created | Persistence mechanism detected |
| 4720/4732 | Account/Group Manipulation | New user created or added to admin group |

For each event, the agent extracts: username, source IP, logon type, target machine, timestamp.

**Outgoing connection detection** (psutil TCP scanner):
The event log only records **incoming** connections. To detect when this Windows machine is making lateral movement attempts **outward**, the agent scans all active TCP connections using psutil and looks for connections to lateral movement ports:
- Port 22 (SSH)
- Port 3389 (RDP)
- Port 445 (SMB)
- Port 5985/5986 (WinRM)

It also catches connections in `TIME_WAIT` state — which lingers for 60-90 seconds after a connection closes — meaning even failed 1-second SSH attempts are captured on the next 5-second poll cycle.

### What the Linux Agent Collects

The Linux agent reads `/var/log/auth.log` — the standard Linux authentication log — incrementally.

**Parsed log patterns:**

| Pattern | Event Type | Example log line |
|---|---|---|
| `sshd: Accepted` | Successful SSH login (4624) | `Accepted publickey for ubuntu from 10.0.2.15` |
| `sshd: Failed` | Failed SSH login (4625) | `Failed password for root from 45.33.32.156` |
| `sshd: Invalid user` | Unknown username attempt (4625) | `Invalid user admin from 192.168.1.5` |
| `sshd: [preauth]` | Connection dropped before auth (4625) | `Disconnected from authenticating user ubuntu 10.0.2.15` |
| `sudo: COMMAND=` | Privilege escalation (1001) | `ubuntu : COMMAND=/bin/bash` |

**30 KB lookback on first run**: When the agent starts, instead of skipping to the end of auth.log (which would miss recent events), it reads the last 30 KB — covering approximately 15 minutes of recent authentication history. This ensures the dashboard immediately shows relevant context.

**Log rotation handling**: The agent tracks its file position. If the current file size is smaller than the last known position, it detects a log rotation and resets to position 0 of the new file.

### Telemetry Payload Structure

Every 5 seconds, each agent sends this JSON to `POST /api/v1/telemetry`:

```json
{
  "agent_id": "machine-uuid",
  "hostname": "ip-172-31-25-64",
  "timestamp": 1743780000.0,
  "network_connections": [
    {
      "laddr": "172.31.25.64:22",
      "raddr": "10.0.2.15:54321",
      "status": "ESTABLISHED",
      "process_name": "sshd",
      "pid": 1234
    }
  ],
  "auth_events": [
    {
      "event_id": 4625,
      "time_generated": "2026-04-05T12:00:00",
      "target_user_name": "root",
      "target_machine": "ip-172-31-25-64",
      "ip_address": "10.0.2.15",
      "logon_type": 10,
      "failure_reason": "Authentication failure"
    }
  ],
  "process_events": [...],
  "persistence_events": [...],
  "host_metadata": {
    "os_version": "Linux-5.15.0",
    "ip_address": "172.31.25.64",
    "agent_version": "1.0.0-Resilient",
    "software_list": ["OpenSSH 8.1", "Samba 4.13", ...]
  }
}
```

---

## 6. Dashboard Features Explained

### Critical Alerts (Top Bar)

The top bar shows **live statistics** polled every 5 seconds:
- **Active Agents**: number of hosts that have sent telemetry in the last 5 minutes
- **Critical Alerts**: count of unacknowledged CRITICAL severity alerts
- **Backend Status**: green dot (online) or red dot (offline) with WebSocket indicator

When a new alert fires, the dashboard instantly refreshes because the backend broadcasts a WebSocket message of type `ALERT` to all connected clients.

---

### Live Alerts Feed

**What it is**: A real-time stream of every security rule that has fired, sorted by most recent first.

**What each alert shows**:
- **Rule ID**: e.g. `BF-001`, `PV-010`, `KERB-003`
- **Severity badge**: CRITICAL (red), HIGH (orange), MEDIUM (yellow), LOW (blue)
- **Title**: short description of the attack pattern
- **Description**: full explanation including source IP, username, target host, and count
- **MITRE ATT&CK technique**: e.g. `T1110.003 Password Spraying`
- **Timestamp**: when it fired
- **Acknowledge button**: marks the alert as reviewed

**How alerts are generated**: The detection rules engine runs every 10 seconds, queries recent events from the database, applies each rule's conditions, and writes a new Alert record. The backend then broadcasts a WebSocket message, which causes the dashboard to immediately refetch and display the new alert.

---

### Attack Graph

**What it is**: A live directed graph showing how an attacker is moving through the network. Each node is a host (or IP address) and each directed edge represents an authentication event from one host to another.

**How it works**:
1. Backend maintains a `NetworkX MultiDiGraph` in memory
2. For each auth event with both `ip_address` (source) and `target_machine` (destination), a directed edge is added
3. The frontend calls `GET /api/v1/graph?minutes=60` to fetch the graph data
4. The graph is rendered using **vis-network** (vis.js v10)

**Node colors**:
- **Red**: CRITICAL alert associated with this host
- **Orange**: HIGH alert
- **Yellow**: MEDIUM alert
- **Teal**: No alerts (safe/normal host)
- **Purple**: External IP (source of attack, not a monitored host)

**What you will see during a demo**:
- Initial breach: arrow from attacker IP → VM-01
- Pivot: arrow from VM-01 → VM-02
- Further pivots: VM-02 → VM-03 → DC
- By Attack 15 (DCSync): a full chain from VirtualBox all the way to the Domain Controller, all in red

**Edge pruning**: Edges older than 60 minutes are automatically removed from the graph to keep it relevant. Old attack chains fade away over time.

---

### Node Details Panel

**What it is**: When you click any node in the Attack Graph, the right-side panel shows detailed information about that host.

**What it shows**:
- **Hostname and IP address**
- **OS version** (from agent metadata)
- **Agent version** (which version of the agent is running)
- **Last seen timestamp** (when the agent last sent telemetry)
- **Alert count** (how many alerts have fired for this host)
- **Recent alerts** (last 5 alerts for this host, with severity badges)
- **Vulnerability Exposure** (see below)
- **Isolate Host button** (red button — sends QUARANTINE_HOST command)

**How isolation works from the panel**:
Clicking "Isolate Host" sends `POST /api/v1/commands/isolate/{agent_id}` to the backend, which creates a `QUARANTINE_HOST` command in the database. Within 5 seconds, the agent polls `GET /api/v1/commands/{agent_id}`, receives the command, executes the enforcer (iptables/netsh), and sends back an ACK with the rule IDs that were applied.

---

### Threat Intel — Alert Activity Heatmap

**What it is**: A stacked bar chart showing how many alerts fired per hour over the last 24 hours, broken down by severity.

**How to read it**: The X-axis is time (hours). The Y-axis is alert count. Each bar is stacked with four colors:
- **Red**: CRITICAL alerts in that hour
- **Orange**: HIGH alerts
- **Yellow**: MEDIUM alerts
- **Blue**: LOW alerts

**Why it matters**: It shows the **attack timeline** at a glance. During an attack demo, you will see the bars spike at the hours when attacks were injected. This helps a SOC analyst identify when an attack campaign started and how it escalated.

**Technical implementation**: Built with **Recharts** (React charting library). Data comes from `GET /api/v1/alerts/timeline`. The backend groups alerts by hour and severity.

---

### Authentication Events Feed

**What it is**: A full table of every individual authentication event collected by all agents — both successful and failed logins.

**What each row shows**:
- **Timestamp** of the event
- **Source IP** (where the login attempt came from)
- **Target Machine** (which host received the attempt)
- **Username** attempted
- **Event Type** (Successful Logon / Failed Logon / Pre-auth Drop / Sudo Execution)
- **Logon Type** (10 = Remote Interactive / SSH, 3 = Network / SMB, etc.)

**Filters available**:
- Filter by host (show only events from/to a specific machine)
- Filter by event type (show only failures, or only successes)

**Export to CSV**: The "Export CSV" button downloads all currently visible events as a CSV file — useful for post-incident reporting.

**Why both incoming and outgoing appear**: Auth events include both events from auth.log (incoming SSH connections to this machine) AND synthetic events generated by the psutil TCP scanner (outgoing connections from this machine to others). This gives a complete picture: you can see both sides of every lateral movement hop.

---

### Network Connections Table

**What it is**: A live table of all active TCP connections on all monitored hosts, refreshed every 5 seconds.

**What each row shows**:
- **Agent/Host** (which machine this connection is on)
- **Local Address** (IP:port of this machine)
- **Remote Address** (IP:port of the remote machine)
- **Status** (ESTABLISHED, TIME_WAIT, SYN_SENT, etc.)
- **Process Name** (which process owns this connection, e.g. `sshd`, `python3`, `smbd`)
- **PID** (process ID)

**Why this matters**: Shows real-time lateral movement traffic. During a pivot attack, you will see ESTABLISHED connections from one VM to another. During a port scan, you will see hundreds of SYN_SENT connections burst momentarily.

**Data source**: `GET /api/v1/connections` — aggregates network data from all agents' last telemetry payloads.

---

### Behavioral Analysis — ML Insights Panel

**What it is**: The output of the Isolation Forest machine learning model, showing whether current authentication behaviour is normal or anomalous.

**What it shows**:
- **Anomaly Score**: a number from -1.0 (very anomalous) to +0.5 (very normal). Scores below -0.10 are flagged.
- **Explanation**: a human-readable description of *why* the score is what it is (e.g. "High burst count: 47 events in 60s, unusual hour: 2 AM, 4 unique target machines")
- **Model Status**: whether the model is trained or in fallback heuristic mode
- **Training data size**: how many historical events the model was trained on
- **Force Retrain button**: immediately retrains the model on all current data
- **Reset Model button**: deletes the saved model file and reverts to untrained state

**How the ML model works**:

The Isolation Forest is an unsupervised anomaly detection algorithm. It learns what "normal" authentication behaviour looks like from historical data, then flags deviations.

**Features used for each scoring window**:

| Feature | What it measures |
|---|---|
| `interval_mean` | Average seconds between successive logins (low = scripted/automated) |
| `interval_std` | Variability of login timing (very consistent = automated tool) |
| `burst_count` | Number of events in the last 60 seconds (high = brute force) |
| `hour_of_day` | Time of day of latest event (unusual hours = suspicious) |
| `unique_targets` | Number of distinct target machines (high = scanning/spreading) |
| `unique_users` | Number of distinct usernames attempted (high = password spray) |
| `ntlm_ratio` | Fraction of events using NTLM auth (high = Pass-the-Hash indicator) |
| `logon3_ratio` | Fraction with logon type 3 / network (high = remote access tool) |

**Model persistence**: The trained model is saved to `backend/ml_models/anomaly_model.pkl` using joblib. It survives server restarts and is retrained automatically every 24 hours.

**Fallback mode**: If scikit-learn is not installed, the engine falls back to a heuristic: it manually checks burst count and unique targets and fires an alert if they exceed fixed thresholds.

---

### Vulnerability Exposure

**What it is**: A panel in the Host Details view showing known CVEs (Common Vulnerabilities and Exposures) detected in the software installed on each host.

**How it works**: Each agent reports its installed software list in the `host_metadata.software_list` field of every telemetry payload. The backend matches these against a database of known vulnerable software versions.

**Example detected vulnerabilities**:

| Software | CVE | Severity | Description |
|---|---|---|---|
| Apache 2.4.49 | CVE-2021-41773 | CRITICAL | Path Traversal & RCE |
| OpenSSL 1.0.1 | CVE-2014-0160 | CRITICAL | Heartbleed |
| Python 3.9.0 | CVE-2021-3177 | HIGH | Buffer overflow |
| Git 2.30 | CVE-2022-24765 | MEDIUM | Privilege escalation |

**Why it matters for the demo**: It shows that the platform is not just detecting attacks in progress — it is also proactively identifying which hosts are vulnerable and most likely to be successfully exploited, enabling prioritised patching.

---

### Agents Panel

**What it is**: A list of all currently registered agents with their status.

**What each agent shows**:
- **Hostname**: the machine's hostname as reported by the OS
- **IP Address**: the machine's primary network interface IP
- **OS Version**: full platform string (e.g. `Linux-5.15.0-1051-aws`)
- **Agent Version**: the version string of the running agent
- **Last Seen**: timestamp of the most recent telemetry received
- **Status indicator**: green (active in last 5 minutes) / yellow (stale) / red (offline)

**Click to select**: Clicking an agent in this panel selects it and loads its details in the Host Details Panel on the right.

---

## 7. Detection Rules Explained

All rules are defined in `backend/detection_rules.yaml` and evaluated by `backend/detection_rules.py`.

### Rule Structure

Each rule has:
- **rule_id**: unique identifier (e.g. `BF-001`)
- **name**: human-readable name
- **description**: what it detects
- **severity**: `critical`, `high`, `medium`, `low`
- **score**: 0-100 threat score (used by orchestrator to decide isolation)
- **conditions**: the detection logic parameters
- **tags**: MITRE ATT&CK technique IDs

### Rule Categories

**BF — Brute Force**

| Rule | What it detects |
|---|---|
| BF-001 | Password Spray: 10+ failed logins from same source in 10 minutes |
| BF-002 | Account Lockout: repeated 4625 events for same username |
| BF-003 | RDP Brute Force: 10+ failed RDP logons (logon_type=10) in 10 minutes |

**PV — Pivot / Lateral Movement**

| Rule | What it detects |
|---|---|
| PV-001 | Workstation → Server → DC multi-hop (critical) |
| PV-002 | Server-to-server lateral movement |
| PV-003 | Workstation directly accessing DC (bypass jump host) |
| PV-004 | Authentication burst: 5+ failures followed by success |
| PV-005 | SMB/RDP connection spike: one host reaching 5+ targets in 10 min |
| PV-006 | Off-hours admin login (outside 09:00-18:00) |
| PV-007 | First-time admin access from a new source IP |
| PV-008 | Repeated NTLM usage (Pass-the-Hash indicator) |
| PV-009 | Cross-subnet movement (different /16 subnet) |
| PV-010 | Multi-hop pivot chain: 3 or more sequential hops |

**RECON — Reconnaissance**

| Rule | What it detects |
|---|---|
| RECON-001 | LDAP enumeration: 60+ connections to port 389 in 30 seconds |
| RECON-002 | SMB null session: unauthenticated share enumeration |
| RECON-003 | Internal port scan: 50+ connection attempts to different ports |

**CR — Credential Attacks**

| Rule | What it detects |
|---|---|
| CR-001 | Credential reuse: same username on 3+ different hosts in 5 minutes |
| CR-002 | Impossible travel: same user from two geographically distant IPs |
| CR-003 | Service account interactive login (service accounts should not log in interactively) |
| CR-004 | Dormant account reactivation (account unused for 30+ days suddenly active) |

**KERB — Kerberos Attacks**

| Rule | What it detects |
|---|---|
| KERB-001 | Kerberoasting: RC4 (0x17) encrypted service ticket requests (Event 4769) |
| KERB-002 | AS-REP Roasting: TGT requests for accounts without pre-auth (Event 4768) |
| KERB-003 | DCSync: directory replication rights abuse (Event 4662 on domainDNS object) |

**EXEC — Remote Execution**

| Rule | What it detects |
|---|---|
| EXEC-001 | Scheduled task created remotely (Event 4698) |
| EXEC-002 | Remote service installation |
| EXEC-003 | WMI remote execution: wmiprvse.exe spawning cmd.exe or powershell.exe |
| EXEC-004 | PowerShell remoting: WSMan/WinRM sessions |
| EXEC-005 | PsExec pattern: PSEXESVC service created with service_file_name containing psexec |

**DC — Domain Controller**

| Rule | What it detects |
|---|---|
| DC-001 | Multiple hosts accessing DC simultaneously (coordinated attack) |
| DC-003 | Pivot chain culminating at DC (2+ hop chain ending at a DC host) |

**HC — High Confidence Composite**

| Rule | What it detects |
|---|---|
| HC-001 | Full Kill Chain: Password Spray + Pivot + DC Compromise all within 60 minutes |
| HC-002 | Credential Dump + Lateral Movement composite |

**PTH — Pass-the-Hash / Pass-the-Ticket**

| Rule | What it detects |
|---|---|
| PTH-001 | Pass-the-Hash: Event 4624 type 3 with no password (NtlmSsp) |
| PTH-002 | Pass-the-Hash admin share access: IPC$ / ADMIN$ access via NTLM |
| PTT-001 | Pass-the-Ticket: Kerberos TGT anomaly (unusual service/ticket combination) |
| PTT-002 | Golden Ticket: krbtgt account TGT with abnormal properties |

**PE — Privilege Escalation**

| Rule | What it detects |
|---|---|
| PE-001 | Special privileges assigned to new logon (SeDebugPrivilege, etc.) |
| PE-002 | Explicit credential usage via RunAs (Event 4648) |
| PE-003 | Token impersonation / token theft behaviour |

---

## 8. ML Behavioral Analysis

### How the Isolation Forest Works

Isolation Forest is an **unsupervised machine learning algorithm** that detects anomalies without needing labelled attack data. The idea is simple: anomalous events are "isolated" from normal events faster when randomly splitting the feature space. Data points that require fewer splits to isolate are more anomalous.

### Training Process

1. Backend collects all historical auth events from the database
2. Groups them into time windows (per agent, per 5-minute window)
3. Extracts 8 numerical features from each window (see feature table above)
4. Trains an Isolation Forest with 100 trees and 5% expected contamination
5. Saves the model to `backend/ml_models/anomaly_model.pkl`

### Scoring Process (Real-time)

Every time an agent sends telemetry:
1. The last 30 minutes of that agent's auth events are fetched
2. Features are extracted from that window
3. The trained model scores the window
4. If score < -0.10 (configurable threshold): an ML anomaly alert is raised
5. An explanation is generated describing which features drove the score

### What Gets Flagged

- **Brute force**: very low `interval_mean` (events firing every 0.3 seconds) + high `burst_count`
- **Password spray**: high `unique_users` (trying many different usernames)
- **Lateral movement**: high `unique_targets` (logging into many machines)
- **Off-hours access**: unusual `hour_of_day` (2 AM logins)
- **Pass-the-Hash**: high `ntlm_ratio` (all connections using NTLM instead of Kerberos)
- **Automated tools**: very low `interval_std` (robotic, perfectly-timed events)

---

## 9. Response & Enforcement

### Automatic Isolation Flow

```
Alert fires (severity: CRITICAL, score >= 60)
        ↓
Orchestrator.process_alerts() picks it up (runs every 10s)
        ↓
Orchestrator.calculate_score() returns threat score
        ↓
If score >= 60: Orchestrator.enforce() creates QUARANTINE_HOST command
        ↓
Command written to DB with status = PENDING
        ↓
Agent polls GET /api/v1/commands/{agent_id} (every 5 seconds)
        ↓
Agent receives command, calls enforcer.execute("QUARANTINE_HOST", params)
        ↓
Linux:   iptables -w -I INPUT -p tcp --dport 445 -j DROP
         iptables -w -I INPUT -p tcp --dport 22  -j DROP
         iptables -w -I INPUT -p tcp --dport 3389 -j DROP
Windows: netsh advfirewall firewall add rule (equivalent)
        ↓
Enforcer returns {success: true, rule_ids: ["LM_Block_SMB_xxx", ...]}
        ↓
Agent sends ACK to POST /api/v1/commands/{id}/ack
        ↓
Backend updates command status = EXECUTED, records applied rule_ids
        ↓
60-minute TTL timer starts
```

### Automatic Rollback Flow

```
RollbackService runs every 30 seconds
        ↓
Finds commands with status = EXECUTED and rollback_at <= now
        ↓
Creates a new ROLLBACK_QUARANTINE_HOST command
        ↓
Original command marked as ROLLED_BACK
        ↓
Agent receives rollback command on next poll
        ↓
Linux:   iptables -D INPUT (removes the DROP rules using stored rule_ids)
Windows: netsh advfirewall firewall delete rule (removes by name)
        ↓
Host is fully un-isolated — normal traffic resumes
```

### Manual Isolation from Dashboard

The operator can also manually isolate any host by clicking the **Isolate Host** button in the Host Details Panel. This calls `POST /api/v1/commands/isolate/{agent_id}` directly, bypassing the orchestrator's score threshold. The same 60-minute TTL and automatic rollback apply.

---

## 10. Complete Project Structure

```
lateral-movement-detection/
│
├── backend/                          # FastAPI backend application
│   ├── main.py                       # Main app, all API routes, WebSocket, startup
│   ├── database.py                   # SQLAlchemy models: Host, Event, Alert, Command
│   ├── detection.py                  # Graph-based pivot chain detection (background thread)
│   ├── detection_rules.py            # YAML rule evaluator — matches events to rules
│   ├── detection_rules.yaml          # 40+ detection rules (conditions, severity, MITRE)
│   ├── graph_engine.py               # NetworkX MultiDiGraph — temporal attack graph
│   ├── ml_engine.py                  # Isolation Forest anomaly detection engine
│   ├── orchestrator.py               # Policy orchestrator — auto-isolation decisions
│   ├── rollback_service.py           # 60-min TTL rollback for isolation commands
│   ├── metrics.py                    # Per-host metrics and threat score aggregation
│   ├── cache.py                      # In-memory caching for graph and stats
│   ├── rule_loader.py                # Loads and validates detection_rules.yaml
│   ├── requirements.txt              # Python dependencies
│   ├── Dockerfile                    # Container build for backend
│   ├── database/
│   │   └── schema.sql                # Raw SQL schema reference
│   ├── ml_models/
│   │   ├── .gitkeep
│   │   └── anomaly_model.pkl         # Saved Isolation Forest model (after first train)
│   └── alembic/                      # Database migration management
│       ├── env.py
│       ├── script.py.mako
│       └── versions/
│           └── 20260330_..._initial_schema.py
│
├── frontend/                         # React + Vite + TailwindCSS dashboard
│   ├── src/
│   │   ├── main.jsx                  # React app entry point
│   │   ├── App.jsx                   # Root component
│   │   ├── App.css
│   │   ├── index.css                 # Global styles (Tailwind imports)
│   │   └── components/
│   │       ├── Dashboard.jsx         # Main layout — tabs, header, WebSocket connection
│   │       ├── AttackGraph.jsx       # vis-network graph — live directed attack chain
│   │       ├── AlertFeed.jsx         # Live alert stream with severity badges
│   │       ├── AlertHeatmap.jsx      # Recharts stacked bar — hourly alert activity
│   │       ├── AuthEventsFeed.jsx    # Auth events table with filter and CSV export
│   │       ├── NetworkConnectionsTable.jsx  # Live TCP connections from all agents
│   │       ├── HostDetailsPanel.jsx  # Host info, vulnerabilities, isolate button
│   │       ├── AgentListWithDetails.jsx     # Agent roster with status indicators
│   │       ├── MLInsightCard.jsx     # ML anomaly score, explanation, retrain button
│   │       ├── VulnerabilityDashboard.jsx   # CVE exposure per host
│   │       └── MitreBadge.jsx        # MITRE ATT&CK technique badge component
│   ├── index.html
│   ├── package.json                  # Node dependencies (React, vis-network, Recharts)
│   ├── vite.config.js                # Vite build config
│   ├── tailwind.config.js            # Tailwind CSS config
│   ├── postcss.config.js
│   ├── eslint.config.js
│   └── Dockerfile                    # Container build for frontend
│
├── agents/
│   ├── windows/
│   │   ├── src/
│   │   │   ├── agent_main.py         # Windows agent — Win32 Event Log + psutil + outbound
│   │   │   └── enforcer.py           # Windows enforcer — netsh firewall rules
│   │   ├── config/
│   │   │   └── agent_config.json     # Agent config reference (backend URL, poll interval)
│   │   ├── requirements.txt          # pywin32, psutil, requests, pydantic
│   │   ├── run_agent_admin.bat       # Auto-elevating launcher (double-click to run)
│   │   └── enable_auditing.ps1       # Enables Windows audit policies (run once)
│   │
│   └── linux/
│       ├── src/
│       │   ├── agent_main.py         # Linux agent — auth.log + psutil + outbound
│       │   ├── enforcer.py           # Linux enforcer — iptables rules
│       │   └── __init__.py           # Makes src/ a Python package
│       ├── deploy_agent.sh           # One-shot deploy script (run on remote VM via curl)
│       └── README.md                 # Linux agent quick-start guide
│
├── tests/
│   ├── run_all_attacks.py            # Automated 15-attack demo simulator
│   ├── trigger_detection.py          # Individual attack trigger helper
│   ├── test_graph.py                 # Graph engine unit tests
│   ├── evaluation_suite.py           # Detection accuracy evaluation
│   ├── load_test.py                  # Load/performance testing
│   ├── report_generator.py           # Test report generation
│   └── run_all_tests.py              # Run all test suites
│
├── deploy_to_aws.ps1                 # Parallel agent deployment to all 4 AWS VMs
├── check_system_health.ps1           # Pre-demo health check (verify all agents online)
├── start_services.py                 # Helper to start backend + frontend together
├── fix_ssh.bat                       # Install Windows OpenSSH client (run once)
├── docker-compose.yml                # Docker Compose for containerised deployment
├── alembic.ini                       # Alembic migration configuration
├── ngrok.exe                         # ngrok binary for tunnelling
├── lateral_movement.db               # SQLite database (created on first run)
├── .env.example                      # Environment variable template
├── .gitignore
│
├── ATTACK_DEMO_GUIDE.md              # 15-attack manual step-by-step demo playbook
├── DETECTION_RULE_BOOK.md            # Reference for all 40+ detection rules
├── QUICK_REFERENCE.md                # One-page cheat sheet for common commands
├── PROJECT_PAPER.md                  # Academic/technical paper about the project
├── IMPLEMENTATION_SUMMARY.md         # Implementation phases and what was built
├── README.md                         # Project overview and quick start
├── PROJECT_DOCUMENTATION.md          # THIS FILE — complete documentation
│
└── generate_architecture.py          # Script that generates architecture_diagram.png
```

---

## Quick Reference

### Common Commands

```bash
# Start backend
python -m uvicorn backend.main:app --host 0.0.0.0 --port 8001

# Start frontend
cd frontend && npm run dev

# Start ngrok
.\ngrok.exe http 8001

# Deploy to AWS (PowerShell)
.\deploy_to_aws.ps1 -NgrokUrl "https://xxx.ngrok-free.app"

# Start Windows agent (as admin)
agents\windows\run_agent_admin.bat

# Start Linux agent (on VM)
sudo python3 agent_main.py

# Run all 15 attacks (automated demo)
python tests\run_all_attacks.py --reset

# Check system health
.\check_system_health.ps1

# Reset database
curl -X DELETE http://localhost:8001/api/v1/reset

# Check backend health
curl http://localhost:8001/health

# View live logs for AWS agent
ssh -i "C:\Users\vakad\Downloads\xdr-key.pem" ubuntu@13.217.240.44 'tail -f ~/agent.log'
```

### API Endpoints Reference

| Method | Endpoint | Description |
|---|---|---|
| GET | `/health` | Backend health check |
| POST | `/api/v1/telemetry` | Agents send telemetry here |
| GET | `/api/v1/hosts` | List all registered agents |
| GET | `/api/v1/hosts/{agent_id}` | Get single host details |
| GET | `/api/v1/alerts` | Get all alerts (filterable) |
| GET | `/api/v1/alerts/timeline` | Alert counts per hour (for heatmap) |
| GET | `/api/v1/graph` | Attack graph nodes and edges |
| GET | `/api/v1/events/auth` | Authentication events |
| GET | `/api/v1/connections` | Network connections |
| POST | `/api/v1/commands/isolate/{agent_id}` | Manually isolate a host |
| GET | `/api/v1/commands/{agent_id}` | Agent polls for pending commands |
| POST | `/api/v1/commands/{id}/ack` | Agent acknowledges command execution |
| GET | `/api/v1/ml/status` | ML model status |
| GET | `/api/v1/ml/score` | Get current anomaly score |
| POST | `/api/v1/ml/train` | Force ML model retrain |
| POST | `/api/v1/ml/reset` | Reset ML model |
| GET | `/api/v1/vulnerabilities/summary` | CVE exposure per host |
| GET | `/api/v1/stats` | Dashboard statistics |
| DELETE | `/api/v1/reset` | Reset entire database |
| WS | `/api/v1/ws` | WebSocket for real-time alerts |

---

*Generated for XDR Lateral Movement Detection Platform*
*Backend: FastAPI + SQLite + NetworkX + scikit-learn*
*Frontend: React + Vite + TailwindCSS + vis-network + Recharts*
*Agents: Python (Win32 + psutil on Windows, auth.log + psutil on Linux)*
