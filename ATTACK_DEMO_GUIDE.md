# XDR Platform — Attack Demonstration Guide

> **Purpose:** Step-by-step manual attack playbook for live demos.  
> **Environment:** VirtualBox Ubuntu (attacker) + 4 AWS EC2 VMs (targets) + Windows laptop (backend + dashboard)  
> **Dashboard:** http://localhost:5173 — keep this open on a second screen throughout.

---

## Network Map

| Machine | Role | Private IP | Public IP |
|---|---|---|---|
| vakada-VirtualBox | Attacker / Agent | 10.0.2.15 (NAT) | — |
| AWS VM-01 | First Breach Target | 172.31.25.64 | 13.217.240.44 |
| AWS VM-02 | Pivot Target | 172.31.29.148 | 44.207.100.248 |
| AWS VM-03 | Internal Server | 172.31.19.204 | 44.207.147.255 |
| AWS VM-04 | Domain Controller | 172.31.23.254 | 54.145.29.128 |

---

## Before You Start

```bash
# 1. On Windows — start backend
cd C:\Users\vakad\Downloads\lateral-movement-detection
python -m uvicorn backend.main:app --host 0.0.0.0 --port 8001

# 2. On Windows — start ngrok
.\ngrok.exe http 8001

# 3. On Windows — deploy agents to AWS VMs
.\deploy_to_aws.ps1 -NgrokUrl "https://<your-ngrok-id>.ngrok-free.app"

# 4. Open dashboard
# http://localhost:5173  →  Attack Graph tab

# 5. On VirtualBox Ubuntu — start agent
sudo python3 ~/src/agent_main.py
```

**Wait until you see all 4-5 agents as green dots in the dashboard before starting attacks.**

---

## Chapter 1 — The Breach (Attacks 1–3)

### Attack 1 · SSH Brute Force

**What it simulates:** Attacker hammers SSH with wrong passwords — triggers BF-001 (Password Spray) and BF-003 (RDP Brute Force).

**What to say:** *"The attacker starts by trying to break in using automated password guessing over SSH."*

```bash
# On VirtualBox Ubuntu — fire 10 rapid failed SSH attempts
for i in $(seq 1 10); do
  ssh -o ConnectTimeout=2 -o StrictHostKeyChecking=no \
      -o PasswordAuthentication=no \
      wronguser@13.217.240.44 2>/dev/null
  sleep 0.3
done
```

**What to watch on dashboard:**
- Detection tab → Live Alerts → `BF-001 [HIGH]: Password Spray Detected`
- Attack Graph → node for `13.217.240.44` appears in teal

---

### Attack 2 · Successful SSH Login (Initial Breach)

**What it simulates:** Attacker gets in using the correct key — triggers PV-007 (First-Time Admin Access).

**What to say:** *"One of the attempts succeeds. The attacker is now inside VM-01."*

```bash
# On VirtualBox Ubuntu — successful SSH to VM-01
ssh -i ~/.ssh/xdr-key.pem ubuntu@13.217.240.44
```

**What to watch on dashboard:**
- Attack Graph → arrow from `vakada-VirtualBox` → `13.217.240.44`
- Live Alerts → `PV-007 [MEDIUM]: First-Time Admin Access`

---

### Attack 3 · Simple Pivot (VM-01 → VM-02)

**What it simulates:** Attacker uses VM-01 as a stepping stone to reach VM-02 — triggers PV-001 (Lateral Movement Pivot), PV-002 (Server-to-Server).

**What to say:** *"The attacker doesn't stop at VM-01. They use it as a stepping stone to reach deeper internal servers."*

```bash
# Still inside VM-01 (from Attack 2) — SSH to VM-02 using private IP
ssh -o StrictHostKeyChecking=no ubuntu@172.31.29.148
```

**What to watch on dashboard:**
- Attack Graph → new arrow `13.217.240.44` → `172.31.29.148`
- Live Alerts → `PV-001 [HIGH]: Workstation-to-Server Pivot Detected`

---

## Chapter 2 — Internal Reconnaissance (Attacks 4–6)

### Attack 4 · Internal Port Scan

**What it simulates:** Attacker maps the internal network — triggers RECON-003 (Internal Port Scan).

**What to say:** *"Now inside the network, the attacker scans for more targets and open services."*

```bash
# On VM-02 (from Attack 3) — scan VM-03
for port in $(seq 20 140); do
  (echo >/dev/tcp/172.31.19.204/$port) 2>/dev/null && \
  echo "OPEN: $port"
done
```

**What to watch on dashboard:**
- Live Alerts → `RECON-003 [MEDIUM]: Internal Port Scan Detected`
- Network Connections tab → burst of connections to `172.31.19.204`

---

### Attack 5 · SMB Null Session (Unauthenticated Share Enumeration)

**What it simulates:** Attacker probes SMB shares without credentials — triggers RECON-002 (SMB Null Session).

**What to say:** *"The attacker tries to list shared folders on the server without even needing a password — a classic Windows misconfiguration."*

```bash
# On VM-02 — attempt SMB null session to VM-03
smbclient -N -L //172.31.19.204 2>/dev/null || \
  echo "[Demo] SMB probe sent — RECON-002 will fire"
```

> If smbclient isn't installed: `sudo apt-get install -y smbclient`

**What to watch on dashboard:**
- Live Alerts → `RECON-002 [MEDIUM]: SMB Null Session Detected`

---

### Attack 6 · LDAP Domain Enumeration

**What it simulates:** Attacker enumerates all users and groups from the directory — triggers RECON-001 (LDAP Enum).

**What to say:** *"The attacker queries the directory service to build a full map of users, groups, and machines in the domain."*

```bash
# On VM-02 — probe LDAP port on VM-04 (DC)
for i in $(seq 1 60); do
  nc -zv -w1 172.31.23.254 389 2>/dev/null
  sleep 0.05
done
```

**What to watch on dashboard:**
- Live Alerts → `RECON-001 [MEDIUM]: LDAP Domain Enumeration`

---

## Chapter 3 — Lateral Expansion (Attacks 7–11)

### Attack 7 · Multi-Hop Pivot Chain (VM-02 → VM-03 → DC)

**What it simulates:** 3-hop lateral movement chain — triggers PV-010 (Multi-Hop Pivot), DC-003 (Pivot then DC Access).

**What to say:** *"This is the most dangerous pattern — a multi-hop chain that leads all the way to the Domain Controller."*

```bash
# On VM-02 — hop to VM-03
ssh -o StrictHostKeyChecking=no ubuntu@172.31.19.204

# Then on VM-03 — hop to DC (VM-04)
ssh -o StrictHostKeyChecking=no ubuntu@172.31.23.254
```

**What to watch on dashboard:**
- Attack Graph → chain of arrows: `VirtualBox` → `VM-01` → `VM-02` → `VM-03` → `DC`
- Live Alerts → `PV-010 [CRITICAL]: Multi-Hop Pivot Chain Detected` + `DC-003`

---

### Attack 8 · Credential Reuse Across Multiple Hosts

**What it simulates:** Same username logs in across 3+ hosts — triggers CR-001 (Credential Reuse).

**What to say:** *"The attacker reuses a single compromised credential to access multiple machines — a sign of credential dumping and pass-the-hash."*

```bash
# From VirtualBox — login to VM-01, VM-02, VM-03 with same user in quick succession
ssh -o StrictHostKeyChecking=no ubuntu@13.217.240.44 "hostname" &
ssh -o StrictHostKeyChecking=no ubuntu@44.207.100.248 "hostname" &
ssh -o StrictHostKeyChecking=no ubuntu@44.207.147.255 "hostname" &
wait
```

**What to watch on dashboard:**
- Live Alerts → `CR-001 [HIGH]: Credential Reuse — user ubuntu on 3+ hosts`

---

### Attack 9 · Off-Hours Admin Access

**What it simulates:** Admin login at an unusual hour — triggers PV-006 (Off-Hours Admin Login).

**What to say:** *"The attacker operates at 2 AM to avoid detection. Our system flags admin logins outside business hours."*

```bash
# On VirtualBox — SSH login (if your system clock is not between 09:00-18:00 it fires immediately)
ssh -o StrictHostKeyChecking=no ubuntu@44.207.147.255 "whoami && date"

# To force it regardless of time — inject via API directly:
curl -s -X POST http://localhost:8001/api/v1/telemetry \
  -H "Content-Type: application/json" \
  -d '{
    "agent_id":"demo-offhours","hostname":"vm-attacker","timestamp":0,
    "network_connections":[],"auth_events":[{
      "event_id":4624,"target_user_name":"root",
      "logon_type":10,"ip_address":"10.0.2.15",
      "target_machine":"172.31.19.204",
      "time_generated":"'"$(date -u +%Y-%m-%dT02:30:00)"'"
    }]
  }'
```

**What to watch on dashboard:**
- Live Alerts → `PV-006 [MEDIUM]: Off-Hours Admin Login Detected`

---

### Attack 10 · AS-REP Roasting (Kerberos Pre-Auth Disabled)

**What it simulates:** Attacker requests Kerberos tickets for accounts with pre-auth disabled — triggers KERB-002.

**What to say:** *"AS-REP Roasting lets the attacker steal password hashes for offline cracking — no authentication needed."*

```bash
# Inject AS-REP Roasting events via API (simulates Windows AD tool output)
for user in svc_backup svc_deploy svc_monitor; do
  curl -s -X POST http://localhost:8001/api/v1/telemetry \
    -H "Content-Type: application/json" \
    -d '{
      "agent_id":"demo-kerb","hostname":"dc-01","timestamp":0,
      "network_connections":[],"auth_events":[{
        "event_id":4768,"target_user_name":"'"$user"'",
        "failure_code":"0","ip_address":"172.31.29.148"
      }]
    }'
  sleep 0.3
done
```

**What to watch on dashboard:**
- Live Alerts → `KERB-002 [HIGH]: AS-REP Roasting Detected`

---

### Attack 11 · Cross-Subnet Movement (Local → Cloud)

**What it simulates:** Attacker jumps from local network to cloud subnet — triggers PV-009 (Cross-Subnet Movement).

**What to say:** *"The attacker crosses network boundaries — from the corporate LAN into the cloud infrastructure."*

```bash
# From VirtualBox (10.x.x.x) connecting to AWS (172.31.x.x) — already happening,
# but to make it explicit:
ssh -o StrictHostKeyChecking=no ubuntu@13.217.240.44 "echo cross-subnet hop complete"
```

**What to watch on dashboard:**
- Live Alerts → `PV-009 [HIGH]: Cross-Subnet Movement Detected`

---

## Chapter 4 — Domain Domination (Attacks 12–15)

### Attack 12 · Kerberoasting (Service Ticket Harvesting)

**What it simulates:** Attacker requests RC4-encrypted service tickets for offline cracking — triggers KERB-001.

**What to say:** *"Kerberoasting is one of the most common Active Directory attacks. The attacker requests service tickets which can be cracked offline to reveal service account passwords."*

```bash
# Inject Kerberoasting events (RC4 encryption type = 0x17 is the giveaway)
for svc in "MSSQL/db-01.corp.local" "HTTP/web-01.corp.local" "CIFS/fs-01.corp.local"; do
  curl -s -X POST http://localhost:8001/api/v1/telemetry \
    -H "Content-Type: application/json" \
    -d '{
      "agent_id":"demo-kerb2","hostname":"dc-01","timestamp":0,
      "network_connections":[],"auth_events":[{
        "event_id":4769,
        "ticket_encryption_type":"0x17",
        "target_user_name":"svc_sql",
        "service_name":"'"$svc"'",
        "ip_address":"172.31.29.148"
      }]
    }'
  sleep 0.2
done
```

**What to watch on dashboard:**
- Live Alerts → `KERB-001 [HIGH]: Kerberoasting — RC4 Ticket Requests`

---

### Attack 13 · PsExec Remote Execution (Lateral Command Execution)

**What it simulates:** Attacker drops and runs PsExec on DC — triggers EXEC-005 (PsExec Pattern).

**What to say:** *"PsExec is a classic attacker tool. It installs a service on the remote machine and runs commands as SYSTEM."*

```bash
# Inject PsExec service installation telemetry
curl -s -X POST http://localhost:8001/api/v1/telemetry \
  -H "Content-Type: application/json" \
  -d '{
    "agent_id":"demo-psexec","hostname":"dc-01","timestamp":0,
    "network_connections":[],"auth_events":[{
      "event_id":4624,
      "target_user_name":"SYSTEM",
      "logon_type":3,
      "ip_address":"172.31.29.148",
      "target_machine":"dc-01",
      "service_name":"PSEXESVC",
      "service_file_name":"psexesvc.exe"
    }]
  }'
```

**What to watch on dashboard:**
- Live Alerts → `EXEC-005 [HIGH]: PsExec Remote Execution Pattern`

---

### Attack 14 · WMI Fileless Execution (In-Memory Attack)

**What it simulates:** Attacker runs cmd.exe via WMI (leaves no file on disk) — triggers EXEC-003.

**What to say:** *"WMI execution is fileless — no malware written to disk. Traditional antivirus is blind to this. Our behavioral detection catches the parent-child process relationship."*

```bash
# Inject WMI process creation event
curl -s -X POST http://localhost:8001/api/v1/telemetry \
  -H "Content-Type: application/json" \
  -d '{
    "agent_id":"demo-wmi","hostname":"dc-01","timestamp":0,
    "network_connections":[],
    "auth_events":[],
    "process_events":[{
      "parent_process":"wmiprvse.exe",
      "new_process":"cmd.exe",
      "command_line":"cmd.exe /c whoami /all > C:\\\\loot.txt",
      "user":"SYSTEM"
    }]
  }'
```

**What to watch on dashboard:**
- Live Alerts → `EXEC-003 [HIGH]: WMI Remote Execution`

---

### Attack 15 · DCSync — Domain Controller Takeover (CRITICAL)

**What it simulates:** Attacker replicates all password hashes from DC — triggers KERB-003 (DCSync) + HC-001 (Full Kill Chain composite alert).

**What to say:** *"This is game over. DCSync lets the attacker replicate every password hash in the domain — including the krbtgt account, which enables Golden Ticket attacks. Owning this means owning the entire domain forever."*

```bash
# Inject DCSync replication event (Event ID 4662 — Directory Service Access)
curl -s -X POST http://localhost:8001/api/v1/telemetry \
  -H "Content-Type: application/json" \
  -d '{
    "agent_id":"demo-dcsync","hostname":"dc-01","timestamp":0,
    "network_connections":[],"auth_events":[{
      "event_id":4662,
      "object_type":"domainDNS",
      "access_mask":"0x100",
      "subject_user_name":"backup_admin",
      "target_machine":"dc-01",
      "ip_address":"172.31.29.148"
    }]
  }'
```

**What to watch on dashboard:**
- Live Alerts → `KERB-003 [CRITICAL]: DCSync Attack Detected`
- Live Alerts → `HC-001 [CRITICAL]: Full Kill Chain — Spray → Pivot → DC Compromise`
- Attack Graph → full chain from your VirtualBox all the way to DC in red

---

## Wrap-Up: What to Say at the End

> *"In just 15 steps, the attacker went from zero access on the internet to complete domain compromise. Traditional security tools would have caught maybe 2 or 3 of these steps in isolation. Our platform detected all 15, correlated them into a single attack story on the graph, and was ready to automatically isolate any host with one click — or automatically after a 60-minute TTL."*

### Key talking points
- **Real-time:** All detections fire within 10 seconds of the event
- **Graph correlation:** Individual events become a connected attack story
- **Auto-enforcement:** Hosts can be isolated automatically or manually
- **Safe rollback:** Isolation reverses automatically after 60 minutes — no permanent damage
- **MITRE ATT&CK mapped:** Every alert maps to a specific technique ID

---

## Quick Reset Between Demos

```bash
# Reset database (clears all alerts, events, hosts)
curl -X DELETE http://localhost:8001/api/v1/reset

# Or from the dashboard — top-right "Reset DB" button
```

---

*For automated simulation of all 15 attacks at once, run:*
```bash
cd C:\Users\vakad\Downloads\lateral-movement-detection
python tests\run_all_attacks.py
```
