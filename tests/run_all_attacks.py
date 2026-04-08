#!/usr/bin/env python3
"""
run_all_attacks.py — Full 15-Stage Attack Simulation
Injects all attack telemetry into the backend so every detection rule fires
and the full attack chain appears in the dashboard.

Usage:
    python tests/run_all_attacks.py                  # all 15 attacks
    python tests/run_all_attacks.py --chapter 1      # only Chapter 1 (Breach)
    python tests/run_all_attacks.py --chapter 2      # only Chapter 2 (Recon)
    python tests/run_all_attacks.py --chapter 3      # only Chapter 3 (Expansion)
    python tests/run_all_attacks.py --chapter 4      # only Chapter 4 (Dominance)
    python tests/run_all_attacks.py --reset          # reset DB first, then run all
    python tests/run_all_attacks.py --list           # print attack list and exit
    python tests/run_all_attacks.py --skip-breach    # skip Chapter 1
"""

import argparse
import sys
import time
from datetime import datetime

try:
    import requests
except ImportError:
    print("[!] Install requests: pip install requests")
    sys.exit(1)

# ── Config ────────────────────────────────────────────────────────────────────
API = "http://localhost:8001/api/v1"
HEADERS = {"Content-Type": "application/json", "ngrok-skip-browser-warning": "1"}

# Attacker machine (always virtual / external — never a real agent)
ATTACKER_ID   = "vbox-ubuntu-attacker-001"
ATTACKER_HOST = "vakada-VirtualBox"
ATTACKER_IP   = "10.0.2.15"

# Fallback demo identities used only when < 4 real agents are registered
_FALLBACK = [
    ("ec2-vm01-agent", "ip-172-31-25-64",  "172.31.25.64"),
    ("ec2-vm02-agent", "ip-172-31-29-148", "172.31.29.148"),
    ("ec2-vm03-agent", "ip-172-31-19-204", "172.31.19.204"),
    ("ec2-dc01-agent", "DC-01",            "172.31.23.254"),
]


def _load_real_agents():
    """
    Query all registered hosts from the backend (including offline ones).
    Returns a list of (agent_id, hostname, ip) tuples sorted by first_seen / id.
    Falls back to the hardcoded demo list when fewer than 4 agents exist.
    """
    try:
        r = requests.get(f"{API}/hosts?all=true", headers=HEADERS, timeout=5)
        if r.status_code == 200:
            hosts = r.json().get("hosts", [])
            # Exclude any leftover fake agents from old runs (they use our fallback IDs)
            fallback_ids = {f[0] for f in _FALLBACK}
            real = [(h["id"], h["hostname"], h["ip_address"] or "0.0.0.0")
                    for h in hosts if h["id"] not in fallback_ids]
            if len(real) >= 4:
                print(f"  [INFO] Using {len(real)} real registered agents for simulation.")
                return real[:4]  # VM1, VM2, VM3, DC in registration order
    except Exception as e:
        print(f"  [WARN] Could not fetch real agents: {e}")

    print("  [INFO] Fewer than 4 real agents found — using built-in demo identities.")
    return _FALLBACK


# Populated once in main() before any chapter runs
VM1_ID = VM1_HOST = VM1_IP = None
VM2_ID = VM2_HOST = VM2_IP = None
VM3_ID = VM3_HOST = VM3_IP = None
DC_ID  = DC_HOST  = DC_IP  = None


def _assign_roles(agents):
    """Map the first 4 agents to VM1 / VM2 / VM3 / DC module-level variables."""
    global VM1_ID, VM1_HOST, VM1_IP
    global VM2_ID, VM2_HOST, VM2_IP
    global VM3_ID, VM3_HOST, VM3_IP
    global DC_ID,  DC_HOST,  DC_IP
    VM1_ID, VM1_HOST, VM1_IP = agents[0]
    VM2_ID, VM2_HOST, VM2_IP = agents[1]
    VM3_ID, VM3_HOST, VM3_IP = agents[2]
    DC_ID,  DC_HOST,  DC_IP  = agents[3]


# ── Helpers ───────────────────────────────────────────────────────────────────
def banner(text):
    width = 60
    print("\n" + "=" * width)
    print(f"  {text}")
    print("=" * width)

def step(n, title, rule_ids):
    print(f"\n  [{n:02d}] {title}")
    print(f"       Triggers: {', '.join(rule_ids)}")

def ok(msg=""):
    print(f"       OK  {msg}")

def fail(msg):
    print(f"       FAIL {msg}", file=sys.stderr)

def post(path, payload):
    """POST to API, return True on success."""
    try:
        r = requests.post(f"{API}{path}", json=payload, headers=HEADERS, timeout=10)
        return r.status_code == 200
    except Exception as e:
        fail(f"{path} — {e}")
        return False

def telemetry(agent_id, hostname, ip, auth_events=None, network=None,
              process_events=None, persistence_events=None):
    """Send a telemetry payload."""
    payload = {
        "agent_id":    agent_id,
        "hostname":    hostname,
        "timestamp":   time.time(),
        "host_metadata": {
            "os_version":    "Linux-5.15",
            "ip_address":    ip,
            "agent_version": "demo",
            "software_list": [],
        },
        "network_connections":  network or [],
        "auth_events":          auth_events or [],
        "process_events":       process_events or [],
        "persistence_events":   persistence_events or [],
        "account_events":       [],
    }
    return post("/telemetry", payload)

def auth(event_id, user, src_ip, target_machine,
         logon_type=10, domain=None, extra=None):
    """Build an auth event dict."""
    e = {
        "event_id":          event_id,
        "time_generated":    datetime.utcnow().isoformat(),
        "target_user_name":  user,
        "target_domain_name": domain or "WORKGROUP",
        "logon_type":        logon_type,
        "ip_address":        src_ip,
        "target_machine":    target_machine,
    }
    if extra:
        e.update(extra)
    return e

def net(raddr, status="ESTABLISHED"):
    return {"fd": -1, "family": 2, "type": 1,
            "laddr": "0.0.0.0:0", "raddr": raddr, "status": status,
            "pid": None, "process_name": None, "username": None}

def pause(secs=1.5):
    time.sleep(secs)


# ── Attack Definitions ────────────────────────────────────────────────────────

def chapter1_breach():
    banner("CHAPTER 1 — THE BREACH  (Attacks 1-3)")

    # Attack 1 — SSH Brute Force
    step(1, "SSH Brute Force on VM-01", ["BF-001", "BF-003", "PV-004"])
    for _ in range(15):
        telemetry(VM1_ID, VM1_HOST, VM1_IP,
                  auth_events=[auth(4625, "root",     ATTACKER_IP, VM1_HOST),
                                auth(4625, "admin",    ATTACKER_IP, VM1_HOST),
                                auth(4625, "ubuntu",   ATTACKER_IP, VM1_HOST)])
        time.sleep(0.15)
    ok("15 failed login bursts sent")
    pause()

    # Attack 2 — Successful Breach
    step(2, "Successful SSH Login — Initial Breach", ["PV-007", "PV-001"])
    telemetry(VM1_ID, VM1_HOST, VM1_IP,
              auth_events=[auth(4624, "ubuntu", ATTACKER_IP, VM1_HOST, logon_type=10),
                            auth(4672, "ubuntu", ATTACKER_IP, VM1_HOST)])
    ok("Attacker logged into VM-01")
    pause()

    # Attack 3 — Simple Pivot VM-01 -> VM-02
    step(3, "Simple Pivot  VM-01 -> VM-02", ["PV-001", "PV-002"])
    telemetry(VM2_ID, VM2_HOST, VM2_IP,
              auth_events=[auth(4624, "ubuntu", VM1_IP, VM2_HOST, logon_type=10)])
    ok("Pivot edge: VM-01 -> VM-02")
    pause()


def chapter2_recon():
    banner("CHAPTER 2 — INTERNAL RECONNAISSANCE  (Attacks 4-6)")

    # Attack 4 — Port Scan
    step(4, "Internal Port Scan on VM-03", ["RECON-003"])
    scan_conns = [net(f"{VM3_IP}:{p}") for p in range(20, 145)]
    telemetry(VM2_ID, VM2_HOST, VM2_IP, network=scan_conns)
    ok(f"Sent {len(scan_conns)} connection probes to {VM3_IP}")
    pause()

    # Attack 5 — SMB Null Session
    step(5, "SMB Null Session Enumeration", ["RECON-002"])
    telemetry(VM3_ID, VM3_HOST, VM3_IP,
              auth_events=[auth(4624, "ANONYMOUS LOGON", VM2_IP, VM3_HOST,
                                logon_type=3, domain="NT AUTHORITY")])
    ok("SMB null session injected")
    pause()

    # Attack 6 — LDAP Enumeration
    step(6, "LDAP Domain Enumeration on DC", ["RECON-001"])
    ldap_conns = [net(f"{DC_IP}:389")] * 60
    telemetry(VM2_ID, VM2_HOST, VM2_IP, network=ldap_conns)
    ok("60 LDAP probes to DC sent")
    pause()


def chapter3_expansion():
    banner("CHAPTER 3 — LATERAL EXPANSION  (Attacks 7-11)")

    # Attack 7 — Multi-Hop Pivot
    step(7, "Multi-Hop Pivot  VM-01 -> VM-02 -> VM-03 -> DC", ["PV-010", "DC-003", "HC-002"])
    telemetry(VM2_ID, VM2_HOST, VM2_IP,
              auth_events=[auth(4624, "ubuntu", VM1_IP, VM2_HOST)])
    telemetry(VM3_ID, VM3_HOST, VM3_IP,
              auth_events=[auth(4624, "ubuntu", VM2_IP, VM3_HOST)])
    telemetry(DC_ID, DC_HOST, DC_IP,
              auth_events=[auth(4624, "ubuntu", VM3_IP, DC_HOST)])
    ok("3-hop chain injected -> DC reached")
    pause()

    # Attack 8 — Credential Reuse
    step(8, "Credential Reuse — same user on 4 hosts", ["CR-001"])
    for (aid, host, ip) in [(VM1_ID,VM1_HOST,VM1_IP),(VM2_ID,VM2_HOST,VM2_IP),
                             (VM3_ID,VM3_HOST,VM3_IP),(DC_ID,DC_HOST,DC_IP)]:
        telemetry(aid, host, ip,
                  auth_events=[auth(4624, "ubuntu", ATTACKER_IP, host)])
        time.sleep(0.2)
    ok("ubuntu credential used on 4 hosts")
    pause()

    # Attack 9 — Off-Hours Admin Access
    step(9, "Off-Hours Admin Access (02:30 UTC)", ["PV-006"])
    off_hour = datetime.utcnow().replace(hour=2, minute=30, second=0).isoformat()
    telemetry(VM3_ID, VM3_HOST, VM3_IP,
              auth_events=[{
                  "event_id": 4624, "time_generated": off_hour,
                  "target_user_name": "root", "logon_type": 10,
                  "ip_address": VM2_IP, "target_machine": VM3_HOST
              }])
    ok("Login timestamped at 02:30 UTC injected")
    pause()

    # Attack 10 — AS-REP Roasting
    step(10, "AS-REP Roasting — Kerberos pre-auth disabled accounts", ["KERB-002"])
    for user in ["svc_backup", "svc_deploy", "svc_monitor"]:
        telemetry(DC_ID, DC_HOST, DC_IP,
                  auth_events=[auth(4768, user, VM2_IP, DC_HOST,
                                    extra={"failure_code": "0"})])
        time.sleep(0.2)
    ok("3 AS-REP requests sent for service accounts")
    pause()

    # Attack 11 — Cross-Subnet Movement
    step(11, "Cross-Subnet Movement  Local LAN -> Cloud VPC", ["PV-009"])
    telemetry(VM1_ID, VM1_HOST, VM1_IP,
              auth_events=[auth(4624, "ubuntu", ATTACKER_IP, VM1_HOST)])
    ok(f"Cross-subnet edge: {ATTACKER_IP} (10.x) -> {VM1_IP} (172.31.x)")
    pause()


def chapter4_dominance():
    banner("CHAPTER 4 — DOMAIN DOMINATION  (Attacks 12-15)")

    # Attack 12 — Kerberoasting
    step(12, "Kerberoasting — RC4 Service Ticket Requests", ["KERB-001", "HC-004"])
    for svc in ["MSSQL/db-01.corp.local", "HTTP/web-01.corp.local", "CIFS/fs-01.corp.local"]:
        telemetry(DC_ID, DC_HOST, DC_IP,
                  auth_events=[auth(4769, "svc_sql", VM2_IP, DC_HOST,
                                    extra={"ticket_encryption_type": "0x17",
                                           "service_name": svc})])
        time.sleep(0.2)
    ok("3 RC4 service ticket requests injected")
    pause()

    # Attack 13 — PsExec Remote Execution
    step(13, "PsExec Remote Service Installation on DC", ["EXEC-005"])
    telemetry(DC_ID, DC_HOST, DC_IP,
              auth_events=[auth(4624, "SYSTEM", VM2_IP, DC_HOST,
                                logon_type=3,
                                extra={"service_name": "PSEXESVC",
                                       "service_file_name": "psexesvc.exe"})])
    ok("PsExec service event injected")
    pause()

    # Attack 14 — WMI Fileless Execution
    step(14, "WMI Fileless Execution on DC (no file on disk)", ["EXEC-003"])
    telemetry(DC_ID, DC_HOST, DC_IP,
              process_events=[{
                  "parent_process": "wmiprvse.exe",
                  "new_process":    "cmd.exe",
                  "command_line":   "cmd.exe /c whoami /all > C:\\loot.txt",
                  "user":           "SYSTEM"
              }])
    ok("WMI child process injection sent")
    pause()

    # Attack 15 — DCSync (CRITICAL — game over)
    step(15, "DCSync — Full Domain Compromise  [CRITICAL]", ["KERB-003", "HC-001"])
    telemetry(DC_ID, DC_HOST, DC_IP,
              auth_events=[{
                  "event_id":          4662,
                  "time_generated":    datetime.utcnow().isoformat(),
                  "target_user_name":  "backup_admin",
                  "target_machine":    DC_HOST,
                  "logon_type":        3,
                  "ip_address":        VM2_IP,
                  "object_type":       "domainDNS",
                  "access_mask":       "0x100",
                  "access_rights":     "DS-Replication-Get-Changes-All",
                  "subject_user_name": "backup_admin",
              }])
    # Send a 2nd wave to guarantee the composite HC-001 chain fires
    time.sleep(1)
    telemetry(DC_ID, DC_HOST, DC_IP,
              auth_events=[auth(4624, "krbtgt", VM2_IP, DC_HOST, logon_type=3)])
    ok("DCSync replication request injected — domain compromised")
    pause(2)


CHAPTERS = {
    1: chapter1_breach,
    2: chapter2_recon,
    3: chapter3_expansion,
    4: chapter4_dominance,
}

ATTACK_LIST = [
    (1,  "SSH Brute Force",                     "BF-001, BF-003, PV-004"),
    (2,  "Successful SSH Login (Breach)",        "PV-007, PV-001"),
    (3,  "Simple Pivot  VM-01 -> VM-02",         "PV-001, PV-002"),
    (4,  "Internal Port Scan",                   "RECON-003"),
    (5,  "SMB Null Session",                     "RECON-002"),
    (6,  "LDAP Domain Enumeration",              "RECON-001"),
    (7,  "Multi-Hop Pivot -> DC",                "PV-010, DC-003, HC-002"),
    (8,  "Credential Reuse (4 hosts)",           "CR-001"),
    (9,  "Off-Hours Admin Access",               "PV-006"),
    (10, "AS-REP Roasting",                      "KERB-002"),
    (11, "Cross-Subnet Movement",                "PV-009"),
    (12, "Kerberoasting (RC4 Tickets)",          "KERB-001, HC-004"),
    (13, "PsExec Remote Execution",              "EXEC-005"),
    (14, "WMI Fileless Execution",               "EXEC-003"),
    (15, "DCSync — Domain Compromise [CRIT]",   "KERB-003, HC-001"),
]


def check_backend():
    try:
        r = requests.get(f"{API}/health", timeout=5, headers=HEADERS)
        return r.status_code == 200
    except:
        return False

def reset_db():
    try:
        r = requests.delete(f"{API}/reset", timeout=10, headers=HEADERS)
        return r.status_code == 200
    except:
        return False


# ── Main ──────────────────────────────────────────────────────────────────────
def main():
    parser = argparse.ArgumentParser(
        description="XDR Platform — 15-Stage Attack Simulator",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=__doc__,
    )
    parser.add_argument("--chapter",      type=int, choices=[1,2,3,4],
                        help="Run only a specific chapter (1-4)")
    parser.add_argument("--reset",        action="store_true",
                        help="Reset the database before running")
    parser.add_argument("--skip-breach",  action="store_true",
                        help="Skip Chapter 1 (Initial Breach)")
    parser.add_argument("--list",         action="store_true",
                        help="List all attacks and exit")
    parser.add_argument("--delay",        type=float, default=1.5,
                        help="Seconds between attack stages (default 1.5)")
    args = parser.parse_args()

    # List mode
    if args.list:
        print("\n  15-Stage Attack Simulation — Full List\n")
        print(f"  {'#':>2}  {'Attack':<42} Rules")
        print(f"  {'─'*2}  {'─'*42} {'─'*30}")
        for n, name, rules in ATTACK_LIST:
            print(f"  {n:>2}  {name:<42} {rules}")
        print()
        return

    print("\n" + "=" * 60)
    print("  XDR Platform — 15-Stage Attack Simulator")
    print("=" * 60)
    print(f"  API    : {API}")
    print(f"  Delay  : {args.delay}s between stages")

    # Backend check
    print("\n  Checking backend...")
    if not check_backend():
        print(f"\n  ERROR: Backend not reachable at {API}")
        print("  Start it with: python -m uvicorn backend.main:app --host 0.0.0.0 --port 8001\n")
        sys.exit(1)
    print("  Backend is online.")

    # Optional DB reset (must happen BEFORE role assignment so we query the post-reset state)
    if args.reset:
        print("\n  Resetting database...")
        if reset_db():
            print("  Database cleared.")
            time.sleep(1)
        else:
            print("  WARNING: Reset failed — continuing anyway")

    # Resolve real agent identities (must be after optional reset)
    _assign_roles(_load_real_agents())
    print(f"  Roles: VM1={VM1_HOST}  VM2={VM2_HOST}  VM3={VM3_HOST}  DC={DC_HOST}")

    print(f"\n  Dashboard: http://localhost:5173")
    print("  Open the Attack Graph tab. Simulation starts in 3 seconds...")
    time.sleep(3)

    # Run selected chapters
    if args.chapter:
        CHAPTERS[args.chapter]()
    else:
        chapters_to_run = list(CHAPTERS.items())
        if args.skip_breach:
            chapters_to_run = [(k, v) for k, v in chapters_to_run if k != 1]
        for _, fn in chapters_to_run:
            fn()

    # Final summary
    print("\n" + "=" * 60)
    print("  Simulation Complete")
    print("=" * 60)
    print()
    print("  What to check on the dashboard:")
    print("  - Attack Graph  : full chain from attacker to DC")
    print("  - Live Alerts   : 10+ unique alert types fired")
    print("  - Alert Activity: spike visible in the bar chart")
    print("  - Behavioral    : ML anomaly score in red")
    print()
    print("  To reset and run again:")
    print("    python tests/run_all_attacks.py --reset")
    print()


if __name__ == "__main__":
    main()
