import time
import random
import json
import logging
from datetime import datetime

# Simulates activity from 3 machines:
# 1. Workstation (192.168.1.10)
# 2. File Server (192.168.1.20)
# 3. Domain Controller (192.168.1.5)

MACHINES = {
    "workstation": {"ip": "192.168.1.10", "hostname": "WORKSTATION-01"},
    "fileserver": {"ip": "192.168.1.20", "hostname": "FILESRV-01"},
    "dc": {"ip": "192.168.1.5", "hostname": "DC-01"}
}

USERS = ["alice", "bob", "admin", "service_account"]

def generate_logon_event(source, target, user):
    """Simulates a Windows Logon Event (4624)"""
    return {
        "event_id": 4624,
        "time_generated": datetime.now().isoformat(),
        "target_user_name": user,
        "target_domain_name": "CORP",
        "logon_type": 3, # Network logon
        "ip_address": source["ip"],
        "target_machine": target["hostname"]
    }

def simulate_traffic():
    """Generates a stream of mock events."""
    print("Starting Lab Simulation...")
    print(f"Machines: {json.dumps(MACHINES, indent=2)}")
    
    while True:
        # Pick a random scenario
        scenario = random.choice(["normal_work", "normal_file_access", "lateral_movement_attempt"])
        
        if scenario == "normal_work":
            # Workstation logic
            print(f"[NORMAL] {USERS[0]} logging into Workstation")
            
        elif scenario == "normal_file_access":
            # Accessing file server
            src = MACHINES["workstation"]
            dst = MACHINES["fileserver"]
            user = USERS[0]
            event = generate_logon_event(src, dst, user)
            print(f"[file_access] {user} accessed {dst['hostname']} from {src['ip']}")
            
        elif scenario == "lateral_movement_attempt":
            # Simulating the pivoting attack we want to detect later
            # 1. Attacker compromises Workstation
            # 2. Pivots to File Server
            # 3. Pivots to DC
            
            attacker = "hacker"
            
            # Step 1: Workstation -> File Server
            event1 = generate_logon_event(MACHINES["workstation"], MACHINES["fileserver"], "admin")
            print(f"[ATTACK STEP 1] {attacker} (as admin) accessed {MACHINES['fileserver']['hostname']} from {MACHINES['workstation']['ip']}")
            time.sleep(2)
            
            # Step 2: File Server -> DC
            event2 = generate_logon_event(MACHINES["fileserver"], MACHINES["dc"], "admin")
            print(f"[ATTACK STEP 2] {attacker} (as admin) accessed {MACHINES['dc']['hostname']} from {MACHINES['fileserver']['ip']}")
            
        time.sleep(random.randint(2, 5))

if __name__ == "__main__":
    simulate_traffic()
