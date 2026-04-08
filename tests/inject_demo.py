import requests
import time
import sys
from datetime import datetime

API_URL = "http://localhost:8001/api/v1"

def inject_attack():
    print("[DEMO] Injecting PV-001 Attack (Workstation -> Server -> DC)...")
    
    # 1. Workstation -> Server
    print("  -> Step 1: Workstation-01 logs into FileServer-01")
    try:
        r = requests.post(f"{API_URL}/telemetry", json={
            "agent_id": "workstation-01",
            "hostname": "WORKSTATION-01",
            "timestamp": time.time(),
            "network_connections": [],
            "auth_events": [{
                "event_id": 4624,
                "time_generated": str(datetime.utcnow()),
                "target_user_name": "admin",
                "ip_address": "192.168.1.10", 
                "target_machine": "FILESRV-01"
            }]
        })
        print(f"    Status: {r.status_code}, Response: {r.text}")
    except Exception as e:
        print(f"Error sending Step 1: {e}")
        return

    time.sleep(2)
    
    # 2. Server -> DC
    print("  -> Step 2: FileServer-01 logs into DC-01")
    try:
        requests.post(f"{API_URL}/telemetry", json={
            "agent_id": "fileserver-01",
            "hostname": "FILESRV-01",
            "timestamp": time.time(),
            "network_connections": [],
            "auth_events": [{
                "event_id": 4624,
                "time_generated": str(datetime.utcnow()),
                "target_user_name": "admin",
                "ip_address": "192.168.1.20", 
                "target_machine": "DC-01"
            }]
        })
    except Exception as e:
        print(f"Error sending Step 2: {e}")
        return
        
    print("[DEMO] Attack injected. Check Dashboard for Alerts and Graph.")

if __name__ == "__main__":
    inject_attack()
