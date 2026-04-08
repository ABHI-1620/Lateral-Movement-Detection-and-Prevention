import time
import requests
import json
import subprocess
import sys
import threading
from datetime import datetime

# Config
API_URL = "http://localhost:8001/api/v1"
BACKEND_PROCESS = None
DETECTION_PROCESS = None

def start_backend():
    """Starts the FastAPI backend in a subprocess."""
    print("[TEST] Starting Backend...")
    global BACKEND_PROCESS
    # Run uvicorn backend.main:app
    BACKEND_PROCESS = subprocess.Popen(
        [sys.executable, "-m", "uvicorn", "backend.main:app", "--port", "8001"],
        cwd=".",
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE
    )
    time.sleep(5) # Wait for startup

def start_detection():
    """Starts the Detection Engine in a subprocess."""
    print("[TEST] Starting Detection Engine...")
    global DETECTION_PROCESS
    DETECTION_PROCESS = subprocess.Popen(
        [sys.executable, "-m", "backend.detection"],
        cwd=".",
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE
    )

def run_simulation_logic():
    """
    Manually sends the attack pattern to the API to guarantee exact timing 
    rather than relying on the random lab_simulation.py for this specific test.
    """
    print("[TEST] Injecting Attack Pattern...")
    
    # 1. Workstation -> File Server (Time T)
    payload1 = {
        "agent_id": "workstation-agent",
        "hostname": "WORKSTATION-01",
        "timestamp": time.time(),
        "network_connections": [],
        "auth_events": [{
            "event_id": 4624,
            "time_generated": datetime.utcnow().isoformat(),
            "target_user_name": "admin",
            "target_domain_name": "CORP",
            "logon_type": 3,
            "ip_address": "192.168.1.10", # From Workstation
            "target_machine": "FILESRV-01" # To File Server
        }]
    }
    requests.post(f"{API_URL}/telemetry", json=payload1)
    
    time.sleep(1)
    
    # 2. File Server -> DC (Time T+1)
    payload2 = {
        "agent_id": "fileserver-agent",
        "hostname": "FILESRV-01",
        "timestamp": time.time(),
        "network_connections": [],
        "auth_events": [{
            "event_id": 4624,
            "time_generated": datetime.utcnow().isoformat(),
            "target_user_name": "admin",
            "target_domain_name": "CORP",
            "logon_type": 3,
            "ip_address": "192.168.1.20", # From File Server
            "target_machine": "DC-01" # To DC
        }]
    }
    requests.post(f"{API_URL}/telemetry", json=payload2)
    print("[TEST] Telemetry sent.")

def check_alerts():
    """Queries API for alerts."""
    print("[TEST] Waiting for detection (max 15s)...")
    for _ in range(15):
        try:
            r = requests.get(f"{API_URL}/alerts")
            alerts = r.json()
            if alerts:
                for a in alerts:
                    if "PV-001" in a["title"]:
                        print(f"[SUCCESS] Alert Found: {a['title']}")
                        return True
        except:
            pass
        time.sleep(1)
    return False

def stop_processes():
    if BACKEND_PROCESS:
        BACKEND_PROCESS.terminate()
    if DETECTION_PROCESS:
        DETECTION_PROCESS.terminate()

def run_test():
    try:
        start_backend()
        start_detection()
        
        # Verify API is up
        try:
            r = requests.get(f"{API_URL}/health")
            if r.status_code != 200:
                print("[FAIL] API Health check failed.")
                return
        except Exception as e:
            print(f"[FAIL] Could not connect to API: {e}")
            return

        run_simulation_logic()
        
        if check_alerts():
            print("\n*** TEST PASSED: Full Pipeline Verified ***")
        else:
            print("\n*** TEST FAILED: No Alert Generated ***")
            
    finally:
        if BACKEND_PROCESS:
            print("\n--- Backend Output ---")
            print(BACKEND_PROCESS.stdout.read().decode())
            print(BACKEND_PROCESS.stderr.read().decode())
        stop_processes()

if __name__ == "__main__":
    run_test()
