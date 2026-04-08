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
ORCHESTRATOR_PROCESS = None
AGENT_PROCESS = None

def start_backend():
    print("[TEST] Starting Backend...")
    global BACKEND_PROCESS
    BACKEND_PROCESS = subprocess.Popen(
        [sys.executable, "-m", "uvicorn", "backend.main:app", "--port", "8001"],
        cwd=".",
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE
    )
    time.sleep(5)

def start_detection():
    print("[TEST] Starting Detection Engine...")
    global DETECTION_PROCESS
    DETECTION_PROCESS = subprocess.Popen(
        [sys.executable, "-m", "backend.detection"],
        cwd=".",
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE
    )

def start_orchestrator():
    print("[TEST] Starting Orchestrator...")
    global ORCHESTRATOR_PROCESS
    ORCHESTRATOR_PROCESS = subprocess.Popen(
        [sys.executable, "-m", "backend.orchestrator"],
        cwd=".",
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE
    )

def start_agent_simulator():
    """Simulates a Windows Agent that polls for commands."""
    print("[TEST] Starting Agent Simulator...")
    # Just a thread or simple script logic
    # We will simulate the agent logic within this script for control
    pass

def inject_attack():
    print("[TEST] Injecting PV-001 Attack (Workstation -> Server -> DC)...")
    
    # 1. Workstation -> Server
    requests.post(f"{API_URL}/telemetry", json={
        "agent_id": "workstation-01",
        "hostname": "WORKSTATION-01",
        "timestamp": time.time(),
        "network_connections": [],
        "auth_events": [{
            "event_id": 4624,
            "target_user_name": "admin",
            "ip_address": "192.168.1.10", # From Workstation
            "target_machine": "FILESRV-01"
        }]
    })
    
    time.sleep(1)
    
    # 2. Server -> DC
    requests.post(f"{API_URL}/telemetry", json={
        "agent_id": "fileserver-01",
        "hostname": "FILESRV-01",
        "timestamp": time.time(),
        "network_connections": [],
        "auth_events": [{
            "event_id": 4624,
            "target_user_name": "admin",
            "ip_address": "192.168.1.20", # From File Server
            "target_machine": "DC-01"
        }]
    })
    print("[TEST] Attack injected.")

def verify_enforcement():
    print("[TEST] Checking for Command generation...")
    # We expect a command for agent 'workstation-01' (Source of attack)
    # The logic in Orchestrator parses "from 192.168.1.10" => WORKSTATION-01 (if host exists in DB)
    # Wait, we need to ensure Host table has mapping.
    # The telemetry above creates the host entry for 'workstation-01'.
    
    for i in range(20):
        try:
            # Poll as if we are the agent
            r = requests.get(f"{API_URL}/commands/workstation-01")
            cmd = r.json()
            if cmd and "command_id" in cmd:
                print(f"[SUCCESS] Command Received: {cmd['type']}")
                if cmd['type'] == "QUARANTINE_HOST":
                    return True
        except:
            pass
        time.sleep(1)
    return False

def cleanup():
    for p in [BACKEND_PROCESS, DETECTION_PROCESS, ORCHESTRATOR_PROCESS]:
        if p: p.terminate()

def run_test():
    try:
        start_backend()
        start_detection()
        start_orchestrator()
        
        inject_attack()
        
        if verify_enforcement():
            print("\n*** TEST PASSED: Phase 2 Full Cycle ***")
        else:
            print("\n*** TEST FAILED: No Enforcement Command Received ***")
            
    finally:
        cleanup()

if __name__ == "__main__":
    run_test()
