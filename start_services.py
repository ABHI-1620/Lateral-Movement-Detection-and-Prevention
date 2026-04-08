#!/usr/bin/env python3
"""
Quick Start Script for Lateral Movement Detection System
Starts all necessary services in the correct order.
"""
import subprocess
import sys
import time
import os
import signal

processes = []

def start_service(name, command, cwd=None):
    """Start a service and track the process."""
    print(f"[START] {name}...")
    try:
        proc = subprocess.Popen(
            command,
            shell=True,
            cwd=cwd,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE
        )
        processes.append((name, proc))
        time.sleep(2)
        return True
    except Exception as e:
        print(f"[ERROR] Failed to start {name}: {e}")
        return False

def stop_all_services():
    """Stop all running services."""
    print("\n[SHUTDOWN] Stopping all services...")
    for name, proc in processes:
        try:
            proc.terminate()
            print(f"[STOP] {name}")
        except:
            pass
    time.sleep(2)
    
    # Force kill if needed
    for name, proc in processes:
        try:
            proc.kill()
        except:
            pass

def check_prerequisites():
    """Check if required dependencies are installed."""
    print("[CHECK] Verifying prerequisites...")
    
    # Check Python
    try:
        import fastapi
        import uvicorn
        import sqlalchemy
        print("✓ Backend dependencies installed")
    except ImportError as e:
        print(f"✗ Missing backend dependency: {e}")
        print("Run: pip install -r backend/requirements.txt")
        return False
    
    # Check database
    if not os.path.exists("lateral_movement.db"):
        print("✓ Initializing database...")
        from backend.database import init_db
        init_db()
    else:
        print("✓ Database exists")
    
    return True

def main():
    """Main startup sequence."""
    print("="*60)
    print("Lateral Movement Detection System - Quick Start")
    print("="*60)
    
    if not check_prerequisites():
        sys.exit(1)
    
    # Register cleanup handler
    def signal_handler(sig, frame):
        stop_all_services()
        sys.exit(0)
    
    signal.signal(signal.SIGINT, signal_handler)
    signal.signal(signal.SIGTERM, signal_handler)
    
    print("\n[INFO] Starting services in order...")
    print("[INFO] Press Ctrl+C to stop all services\n")
    
    # 1. Start Backend API
    if not start_service(
        "Backend API",
        f"{sys.executable} -m uvicorn backend.main:app --port 8001"
    ):
        stop_all_services()
        sys.exit(1)
    
    time.sleep(3)
    
    # 2. Start Detection Engine
    if not start_service(
        "Detection Engine",
        f"{sys.executable} -m backend.detection"
    ):
        stop_all_services()
        sys.exit(1)
    
    # 3. Start Orchestrator (optional)
    start_service(
        "Orchestrator",
        f"{sys.executable} -m backend.orchestrator"
    )
    
    # 4. Start Rollback Service (optional)
    start_service(
        "Rollback Service",
        f"{sys.executable} -m backend.rollback_service"
    )
    
    print("\n" + "="*60)
    print("✓ All services started successfully!")
    print("="*60)
    print("\nAccess Points:")
    print("  - API:      http://localhost:8001")
    print("  - Docs:     http://localhost:8001/docs")
    print("  - Metrics:  http://localhost:8001/api/v1/metrics")
    print("  - Health:   http://localhost:8001/health")
    print("\nTo start the frontend:")
    print("  cd frontend && npm install && npm run dev")
    print("\nTo deploy agents:")
    print("  Windows: cd agents/windows && python -m src.agent_main")
    print("  Linux:   cd agents/linux && sudo python3 src/linux_agent.py")
    print("\nPress Ctrl+C to stop all services")
    print("="*60 + "\n")
    
    # Keep script running
    try:
        while True:
            time.sleep(1)
    except KeyboardInterrupt:
        stop_all_services()

if __name__ == "__main__":
    main()
