import time
import requests
import random
import threading
from concurrent.futures import ThreadPoolExecutor

API_URL = "http://localhost:8001/api/v1"
AGENTS = [f"workstation-{i:03d}" for i in range(50)] # 50 simulated agents

def send_telemetry(agent_id):
    try:
        payload = {
            "agent_id": agent_id,
            "hostname": agent_id.upper(),
            "timestamp": time.time(),
            "network_connections": [],
            "auth_events": []
        }
        
        # 10% chance of generating auth event
        if random.random() < 0.1:
            payload["auth_events"] = [{
                "event_id": 4624,
                "target_user_name": f"user{random.randint(1,10)}",
                "ip_address": f"192.168.1.{random.randint(10,250)}",
                "target_machine": f"SERVER-{random.randint(1,5)}"
            }]
            
        start = time.time()
        r = requests.post(f"{API_URL}/telemetry", json=payload)
        latency = (time.time() - start) * 1000
        return r.status_code, latency
    except:
        return 500, 0

def run_load_test(duration_sec=30, rps=50):
    print(f"Starting Load Test: {duration_sec}s @ ~{rps} req/s")
    start_time = time.time()
    count = 0
    errors = 0
    total_latency = 0
    
    with ThreadPoolExecutor(max_workers=20) as executor:
        while time.time() - start_time < duration_sec:
            batch_start = time.time()
            
            futures = []
            for _ in range(rps):
                agent = random.choice(AGENTS)
                futures.append(executor.submit(send_telemetry, agent))
            
            for f in futures:
                code, lat = f.result()
                count += 1
                total_latency += lat
                if code != 200: errors += 1
                
            # Sleep to maintain RPS
            elapsed = time.time() - batch_start
            if elapsed < 1.0:
                time.sleep(1.0 - elapsed)
                
    avg_lat = total_latency / count if count else 0
    print(f"\n--- Results ---")
    print(f"Requests: {count}")
    print(f"Errors: {errors}")
    print(f"Avg Latency: {avg_lat:.2f}ms")

if __name__ == "__main__":
    run_load_test()
