"""
Evaluation Framework for Lateral Movement Detection System
Runs structured test scenarios and collects performance metrics.
"""
import time
import requests
import json
import subprocess
import sys
import psutil
import threading
from datetime import datetime, timedelta
from typing import List, Dict, Any
import statistics

API_URL = "http://localhost:8001/api/v1"

class PerformanceMetrics:
    """Collects system and detection performance metrics."""
    
    def __init__(self):
        self.cpu_samples = []
        self.memory_samples = []
        self.detection_times = []
        self.false_positives = 0
        self.true_positives = 0
        self.false_negatives = 0
        self.true_negatives = 0
    
    def collect_system_metrics(self, duration_seconds: int = 60):
        """Collect CPU and memory usage over time."""
        print(f"[METRICS] Collecting system metrics for {duration_seconds}s...")
        end_time = time.time() + duration_seconds
        
        while time.time() < end_time:
            self.cpu_samples.append(psutil.cpu_percent(interval=1))
            self.memory_samples.append(psutil.virtual_memory().percent)
            time.sleep(1)
    
    def get_summary(self) -> Dict[str, Any]:
        """Generate metrics summary."""
        return {
            "system": {
                "avg_cpu_percent": statistics.mean(self.cpu_samples) if self.cpu_samples else 0,
                "max_cpu_percent": max(self.cpu_samples) if self.cpu_samples else 0,
                "avg_memory_percent": statistics.mean(self.memory_samples) if self.memory_samples else 0,
                "max_memory_percent": max(self.memory_samples) if self.memory_samples else 0
            },
            "detection": {
                "avg_detection_time_ms": statistics.mean(self.detection_times) if self.detection_times else 0,
                "min_detection_time_ms": min(self.detection_times) if self.detection_times else 0,
                "max_detection_time_ms": max(self.detection_times) if self.detection_times else 0
            },
            "accuracy": {
                "true_positives": self.true_positives,
                "false_positives": self.false_positives,
                "true_negatives": self.true_negatives,
                "false_negatives": self.false_negatives,
                "precision": self.true_positives / (self.true_positives + self.false_positives) if (self.true_positives + self.false_positives) > 0 else 0,
                "recall": self.true_positives / (self.true_positives + self.false_negatives) if (self.true_positives + self.false_negatives) > 0 else 0,
                "false_positive_rate": self.false_positives / (self.false_positives + self.true_negatives) if (self.false_positives + self.true_negatives) > 0 else 0
            }
        }


class EvaluationScenario:
    """Base class for evaluation scenarios."""
    
    def __init__(self, name: str, description: str):
        self.name = name
        self.description = description
        self.metrics = PerformanceMetrics()
    
    def setup(self):
        """Prepare environment for scenario."""
        pass
    
    def execute(self) -> Dict[str, Any]:
        """Run the scenario and return results."""
        raise NotImplementedError
    
    def teardown(self):
        """Clean up after scenario."""
        pass
    
    def run(self) -> Dict[str, Any]:
        """Execute full scenario lifecycle."""
        print(f"\n{'='*60}")
        print(f"SCENARIO: {self.name}")
        print(f"DESC: {self.description}")
        print(f"{'='*60}")
        
        self.setup()
        
        # Start metrics collection in background
        metrics_thread = threading.Thread(
            target=self.metrics.collect_system_metrics,
            args=(30,),
            daemon=True
        )
        metrics_thread.start()
        
        start_time = time.time()
        result = self.execute()
        execution_time = (time.time() - start_time) * 1000  # Convert to ms
        
        self.metrics.detection_times.append(execution_time)
        
        self.teardown()
        
        return {
            "scenario": self.name,
            "result": result,
            "execution_time_ms": execution_time,
            "metrics": self.metrics.get_summary()
        }


class Scenario1_PivotDetection(EvaluationScenario):
    """Scenario 1: Workstation -> Server -> DC Pivot (Should Detect)"""
    
    def __init__(self):
        super().__init__(
            "Scenario 1: Pivot Chain Detection",
            "Workstation -> File Server -> Domain Controller lateral movement"
        )
    
    def execute(self):
        print("[TEST] Injecting pivot attack pattern...")
        
        # Clear previous alerts
        initial_alert_count = len(requests.get(f"{API_URL}/alerts").json())
        
        # Step 1: Workstation -> File Server
        payload1 = {
            "agent_id": "workstation-eval-01",
            "hostname": "WORKSTATION-EVAL-01",
            "timestamp": time.time(),
            "network_connections": [],
            "auth_events": [{
                "event_id": 4624,
                "time_generated": datetime.utcnow().isoformat(),
                "target_user_name": "admin",
                "ip_address": "192.168.1.10",
                "target_machine": "FILESRV-EVAL-01"
            }]
        }
        requests.post(f"{API_URL}/telemetry", json=payload1)
        time.sleep(2)
        
        # Step 2: File Server -> DC
        payload2 = {
            "agent_id": "filesrv-eval-01",
            "hostname": "FILESRV-EVAL-01",
            "timestamp": time.time(),
            "network_connections": [],
            "auth_events": [{
                "event_id": 4624,
                "time_generated": datetime.utcnow().isoformat(),
                "target_user_name": "admin",
                "ip_address": "192.168.1.20",
                "target_machine": "DC-EVAL-01"
            }]
        }
        requests.post(f"{API_URL}/telemetry", json=payload2)
        
        # Wait for detection (max 15 seconds)
        detected = False
        for i in range(15):
            alerts = requests.get(f"{API_URL}/alerts").json()
            new_alerts = [a for a in alerts if "PV-001" in a.get("title", "") or "Pivot" in a.get("description", "")]
            if len(new_alerts) > 0:
                detected = True
                print(f"[SUCCESS] Alert detected in {i+1} seconds")
                self.metrics.true_positives += 1
                break
            time.sleep(1)
        
        if not detected:
            print("[FAILURE] No alert generated")
            self.metrics.false_negatives += 1
        
        return {
            "detected": detected,
            "expected": True,
            "verdict": "PASS" if detected else "FAIL"
        }


class Scenario2_LegitimateJumpHost(EvaluationScenario):
    """Scenario 2: Legitimate Admin via Jump Host (Should NOT Detect)"""
    
    def __init__(self):
        super().__init__(
            "Scenario 2: Legitimate Jump Host Access",
            "Admin using legitimate jump host (should not trigger alert)"
        )
    
    def execute(self):
        print("[TEST] Simulating legitimate jump host usage...")
        
        initial_alerts = len(requests.get(f"{API_URL}/alerts").json())
        
        # Jump host to server (this is legitimate)
        payload = {
            "agent_id": "jumphost-01",
            "hostname": "JUMPHOST-01",
            "timestamp": time.time(),
            "network_connections": [],
            "auth_events": [{
                "event_id": 4624,
                "time_generated": datetime.utcnow().isoformat(),
                "target_user_name": "admin",
                "ip_address": "192.168.1.100",  # Jump host IP from allowlist
                "target_machine": "FILESRV-01"
            }]
        }
        requests.post(f"{API_URL}/telemetry", json=payload)
        
        # Wait to see if false alert generated
        time.sleep(10)
        
        final_alerts = len(requests.get(f"{API_URL}/alerts").json())
        false_alert = final_alerts > initial_alerts
        
        if not false_alert:
            print("[SUCCESS] No false positive generated")
            self.metrics.true_negatives += 1
        else:
            print("[FAILURE] False positive generated")
            self.metrics.false_positives += 1
        
        return {
            "false_positive": false_alert,
            "expected": False,
            "verdict": "PASS" if not false_alert else "FAIL"
        }


class Scenario3_CredentialReuse(EvaluationScenario):
    """Scenario 3: Rapid Credential Reuse (Should Detect)"""
    
    def __init__(self):
        super().__init__(
            "Scenario 3: Credential Reuse Detection",
            "Same user accessing 5+ hosts rapidly"
        )
    
    def execute(self):
        print("[TEST] Simulating credential reuse across multiple hosts...")
        
        initial_alerts = len(requests.get(f"{API_URL}/alerts").json())
        
        # Same user accessing 5 different hosts
        hosts = ["HOST-A", "HOST-B", "HOST-C", "HOST-D", "HOST-E"]
        
        for idx, host in enumerate(hosts):
            payload = {
                "agent_id": f"attacker-{idx}",
                "hostname": f"ATTACKER-WS",
                "timestamp": time.time(),
                "network_connections": [],
                "auth_events": [{
                    "event_id": 4624,
                    "time_generated": datetime.utcnow().isoformat(),
                    "target_user_name": "stolen_creds",
                    "ip_address": "192.168.1.99",
                    "target_machine": host
                }]
            }
            requests.post(f"{API_URL}/telemetry", json=payload)
            time.sleep(0.5)
        
        # Wait for detection
        detected = False
        for i in range(12):
            alerts = requests.get(f"{API_URL}/alerts").json()
            new_alerts = [a for a in alerts if "CR-001" in a.get("title", "") or "Credential" in a.get("description", "")]
            if len(new_alerts) > 0:
                detected = True
                print(f"[SUCCESS] Credential reuse detected in {i+1} seconds")
                self.metrics.true_positives += 1
                break
            time.sleep(1)
        
        if not detected:
            print("[FAILURE] Credential reuse not detected")
            self.metrics.false_negatives += 1
        
        return {
            "detected": detected,
            "expected": True,
            "verdict": "PASS" if detected else "FAIL"
        }


def run_evaluation_suite():
    """Run all evaluation scenarios and generate report."""
    print("\n" + "="*60)
    print("LATERAL MOVEMENT DETECTION - EVALUATION SUITE")
    print("="*60)
    
    scenarios = [
        Scenario1_PivotDetection(),
        Scenario2_LegitimateJumpHost(),
        Scenario3_CredentialReuse()
    ]
    
    results = []
    for scenario in scenarios:
        try:
            result = scenario.run()
            results.append(result)
        except Exception as e:
            print(f"[ERROR] Scenario failed: {e}")
            results.append({
                "scenario": scenario.name,
                "result": {"error": str(e)},
                "verdict": "ERROR"
            })
    
    # Generate summary report
    print("\n" + "="*60)
    print("EVALUATION SUMMARY")
    print("="*60)
    
    total_pass = sum(1 for r in results if r.get("result", {}).get("verdict") == "PASS")
    total_scenarios = len(results)
    
    print(f"\nTest Results: {total_pass}/{total_scenarios} PASSED")
    
    for result in results:
        print(f"\n{result['scenario']}")
        print(f"  Verdict: {result['result'].get('verdict', 'N/A')}")
        print(f"  Execution Time: {result.get('execution_time_ms', 0):.2f}ms")
        
        if 'metrics' in result and 'accuracy' in result['metrics']:
            acc = result['metrics']['accuracy']
            print(f"  Precision: {acc['precision']:.2%}")
            print(f"  Recall: {acc['recall']:.2%}")
            print(f"  False Positive Rate: {acc['false_positive_rate']:.2%}")
    
    # Save detailed report
    report_file = f"evaluation_report_{datetime.now().strftime('%Y%m%d_%H%M%S')}.json"
    with open(report_file, 'w') as f:
        json.dump(results, f, indent=2, default=str)
    
    print(f"\n[REPORT] Detailed results saved to: {report_file}")
    
    return results


if __name__ == "__main__":
    print("Starting evaluation in 5 seconds...")
    print("Ensure backend and detection engine are running!")
    time.sleep(5)
    
    try:
        # Verify API is up
        response = requests.get(f"{API_URL}/health", timeout=2)
        if response.status_code != 200:
            print("[ERROR] Backend API not responding")
            sys.exit(1)
    except:
        print("[ERROR] Cannot connect to backend API at", API_URL)
        print("Start backend with: python -m uvicorn backend.main:app --port 8001")
        sys.exit(1)
    
    run_evaluation_suite()
