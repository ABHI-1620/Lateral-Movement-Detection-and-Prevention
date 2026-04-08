import time
import logging
import json
from datetime import datetime, timedelta
from sqlalchemy.orm import Session
from .database import SessionLocal, Event, Alert, Host

logging.basicConfig(level=logging.INFO, format='%(asctime)s - %(levelname)s - %(message)s')
logger = logging.getLogger("DetectionEngine")

# Configuration
CHECK_INTERVAL = 10  # Seconds between checks
TIME_WINDOW_MINUTES = 5 # Look for chain within this window

# Hardcoded names matching the Lab Simulation for Phase 1
WORKSTATION_IP = "192.168.1.10" # OR Hostname match
FILESERVER_IP = "192.168.1.20"
DC_IP = "192.168.1.5"

def detect_pivot_chain(db: Session):
    """
    Detects the specific chain: Workstation -> File Server -> DC
    occurring within TIME_WINDOW_MINUTES.
    
    Logic:
    1. Find recent logons to DC from File Server.
    2. For each, check if there was a preceding logon to File Server from Workstation 
       by the SAME USER within the window.
    """
    
    # Time window calculation
    now = datetime.utcnow()
    start_time = now - timedelta(minutes=TIME_WINDOW_MINUTES)
    
    # 1. Fetch potential "Step 2" events: Logons to DC from File Server
    # In a real app we'd query by IP, but our Event model stores raw_data JSON. 
    # SQLite/Postgres JSON querying differs, so we'll fetch recent auth events and filter in Python for Phase 1 simplicity.
    
    recent_events = db.query(Event).filter(
        Event.event_type == "auth",
        Event.timestamp >= start_time
    ).all()
    
    # Helper to parse event data locally for filtration
    parsed_events = []
    for e in recent_events:
        try:
            data = e.raw_data if isinstance(e.raw_data, dict) else json.loads(e.raw_data)
            parsed_events.append({
                "id": e.id,
                "timestamp": e.timestamp,
                "user": data.get("target_user_name"),
                "src_ip": data.get("ip_address"),
                "dest_host": data.get("target_machine") # Added in lab_sim, simpler than resolving agent_id for now
            })
        except Exception as err:
            logger.warning(f"Failed to parse event {e.id}: {err}")
            
    # Step 2: Detection Logic
    # Looking for: [Workstation -> FileSrv] ...then... [FileSrv -> DC]
    
    # Find all "FileSrv -> DC" events
    step2_events = [e for e in parsed_events if e["dest_host"] == "DC-01" and e["src_ip"] == FILESERVER_IP]
    
    for final_hop in step2_events:
        user = final_hop["user"]
        step2_time = final_hop["timestamp"]
        
        # Look for preceding "Workstation -> FileSrv" by same user
        step1_candidates = [
            e for e in parsed_events 
            if e["dest_host"] == "FILESRV-01" 
            and e["src_ip"] == WORKSTATION_IP 
            and e["user"] == user
            and e["timestamp"] < step2_time # Must happen BEFORE
            and e["timestamp"] >= (step2_time - timedelta(minutes=TIME_WINDOW_MINUTES))
        ]
        
        if step1_candidates:
            # ALERT! Found a chain
            reason = f"Lateral Movement Detected: User '{user}' moved from Workstation ({WORKSTATION_IP}) -> File Server -> DC ({DC_IP}) within {TIME_WINDOW_MINUTES} mins."
            logger.warning(f"ALERT GENERATED: {reason}")
            
            # Check if alert already exists to avoid spamming
            existing_alert = db.query(Alert).filter(
                Alert.title == "PV-001: Workstation to DC Pivot",
                Alert.timestamp >= (now - timedelta(seconds=30)) # Debounce
            ).first()
            
            if not existing_alert:
                alert = Alert(
                    title="PV-001: Workstation to DC Pivot",
                    description=reason,
                    severity="high",
                    timestamp=datetime.utcnow(),
                    agent_id="global" # Correlated alert, not single agent
                )
                db.add(alert)
                db.commit()

from .detection_rules import RuleEngine

def run_detection_loop():
    logger.info("Starting Detection Engine (Graph-based)...")
    rule_engine = RuleEngine()
    
    # Import metrics
    from .metrics import metrics_collector
    
    while True:
        try:
            db = SessionLocal()
            loop_start = time.time()
            
            # Fetch recent events
            recent_events = db.query(Event).filter(
                Event.event_type == "auth",
                Event.timestamp >= (datetime.utcnow() - timedelta(minutes=TIME_WINDOW_MINUTES))
            ).all()
            
            # Feed events to Graph Engine
            if recent_events:
                event_start = time.time()
                rule_engine.process_events(recent_events)
                event_processing_time = (time.time() - event_start) * 1000
                
                # Record metrics
                metrics_collector.record_event_batch(len(recent_events), event_processing_time)
                
                # Record graph stats
                graph_stats = rule_engine.graph.get_stats()
                metrics_collector.record_graph_stats(
                    graph_stats.get('nodes', 0),
                    graph_stats.get('edges', 0)
                )
                
                # Run Rules
                detection_start = time.time()
                alerts = rule_engine.run_rules()
                detection_time = (time.time() - detection_start) * 1000
                
                for alert_msg in alerts:
                    logger.warning(f"ALERT GENERATED: {alert_msg}")
                    
                    # Record detection metric
                    rule_id = alert_msg.split(':')[0].strip() if ':' in alert_msg else "UNKNOWN"
                    severity = "high" if "PV-" in rule_id else "medium"
                    metrics_collector.record_detection(rule_id, detection_time, severity)
                    
                    # Deduplication logic - increased to 5 minutes to match event window
                    existing = db.query(Alert).filter(
                        Alert.description == alert_msg,
                        Alert.timestamp >= (datetime.utcnow() - timedelta(minutes=5))
                    ).first()
                    
                    if not existing:
                        db_alert = Alert(
                            title="Graph Detection Alert",
                            description=alert_msg,
                            severity="high",
                            timestamp=datetime.utcnow(),
                            agent_id="global"
                        )
                        db.add(db_alert)
                        db.commit()
                        
                        # Notify API for WebSocket broadcast
                        try:
                            import requests
                            notify_payload = {
                                "title": db_alert.title,
                                "description": db_alert.description,
                                "severity": db_alert.severity,
                                "timestamp": str(db_alert.timestamp),
                                "agent_id": db_alert.agent_id
                            }
                            requests.post("http://localhost:8001/api/v1/notify/alert", json=notify_payload)
                        except Exception as ex:
                            logger.error(f"Failed to notify API: {ex}")
            
            db.close()
        except Exception as e:
            logger.error(f"Detection error: {e}")
        
        time.sleep(CHECK_INTERVAL)

if __name__ == "__main__":
    run_detection_loop()
