import logging
import time
from datetime import datetime, timedelta
from sqlalchemy.orm import Session
from .database import SessionLocal, Alert, Command, Host

logger = logging.getLogger("Orchestrator")

# Enforcement Policy
ALERT_SCORES = {
    "PV-001": 80,
    "PV-002": 60,
    "CR-001": 50,
    "CR-006": 70, # Brute Force
    "Graph Detection Alert": 75 # Default for graph matches
}

BLOCK_THRESHOLD = 60

class Orchestrator:
    def __init__(self):
        pass

    def run_loop(self):
        logger.info("Starting Enforcement Orchestrator...")
        while True:
            try:
                db = SessionLocal()
                self.process_alerts(db)
                db.close()
            except Exception as e:
                logger.error(f"Orchestrator error: {e}")
            time.sleep(10)

    def process_alerts(self, db: Session):
        # Find alerts from last 1 minute? Or we need a processed flag.
        # For MVP, we'll check alerts that led to no commands yet
        # But for Phase 2 simplicity, query recent alerts and dedupe by logic
        
        recent_alerts = db.query(Alert).filter(
            Alert.timestamp >= (datetime.utcnow() - timedelta(minutes=1))
        ).all()
        
        for alert in recent_alerts:
            score = self.calculate_score(alert)
            if score >= BLOCK_THRESHOLD:
                self.enforce(db, alert, score)

    def calculate_score(self, alert: Alert) -> int:
        # Simple string match in title or description
        for key, val in ALERT_SCORES.items():
            if key in alert.title or key in alert.description:
                return val
        return 50 # Default medium

    def enforce(self, db: Session, alert: Alert, score: int):
        # Determine target host
        # Alert might be global (graph) or specific.
        # Graph alerts usually contain "Path: Workstation -> Server"
        # We should block the source of lateral movement.
        
        target_agent = None
        if alert.agent_id and alert.agent_id != "global":
            target_agent = alert.agent_id
        else:
            # Parse description for source
            # "User 'admin' moved from Workstation (192.168.1.10)"
            # This is brittle, but okay for Phase 2 prototype
            import re
            ip_match = re.search(r"from [^\s]+ \(([\d\.]+)\)", alert.description)
            if ip_match:
                ip = ip_match.group(1)
                # Find host by IP
                host = db.query(Host).filter(Host.ip_address == ip).first()
                if host:
                    target_agent = host.id
        
        if target_agent:
            # Check if command already exists
            existing = db.query(Command).filter(
                Command.agent_id == target_agent,
                Command.command_type == "QUARANTINE_HOST",
                Command.status.in_(["PENDING", "SENT"])
            ).first()
            
            if not existing:
                cmd = Command(
                    agent_id=target_agent,
                    command_type="QUARANTINE_HOST",
                    params={"reason": alert.title, "score": score},
                    status="PENDING",
                    created_at=datetime.utcnow()
                )
                db.add(cmd)
                db.commit()
                logger.warning(f"ENFORCEMENT: Quarantining Host {target_agent} (Score: {score})")
            else:
                logger.info(f"Enforcement: Command already pending for {target_agent}")

if __name__ == "__main__":
    orch = Orchestrator()
    orch.run_loop()
