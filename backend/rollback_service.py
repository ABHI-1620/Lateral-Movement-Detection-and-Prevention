import logging
import time
from datetime import datetime, timedelta
from sqlalchemy.orm import Session
from .database import SessionLocal, Command

logger = logging.getLogger("RollbackService")

class RollbackService:
    """
    Monitors enforcement commands and automatically rolls them back after TTL expires.
    Ensures temporary quarantine doesn't become permanent.
    """
    
    def __init__(self, check_interval_seconds: int = 30):
        self.check_interval = check_interval_seconds
    
    def run_loop(self):
        """Main loop to check for expired commands."""
        logger.info("Starting Rollback Service...")
        while True:
            try:
                db = SessionLocal()
                self.process_rollbacks(db)
                db.close()
            except Exception as e:
                logger.error(f"Rollback service error: {e}")
            time.sleep(self.check_interval)
    
    def process_rollbacks(self, db: Session):
        """Find and process commands that need rollback."""
        now = datetime.utcnow()
        
        # Find executed commands past their TTL
        expired_commands = db.query(Command).filter(
            Command.status == "EXECUTED",
            Command.executed_at.isnot(None),
            Command.ttl_minutes.isnot(None)
        ).all()
        
        for cmd in expired_commands:
            # Calculate expiration time
            if cmd.rollback_at is None:
                # Set rollback time based on execution + TTL
                cmd.rollback_at = cmd.executed_at + timedelta(minutes=cmd.ttl_minutes)
                db.commit()
            
            # Check if it's time to rollback
            if now >= cmd.rollback_at:
                self.execute_rollback(db, cmd)
    
    def execute_rollback(self, db: Session, cmd: Command):
        """Execute rollback for a specific command."""
        logger.warning(f"Rolling back command {cmd.id} for agent {cmd.agent_id}")
        
        # Create a rollback command
        rollback_cmd = Command(
            agent_id=cmd.agent_id,
            command_type=f"ROLLBACK_{cmd.command_type}",
            params={
                "original_command_id": cmd.id,
                "rule_ids": cmd.applied_rule_ids or [],
                "reason": "TTL expired"
            },
            status="PENDING",
            created_at=datetime.utcnow(),
            ttl_minutes=None  # Rollback commands don't have TTL
        )
        
        db.add(rollback_cmd)
        
        # Mark original command as rolled back
        cmd.status = "ROLLED_BACK"
        
        db.commit()
        
        logger.info(f"Rollback command {rollback_cmd.id} created for agent {cmd.agent_id}")

if __name__ == "__main__":
    service = RollbackService()
    service.run_loop()
