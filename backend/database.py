from sqlalchemy import create_engine, Column, Integer, String, DateTime, ForeignKey, JSON
from sqlalchemy.ext.declarative import declarative_base
from sqlalchemy.orm import sessionmaker, relationship
from datetime import datetime
import json

# For dev, we use SQLite. In prod, switch to postgresql://user:pass@localhost/db
DATABASE_URL = "sqlite:///./lateral_movement.db"

engine = create_engine(DATABASE_URL, connect_args={"check_same_thread": False})
SessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine)
Base = declarative_base()

class Host(Base):
    __tablename__ = "hosts"
    id = Column(String, primary_key=True, index=True) # Agent ID
    hostname = Column(String)
    ip_address = Column(String)
    os_version = Column(String, nullable=True)
    agent_version = Column(String, nullable=True)
    last_seen = Column(DateTime, default=datetime.utcnow)

class Event(Base):
    __tablename__ = "events"
    id = Column(Integer, primary_key=True, index=True)
    agent_id = Column(String, ForeignKey("hosts.id"), index=True)
    event_type = Column(String, index=True) # 'auth', 'network'
    timestamp = Column(DateTime, default=datetime.utcnow, index=True)
    raw_data = Column(JSON) # Stores dict as JSON

class Alert(Base):
    __tablename__ = "alerts"
    id = Column(Integer, primary_key=True, index=True)
    title = Column(String)
    description = Column(String)
    severity = Column(String)
    timestamp = Column(DateTime, default=datetime.utcnow)
    agent_id = Column(String, ForeignKey("hosts.id"))

class Command(Base):
    __tablename__ = "commands"
    id = Column(Integer, primary_key=True, index=True)
    agent_id = Column(String, ForeignKey("hosts.id"))
    command_type = Column(String) # 'BLOCK_IP', 'BLOCK_PORT', 'QUARANTINE_HOST'
    params = Column(JSON)
    status = Column(String, default="PENDING") # PENDING, SENT, EXECUTED, FAILED, ROLLED_BACK
    created_at = Column(DateTime, default=datetime.utcnow)
    executed_at = Column(DateTime, nullable=True)
    ttl_minutes = Column(Integer, default=60)  # Auto-rollback after this duration
    rollback_at = Column(DateTime, nullable=True)  # When rollback should occur
    applied_rule_ids = Column(JSON, nullable=True)  # Track firewall rules for cleanup

def init_db():
    Base.metadata.create_all(bind=engine)

def get_db():
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()
