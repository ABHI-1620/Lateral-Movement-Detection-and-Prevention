from sqlalchemy import create_engine, Column, Integer, String, DateTime, ForeignKey, JSON, Boolean, Index
from sqlalchemy.ext.declarative import declarative_base
from sqlalchemy.orm import sessionmaker, relationship
from datetime import datetime
import json
import os

# ── Database URL ─────────────────────────────────────────────────────────────
# Dev default: SQLite (zero config)
# Prod:        set DATABASE_URL env var to a PostgreSQL connection string
#              e.g.  postgresql://lmd_user:secret@localhost:5432/lateral_movement
try:
    from dotenv import load_dotenv
    load_dotenv()
except ImportError:
    pass  # python-dotenv optional

DATABASE_URL = os.getenv("DATABASE_URL", "sqlite:///./lateral_movement.db")

# ── Engine — PostgreSQL vs SQLite ────────────────────────────────────────────
if DATABASE_URL.startswith("postgresql"):
    engine = create_engine(
        DATABASE_URL,
        pool_size=10,
        max_overflow=20,
        pool_pre_ping=True,   # detect stale connections
    )
else:
    # SQLite needs check_same_thread=False for FastAPI's async workers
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
    vulnerabilities = Column(JSON, nullable=True)  # List of CVE dicts detected on this host

class Event(Base):
    __tablename__ = "events"
    id = Column(Integer, primary_key=True, index=True)
    agent_id = Column(String, ForeignKey("hosts.id"), index=True)
    event_type = Column(String, index=True) # 'auth', 'network'
    timestamp = Column(DateTime, default=datetime.utcnow, index=True)
    raw_data = Column(JSON) # Stores dict as JSON
    __table_args__ = (
        Index('idx_event_type_time', 'event_type', 'timestamp'),
    )

class Alert(Base):
    __tablename__ = "alerts"
    id = Column(Integer, primary_key=True, index=True)
    title = Column(String)
    description = Column(String)
    severity = Column(String)
    rule_id = Column(String, index=True, nullable=True)
    timestamp = Column(DateTime, default=datetime.utcnow, index=True)
    last_triggered = Column(DateTime, default=datetime.utcnow, nullable=True)
    agent_id = Column(String, ForeignKey("hosts.id"), index=True)
    acknowledged = Column(Boolean, default=False, server_default='0')
    mitre = Column(JSON, nullable=True)  # {tactic, technique, technique_id, url}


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
