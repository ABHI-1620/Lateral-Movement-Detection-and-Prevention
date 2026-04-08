from fastapi import FastAPI, Depends, HTTPException, WebSocket, WebSocketDisconnect
from fastapi.middleware.cors import CORSMiddleware
from sqlalchemy.orm import Session
from sqlalchemy import func
from datetime import datetime
from typing import List, Optional
from pydantic import BaseModel
import logging
import json
import time

from .database import get_db, init_db, Host, Event, Alert, Command
from .metrics import metrics_collector

# Setup logging
logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)

app = FastAPI(title="Lateral Movement Detection API")

# Add CORS middleware to allow frontend communication
app.add_middleware(
    CORSMiddleware,
    allow_origins=["http://localhost:5173", "http://127.0.0.1:5173"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# --- WebSocket Manager ---
class ConnectionManager:
    def __init__(self):
        self.active_connections: List[WebSocket] = []

    async def connect(self, websocket: WebSocket):
        await websocket.accept()
        self.active_connections.append(websocket)

    def disconnect(self, websocket: WebSocket):
        self.active_connections.remove(websocket)

    async def broadcast(self, message: dict):
        for connection in self.active_connections:
            try:
                await connection.send_json(message)
            except:
                pass

manager = ConnectionManager()

import asyncio
from datetime import timedelta
from .database import get_db, init_db, Host, Event, Alert, Command, SessionLocal

async def data_retention_worker():
    """Background task to delete old events and alerts periodically."""
    logger.info("Started Data Retention Manager background task.")
    while True:
        try:
            db = SessionLocal()
            now = datetime.utcnow()
            event_cutoff = now - timedelta(days=7)
            alert_cutoff = now - timedelta(days=30)
            
            # Delete events older than 7 days
            deleted_events = db.query(Event).filter(Event.timestamp < event_cutoff).delete()
            # Delete alerts older than 30 days
            deleted_alerts = db.query(Alert).filter(Alert.timestamp < alert_cutoff).delete()
            
            if deleted_events > 0 or deleted_alerts > 0:
                logger.info(f"[Data Retention] Pruned {deleted_events} stale events, {deleted_alerts} stale alerts.")
            
            db.commit()
            db.close()
        except Exception as e:
            logger.error(f"[Data Retention] Error during prune: {e}")
        
        # Run once per day (86400 seconds)
        await asyncio.sleep(86400)


async def ml_training_worker():
    """Background task to (re)train the Isolation Forest anomaly model daily.
    - If a persisted model exists and was trained within the last 24 hours,
      skip the first training cycle entirely — no need to redo it on every restart.
    - All heavy work runs in a thread pool so the event loop is never blocked.
    """
    import json as _json
    from datetime import timedelta
    logger.info("[MLEngine] Started ML training worker.")

    # Check model file age WITHOUT importing sklearn — pure file stat check
    def _model_is_fresh():
        try:
            from .ml_engine import MODEL_PATH
            if not MODEL_PATH.exists():
                return False
            import os
            age_seconds = datetime.utcnow().timestamp() - os.path.getmtime(MODEL_PATH)
            if age_seconds < 86400:  # less than 24 hours old
                logger.info(
                    f"[MLEngine] Skipping initial retrain — model file is {int(age_seconds/3600)}h old (< 24h)."
                )
                return True
        except Exception:
            pass
        return False

    # Pure file check — no sklearn import, completes instantly
    if _model_is_fresh():
        # Sleep 24h before first retrain — skip directly to the loop
        await asyncio.sleep(86400)

    while True:
        try:
            def _do_train():
                import json as _j
                from .ml_engine import get_detector
                detector = get_detector()
                db = SessionLocal()
                rows = db.query(Event).filter(Event.event_type == "auth").all()
                db.close()
                events = []
                for row in rows:
                    try:
                        data = row.raw_data if isinstance(row.raw_data, dict) else _j.loads(row.raw_data or '{}')
                        data['_agent_id'] = row.agent_id
                        data['_ts'] = row.timestamp
                        events.append(data)
                    except Exception:
                        pass
                if events:
                    detector.train(events)
                    logger.info(f"[MLEngine] Training complete — {len(events)} events used.")
                else:
                    logger.info("[MLEngine] No auth events yet — training deferred.")
            await loop.run_in_executor(None, _do_train)
        except Exception as e:
            logger.error(f"[MLEngine] Training worker error: {e}")
        # Retrain once per day
        await asyncio.sleep(86400)


# Initialize DB on startup
@app.on_event("startup")
async def startup_event():
    init_db()
    logger.info("Application startup complete.")
    # Start background tasks
    asyncio.create_task(data_retention_worker())
    asyncio.create_task(ml_training_worker())
    
    # Start graph detection engine — import happens inside the thread so
    # networkx (heavy) never blocks the uvicorn startup_event coroutine
    import threading
    def _start_detection():
        from .detection import run_detection_loop
        run_detection_loop()
    threading.Thread(target=_start_detection, daemon=True, name="DetectionEngineWorker").start()
    logger.info("Started Graph Detection Engine background worker.")
    
    # Auto-migrate: add 'acknowledged' column if missing (for existing DBs)
    import sqlite3
    try:
        conn = sqlite3.connect("lateral_movement.db")
        c = conn.cursor()
        c.execute("PRAGMA table_info(alerts)")
        cols = [row[1] for row in c.fetchall()]
        if "acknowledged" not in cols:
            c.execute("ALTER TABLE alerts ADD COLUMN acknowledged INTEGER DEFAULT 0")
            conn.commit()
            logger.info("Migration: added 'acknowledged' column to alerts table")
        if "mitre" not in cols:
            c.execute("ALTER TABLE alerts ADD COLUMN mitre TEXT")
            conn.commit()
            logger.info("Migration: added 'mitre' column to alerts table")
        # Auto-migrate: add vulnerabilities column to hosts if missing
        c.execute("PRAGMA table_info(hosts)")
        host_cols = [row[1] for row in c.fetchall()]
        if "vulnerabilities" not in host_cols:
            c.execute("ALTER TABLE hosts ADD COLUMN vulnerabilities TEXT")
            conn.commit()
            logger.info("Migration: added 'vulnerabilities' column to hosts table")
        conn.close()
    except Exception as e:
        logger.warning(f"Migration check failed (non-critical): {e}")
    logger.info("Database initialized.")


# --- Pydantic Models for Validation ---

class NetworkConnection(BaseModel):
    fd: int
    family: int
    type: int
    laddr: str
    raddr: Optional[str] = None
    status: str
    pid: Optional[int] = None
    process_name: Optional[str] = None
    username: Optional[str] = None

class AuthEvent(BaseModel):
    event_id: int
    time_generated: Optional[str] = None
    target_user_name: Optional[str] = None
    target_domain_name: Optional[str] = None
    logon_type: Optional[int] = None
    ip_address: Optional[str] = None
    target_machine: Optional[str] = None
    event_type: Optional[str] = None        # e.g. "successful_logon" / "failed_logon" / "sudo_execution"
    failure_reason: Optional[str] = None    # passed by Linux agent on failed SSH
    # Advanced rule fields:
    authentication_package: Optional[str] = None
    failure_code: Optional[str] = None
    ticket_encryption_type: Optional[str] = None
    caller_computer_name: Optional[str] = None
    subject_user_name: Optional[str] = None
    target_server_name: Optional[str] = None
    source_process_name: Optional[str] = None
    target_process_name: Optional[str] = None
    access_rights: Optional[str] = None
    task_name: Optional[str] = None
    target_object: Optional[str] = None
    service_name: Optional[str] = None
    service_file_name: Optional[str] = None
    param1: Optional[str] = None
    image_path: Optional[str] = None
    parent_process_name: Optional[str] = None
    process_name: Optional[str] = None
    share_name: Optional[str] = None
    object_name: Optional[str] = None
    access_mask: Optional[str] = None
    object_type: Optional[str] = None
 # Critical for graph detection

class HostMetadata(BaseModel):
    os_version: Optional[str] = None
    ip_address: Optional[str] = None
    agent_version: Optional[str] = None
    software_list: Optional[List[str]] = []  # List of installed software strings for CVE correlation


# ── CVE DATABASE (Mock TI Feed) ──────────────────────────────────────────────
# Maps software name keywords (lowercase) to known CVE entries.
# In production this would be fetched from NVD/OSS-Fuzz APIs.
CVE_DB = {
    "apache 2.4.49": [{"cve_id": "CVE-2021-41773", "severity": "critical", "cvss": 9.8,
        "description": "Path traversal and RCE in Apache HTTPD 2.4.49",
        "mitigation": "Upgrade to Apache HTTPD 2.4.51+. If immediate upgrade is not possible, set 'require all denied' in all Directory blocks."}],
    "apache 2.4.50": [{"cve_id": "CVE-2021-42013", "severity": "critical", "cvss": 9.8,
        "description": "Path traversal bypass in Apache HTTPD 2.4.50",
        "mitigation": "Upgrade to Apache HTTPD 2.4.51+ immediately. This bypass defeats the patch for CVE-2021-41773."}],
    "log4j 2.14": [{"cve_id": "CVE-2021-44228", "severity": "critical", "cvss": 10.0,
        "description": "Log4Shell: Remote code execution in Log4j 2.14.x",
        "mitigation": "Upgrade to Log4j 2.17.1+. Short-term: set JVM flag -Dlog4j2.formatMsgNoLookups=true or remove JndiLookup class from classpath."}],
    "log4j 2.15": [{"cve_id": "CVE-2021-45046", "severity": "critical", "cvss": 9.0,
        "description": "Log4j 2.15.0 incomplete fix for CVE-2021-44228",
        "mitigation": "Upgrade to Log4j 2.17.1+. Version 2.15.0 mitigations are insufficient."}],
    "openssl 1.0.1": [{"cve_id": "CVE-2014-0160", "severity": "high", "cvss": 7.5,
        "description": "Heartbleed: Memory disclosure in OpenSSL 1.0.1",
        "mitigation": "Upgrade to OpenSSL 1.0.1g or 1.0.2+. Revoke and reissue all TLS certificates and force session re-authentication."}],
    "openssl 3.0.0": [{"cve_id": "CVE-2022-3786", "severity": "high", "cvss": 7.5,
        "description": "X.509 email address buffer overflow in OpenSSL 3.0.x",
        "mitigation": "Upgrade to OpenSSL 3.0.7+. TLS clients should reject invalid X.509 certificates."}],
    "openssh 8.1": [{"cve_id": "CVE-2020-14145", "severity": "medium", "cvss": 5.9,
        "description": "Observable timing discrepancy in OpenSSH < 8.4",
        "mitigation": "Upgrade to OpenSSH 8.4+. Restrict SSH access via IP allowlisting using firewall rules or /etc/hosts.allow."}],
    "struts 2.5.25": [{"cve_id": "CVE-2021-31805", "severity": "critical", "cvss": 9.8,
        "description": "Forced OGNL evaluation in Apache Struts 2",
        "mitigation": "Upgrade to Apache Struts 2.5.30 or 6.0.0+. Do not use %{...} or ${...} in tags with forced OGNL evaluation."}],
    "spring 5.3.17": [{"cve_id": "CVE-2022-22965", "severity": "critical", "cvss": 9.8,
        "description": "Spring4Shell: RCE via data binding in Spring Framework",
        "mitigation": "Upgrade to Spring Framework 5.3.18/5.2.20+. Deny 'class.*' bindings via DataBinder.setDisallowedFields()."}],
    "jquery 1.12": [{"cve_id": "CVE-2020-11022", "severity": "medium", "cvss": 6.1,
        "description": "XSS in jQuery < 1.9 html() method",
        "mitigation": "Upgrade to jQuery 3.5.0+. Apply Content-Security-Policy HTTP headers as a secondary defense."}],
    "wordpress 5.8": [{"cve_id": "CVE-2022-21664", "severity": "high", "cvss": 8.8,
        "description": "SQL injection in WordPress core < 5.8.3",
        "mitigation": "Upgrade to WordPress 5.8.3+. Keep all plugins and themes updated and audit custom SQL queries."}],
    "samba 4.13": [{"cve_id": "CVE-2021-44142", "severity": "critical", "cvss": 9.9,
        "description": "Heap OOB RW in Samba vfs_fruit module",
        "mitigation": "Upgrade to Samba 4.13.17+, 4.14.12+, or 4.15.5+. If upgrade is delayed, remove 'fruit' from 'vfs objects' in smb.conf."}],
    "sudo 1.9.5": [{"cve_id": "CVE-2021-3156", "severity": "high", "cvss": 7.8,
        "description": "Baron Samedit: Heap overflow in sudo allowing local privilege escalation",
        "mitigation": "Upgrade to sudo 1.9.5p2 or 1.8.32 immediately. Any local user can gain root — critical in multi-user environments."}],
    "bash 4.4": [{"cve_id": "CVE-2019-9924", "severity": "high", "cvss": 7.8,
        "description": "rbash restricted shell bypass in GNU Bash 4.4",
        "mitigation": "Upgrade to Bash 5.0+. Do not rely on rbash as a security boundary; use seccomp or containers instead."}],
    "exim 4.92": [{"cve_id": "CVE-2019-10149", "severity": "critical", "cvss": 9.8,
        "description": "Remote code execution in Exim < 4.92.1",
        "mitigation": "Upgrade to Exim 4.92.1 immediately. Block port 25 at the firewall perimeter until the patch is applied."}],
    "nginx 1.16": [{"cve_id": "CVE-2019-20372", "severity": "medium", "cvss": 5.3,
        "description": "HTTP request smuggling via malformed header in NGINX 1.16",
        "mitigation": "Upgrade to NGINX 1.17.7+. Set 'underscores_in_headers off' and 'ignore_invalid_headers on' in nginx.conf."}],
    "php 7.4.7": [{"cve_id": "CVE-2020-7068", "severity": "low", "cvss": 3.6,
        "description": "Use-after-free in PHP phar extension",
        "mitigation": "Upgrade to PHP 7.4.8+. If phar is unused, disable it in php.ini: phar.readonly = On."}],
    "python 3.9.0": [{"cve_id": "CVE-2021-29921", "severity": "high", "cvss": 9.1,
        "description": "Incorrect IPv4 address validation in Python ipaddress stdlib",
        "mitigation": "Upgrade to Python 3.9.5/3.8.10/3.7.11+. Validate IPs with socket.inet_aton() as an additional check."}],
    "curl 7.74": [{"cve_id": "CVE-2021-22946", "severity": "high", "cvss": 7.5,
        "description": "curl --ssl-reqd plaintext connection possible via use-after-free",
        "mitigation": "Upgrade to curl 7.79.0+. Always pass --ssl-reqd and --fail-early flags to prevent silent TLS bypass."}],
    "git 2.30": [{"cve_id": "CVE-2021-21300", "severity": "high", "cvss": 8.1,
        "description": "RCE in Git < 2.30.1 via symbolic links in malicious repos on checkout",
        "mitigation": "Upgrade to Git 2.30.1+. Never clone untrusted repositories on case-insensitive filesystems (Windows/macOS) without updating."}],
}

class TelemetryPayload(BaseModel):
    agent_id: str
    hostname: str
    timestamp: float
    host_metadata: Optional[HostMetadata] = None
    network_connections: List[NetworkConnection]
    auth_events: List[AuthEvent]
    process_events: Optional[List[dict]] = []
    persistence_events: Optional[List[dict]] = []
    account_events: Optional[List[dict]] = []


# --- API Endpoints ---

@app.post("/api/v1/telemetry")
def receive_telemetry(payload: TelemetryPayload, db: Session = Depends(get_db)):
    """Receives telemetry from agents."""
    logger.info(f"Received telemetry from {payload.hostname} ({payload.agent_id})")
    
    # 1. Update/Create Host
    host = db.query(Host).filter(Host.id == payload.agent_id).first()
    if not host:
        ip = payload.host_metadata.ip_address if payload.host_metadata else "Unknown"
        host = Host(id=payload.agent_id, hostname=payload.hostname, ip_address=ip)
        db.add(host)
    else:
        host.last_seen = datetime.utcnow()
        if payload.host_metadata:
            if payload.host_metadata.ip_address:
                host.ip_address = payload.host_metadata.ip_address
            if payload.host_metadata.os_version:
                host.os_version = payload.host_metadata.os_version
            if payload.host_metadata.agent_version:
                host.agent_version = payload.host_metadata.agent_version
    
    # 2. CVE Correlation: check software_list against CVE_DB
    if payload.host_metadata and payload.host_metadata.software_list:
        from sqlalchemy.orm.attributes import flag_modified
        detected_cves = []
        for software in payload.host_metadata.software_list:
            sw_lower = software.lower().strip()
            for vuln_key, cve_list in CVE_DB.items():
                if vuln_key in sw_lower or sw_lower in vuln_key:
                    for cve in cve_list:
                        entry = {**cve, "software": software}
                        if entry not in detected_cves:
                            detected_cves.append(entry)
        host.vulnerabilities = detected_cves if detected_cves else []
        flag_modified(host, "vulnerabilities")  # Force SQLAlchemy to detect JSON mutation
        if detected_cves:
            logger.info(f"[CVE] Found {len(detected_cves)} vulnerabilities on {payload.hostname}: {[c['cve_id'] for c in detected_cves]}")

    # 3. Store Auth Events
    for auth in payload.auth_events:
        event = Event(
            agent_id=payload.agent_id,
            event_type="auth",
            raw_data=auth.dict(),
            timestamp=datetime.utcnow() 
        )
        db.add(event)

    # 3. Store Network Events (Simplified: just storing raw snapshot for now)
    # In a real system, we might diff this or store interesting connections only.
    if payload.network_connections:
        event = Event(
            agent_id=payload.agent_id,
            event_type="network_snapshot",
            raw_data=[n.dict() for n in payload.network_connections],
            timestamp=datetime.utcnow()
        )
        db.add(event)

    # 4. Store Advanced V3 Forensic Events
    # Process Execution (T1059)
    for proc in (payload.process_events or []):
        db.add(Event(agent_id=payload.agent_id, event_type="process", raw_data=proc, timestamp=datetime.utcnow()))
    
    # Persistence (T1053)
    for persist in (payload.persistence_events or []):
        db.add(Event(agent_id=payload.agent_id, event_type="persistence", raw_data=persist, timestamp=datetime.utcnow()))
        
    # Account Manipulation (T1098)
    for account in (payload.account_events or []):
        db.add(Event(agent_id=payload.agent_id, event_type="account", raw_data=account, timestamp=datetime.utcnow()))

    db.commit()
    return {"status": "success", "processed_events": len(payload.auth_events)}

@app.websocket("/api/v1/ws")
async def websocket_endpoint(websocket: WebSocket):
    await manager.connect(websocket)
    try:
        while True:
            await websocket.receive_text() # Keep alive
    except WebSocketDisconnect:
        manager.disconnect(websocket)

@app.post("/api/v1/notify/alert")
async def notify_alert(alert: dict):
    """Internal endpoint for Detection Engine to trigger broadcasts."""
    await manager.broadcast({"type": "ALERT", "data": alert})
    return {"status": "ok"}




# ── Attack Graph Cache ────────────────────────────────────────────────────────
GRAPH_CACHE = {"data": None, "timestamp": 0}
GRAPH_CACHE_TTL = 10  # Seconds

@app.get("/api/v1/graph")
def get_attack_graph(minutes: int = 60, db: Session = Depends(get_db)):
    """Rebuilds the graph from recent events for visualization.
    Uses 10s TTL cache and 1000-event limit for performance.
    """
    global GRAPH_CACHE
    now_ts = time.time()
    
    # Return cache if still fresh (10-second TTL)
    if GRAPH_CACHE["data"] and (now_ts - GRAPH_CACHE["timestamp"] < GRAPH_CACHE_TTL):
        return GRAPH_CACHE["data"]

    from datetime import timedelta
    from .graph_engine import LateralGraph
    
    # Fetch events - Cap at 1000 for performance
    time_window = datetime.utcnow() - timedelta(minutes=minutes)
    events = db.query(Event).filter(
        Event.event_type == "auth",
        Event.timestamp >= time_window
    ).order_by(Event.timestamp.desc()).limit(1000).all()
    
    # Pre-fetch all hosts to avoid N+1 queries inside the loop
    # We create two maps: one by ID (UUID) and one by Hostname
    hosts = db.query(Host).all()
    host_by_id = {h.id: h for h in hosts}
    host_by_name = {h.hostname: h for h in hosts}
    host_by_ip = {h.ip_address: h for h in hosts}

    # Build Graph
    graph = LateralGraph()
    for e in events:
        data = e.raw_data if isinstance(e.raw_data, dict) else json.loads(e.raw_data)
        src  = data.get("ip_address")       # source IP / hostname
        dst  = data.get("target_machine")   # target hostname
        user = data.get("target_user_name") or "unknown"

        # Resolve dst: prefer explicit target_machine, fall back to agent's hostname
        if not dst and e.agent_id:
            agent_host = host_by_id.get(e.agent_id)
            if agent_host:
                dst = agent_host.hostname

        # Resolve src: if we have an IP that maps to a known host, use its hostname
        if src:
            src_host = host_by_ip.get(src)
            if src_host:
                src = src_host.hostname

        # When source IP is unknown/unparsed, fall back to a labelled placeholder
        # so the edge (and dst node) still appears in the graph
        if not src and dst:
            src = "External"

        if src and dst:
            graph.add_event(src, dst, user, e.timestamp, str(e.id))
             
    # Convert to Vis.js format (Nodes/Edges)
    nodes = []
    edges = []
    
    # Helper to track added nodes
    node_ids = set()
    
    # Deduplicate edges: track unique (from, to, user) combinations
    edge_map = {}  # key: (from, to, user), value: count
    
    for u, v, k, data in graph.graph.edges(keys=True, data=True):
        if u not in node_ids:
            host = host_by_name.get(u) or host_by_ip.get(u)
            label = f"{u}\n{host.ip_address}" if host and host.ip_address else u
            nodes.append({"id": u, "label": label, "group": "host", "agent_id": host.id if host else None})
            node_ids.add(u)
        if v not in node_ids:
            host = host_by_name.get(v) or host_by_ip.get(v)
            label = f"{v}\n{host.ip_address}" if host and host.ip_address else v
            nodes.append({"id": v, "label": label, "group": "host", "agent_id": host.id if host else None})
            node_ids.add(v)
        
        # Track unique edges
        user = data.get("user", "unknown")
        edge_key = (u, v, user)
        edge_map[edge_key] = edge_map.get(edge_key, 0) + 1
    
    # Create deduplicated edges with count
    for (u, v, user), count in edge_map.items():
        label = f"{user}" if count == 1 else f"{user} ({count}x)"
        edges.append({
            "from": u, 
            "to": v, 
            "label": label,
            "arrows": "to"
        })

    # NEW: Add Independent Nodes (Hosts seen in last 5 minutes that have no edges)
    # This ensures the User's VirtualBox VM is always visible in the graph!
    five_mins_ago = datetime.utcnow() - timedelta(minutes=5)
    for host in hosts:
        if host.last_seen and host.last_seen >= five_mins_ago:
            if host.hostname not in node_ids:
                label = f"{host.hostname}\n{host.ip_address}" if host.ip_address else host.hostname
                nodes.append({"id": host.hostname, "label": label, "group": "host", "agent_id": host.id})
                node_ids.add(host.hostname)
    
    data = {"nodes": nodes, "edges": edges}
    
    # Update cache
    GRAPH_CACHE = {"data": data, "timestamp": now_ts}
        
    return data

@app.get("/api/v1/commands/{agent_id}")
def poll_commands(agent_id: str, db: Session = Depends(get_db)):
    """Agent polling for pending commands."""
    cmd = db.query(Command).filter(
        Command.agent_id == agent_id,
        Command.status == "PENDING"
    ).first()
    
    if cmd:
        cmd.status = "SENT"
        db.commit()
        return {"command_id": cmd.id, "type": cmd.command_type, "params": cmd.params}
    return {}

@app.post("/api/v1/commands/isolate/{agent_id}")
def isolate_host(agent_id: str, db: Session = Depends(get_db)):
    """Enqueue an ISOLATE command for a specific agent (Active Mitigation)."""
    # Check if host exists
    host = db.query(Host).filter(Host.id == agent_id).first()
    if not host:
        raise HTTPException(status_code=404, detail="Host not found")
        
    cmd = Command(
        agent_id=agent_id,
        command_type="ISOLATE",
        params={"action": "BLOCK_SMB_RDP"},
        status="PENDING",
        created_at=datetime.utcnow()
    )
    db.add(cmd)
    db.commit()
    return {"status": "success", "message": f"Isolation command enqueued for {host.hostname}", "command_id": cmd.id}


import httpx
from fastapi import BackgroundTasks

GLOBAL_SETTINGS = {
    "webhook_url": ""
}

@app.get("/api/v1/settings")
def get_settings():
    return GLOBAL_SETTINGS


@app.get("/api/v1/ml/status")
def get_ml_status():
    """
    Return metadata about the Isolation Forest anomaly model:
    training timestamp, sample count, feature names, thresholds.
    Used by the MLInsightCard frontend component.
    """
    try:
        from .ml_engine import get_detector
        detector = get_detector()
        return detector.status()
    except Exception as e:
        return {
            "sklearn_available": False,
            "model_trained": False,
            "error": str(e),
        }


@app.get("/api/v1/ml/score")
def get_ml_live_score():
    """
    Score the most recent 10-minute auth window on demand.
    Returns the current anomaly score and feature values for the frontend gauge.
    """
    import json as _json
    try:
        from .ml_engine import get_detector
        detector = get_detector()
        db = SessionLocal()
        from datetime import timedelta
        cutoff = datetime.utcnow() - timedelta(minutes=10)
        rows = db.query(Event).filter(
            Event.event_type == "auth",
            Event.timestamp >= cutoff
        ).all()
        db.close()
        events = []
        for row in rows:
            try:
                data = row.raw_data if isinstance(row.raw_data, dict) else _json.loads(row.raw_data or '{}')
                data['_ts'] = row.timestamp
                events.append(data)
            except Exception:
                pass
        if not events:
            return {"score": 0.0, "is_anomaly": False, "reason": "No recent events", "features": {}, "event_count": 0}
        result = detector.score(events)
        result["event_count"] = len(events)
        return result
    except Exception as e:
        return {"error": str(e), "score": 0.0, "is_anomaly": False}


@app.post("/api/v1/ml/train")
def trigger_ml_training():
    """Manually trigger an immediate ML model retrain (useful after injecting test data)."""
    import json as _json
    try:
        from .ml_engine import get_detector
        detector = get_detector()
        db = SessionLocal()
        rows = db.query(Event).filter(Event.event_type == "auth").all()
        db.close()
        events = []
        for row in rows:
            try:
                data = row.raw_data if isinstance(row.raw_data, dict) else _json.loads(row.raw_data or '{}')
                data['_ts'] = row.timestamp
                events.append(data)
            except Exception:
                pass
        detector.train(events)
        return {"status": "ok", "events_used": len(events), **detector.status()}
    except Exception as e:
        return {"status": "error", "detail": str(e)}


@app.post("/api/v1/ml/reset")
def reset_ml_model():
    """Reset ML model baseline — wipes the trained model from memory and disk."""
    try:
        from .ml_engine import get_detector
        detector = get_detector()
        result = detector.reset()
        logger.info("[API] ML model reset to untrained state by user request.")
        return {"status": "success", "message": "ML model cleared. It will retrain automatically on next data cycle.", **result}
    except Exception as e:
        return {"status": "error", "detail": str(e)}


@app.post("/api/v1/settings")
def update_settings(payload: dict):
    if "webhook_url" in payload:
        GLOBAL_SETTINGS["webhook_url"] = payload["webhook_url"]
    return {"status": "success", "settings": GLOBAL_SETTINGS}

def dispatch_webhook(webhook_url: str, alert_title: str, alert_desc: str):
    """Background task to fire webhook async."""
    payload = {
        "text": f"🚨 *CRITICAL ALERT DETECTED*\n*Title:* {alert_title}\n*Details:* {alert_desc}"
    }
    try:
        # A simple block-free post
        with httpx.Client() as client:
            client.post(webhook_url, json=payload, timeout=3.0)
    except Exception as e:
        logger.error(f"Webhook dispatch failed: {e}")

@app.post("/api/v1/debug/detect")
def trigger_detection(background_tasks: BackgroundTasks, db: Session = Depends(get_db)):
    """Manually trigger detection engine."""
    from .detection_rules import RuleEngine
    from .database import Event
    from datetime import datetime, timedelta
    
    # Init Engine
    engine = RuleEngine()
    
    # Fetch recent events (last 15 mins to be safe)
    time_window = datetime.utcnow() - timedelta(minutes=15)
    events = db.query(Event).filter(
        Event.event_type == "auth",
        Event.timestamp >= time_window
    ).all()
    
    if not events:
        return {"status": "warning", "message": "No recent events found", "alerts": 0}

    # Process
    engine.process_events(events)
    alerts = engine.run_rules()
    
    # Persist Alerts — extract rule ID + severity from message
    import re
    saved_alerts = []
    webhook_url = GLOBAL_SETTINGS.get("webhook_url")
    
    for alert_msg in alerts:
        # Check dupe
        existing = db.query(Alert).filter(
            Alert.description == alert_msg,
            Alert.timestamp >= (datetime.utcnow() - timedelta(minutes=1))
        ).first()
        
        if not existing:
            # Parse rule ID from start of message, e.g. "PTH-001 [CRITICAL]: ..."
            rule_match = re.match(r'^([A-Z]+-\d+)', alert_msg)
            rule_id = rule_match.group(1) if rule_match else "DETECTION"
            
            # Parse severity from brackets, e.g. "[CRITICAL]", "[HIGH]", "[MEDIUM]"
            sev_match = re.search(r'\[(CRITICAL|HIGH|MEDIUM|LOW)\]', alert_msg, re.IGNORECASE)
            severity = sev_match.group(1).lower() if sev_match else "high"
            
            # Build a readable title from the rule ID
            RULE_TITLES = {
                'PTH': 'Pass-the-Hash', 'PTT': 'Pass-the-Ticket',
                'BF': 'Brute Force', 'PE': 'Privilege Escalation',
                'EXEC': 'Execution / Persistence', 'KERB': 'Kerberos Attack',
                'RECON': 'Reconnaissance', 'HC': 'Composite Attack Chain',
                'PV': 'Lateral Movement', 'CR': 'Credential Reuse',
                'DC': 'Domain Controller', 'CTX': 'Context Anomaly',
                'AU': 'Account Anomaly', 'LATERAL': 'Lateral Movement',
                'TI': 'Threat Intelligence', 'UEBA': 'Behavioral Anomaly',
            }
            prefix = rule_id.rsplit('-', 1)[0] if '-' in rule_id else rule_id
            title = RULE_TITLES.get(prefix, 'Detection Alert') + f" ({rule_id})"

            # ── MITRE ATT&CK® tagging ──────────────────────────────────────────
            MITRE_TAGS = {
                'PTH':    {'tactic': 'Lateral Movement', 'technique': 'Use Alternate Authentication Material', 'technique_id': 'T1550.002', 'url': 'https://attack.mitre.org/techniques/T1550/002/'},
                'PTT':    {'tactic': 'Lateral Movement', 'technique': 'Use Alternate Authentication Material: Pass the Ticket', 'technique_id': 'T1550.003', 'url': 'https://attack.mitre.org/techniques/T1550/003/'},
                'BF':     {'tactic': 'Credential Access', 'technique': 'Brute Force', 'technique_id': 'T1110', 'url': 'https://attack.mitre.org/techniques/T1110/'},
                'PE':     {'tactic': 'Privilege Escalation', 'technique': 'Abuse Elevation Control Mechanism', 'technique_id': 'T1548', 'url': 'https://attack.mitre.org/techniques/T1548/'},
                'EXEC':   {'tactic': 'Execution', 'technique': 'Scheduled Task/Job', 'technique_id': 'T1053', 'url': 'https://attack.mitre.org/techniques/T1053/'},
                'KERB':   {'tactic': 'Credential Access', 'technique': 'Steal or Forge Kerberos Tickets', 'technique_id': 'T1558', 'url': 'https://attack.mitre.org/techniques/T1558/'},
                'RECON':  {'tactic': 'Discovery', 'technique': 'Network Service Discovery', 'technique_id': 'T1046', 'url': 'https://attack.mitre.org/techniques/T1046/'},
                'HC':     {'tactic': 'Lateral Movement', 'technique': 'Remote Services', 'technique_id': 'T1021', 'url': 'https://attack.mitre.org/techniques/T1021/'},
                'PV':     {'tactic': 'Lateral Movement', 'technique': 'Remote Services', 'technique_id': 'T1021', 'url': 'https://attack.mitre.org/techniques/T1021/'},
                'CR':     {'tactic': 'Credential Access', 'technique': 'Valid Accounts', 'technique_id': 'T1078', 'url': 'https://attack.mitre.org/techniques/T1078/'},
                'DC':     {'tactic': 'Discovery', 'technique': 'Domain Trust Discovery', 'technique_id': 'T1482', 'url': 'https://attack.mitre.org/techniques/T1482/'},
                'CTX':    {'tactic': 'Defense Evasion', 'technique': 'Masquerading', 'technique_id': 'T1036', 'url': 'https://attack.mitre.org/techniques/T1036/'},
                'AU':     {'tactic': 'Persistence', 'technique': 'Valid Accounts', 'technique_id': 'T1078', 'url': 'https://attack.mitre.org/techniques/T1078/'},
                'LATERAL':{'tactic': 'Lateral Movement', 'technique': 'Remote Services', 'technique_id': 'T1021', 'url': 'https://attack.mitre.org/techniques/T1021/'},
                'TI':     {'tactic': 'Command and Control', 'technique': 'Ingress Tool Transfer', 'technique_id': 'T1105', 'url': 'https://attack.mitre.org/techniques/T1105/'},
                'UEBA':   {'tactic': 'Credential Access', 'technique': 'Brute Force: Password Spraying', 'technique_id': 'T1110.003', 'url': 'https://attack.mitre.org/techniques/T1110/003/'},
            }
            mitre_tag = MITRE_TAGS.get(prefix)
            
            db_alert = Alert(
                title=title,
                description=alert_msg,
                severity=severity,
                timestamp=datetime.utcnow(),
                agent_id="global",
                mitre=mitre_tag
            )
            db.add(db_alert)
            saved_alerts.append({"msg": alert_msg, "mitre": mitre_tag, "severity": severity, "title": title})
            
            # Dispatch Webhook if Critical
            if severity == "critical" and webhook_url:
                background_tasks.add_task(dispatch_webhook, webhook_url, title, alert_msg)
            
    db.commit()
    
    return {"status": "success", "alerts_generated": len(saved_alerts), "details": saved_alerts}

@app.get("/api/v1/vulnerabilities/summary")
def get_vulnerabilities_summary(db: Session = Depends(get_db)):
    """Aggregated CVE statistics across all monitored hosts."""
    hosts = db.query(Host).all()
    summary = {"critical": 0, "high": 0, "medium": 0, "low": 0}
    affected_hosts = 0
    cve_map = {}  # cve_id -> {count, severity, description, mitigation, software_examples}

    for host in hosts:
        vulns = host.vulnerabilities or []
        if isinstance(vulns, str):
            import json as _j; vulns = _j.loads(vulns)
        if vulns:
            affected_hosts += 1
        for v in vulns:
            sev = v.get("severity", "low").lower()
            summary[sev] = summary.get(sev, 0) + 1
            cid = v.get("cve_id", "?")
            if cid not in cve_map:
                cve_map[cid] = {**v, "affected_hosts": 0, "hostnames": []}
            cve_map[cid]["affected_hosts"] += 1
            cve_map[cid]["hostnames"].append(host.hostname or host.id)

    top_cves = sorted(cve_map.values(), key=lambda x: (-x.get("cvss", 0), -x["affected_hosts"]))
    return {
        "total_hosts": len(hosts),
        "affected_hosts": affected_hosts,
        "severity_counts": summary,
        "top_cves": top_cves[:50]
    }


@app.get("/api/v1/alerts/timeline")
def get_alerts_timeline(hours: int = 24, db: Session = Depends(get_db)):
    """Returns alert counts per hour for the last N hours (for heatmap rendering)."""
    from datetime import timedelta
    from collections import defaultdict
    now = datetime.utcnow()
    start = now - timedelta(hours=hours)
    alerts = db.query(Alert).filter(Alert.timestamp >= start).all()

    # Build a per-hour bucket
    buckets = defaultdict(lambda: {"total": 0, "critical": 0, "high": 0, "medium": 0, "low": 0})
    for alert in alerts:
        hour_key = alert.timestamp.strftime("%Y-%m-%dT%H:00")
        buckets[hour_key]["total"] += 1
        sev = (alert.severity or "low").lower()
        buckets[hour_key][sev] = buckets[hour_key].get(sev, 0) + 1

    # Fill in empty hours
    result = []
    for h in range(hours):
        slot = (start + timedelta(hours=h)).strftime("%Y-%m-%dT%H:00")
        entry = {"hour": slot, **buckets[slot]}
        result.append(entry)

    return {"timeline": result, "total_alerts": len(alerts)}


@app.post("/api/v1/commands/{command_id}/ack")
def ack_command(command_id: int, status: str = "EXECUTED", db: Session = Depends(get_db)):
    """Agent acknowledges command execution."""
    from pydantic import BaseModel
    
    class AckPayload(BaseModel):
        status: str = "EXECUTED"
        rule_ids: Optional[List[str]] = None
    
    # Parse request body if present
    from fastapi import Request
    import json as json_lib
    
    cmd = db.query(Command).filter(Command.id == command_id).first()
    if cmd:
        cmd.status = status
        cmd.executed_at = datetime.utcnow()
        db.commit()
        return {"status": "updated"}
    raise HTTPException(status_code=404, detail="Command not found")

@app.get("/api/v1/alerts")
def list_alerts(limit: int = 50, skip: int = 0, db: Session = Depends(get_db)):
    from datetime import datetime, timedelta
    cutoff_24h = datetime.utcnow() - timedelta(hours=24)
    # Filter out alerts that are both acknowledged AND older than 24h
    query = db.query(Alert).filter(
        (Alert.acknowledged == False) | (Alert.timestamp >= cutoff_24h)
    ).order_by(Alert.timestamp.desc())
    
    alerts = query.offset(skip).limit(limit).all()
    # Return as array with formatted timestamps
    return [
        {
            "id": alert.id,
            "title": alert.title,
            "description": alert.description,
            "severity": alert.severity,
            "timestamp": alert.timestamp.isoformat() + 'Z',  # Add 'Z' to indicate UTC
            "agent_id": alert.agent_id,
            "acknowledged": alert.acknowledged,
            "mitre": alert.mitre
        }
        for alert in alerts
    ]

# --- New Telemetry Display Endpoints ---

@app.get("/api/v1/events/auth")
def get_auth_events(
    agent_id: Optional[str] = None,
    limit: int = 50,
    event_type: Optional[str] = None,
    db: Session = Depends(get_db)
):
    """Get authentication events with full details."""
    try:
        from datetime import timedelta
        
        logger.info("=== AUTH EVENTS ENDPOINT CALLED ===")
        
        # Get events from last 24 hours (increased from 1 hour)
        time_window = datetime.utcnow() - timedelta(hours=24)
        query = db.query(Event).filter(
            Event.event_type == "auth",
            Event.timestamp >= time_window
        )
        
        if agent_id:
            query = query.filter(Event.agent_id == agent_id)
        
        events = query.order_by(Event.timestamp.desc()).limit(limit).all()
        
        logger.info(f"Auth events query returned {len(events)} events (time_window: {time_window})")
        
        # Parse and return event data
        result = []
        for e in events:
            try:
                data = e.raw_data if isinstance(e.raw_data, dict) else json.loads(e.raw_data) if e.raw_data else {}
                
                # Determine connection type
                event_id = data.get("event_id")
                logon_type = data.get("logon_type", "")
                ip_address = data.get("ip_address", "")
                
                connection_type = "Unknown"
                if event_id == 4625:
                    connection_type = "Failed Login"
                elif logon_type == "10":
                    connection_type = "RDP"
                elif logon_type == "3":
                    connection_type = "Network Share"
                elif logon_type == "2":
                    connection_type = "Interactive"
                elif ip_address and ip_address not in ["127.0.0.1", "::1", ""]:
                    connection_type = "SSH/Remote"
                elif event_id == 4672:
                    connection_type = "Privileged"
                
                result.append({
                    "id": e.id,
                    "agent_id": e.agent_id,
                    "timestamp": e.timestamp.isoformat() + 'Z',
                    "event_id": event_id,
                    "event_type": data.get("event_type", "unknown"),
                    "target_user_name": data.get("target_user_name"),
                    "logon_type": logon_type,
                    "authentication_package": data.get("authentication_package"),
                    "ip_address": ip_address,
                    "source_workstation": data.get("source_workstation"),
                    "logon_id": data.get("logon_id"),
                    "failure_reason": data.get("failure_reason"),
                    "target_server": data.get("target_server"),
                    "process_name": data.get("process_name"),
                    "privileges": data.get("privileges"),
                    "connection_type": connection_type
                })
            except Exception as ex:
                logger.error(f"Error parsing event {e.id}: {ex}")
        
        logger.info(f"Returning {len(result)} parsed auth events")
        return {"events": result, "count": len(result)}
    except Exception as e:
        logger.error(f"CRITICAL ERROR in get_auth_events: {e}", exc_info=True)
        return {"events": [], "count": 0, "error": str(e)}

@app.get("/api/v1/events/{agent_id}")
def list_agent_events(agent_id: str, limit: int = 50, db: Session = Depends(get_db)):
    return db.query(Event).filter(Event.agent_id == agent_id).order_by(Event.timestamp.desc()).limit(limit).all()

@app.get("/api/v1/connections")
def get_network_connections(
    agent_id: Optional[str] = None,
    limit: int = 100,
    db: Session = Depends(get_db)
):
    """Get recent network connections with process context."""
    from datetime import timedelta

    # Widen to 15 minutes so a brief agent gap doesn't blank the table
    time_window = datetime.utcnow() - timedelta(minutes=15)
    query = db.query(Event).filter(
        Event.event_type == "network_snapshot",
        Event.timestamp >= time_window
    )

    if agent_id:
        query = query.filter(Event.agent_id == agent_id)

    # Fetch the most recent snapshot per agent (up to 20 agents)
    events = query.order_by(Event.timestamp.desc()).limit(20).all()

    # Deduplicate: keep only the latest snapshot per agent
    seen_agents = set()
    latest_per_agent = []
    for ev in events:
        if ev.agent_id not in seen_agents:
            seen_agents.add(ev.agent_id)
            latest_per_agent.append(ev)

    connections = []
    for snapshot in latest_per_agent:
        raw = snapshot.raw_data
        data = raw if isinstance(raw, list) else (json.loads(raw) if raw else [])

        for conn in data:
            if len(connections) >= limit:
                break

            local_ip = "N/A"
            local_port = 0
            remote_ip = "N/A"
            remote_port = 0

            laddr = conn.get("laddr", "")
            if laddr and laddr != "N/A" and ":" in str(laddr):
                parts = str(laddr).rsplit(":", 1)
                local_ip = parts[0]
                local_port = int(parts[1]) if parts[1].isdigit() else 0

            raddr = conn.get("raddr")
            if raddr and raddr != "N/A" and ":" in str(raddr):
                parts = str(raddr).rsplit(":", 1)
                remote_ip = parts[0]
                remote_port = int(parts[1]) if parts[1].isdigit() else 0

            # conn.type on Linux has SOCK_NONBLOCK/SOCK_CLOEXEC flags ORed in —
            # mask off the high bits before comparing to SOCK_STREAM (1) / SOCK_DGRAM (2)
            conn_type = conn.get("type", 0)
            protocol = "TCP" if (int(conn_type) & 0xF) == 1 else "UDP"

            connections.append({
                "agent_id": snapshot.agent_id,
                "timestamp": snapshot.timestamp.isoformat() + 'Z',
                "local_ip": local_ip,
                "local_port": local_port,
                "remote_ip": remote_ip,
                "remote_port": remote_port,
                "protocol": protocol,
                "status": conn.get("status") or "UNKNOWN",
                "process": {
                    "pid": conn.get("pid"),
                    "name": conn.get("process_name") or "N/A",
                    "username": conn.get("username") or "N/A"
                }
            })

    return {"connections": connections, "count": len(connections)}

@app.get("/api/v1/hosts/{agent_id}")
def get_host_details(agent_id: str, db: Session = Depends(get_db)):
    """Get detailed host metadata — accepts either agent UUID or hostname."""
    # First try by agent UUID (primary key)
    host = db.query(Host).filter(Host.id == agent_id).first()
    
    # Fallback: try matching by hostname (case-insensitive, handles FQDN vs short name)
    if not host:
        host = db.query(Host).filter(
            func.lower(Host.hostname) == agent_id.lower()
        ).first()

    # Also try prefix match: "ip-172-31-25-64" matches "ip-172-31-25-64.ec2.internal"
    if not host:
        host = db.query(Host).filter(
            func.lower(Host.hostname).like(agent_id.lower() + '%')
        ).first()

    # Third fallback: match by IP address (used when graph node ID is a raw IP)
    if not host:
        host = db.query(Host).filter(Host.ip_address == agent_id).first()

    if not host:
        raise HTTPException(status_code=404, detail="Host not found")
    
    return {
        "agent_id": host.id,
        "hostname": host.hostname,
        "ip_address": host.ip_address,
        "last_seen": host.last_seen.isoformat() + 'Z' if host.last_seen else None,
        "status": "online" if host.last_seen and (datetime.utcnow() - host.last_seen).total_seconds() < 60 else "offline",
        "os_version": host.os_version or "Unknown",
        "agent_version": host.agent_version or "1.0.0",
        "vulnerabilities": host.vulnerabilities or []
    }

@app.get("/api/v1/hosts")
def get_all_hosts(all: bool = False, db: Session = Depends(get_db)):
    """Get hosts. ?all=true returns every registered host; default returns only hosts seen in last 60 s."""
    hosts = db.query(Host).all()

    result = []
    for host in hosts:
        is_recent = host.last_seen and (datetime.utcnow() - host.last_seen).total_seconds() < 60
        if all or is_recent:
            result.append({
                "id": host.id,
                "hostname": host.hostname,
                "ip_address": host.ip_address,
                "os_version": host.os_version,
                "agent_version": host.agent_version,
                "last_seen": host.last_seen.isoformat() + 'Z' if host.last_seen else None,
                "status": "online" if is_recent else "offline",
                "vulnerabilities": host.vulnerabilities or []
            })

    return {"hosts": result, "count": len(result)}

@app.delete("/api/v1/reset")
def reset_database(db: Session = Depends(get_db)):
    """Clear all data from the database (alerts, events, hosts, commands) without deleting the file."""
    try:
        deleted_alerts = db.query(Alert).delete()
        deleted_events = db.query(Event).delete()
        deleted_hosts = db.query(Host).delete()
        deleted_commands = db.query(Command).delete()
        db.commit()
        logger.info(f"Database reset: deleted {deleted_alerts} alerts, {deleted_events} events, {deleted_hosts} hosts, {deleted_commands} commands")
        return {
            "status": "success",
            "message": "Database cleared successfully",
            "deleted": {
                "alerts": deleted_alerts,
                "events": deleted_events,
                "hosts": deleted_hosts,
                "commands": deleted_commands
            }
        }
    except Exception as e:
        db.rollback()
        logger.error(f"Reset failed: {e}")
        raise HTTPException(status_code=500, detail=f"Reset failed: {str(e)}")

@app.post("/api/v1/alerts/{alert_id}/acknowledge")
def acknowledge_alert(alert_id: int, db: Session = Depends(get_db)):
    """Acknowledge an alert (mark as reviewed)."""
    alert = db.query(Alert).filter(Alert.id == alert_id).first()
    if not alert:
        raise HTTPException(status_code=404, detail="Alert not found")
    alert.acknowledged = True
    db.commit()
    return {"status": "success", "message": f"Alert {alert_id} acknowledged"}

@app.get("/health")
@app.get("/api/v1/health")
def health_check():
    return {"status": "healthy"}

@app.get("/api/v1/stats")
def get_total_stats(db: Session = Depends(get_db)):
    """Get the total number of critical alerts and active hosts from the entire database."""
    # Count only hosts seen in the last 60 seconds
    sixty_seconds_ago = datetime.utcnow() - timedelta(seconds=60)
    active_hosts = db.query(Host).filter(Host.last_seen >= sixty_seconds_ago).count()
    
    # Count ALL critical/high alerts in the database history
    critical_alerts = db.query(Alert).filter(Alert.severity.in_(['critical', 'high'])).count()
    
    return {
        "active_hosts": active_hosts,
        "critical_alerts": critical_alerts,
        "timestamp": datetime.utcnow().isoformat() + 'Z'
    }

@app.get("/api/v1/metrics")
def get_metrics():
    """Get performance metrics summary."""
    return metrics_collector.get_summary()

@app.get("/metrics")
def prometheus_metrics():
    """Prometheus-compatible metrics endpoint."""
    from fastapi.responses import PlainTextResponse
    return PlainTextResponse(metrics_collector.get_prometheus_metrics())
