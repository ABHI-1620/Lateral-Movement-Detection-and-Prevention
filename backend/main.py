from fastapi import FastAPI, Depends, HTTPException, WebSocket, WebSocketDisconnect
from fastapi.middleware.cors import CORSMiddleware
from sqlalchemy.orm import Session
from datetime import datetime
from typing import List, Optional
from pydantic import BaseModel
import logging
import json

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

# Initialize DB on startup
@app.on_event("startup")
def startup_event():
    init_db()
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
    target_machine: Optional[str] = None # Critical for graph detection

class HostMetadata(BaseModel):
    os_version: Optional[str] = None
    ip_address: Optional[str] = None
    agent_version: Optional[str] = None

class TelemetryPayload(BaseModel):
    agent_id: str
    hostname: str
    timestamp: float
    host_metadata: Optional[HostMetadata] = None
    network_connections: List[NetworkConnection]
    auth_events: List[AuthEvent]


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
    
    # 2. Store Auth Events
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

@app.get("/api/v1/graph")
def get_attack_graph(minutes: int = 60, db: Session = Depends(get_db)):
    """Rebuilds the graph from recent events for visualization."""
    from datetime import timedelta
    from .graph_engine import LateralGraph
    
    # Fetch events
    time_window = datetime.utcnow() - timedelta(minutes=minutes)
    events = db.query(Event).filter(
        Event.event_type == "auth",
        Event.timestamp >= time_window
    ).all()
    
    # Build Graph
    graph = LateralGraph()
    for e in events:
         # Normalize DB event to what Graph expects
         data = e.raw_data if isinstance(e.raw_data, dict) else json.loads(e.raw_data)
         src = data.get("ip_address")  # Source IP
         dst = data.get("target_machine")  # Target hostname
         user = data.get("target_user_name")
         
         # If no target_machine, lookup the agent's hostname
         if not dst and e.agent_id:
             agent_host = db.query(Host).filter(Host.id == e.agent_id).first()
             if agent_host:
                 dst = agent_host.hostname
         
         # If we have source IP, lookup its hostname too
         if src:
             src_host = db.query(Host).filter(Host.ip_address == src).first()
             if src_host:
                 src = src_host.hostname
         
         if src and dst and user:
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
            # Lookup IP address for this hostname
            host = db.query(Host).filter(Host.hostname == u).first()
            label = f"{u}\n{host.ip_address}" if host and host.ip_address else u
            nodes.append({"id": u, "label": label, "group": "host"})
            node_ids.add(u)
        if v not in node_ids:
            # Lookup IP address for this hostname
            host = db.query(Host).filter(Host.hostname == v).first()
            label = f"{v}\n{host.ip_address}" if host and host.ip_address else v
            nodes.append({"id": v, "label": label, "group": "host"})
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
        
    return {"nodes": nodes, "edges": edges}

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

@app.post("/api/v1/debug/detect")
def trigger_detection(db: Session = Depends(get_db)):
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
    
    # Persist Alerts
    saved_alerts = []
    for alert_msg in alerts:
        # Check dupe
        existing = db.query(Alert).filter(
            Alert.description == alert_msg,
            Alert.timestamp >= (datetime.utcnow() - timedelta(minutes=1))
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
            saved_alerts.append(alert_msg)
            
    db.commit()
    
    return {"status": "success", "alerts_generated": len(saved_alerts), "details": saved_alerts}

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
def list_alerts(db: Session = Depends(get_db)):
    alerts = db.query(Alert).order_by(Alert.timestamp.desc()).all()
    # Return as array with formatted timestamps
    return [
        {
            "id": alert.id,
            "title": alert.title,
            "description": alert.description,
            "severity": alert.severity,
            "timestamp": alert.timestamp.isoformat() + 'Z',  # Add 'Z' to indicate UTC
            "agent_id": alert.agent_id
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
    
    # Get network snapshots from last 5 minutes
    time_window = datetime.utcnow() - timedelta(minutes=5)
    query = db.query(Event).filter(
        Event.event_type == "network_snapshot",
        Event.timestamp >= time_window
    )
    
    if agent_id:
        query = query.filter(Event.agent_id == agent_id)
    
    events = query.order_by(Event.timestamp.desc()).limit(10).all()
    
    # Extract connections from most recent snapshot
    connections = []
    if events:
        latest = events[0]
        data = latest.raw_data if isinstance(latest.raw_data, list) else json.loads(latest.raw_data) if latest.raw_data else []
        
        for conn in data[:limit]:
            # Parse laddr and raddr strings (format: "IP:PORT")
            local_ip = "N/A"
            local_port = 0
            remote_ip = "N/A"
            remote_port = 0
            
            laddr = conn.get("laddr", "")
            if laddr and laddr != "N/A" and ":" in laddr:
                parts = laddr.rsplit(":", 1)
                local_ip = parts[0]
                local_port = int(parts[1]) if parts[1].isdigit() else 0
            
            raddr = conn.get("raddr")
            if raddr and raddr != "N/A" and ":" in raddr:
                parts = raddr.rsplit(":", 1)
                remote_ip = parts[0]
                remote_port = int(parts[1]) if parts[1].isdigit() else 0
            
            connections.append({
                "agent_id": latest.agent_id,
                "timestamp": latest.timestamp.isoformat() + 'Z',
                "local_ip": local_ip,
                "local_port": local_port,
                "remote_ip": remote_ip,
                "remote_port": remote_port,
                "protocol": "TCP" if conn.get("type") == 1 else "UDP",
                "status": conn.get("status", "UNKNOWN"),
                "process": {
                    "pid": conn.get("pid"),
                    "name": conn.get("process_name") or "N/A",
                    "username": conn.get("username") or "N/A"
                }
            })
    
    return {"connections": connections, "count": len(connections)}

@app.get("/api/v1/hosts/{agent_id}")
def get_host_details(agent_id: str, db: Session = Depends(get_db)):
    """Get detailed host metadata."""
    host = db.query(Host).filter(Host.id == agent_id).first()
    
    if not host:
        raise HTTPException(status_code=404, detail="Host not found")
    
    # Try to get metadata from the telemetry payload itself
    # The host_metadata is sent at the top level of the telemetry payload
    metadata = {
        "os_version": "Unknown",
        "agent_version": "Unknown"
    }
    
    # Check recent events for any that might have metadata
    recent_events = db.query(Event).filter(
        Event.agent_id == agent_id
    ).order_by(Event.timestamp.desc()).limit(5).all()
    
    # The metadata might be stored separately or we need to extract from telemetry
    # For now, return what we have
    
    return {
        "agent_id": host.id,
        "hostname": host.hostname,
        "ip_address": host.ip_address,
        "last_seen": host.last_seen.isoformat() if host.last_seen else None,
        "status": "online" if host.last_seen and (datetime.utcnow() - host.last_seen).seconds < 60 else "offline",
        "os_version": host.os_version or "Unknown",
        "agent_version": host.agent_version or "1.0.0"
    }

@app.get("/api/v1/hosts")
def get_all_hosts(db: Session = Depends(get_db)):
    """Get all active hosts (last seen within 60 seconds)."""
    hosts = db.query(Host).all()
    
    result = []
    for host in hosts:
        # Only include hosts that have been seen in the last 60 seconds
        if host.last_seen and (datetime.utcnow() - host.last_seen).seconds < 60:
            result.append({
                "id": host.id,  # Changed from agent_id to id
                "hostname": host.hostname,
                "ip_address": host.ip_address,
                "os_version": host.os_version,
                "agent_version": host.agent_version,
                "last_seen": host.last_seen.isoformat() if host.last_seen else None,
                "status": "online"
            })
    
    return {"hosts": result, "count": len(result)}

@app.get("/health")
def health_check():
    return {"status": "healthy"}

@app.get("/api/v1/metrics")
def get_metrics():
    """Get performance metrics summary."""
    return metrics_collector.get_summary()

@app.get("/metrics")
def prometheus_metrics():
    """Prometheus-compatible metrics endpoint."""
    from fastapi.responses import PlainTextResponse
    return PlainTextResponse(metrics_collector.get_prometheus_metrics())
