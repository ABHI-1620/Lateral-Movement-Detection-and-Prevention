-- Hosts table to track agents
CREATE TABLE IF NOT EXISTS hosts (
    id TEXT PRIMARY KEY, -- Agent UUID
    hostname TEXT NOT NULL,
    ip_address TEXT,
    last_seen TIMESTAMP DEFAULT CURRENT_TIMESTAMP
);

-- Events table for raw telemetry
CREATE TABLE IF NOT EXISTS events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    agent_id TEXT NOT NULL,
    event_type TEXT NOT NULL, -- 'auth' or 'network'
    timestamp TIMESTAMP,
    raw_data JSON, -- Stores the full event details
    FOREIGN KEY(agent_id) REFERENCES hosts(id)
);

-- Alerts table for detection hits
CREATE TABLE IF NOT EXISTS alerts (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    title TEXT NOT NULL,
    description TEXT,
    severity TEXT, -- 'low', 'medium', 'high', 'critical'
    timestamp TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    agent_id TEXT,
    FOREIGN KEY(agent_id) REFERENCES hosts(id)
);
