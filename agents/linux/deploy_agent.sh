#!/bin/bash
# ============================================================
# XDR Agent Auto-Deploy Script
# Run this on each AWS VM with:
#   curl -s <url> | sudo bash
#   OR: sudo bash deploy_agent.sh
# ============================================================

BACKEND_URL="https://critically-nontypographic-ruthie.ngrok-free.dev/api/v1"
INSTALL_DIR="/opt/xdr-agent"

echo "============================================"
echo "  XDR Lateral Movement Detection Agent     "
echo "  Backend: $BACKEND_URL                    "
echo "============================================"

# Install dependencies
echo "[1/5] Installing Python and dependencies..."
apt-get update -qq
apt-get install -y -qq python3-pip python3-venv python3-requests python3-psutil
# Fallback: if apt versions are too old, use pip with override
python3 -c "import requests, psutil" 2>/dev/null || pip3 install requests psutil --break-system-packages -q

# Create install directory
echo "[2/5] Setting up agent directory..."
mkdir -p $INSTALL_DIR

# Write enforcer.py
echo "[3/5] Writing enforcer module..."
cat > $INSTALL_DIR/enforcer.py << 'ENFORCER_EOF'
import logging
import subprocess
import uuid

logger = logging.getLogger("LinuxEnforcer")

class LinuxEnforcer:
    def __init__(self):
        self.applied_rules = {}

    def execute(self, command_type: str, params: dict):
        logger.info(f"Executing command: {command_type} with {params}")
        if command_type in ("QUARANTINE_HOST", "ISOLATE"):
            return self.quarantine_host(params.get("reason", "API User Requested Isolation"))
        elif command_type == "BLOCK_IP":
            return self.block_ip(params.get("ip"))
        else:
            logger.warning(f"Unknown command type: {command_type}")
            return False

    def quarantine_host(self, reason):
        try:
            logger.warning(f"QUARANTINE TRIGGERED: {reason}")
            rule_ids = []
            base_id = str(uuid.uuid4())[:8]
            rules = [
                {"name": f"LM_Block_SMB_In_{base_id}",  "cmd": "iptables -w -I INPUT -p tcp --dport 445 -j DROP"},
                {"name": f"LM_Block_RDP_In_{base_id}",  "cmd": "iptables -w -I INPUT -p tcp --dport 3389 -j DROP"},
            ]
            for rule in rules:
                subprocess.run(rule["cmd"], shell=True, check=True)
                rule_ids.append(rule["name"])
                logger.info(f"Applied iptables rule: {rule['name']}")
            self.applied_rules[base_id] = rule_ids
            return {"success": True, "rule_ids": rule_ids, "base_id": base_id}
        except Exception as e:
            logger.error(f"Failed to apply quarantine: {e}")
            return {"success": False, "error": str(e)}

    def block_ip(self, ip_address):
        try:
            rule_id = f"LM_Block_IP_{ip_address.replace('.', '_')}"
            subprocess.run(f"iptables -w -I INPUT -s {ip_address} -j DROP", shell=True, check=True)
            logger.info(f"Blocked IP {ip_address}")
            return {"success": True, "rule_ids": [rule_id]}
        except Exception as e:
            return {"success": False, "error": str(e)}
ENFORCER_EOF

# Write agent_main.py with Ngrok backend URL
echo "[4/5] Writing agent with backend URL: $BACKEND_URL"
cat > $INSTALL_DIR/agent_main.py << AGENT_EOF
import logging
import time
import socket
import psutil
import requests
import json
import uuid
import platform
import sys
sys.path.insert(0, '/opt/xdr-agent')
from enforcer import LinuxEnforcer
from datetime import datetime

logging.basicConfig(level=logging.INFO, format='%(asctime)s - %(levelname)s - %(message)s')
logger = logging.getLogger(__name__)

BACKEND_URL = "$BACKEND_URL"

def get_machine_id():
    try:
        with open('/etc/machine-id', 'r') as f:
            return f.read().strip()
    except:
        return str(uuid.uuid5(uuid.NAMESPACE_DNS, socket.gethostname()))

class LinuxAgent:
    def __init__(self):
        self.agent_id = get_machine_id()
        self.hostname = socket.gethostname()
        self.os_version = platform.platform()
        self.agent_version = "1.0.0"
        self.enforcer = LinuxEnforcer()
        logger.info(f"Agent initialized. ID: {self.agent_id}, Host: {self.hostname}")

    def collect_network_stats(self):
        connections = []
        try:
            for conn in psutil.net_connections(kind='inet'):
                if conn.status == 'ESTABLISHED':
                    process_name = None
                    username = None
                    if conn.pid:
                        try:
                            proc = psutil.Process(conn.pid)
                            process_name = proc.name()
                            username = proc.username()
                        except:
                            pass
                    connections.append({
                        "fd": conn.fd if conn.fd else -1,
                        "family": conn.family,
                        "type": conn.type,
                        "laddr": f"{conn.laddr.ip}:{conn.laddr.port}" if conn.laddr else "N/A",
                        "raddr": f"{conn.raddr.ip}:{conn.raddr.port}" if conn.raddr else None,
                        "status": conn.status,
                        "pid": conn.pid,
                        "process_name": process_name,
                        "username": username
                    })
        except Exception as e:
            logger.error(f"Error collecting network stats: {e}")
        return connections

    def collect_auth_events(self):
        events = []
        try:
            with open('/var/log/auth.log', 'r') as f:
                lines = f.readlines()[-100:]
            for line in lines:
                if 'sshd' in line and 'Accepted' in line:
                    events.append({
                        "event_id": 4624,
                        "time_generated": datetime.utcnow().isoformat(),
                        "target_user_name": self._extract_username(line),
                        "event_type": "successful_logon",
                        "logon_type": 10,
                        "ip_address": self._extract_ip(line)
                    })
                elif 'sshd' in line and 'Failed' in line:
                    events.append({
                        "event_id": 4625,
                        "time_generated": datetime.utcnow().isoformat(),
                        "target_user_name": self._extract_username(line),
                        "event_type": "failed_logon",
                        "logon_type": 10,
                        "ip_address": self._extract_ip(line),
                        "failure_reason": "Invalid credentials"
                    })
        except Exception as e:
            logger.error(f"Error reading auth log: {e}")
        return events

    def _extract_username(self, line):
        try:
            if 'for ' in line:
                return line.split('for ')[1].split()[0]
        except:
            pass
        return "unknown"

    def _extract_ip(self, line):
        try:
            if 'from ' in line:
                return line.split('from ')[1].split()[0]
        except:
            pass
        return None

    def get_ip_address(self):
        try:
            s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            s.connect(("8.8.8.8", 80))
            ip = s.getsockname()[0]
            s.close()
            return ip
        except:
            return "127.0.0.1"

    def send_telemetry(self):
        try:
            payload = {
                "agent_id": self.agent_id,
                "hostname": self.hostname,
                "timestamp": time.time(),
                "network_connections": self.collect_network_stats(),
                "auth_events": self.collect_auth_events(),
                "host_metadata": {
                    "os_version": self.os_version,
                    "ip_address": self.get_ip_address(),
                    "agent_version": self.agent_version,
                    "software_list": ["OpenSSH 8.1", "Samba 4.13", "sudo 1.9.5", "nginx 1.16"]
                }
            }
            response = requests.post(f"{BACKEND_URL}/telemetry", json=payload, timeout=10,
                                     headers={"ngrok-skip-browser-warning": "true"})
            if response.status_code == 200:
                logger.info(f"Telemetry sent OK (auth={len(payload['auth_events'])}, net={len(payload['network_connections'])})")
            else:
                logger.error(f"Telemetry failed: {response.status_code} - {response.text[:200]}")
        except Exception as e:
            logger.error(f"Error sending telemetry: {e}")

    def poll_commands(self):
        try:
            r = requests.get(f"{BACKEND_URL}/commands/{self.agent_id}", timeout=5,
                             headers={"ngrok-skip-browser-warning": "true"})
            if r.status_code == 200:
                cmd = r.json()
                if cmd and "command_id" in cmd:
                    logger.warning(f"Command received: {cmd['type']}")
                    result = self.enforcer.execute(cmd['type'], cmd['params'])
                    ack = {"status": "EXECUTED" if result.get("success") else "FAILED",
                           "rule_ids": result.get("rule_ids", [])}
                    requests.post(f"{BACKEND_URL}/commands/{cmd['command_id']}/ack", json=ack, timeout=5,
                                  headers={"ngrok-skip-browser-warning": "true"})
        except Exception as e:
            logger.error(f"Error polling commands: {e}")

    def run(self):
        logger.info("XDR Agent started. Sending telemetry every 5 seconds...")
        while True:
            try:
                self.send_telemetry()
                self.poll_commands()
                time.sleep(5)
            except KeyboardInterrupt:
                logger.info("Agent stopped.")
                break
            except Exception as e:
                logger.error(f"Main loop error: {e}")
                time.sleep(5)

if __name__ == "__main__":
    agent = LinuxAgent()
    agent.run()
AGENT_EOF

# Set up systemd service for auto-start on boot
echo "[5/5] Setting up auto-start systemd service..."
cat > /etc/systemd/system/xdr-agent.service << 'SERVICE_EOF'
[Unit]
Description=XDR Lateral Movement Detection Agent
After=network.target

[Service]
Type=simple
User=root
ExecStart=/usr/bin/python3 /opt/xdr-agent/agent_main.py
Restart=always
RestartSec=5

[Install]
WantedBy=multi-user.target
SERVICE_EOF

systemctl daemon-reload
systemctl enable xdr-agent
systemctl start xdr-agent

echo ""
echo "============================================"
echo "  ✅ XDR Agent deployed and running!"
echo "  Status: systemctl status xdr-agent"
echo "  Logs:   journalctl -fu xdr-agent"
echo "============================================"
