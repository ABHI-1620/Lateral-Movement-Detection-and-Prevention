import logging
import time
import socket
import psutil
import requests
import json
import uuid
import platform
from datetime import datetime

logging.basicConfig(level=logging.INFO, format='%(asctime)s - %(levelname)s - %(message)s')
logger = logging.getLogger(__name__)

# IMPORTANT: VirtualBox NAT Gateway IP (10.0.2.2) allows VM to reach host
# Alternative: Change to your Windows machine's actual IP address
BACKEND_URL = "http://10.0.2.2:8001/api/v1"

def get_machine_id():
    """Generate persistent machine ID for Linux."""
    try:
        # Try to read machine-id
        with open('/etc/machine-id', 'r') as f:
            return f.read().strip()
    except:
        # Fallback to hostname-based UUID
        return str(uuid.uuid5(uuid.NAMESPACE_DNS, socket.gethostname()))

class LinuxAgent:
    def __init__(self):
        self.agent_id = get_machine_id()
        self.hostname = socket.gethostname()
        self.os_version = platform.platform()
        self.agent_version = "1.0.0"
        
        logger.info(f"Agent initialized. ID: {self.agent_id}, Host: {self.hostname}, OS: {self.os_version}")

    def collect_network_stats(self):
        connections = []
        try:
            for conn in psutil.net_connections(kind='inet'):
                if conn.status == 'ESTABLISHED':
                    # Get process details
                    process_name = None
                    username = None
                    if conn.pid:
                        try:
                            proc = psutil.Process(conn.pid)
                            process_name = proc.name()
                            username = proc.username()
                        except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess):
                            pass
                    
                    connections.append({
                        "fd": conn.fd if conn.fd else -1,
                        "family": conn.family,
                        "type": conn.type,
                        "laddr": f"{conn.laddr.ip}:{conn.laddr.port}" if conn.laddr else "N/A",
                        "raddr": f"{conn.raddr.ip}:{conn.raddr.port}" if conn.raddr else None,
                        "status": conn.status,
                        "pid": conn.pid if conn.pid else None,
                        "process_name": process_name,
                        "username": username
                    })
        except Exception as e:
            logger.error(f"Error collecting network stats: {e}")
        return connections

    def collect_auth_events(self):
        events = []
        try:
            # Read auth.log for authentication events
            with open('/var/log/auth.log', 'r') as f:
                lines = f.readlines()[-100:]  # Last 100 lines
                
            for line in lines:
                # Parse SSH login events
                if 'sshd' in line and 'Accepted' in line:
                    events.append({
                        "event_id": 4624,  # Successful logon
                        "time_generated": datetime.utcnow().isoformat(),
                        "target_user_name": self._extract_username(line),
                        "event_type": "successful_logon",
                        "logon_type": 10,  # Remote interactive
                        "ip_address": self._extract_ip(line)
                    })
                elif 'sshd' in line and 'Failed' in line:
                    events.append({
                        "event_id": 4625,  # Failed logon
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
            connections = self.collect_network_stats()
            auth_events = self.collect_auth_events()
            
            payload = {
                "agent_id": self.agent_id,
                "hostname": self.hostname,
                "timestamp": time.time(),  # Unix timestamp as float
                "network_connections": connections,  # Changed from 'connections'
                "auth_events": auth_events,
                "host_metadata": {
                    "os_version": self.os_version,
                    "ip_address": self.get_ip_address(),
                    "agent_version": self.agent_version
                }
            }
            
            response = requests.post(f"{BACKEND_URL}/telemetry", json=payload, timeout=5)
            
            if response.status_code == 200:
                logger.info(f"Sent telemetry successfully ({len(auth_events)} auth events, {len(connections)} connections)")
            else:
                logger.error(f"Failed to send telemetry: {response.status_code} - {response.text}")
                
        except Exception as e:
            logger.error(f"Error sending telemetry: {e}")

    def run(self):
        logger.info("Starting Linux agent...")
        while True:
            try:
                self.send_telemetry()
                time.sleep(5)
            except KeyboardInterrupt:
                logger.info("Agent stopped by user")
                break
            except Exception as e:
                logger.error(f"Error in main loop: {e}")
                time.sleep(5)

if __name__ == "__main__":
    agent = LinuxAgent()
    agent.run()
