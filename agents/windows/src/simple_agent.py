import time
import json
import logging
import socket
import platform
import uuid
import sys
import psutil
import requests
import win32evtlog

# Configurations
CONFIG_PATH = "../config/agent_config.json"
AGENT_ID = str(uuid.uuid4())
BACKEND_URL = "http://localhost:8000/api/v1/telemetry"
POLL_INTERVAL = 5

logging.basicConfig(level=logging.INFO, format='%(asctime)s - %(levelname)s - %(message)s')
logger = logging.getLogger(__name__)

class WindowsAgent:
    def __init__(self):
        self.agent_id = AGENT_ID
        self.hostname = socket.gethostname()
        self.ip_address = self._get_ip_address()
        logger.info(f"Agent initialized. ID: {self.agent_id}, Host: {self.hostname}, IP: {self.ip_address}")

    def _get_ip_address(self):
        try:
            return socket.gethostbyname(self.hostname)
        except Exception as e:
            logger.error(f"Error getting IP: {e}")
            return "127.0.0.1"

    def collect_network_stats(self):
        """Collects active network connections."""
        connections = []
        try:
            for conn in psutil.net_connections(kind='inet'):
                if conn.status == 'ESTABLISHED':
                    connections.append({
                        "fd": conn.fd,
                        "family": conn.family,
                        "type": conn.type,
                        "laddr": f"{conn.laddr.ip}:{conn.laddr.port}",
                        "raddr": f"{conn.raddr.ip}:{conn.raddr.port}" if conn.raddr else None,
                        "status": conn.status,
                        "pid": conn.pid
                    })
        except Exception as e:
            logger.error(f"Error collecting network stats: {e}")
        return connections

    def collect_auth_events(self):
        """
        Reads the Windows Security Event Log for logon events (ID 4624).
        Note: This requires running as Administrator.
        """
        events = []
        server = 'localhost'
        logtype = 'Security'
        try:
            hand = win32evtlog.OpenEventLog(server, logtype)
            flags = win32evtlog.EVENTLOG_BACKWARDS_READ | win32evtlog.EVENTLOG_SEQUENTIAL_READ
            total = win32evtlog.GetNumberOfEventLogRecords(hand)
            
            # Read only the last few events to avoid overwhelming the system
            # In a real system, we would track the last read record number.
            
            events_read = win32evtlog.ReadEventLog(hand, flags, 0)
            for event in events_read:
                if event.EventID == 4624: # Logon
                    data = event.StringInserts
                    if data:
                        events.append({
                            "event_id": event.EventID,
                            "time_generated": str(event.TimeGenerated),
                            "target_user_name": data[5],
                            "target_domain_name": data[6],
                            "logon_type": data[8],
                            "ip_address": data[18] if len(data) > 18 else "N/A"
                        })
            
            win32evtlog.CloseEventLog(hand)
        except Exception as e:
            # Permissions error is common if not admin
            logger.warning(f"Could not read Security Event Log (Run as Admin?): {e}")
        return events

    def send_telemetry(self, network_data, auth_data):
        payload = {
            "agent_id": self.agent_id,
            "hostname": self.hostname,
            "timestamp": time.time(),
            "network_connections": network_data,
            "auth_events": auth_data
        }
        
        try:
            # In a real scenario, we would use requests.post(BACKEND_URL, json=payload)
            # For now, we just log that we would send it.
            logger.info(f"Sending telemetry: {len(network_data)} connections, {len(auth_data)} auth events")
            logger.debug(f"Payload: {json.dumps(payload, indent=2)}")
        except Exception as e:
            logger.error(f"Failed to send telemetry: {e}")

    def run(self):
        logger.info("Agent started. Press Ctrl+C to stop.")
        while True:
            try:
                network_data = self.collect_network_stats()
                auth_data = self.collect_auth_events()
                self.send_telemetry(network_data, auth_data)
                time.sleep(POLL_INTERVAL)
            except KeyboardInterrupt:
                logger.info("Stopping agent...")
                break
            except Exception as e:
                logger.error(f"Main loop error: {e}")
                time.sleep(POLL_INTERVAL)

if __name__ == "__main__":
    agent = WindowsAgent()
    agent.run()
