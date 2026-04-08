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
import subprocess

from .enforcer import WindowsEnforcer

# Configurations
CONFIG_PATH = "../config/agent_config.json"
BACKEND_URL = "http://localhost:8001/api/v1"
POLL_INTERVAL = 5

logging.basicConfig(level=logging.INFO, format='%(asctime)s - %(levelname)s - %(message)s')
logger = logging.getLogger(__name__)

def get_machine_id():
    """Get a persistent machine ID based on hardware UUID."""
    try:
        # Try to get Windows machine GUID
        result = subprocess.check_output('wmic csproduct get uuid', shell=True)
        machine_uuid = result.decode().split('\n')[1].strip()
        if machine_uuid and machine_uuid != 'UUID':
            return machine_uuid
    except:
        pass
    
    # Fallback: use MAC address based UUID
    try:
        mac = ':'.join(['{:02x}'.format((uuid.getnode() >> elements) & 0xff) 
                       for elements in range(0,2*6,2)][::-1])
        return str(uuid.uuid5(uuid.NAMESPACE_DNS, mac))
    except:
        # Last resort: hostname-based UUID
        return str(uuid.uuid5(uuid.NAMESPACE_DNS, socket.gethostname()))

class WindowsAgent:
    def __init__(self):
        self.agent_id = get_machine_id()  # Persistent ID based on hardware
        self.hostname = socket.gethostname()
        self.enforcer = WindowsEnforcer()
        
        # Collect host metadata
        self.os_version = platform.platform()
        self.agent_version = "1.0.0"
        
        logger.info(f"Agent initialized. ID: {self.agent_id}, Host: {self.hostname}, OS: {self.os_version}")


    def collect_network_stats(self):
        connections = []
        try:
            for conn in psutil.net_connections(kind='inet'):
                if conn.status == 'ESTABLISHED':
                    # Get process details from PID
                    process_name = None
                    username = None
                    if conn.pid:
                        try:
                            proc = psutil.Process(conn.pid)
                            process_name = proc.name()
                            username = proc.username()
                        except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess):
                            # Process may have terminated or we don't have access
                            pass
                    
                    # Format to match backend NetworkConnection schema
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
        server = 'localhost'
        logtype = 'Security'
        try:
            hand = win32evtlog.OpenEventLog(server, logtype)
            flags = win32evtlog.EVENTLOG_BACKWARDS_READ | win32evtlog.EVENTLOG_SEQUENTIAL_READ
            # Read last 100 events to capture more event types
            events_read = win32evtlog.ReadEventLog(hand, flags, 0)
            
            logger.info(f"Reading Security Event Log... ({len(events_read)} events found)")
            
            for event in events_read[:100]:  # Limit to 100 most recent
                data = event.StringInserts
                if not data:
                    continue
                
                # Event ID 4624 - Successful Logon
                if event.EventID == 4624:
                    try:
                        # Match backend AuthEvent schema
                        events.append({
                            "event_id": 4624,
                            "time_generated": str(event.TimeGenerated),
                            "target_user_name": data[5] if len(data) > 5 else None,
                            "target_domain_name": data[6] if len(data) > 6 else None,
                            "logon_type": int(data[8]) if len(data) > 8 and data[8].isdigit() else None,
                            "ip_address": data[18] if len(data) > 18 and data[18] != "-" else None,
                            "target_machine": None  # Will be set to local hostname by backend
                        })
                    except Exception as e:
                        logger.debug(f"Error parsing 4624: {e}")
                
                # Event ID 4625 - Failed Logon
                elif event.EventID == 4625:
                    try:
                        events.append({
                            "event_id": 4625,
                            "time_generated": str(event.TimeGenerated),
                            "target_user_name": data[5] if len(data) > 5 else None,
                            "target_domain_name": data[6] if len(data) > 6 else None,
                            "logon_type": int(data[10]) if len(data) > 10 and data[10].isdigit() else None,
                            "ip_address": data[19] if len(data) > 19 and data[19] != "-" else None,
                            "target_machine": None
                        })
                    except Exception as e:
                        logger.debug(f"Error parsing 4625: {e}")
                
                # Event ID 4648 - Explicit Credential Usage (runas)
                elif event.EventID == 4648:
                    try:
                        events.append({
                            "event_id": 4648,
                            "time_generated": str(event.TimeGenerated),
                            "target_user_name": data[5] if len(data) > 5 else None,
                            "target_domain_name": data[6] if len(data) > 6 else None,
                            "logon_type": None,
                            "ip_address": None,
                            "target_machine": data[8] if len(data) > 8 else None
                        })
                    except Exception as e:
                        logger.debug(f"Error parsing 4648: {e}")
                
                # Event ID 4672 - Special Privileges Assigned
                elif event.EventID == 4672:
                    try:
                        events.append({
                            "event_id": 4672,
                            "time_generated": str(event.TimeGenerated),
                            "target_user_name": data[1] if len(data) > 1 else None,
                            "target_domain_name": data[2] if len(data) > 2 else None,
                            "logon_type": None,
                            "ip_address": None,
                            "target_machine": None
                        })
                    except Exception as e:
                        logger.debug(f"Error parsing 4672: {e}")
            
            win32evtlog.CloseEventLog(hand)
            
            if events:
                logger.info(f"✅ Collected {len(events)} authentication events")
            else:
                logger.info("ℹ️  No matching authentication events found (looking for Event IDs: 4624, 4625, 4648, 4672)")
            
        except Exception as e:
            logger.error(f"❌ Error reading event log: {e}")
        
        return events


    def send_telemetry(self, network_data, auth_data):
        # Get current IP address (updates if network changed)
        try:
            current_ip = socket.gethostbyname(socket.gethostname())
        except:
            current_ip = "127.0.0.1"
        
        payload = {
            "agent_id": self.agent_id,
            "hostname": self.hostname,
            "timestamp": time.time(),
            "host_metadata": {
                "os_version": self.os_version,
                "ip_address": current_ip,  # Use current IP, not cached
                "agent_version": self.agent_version
            },
            "network_connections": network_data,
            "auth_events": auth_data
        }
        try:
            response = requests.post(f"{BACKEND_URL}/telemetry", json=payload, timeout=5)
            if response.status_code == 200:
                logger.info(f"✅ Telemetry sent successfully ({len(auth_data)} auth events, {len(network_data)} connections)")
        except Exception as e:
            logger.error(f"❌ Send telemetry failed: {e}")


    def poll_commands(self):
        try:
            r = requests.get(f"{BACKEND_URL}/commands/{self.agent_id}")
            if r.status_code == 200:
                cmd = r.json()
                if cmd and "command_id" in cmd:
                    logger.info(f"Received Command: {cmd['type']}")
                    result = self.enforcer.execute(cmd['type'], cmd['params'])
                    
                    # Ack with rule IDs if available
                    if isinstance(result, dict):
                        success = result.get("success", True)
                        ack_payload = {
                            "status": "EXECUTED" if success else "FAILED",
                            "rule_ids": result.get("rule_ids", [])
                        }
                    else:
                        # Backward compatibility with boolean returns
                        ack_payload = {"status": "EXECUTED" if result else "FAILED"}
                    
                    requests.post(f"{BACKEND_URL}/commands/{cmd['command_id']}/ack", json=ack_payload)
        except Exception as e:
            logger.error(f"Poll commands failed: {e}")

    def run(self):
        logger.info("Agent started (Enhanced).")
        while True:
            try:
                # 1. Telemetry
                net = self.collect_network_stats()
                auth = self.collect_auth_events()
                self.send_telemetry(net, auth)
                
                # 2. Commands
                self.poll_commands()
                
                time.sleep(POLL_INTERVAL)
            except KeyboardInterrupt:
                break
            except Exception as e:
                logger.error(f"Loop error: {e}")
                time.sleep(POLL_INTERVAL)

if __name__ == "__main__":
    agent = WindowsAgent()
    agent.run()
