import logging
import os
import sys
import time
import socket
import psutil
import requests
from requests.adapters import HTTPAdapter
from urllib3.util.retry import Retry
import uuid
import platform
from datetime import datetime, timedelta

logging.basicConfig(level=logging.INFO, format='%(asctime)s - %(levelname)s - %(message)s')
logger = logging.getLogger(__name__)

# Ensure enforcer.py is found even when launched with sudo (which resets sys.path)
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from enforcer import LinuxEnforcer

# IMPORTANT: VirtualBox NAT Gateway IP (10.0.2.2) usually allows VM to reach host
# Use your nGrok URL for remote AWS agents, but prefer local bridge for VMs to avoid 'Connection Aborted' errors.
NGROK_URL = "https://critically-nontypographic-ruthie.ngrok-free.dev/api/v1"
LOCAL_URL = "http://10.0.2.2:8001/api/v1"

# Smart Discovery: Check if we are in VirtualBox first
BACKEND_URL = LOCAL_URL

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
        self.agent_version = "1.0.0-Resilient"
        self.enforcer = LinuxEnforcer()
        
        # Setup Resilient Session
        self.session = requests.Session()
        retry_strategy = Retry(
            total=3,
            backoff_factor=1,
            status_forcelist=[429, 500, 502, 503, 504],
            allowed_methods=["HEAD", "GET", "OPTIONS", "POST"]
        )
        adapter = HTTPAdapter(max_retries=retry_strategy)
        self.session.mount("http://", adapter)
        self.session.mount("https://", adapter)
        
        logger.info(f"Agent initialized. ID: {self.agent_id}, Host: {self.hostname}, OS: {self.os_version}")
        self._test_connectivity()

    def _test_connectivity(self):
        """Perform a startup connectivity test to the backend with fallback."""
        global BACKEND_URL
        try:
            # First try the default Backend URL
            health_url = BACKEND_URL.replace('/api/v1', '/health')
            r = self.session.get(health_url, timeout=5)
            if r.status_code == 200:
                logger.info(f"✅ Connectivity: Reached backend at {BACKEND_URL}")
                return
        except:
            pass
            
        # Fallback to Ngrok if Local failed (or vice versa)
        try:
            fallback = NGROK_URL if BACKEND_URL == LOCAL_URL else LOCAL_URL
            health_url = fallback.replace('/api/v1', '/health')
            r = self.session.get(health_url, timeout=5)
            if r.status_code == 200:
                BACKEND_URL = fallback
                logger.info(f"🔄 Switched to Fallback URL: {BACKEND_URL}")
        except Exception as e:
            logger.error(f"❌ Connectivity Test FAILED: Backend unreachable. Error: {e}")

    def collect_network_stats(self):
        connections = []
        try:
            interesting_statuses = ['ESTABLISHED', 'SYN_SENT', 'SYN_RECV', 'FIN_WAIT', 'LAST_ACK']
            for conn in psutil.net_connections(kind='inet'):
                if conn.status in interesting_statuses:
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

    def collect_process_snapshots(self):
        """Capture top 10 processes by CPU usage with command lines (T1059)."""
        processes = []
        try:
            # Sort by cpu_percent for high-value snapshots
            for proc in sorted(psutil.process_iter(['pid', 'name', 'username', 'cmdline', 'cpu_percent']), 
                             key=lambda p: p.info['cpu_percent'], reverse=True)[:10]:
                processes.append({
                    "pid": proc.info['pid'],
                    "name": proc.info['name'],
                    "user": proc.info['username'],
                    "command_line": " ".join(proc.info['cmdline']) if proc.info['cmdline'] else "",
                    "cpu_percent": proc.info['cpu_percent']
                })
        except Exception as e:
            logger.error(f"Error collecting process snapshot: {e}")
        return processes

    def _check_fim(self):
        """Basic File Integrity Monitoring for critical files (T1222)."""
        fim_events = []
        critical_files = ['/etc/shadow', '/etc/sudoers', '/etc/passwd']
        for fpath in critical_files:
            try:
                mtime = os.path.getmtime(fpath)
                if not hasattr(self, 'fim_cache'): self.fim_cache = {}
                if fpath in self.fim_cache and self.fim_cache[fpath] != mtime:
                    fim_events.append({"type": "FIM", "file": fpath, "action": "modified"})
                self.fim_cache[fpath] = mtime
            except: pass
        return fim_events

    def collect_auth_events(self):
        events = []
        try:
            # Amazon Linux / RHEL / CentOS use /var/log/secure; Ubuntu uses /var/log/auth.log
            auth_log_path = None
            for candidate in ('/var/log/auth.log', '/var/log/secure'):
                if os.path.exists(candidate):
                    auth_log_path = candidate
                    break
            if not auth_log_path:
                logger.warning("Auth log not found at /var/log/auth.log or /var/log/secure")
                return []

            with open(auth_log_path, 'r', errors='replace') as f:
                if not hasattr(self, 'last_auth_pos'):
                    # First run: read last ~30 KB to catch recent history
                    # (covers roughly the last few hundred lines / ~15 min of activity)
                    f.seek(0, 2)
                    end_pos = f.tell()
                    read_from = max(0, end_pos - 30720)  # 30 KB back
                    f.seek(read_from)
                    if read_from > 0:
                        f.readline()  # skip potentially partial first line
                    lines = f.readlines()
                    self.last_auth_pos = f.tell()
                    logger.info(f"[AuthLog] First run: loaded {len(lines)} recent lines from auth.log")
                else:
                    current_size = os.path.getsize(auth_log_path)
                    if current_size < self.last_auth_pos:
                        # File was rotated — start from beginning of new file
                        logger.info("[AuthLog] Log rotation detected, resetting position")
                        self.last_auth_pos = 0
                    f.seek(self.last_auth_pos)
                    lines = f.readlines()
                    self.last_auth_pos = f.tell()

            for line in lines:
                line = line.strip()
                if not line or ('sshd' not in line and 'sudo:' not in line):
                    continue
                event = self._parse_auth_line(line)
                if event:
                    events.append(event)

            if events:
                logger.info(f"[AuthLog] Captured {len(events)} auth events")

        except Exception as e:
            logger.error(f"Error reading auth log: {e}")

        return events

    def _parse_auth_line(self, line):
        """Parse one auth.log line into a telemetry event dict."""
        if 'sshd' in line and 'Accepted' in line:
            return {
                "event_id": 4624,
                "time_generated": datetime.utcnow().isoformat(),
                "target_user_name": self._extract_username(line),
                "target_machine": self.hostname,   # explicitly set — critical for graph edges
                "event_type": "successful_logon",
                "logon_type": 10,
                "ip_address": self._extract_ip(line),
            }

        if 'sshd' in line and ('Failed' in line or 'Invalid user' in line):
            return {
                "event_id": 4625,
                "time_generated": datetime.utcnow().isoformat(),
                "target_user_name": self._extract_username(line),
                "target_machine": self.hostname,
                "event_type": "failed_logon",
                "logon_type": 10,
                "ip_address": self._extract_ip(line),
                "failure_reason": "Authentication failure",
            }

        # "Connection closed by authenticating user ubuntu 1.2.3.4 port 43818 [preauth]"
        # "Disconnected from authenticating user ubuntu 1.2.3.4 port 43818 [preauth]"
        if 'sshd' in line and ('preauth' in line or 'authenticating user' in line):
            ip   = self._extract_ip(line)
            user = self._extract_username(line)
            # Fallback parser for "... user <name> <ip> port ..."
            if not ip:
                parts = line.split()
                try:
                    port_idx = parts.index('port')
                    ip   = parts[port_idx - 1]
                    user_idx = parts.index('user')
                    user = parts[user_idx + 1]
                except (ValueError, IndexError):
                    pass
            return {
                "event_id": 4625,
                "time_generated": datetime.utcnow().isoformat(),
                "target_user_name": user,
                "target_machine": self.hostname,
                "event_type": "failed_logon",
                "logon_type": 10,
                "ip_address": ip,
                "failure_reason": "Pre-auth disconnect",
            }

        if 'sudo:' in line and 'COMMAND=' in line:
            return {
                "event_id": 1001,
                "time_generated": datetime.utcnow().isoformat(),
                "target_user_name": self._extract_username(line),
                "target_machine": self.hostname,
                "event_type": "sudo_execution",
                "command": line.split('COMMAND=')[1].strip(),
            }

        return None

    def _extract_username(self, line):
        """Extract username from common auth.log patterns."""
        try:
            # "for invalid user <name>" → skip "invalid"
            if 'invalid user ' in line:
                return line.split('invalid user ')[1].split()[0]
            if ' for ' in line:
                candidate = line.split(' for ')[1].split()[0]
                # skip keyword tokens
                if candidate not in ('invalid', 'illegal', 'authenticating'):
                    return candidate
            if ' user ' in line:
                return line.split(' user ')[1].split()[0]
        except Exception:
            pass
        return "unknown"

    def _extract_ip(self, line):
        """Extract source IP from common auth.log patterns."""
        try:
            if ' from ' in line:
                candidate = line.split(' from ')[1].split()[0]
                # Validate it looks like an IP
                if candidate.replace('.', '').replace(':', '').isalnum():
                    return candidate
        except Exception:
            pass
        return None

    def collect_outgoing_lateral_events(self):
        """
        Detect outgoing SSH (22), RDP (3389), SMB (445), WinRM (5985/5986)
        connections from this Linux machine to remote hosts.

        TIME_WAIT lingers ~60-90s after connection close — catches even
        instant 'Permission denied' failures on the next poll cycle.

        Graph edge produced: this VM (source) → remote host (destination)
        """
        LATERAL_PORTS = {
            22:   ("SSH",    10),
            3389: ("RDP",    10),
            445:  ("SMB",     3),
            5985: ("WinRM",   3),
            5986: ("WinRMS",  3),
        }
        ACTIVE_STATES = {
            'SYN_SENT', 'ESTABLISHED', 'TIME_WAIT',
            'CLOSE_WAIT', 'FIN_WAIT1', 'FIN_WAIT2', 'LAST_ACK',
        }
        CACHE_TTL = timedelta(seconds=90)

        if not hasattr(self, '_outbound_cache'):
            self._outbound_cache = {}  # key: "remote_ip:port"

        now    = datetime.utcnow()
        my_ip  = self.get_ip_address()

        try:
            for conn in psutil.net_connections(kind='inet'):
                if not conn.raddr:
                    continue
                port = conn.raddr.port
                if port not in LATERAL_PORTS or conn.status not in ACTIVE_STATES:
                    continue

                remote_ip = conn.raddr.ip
                cache_key = f"{remote_ip}:{port}"
                username  = "unknown"
                if conn.pid:
                    try:
                        proc = psutil.Process(conn.pid)
                        username = proc.username()
                    except (psutil.NoSuchProcess, psutil.AccessDenied):
                        pass

                if cache_key not in self._outbound_cache:
                    proto = LATERAL_PORTS[port][0]
                    logger.info(f"[Outbound-{proto}] New connection → {remote_ip}:{port} "
                                f"(state={conn.status}, user={username})")

                self._outbound_cache[cache_key] = {
                    "last_seen": now,
                    "remote_ip": remote_ip,
                    "port":      port,
                    "username":  username,
                    "state":     conn.status,
                }
        except Exception as e:
            logger.error(f"Error scanning outbound lateral connections: {e}")

        # Evict stale cache entries
        stale = [k for k, v in self._outbound_cache.items()
                 if now - v["last_seen"] > CACHE_TTL]
        for k in stale:
            del self._outbound_cache[k]

        # Build synthetic auth events
        events = []
        for cache_key, info in self._outbound_cache.items():
            port = info["port"]
            proto, logon_type = LATERAL_PORTS.get(port, ("Unknown", 3))
            event_id = 4624 if info["state"] == "ESTABLISHED" else 4625

            # Use hostname if we can resolve it; otherwise fall back to IP.
            # socket.getfqdn is non-blocking and works for both private & public IPs
            # in AWS (returns the AWS-internal hostname like ip-172-31-XX-XX).
            remote_ip = info["remote_ip"]
            try:
                resolved = socket.getfqdn(remote_ip)
                # getfqdn returns the input unchanged when resolution fails
                target_machine = resolved if resolved != remote_ip else remote_ip
            except Exception:
                target_machine = remote_ip

            events.append({
                "event_id":           event_id,
                "time_generated":     info["last_seen"].isoformat(),
                "target_user_name":   info["username"],
                "target_machine":     target_machine,      # resolved hostname or IP
                "event_type":         f"outbound_{proto.lower()}",
                "logon_type":         logon_type,
                "ip_address":         my_ip,               # source = this VM
                "authentication_package": proto,
            })

        if events:
            targets = list({v["remote_ip"] for v in self._outbound_cache.values()})
            logger.info(f"[OutboundLateral] Emitting {len(events)} event(s) → {targets}")

        return events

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
            # Merge server-side (auth.log) events with client-side outbound SSH events.
            # Outbound SSH appears nowhere in auth.log — we synthesise those events
            # from TCP connection states so the graph can draw edges to remote hosts.
            auth_events = self.collect_auth_events() + self.collect_outgoing_lateral_events()
            process_events = self.collect_process_snapshots()
            persistence_events = self._check_fim()
            
            payload = {
                "agent_id": self.agent_id,
                "hostname": self.hostname,
                "timestamp": time.time(),
                "network_connections": connections,
                "auth_events": auth_events,
                "process_events": process_events,
                "persistence_events": persistence_events,
                "account_events": [],  # Added to match backend schema exactly
                "host_metadata": {
                    "os_version": self.os_version,
                    "ip_address": self.get_ip_address(),
                    "agent_version": self.agent_version,
                    # In production, enumerate via: dpkg -l or rpm -qa
                    "software_list": [
                        "OpenSSH 8.1",
                        "Samba 4.13",
                        "sudo 1.9.5",
                        "bash 4.4",
                        "exim 4.92",
                        "nginx 1.16",
                    ]
                }
            }
            
            headers = {"ngrok-skip-browser-warning": "1"}
            response = self.session.post(f"{BACKEND_URL}/telemetry", json=payload, headers=headers, timeout=15)
            
            if response.status_code == 200:
                logger.info(f"Sent telemetry successfully ({len(auth_events)} auth events, {len(connections)} connections)")
            else:
                # Log the exact reason from the backend for easier debugging
                logger.error(f"Failed to send telemetry: {response.status_code} - {response.text}")
                
        except Exception as e:
            logger.error(f"Error sending telemetry: {e}")

    def poll_commands(self):
        try:
            headers = {"ngrok-skip-browser-warning": "1"}
            r = self.session.get(f"{BACKEND_URL}/commands/{self.agent_id}", headers=headers, timeout=10)
            if r.status_code == 200:
                cmd = r.json()
                if cmd and "command_id" in cmd:
                    logger.warning(f"⚠️ Received Command from Backend: {cmd['type']}")
                    result = self.enforcer.execute(cmd['type'], cmd['params'])
                    
                    if isinstance(result, dict):
                        success = result.get("success", True)
                        ack_payload = {
                            "status": "EXECUTED" if success else "FAILED",
                            "rule_ids": result.get("rule_ids", [])
                        }
                    else:
                        ack_payload = {"status": "EXECUTED" if result else "FAILED"}
                    
                    headers = {"ngrok-skip-browser-warning": "1"}
                    self.session.post(f"{BACKEND_URL}/commands/{cmd['command_id']}/ack", json=ack_payload, headers=headers, timeout=10)
        except Exception as e:
            logger.error(f"Error polling commands: {e}")

    def run(self):
        logger.info("Starting Linux agent with Host Isolation Support...")
        while True:
            try:
                self.send_telemetry()
                self.poll_commands()
                time.sleep(5)
            except KeyboardInterrupt:
                logger.info("Agent stopped by user")
                break
            except Exception as e:
                logger.error(f"Error in main loop: {e}")
                time.sleep(5)

if __name__ == "__main__":
    if os.getuid() != 0:
        print("❌ Error: Linux Agent must be run as ROOT (sudo) to monitor security logs.")
        sys.exit(1)
        
    agent = LinuxAgent()
    agent.run()
