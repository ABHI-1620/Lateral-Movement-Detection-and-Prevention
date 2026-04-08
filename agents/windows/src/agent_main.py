import time
import json
import logging
import socket
import platform
import uuid
import sys
import psutil
import requests
import ctypes
import os
import win32evtlog
import subprocess
from datetime import datetime, timedelta
from enforcer import WindowsEnforcer

DEFAULT_BACKEND_URL = "https://critically-nontypographic-ruthie.ngrok-free.dev/api/v1"
POLL_INTERVAL = 5

logging.basicConfig(level=logging.INFO, format='%(asctime)s - %(levelname)s - %(message)s')
logger = logging.getLogger(__name__)


def get_machine_id():
    try:
        result = subprocess.check_output('wmic csproduct get uuid', shell=True)
        machine_uuid = result.decode().split('\n')[1].strip()
        if machine_uuid and machine_uuid != 'UUID':
            return machine_uuid
    except:
        pass
    try:
        mac = ':'.join(['{:02x}'.format((uuid.getnode() >> elements) & 0xff)
                        for elements in range(0, 2*6, 2)][::-1])
        return str(uuid.uuid5(uuid.NAMESPACE_DNS, mac))
    except:
        return str(uuid.uuid5(uuid.NAMESPACE_DNS, socket.gethostname()))


def is_admin():
    try:
        return ctypes.windll.shell32.IsUserAnAdmin()
    except:
        return False


def run_as_admin():
    script = os.path.abspath(sys.argv[0])
    params = ' '.join(sys.argv[1:])
    ctypes.windll.shell32.ShellExecuteW(None, "runas", sys.executable, f'"{script}" {params}', None, 1)


class WindowsAgent:
    def __init__(self):
        self.agent_id   = get_machine_id()
        self.hostname   = socket.gethostname()
        self.os_version = platform.platform()
        self.agent_version = "3.3-Forensic"
        self.enforcer   = WindowsEnforcer()
        self.last_event_record = 0

        # Outbound connection caches (remote_ip -> {last_seen, username, state})
        self._outbound_cache: dict = {}   # SSH port 22 + RDP port 3389 + WinRM 5985/5986

        self.backend_url = self.discover_backend()
        self.is_admin    = self._check_admin()
        if not self.is_admin:
            logger.error("CRITICAL: Not running as Administrator — Security event collection will fail.")

        logger.info(f"Agent initialized. ID: {self.agent_id}, Host: {self.hostname}")
        self._test_connectivity()

    # ── Backend Discovery ─────────────────────────────────────────────────────

    def discover_backend(self):
        local_url = "http://localhost:8001/api/v1"
        try:
            r = requests.get(f"{local_url}/health", timeout=1)
            if r.status_code == 200:
                logger.info(f"Connected to local backend: {local_url}")
                return local_url
        except:
            pass
        logger.info(f"Local backend not found — using tunnel: {DEFAULT_BACKEND_URL}")
        return DEFAULT_BACKEND_URL

    def _check_admin(self):
        try:
            return ctypes.windll.shell32.IsUserAnAdmin() != 0
        except:
            return False

    def _test_connectivity(self):
        try:
            r = requests.get(self.backend_url.replace('/api/v1', '/health'), timeout=5)
            if r.status_code == 200:
                logger.info(f"Backend reachable at {self.backend_url}")
            else:
                logger.warning(f"Backend returned {r.status_code}")
        except Exception as e:
            logger.error(f"Backend unreachable: {e}")

    # ── Network Connections ───────────────────────────────────────────────────

    def collect_network_stats(self):
        connections = []
        try:
            interesting = {'ESTABLISHED', 'SYN_SENT', 'SYN_RECV',
                           'FIN_WAIT', 'TIME_WAIT', 'CLOSE_WAIT', 'LAST_ACK'}
            for conn in psutil.net_connections(kind='inet'):
                if conn.status not in interesting:
                    continue
                process_name = username = None
                if conn.pid:
                    try:
                        proc = psutil.Process(conn.pid)
                        process_name = proc.name()
                        username = proc.username()
                    except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess):
                        pass
                connections.append({
                    "fd":           conn.fd if conn.fd else -1,
                    "family":       conn.family,
                    "type":         conn.type,
                    "laddr":        f"{conn.laddr.ip}:{conn.laddr.port}" if conn.laddr else "N/A",
                    "raddr":        f"{conn.raddr.ip}:{conn.raddr.port}" if conn.raddr else None,
                    "status":       conn.status,
                    "pid":          conn.pid,
                    "process_name": process_name,
                    "username":     username,
                })
        except Exception as e:
            logger.error(f"Error collecting network stats: {e}")
        return connections

    # ── Incoming Auth Events (Windows Security Event Log) ────────────────────

    def collect_auth_events(self):
        events = []
        process_events    = []
        persistence_events = []
        account_events    = []

        try:
            hand = win32evtlog.OpenEventLog('localhost', 'Security')
            flags = win32evtlog.EVENTLOG_BACKWARDS_READ | win32evtlog.EVENTLOG_SEQUENTIAL_READ
            events_read = win32evtlog.ReadEventLog(hand, flags, 0)

            # First run: bookmark at current tip, return nothing
            if self.last_event_record == 0:
                if events_read:
                    self.last_event_record = events_read[0].RecordNumber
                win32evtlog.CloseEventLog(hand)
                return []

            # Save old bookmark BEFORE updating, so V3 loop uses same window
            old_bookmark    = self.last_event_record
            new_last_record = self.last_event_record

            for event in events_read:
                if event.RecordNumber <= old_bookmark:
                    break
                if event.RecordNumber > new_last_record:
                    new_last_record = event.RecordNumber

                data = event.StringInserts
                if not data:
                    continue

                # ── 4624 Successful Logon (incoming) ──────────────────────────
                if event.EventID == 4624:
                    logon_type = int(data[8]) if len(data) > 8 and data[8].isdigit() else None
                    src_ip     = data[18] if len(data) > 18 and data[18] not in ("-", "") else None
                    events.append({
                        "event_id":          4624,
                        "time_generated":    str(event.TimeGenerated),
                        "target_user_name":  data[5] if len(data) > 5 else None,
                        "target_domain_name": data[6] if len(data) > 6 else None,
                        "logon_type":        logon_type,
                        "ip_address":        src_ip,
                        # FIX: always set target_machine so graph can draw the edge
                        "target_machine":    self.hostname,
                    })

                # ── 4625 Failed Logon (incoming) ───────────────────────────────
                elif event.EventID == 4625:
                    src_ip = data[19] if len(data) > 19 and data[19] not in ("-", "") else None
                    events.append({
                        "event_id":          4625,
                        "time_generated":    str(event.TimeGenerated),
                        "target_user_name":  data[5]  if len(data) > 5  else None,
                        "target_domain_name": data[6] if len(data) > 6  else None,
                        "logon_type":        int(data[10]) if len(data) > 10 and data[10].isdigit() else None,
                        "ip_address":        src_ip,
                        "target_machine":    self.hostname,
                    })

                # ── 4648 Explicit Credential Usage (e.g. runas / WMI) ─────────
                elif event.EventID == 4648:
                    events.append({
                        "event_id":          4648,
                        "time_generated":    str(event.TimeGenerated),
                        "target_user_name":  data[5] if len(data) > 5 else None,
                        "target_domain_name": data[6] if len(data) > 6 else None,
                        "logon_type":        None,
                        "ip_address":        None,
                        "target_machine":    data[8] if len(data) > 8 else self.hostname,
                    })

                # ── 4672 Special Privileges (admin logon) ─────────────────────
                elif event.EventID == 4672:
                    events.append({
                        "event_id":          4672,
                        "time_generated":    str(event.TimeGenerated),
                        "target_user_name":  data[1] if len(data) > 1 else None,
                        "target_domain_name": data[2] if len(data) > 2 else None,
                        "logon_type":        None,
                        "ip_address":        None,
                        "target_machine":    self.hostname,
                    })

                # ── 4688 Process Creation ──────────────────────────────────────
                elif event.EventID == 4688:
                    try:
                        process_events.append({
                            "parent_process": data[6] if len(data) > 6 else None,
                            "new_process":    data[5] if len(data) > 5 else None,
                            "command_line":   data[8] if len(data) > 8 else "Auditing Disabled",
                            "user":           data[1] if len(data) > 1 else None,
                        })
                    except:
                        pass

                # ── 4698 Scheduled Task Created ────────────────────────────────
                elif event.EventID == 4698:
                    try:
                        persistence_events.append({
                            "type":      "ScheduledTask",
                            "task_name": data[3] if len(data) > 3 else "Unknown",
                            "user":      data[1] if len(data) > 1 else "Unknown",
                        })
                    except:
                        pass

                # ── 4720/4732 Account/Group Manipulation ───────────────────────
                elif event.EventID in (4720, 4732):
                    try:
                        account_events.append({
                            "event_id":    event.EventID,
                            "target_user": data[0] if len(data) > 0 else "Unknown",
                            "subject_user": data[4] if len(data) > 4 else "Unknown",
                        })
                    except:
                        pass

            # Update bookmark AFTER processing
            self.last_event_record = new_last_record
            win32evtlog.CloseEventLog(hand)

            self.last_process_events    = process_events
            self.last_persistence_events = persistence_events
            self.last_account_events    = account_events

            if events:
                logger.info(f"Collected {len(events)} auth events")
            if process_events:
                logger.warning(f"Collected {len(process_events)} process creation events")

        except Exception as e:
            logger.error(f"Error reading Security event log: {e}")

        return events

    # ── Outgoing Lateral Movement Detection ───────────────────────────────────

    def collect_outgoing_lateral_events(self):
        """
        Detect outgoing SSH (22), RDP (3389), SMB (445), WinRM (5985/5986)
        connections from this machine to remote hosts.

        TIME_WAIT state lingers ~60s after a closed connection — so even a
        1-second failed auth attempt is captured on the next polling cycle.

        Graph edge produced: this machine (source) → remote host (destination)
        """
        LATERAL_PORTS = {
            22:   ("SSH",   10),   # port: (protocol_label, logon_type)
            3389: ("RDP",   10),
            445:  ("SMB",    3),
            5985: ("WinRM",  3),
            5986: ("WinRMS", 3),
        }
        ACTIVE_STATES = {
            'SYN_SENT', 'ESTABLISHED', 'TIME_WAIT',
            'CLOSE_WAIT', 'FIN_WAIT', 'LAST_ACK',
        }
        CACHE_TTL = timedelta(seconds=90)

        now = datetime.utcnow()
        try:
            my_ip = socket.gethostbyname(socket.gethostname())
        except:
            my_ip = "127.0.0.1"

        # Scan live TCP connections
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
                    logger.info(f"[Outbound-{proto}] Detected → {remote_ip}:{port} (state={conn.status})")

                self._outbound_cache[cache_key] = {
                    "last_seen": now,
                    "remote_ip": remote_ip,
                    "port":      port,
                    "username":  username,
                    "state":     conn.status,
                }
        except Exception as e:
            logger.error(f"Error scanning outbound lateral connections: {e}")

        # Evict stale entries
        stale = [k for k, v in self._outbound_cache.items()
                 if now - v["last_seen"] > CACHE_TTL]
        for k in stale:
            del self._outbound_cache[k]

        # Build synthetic auth events for graph edges
        events = []
        for cache_key, info in self._outbound_cache.items():
            port  = info["port"]
            proto, logon_type = LATERAL_PORTS.get(port, ("Unknown", 3))
            event_id = 4624 if info["state"] == "ESTABLISHED" else 4625

            events.append({
                "event_id":         event_id,
                "time_generated":   info["last_seen"].isoformat(),
                "target_user_name": info["username"],
                "target_machine":   info["remote_ip"],   # destination host
                "logon_type":       logon_type,
                "ip_address":       my_ip,               # this machine is the source
                "event_type":       f"outbound_{proto.lower()}",
                "authentication_package": proto,
            })

        if events:
            targets = list({info["remote_ip"] for info in self._outbound_cache.values()})
            logger.info(f"[OutboundLateral] Emitting {len(events)} event(s) → {targets}")

        return events

    # ── Telemetry Send ────────────────────────────────────────────────────────

    def send_telemetry(self, network_data, auth_data):
        try:
            current_ip = socket.gethostbyname(socket.gethostname())
        except:
            current_ip = "127.0.0.1"

        payload = {
            "agent_id":   self.agent_id,
            "hostname":   self.hostname,
            "timestamp":  time.time(),
            "host_metadata": {
                "os_version":    self.os_version,
                "ip_address":    current_ip,
                "agent_version": self.agent_version,
                "software_list": [
                    "Apache 2.4.49",
                    "OpenSSL 1.0.1",
                    "Python 3.9.0",
                    "Git 2.30",
                    "curl 7.74",
                ],
            },
            "network_connections": network_data,
            "auth_events":         auth_data,
            "process_events":      getattr(self, 'last_process_events',     []),
            "persistence_events":  getattr(self, 'last_persistence_events', []),
            "account_events":      getattr(self, 'last_account_events',     []),
        }
        headers = {"ngrok-skip-browser-warning": "1"}
        try:
            r = requests.post(f"{self.backend_url}/telemetry",
                              json=payload, headers=headers, timeout=10)
            if r.status_code == 200:
                logger.info(f"Telemetry sent ({len(auth_data)} auth, {len(network_data)} connections)")
            else:
                logger.error(f"Telemetry rejected: {r.status_code} — {r.text[:200]}")
        except Exception as e:
            logger.error(f"Telemetry failed: {e}")

    # ── Command Polling ───────────────────────────────────────────────────────

    def poll_commands(self):
        headers = {"ngrok-skip-browser-warning": "1"}
        try:
            # FIX: was using undefined BACKEND_URL — now uses self.backend_url
            r = requests.get(f"{self.backend_url}/commands/{self.agent_id}",
                             headers=headers, timeout=10)
            if r.status_code == 200:
                cmd = r.json()
                if cmd and "command_id" in cmd:
                    logger.warning(f"Received command: {cmd['type']}")
                    result = self.enforcer.execute(cmd['type'], cmd['params'])
                    if isinstance(result, dict):
                        ack_payload = {
                            "status":   "EXECUTED" if result.get("success", True) else "FAILED",
                            "rule_ids": result.get("rule_ids", []),
                        }
                    else:
                        ack_payload = {"status": "EXECUTED" if result else "FAILED"}
                    requests.post(
                        f"{self.backend_url}/commands/{cmd['command_id']}/ack",
                        json=ack_payload, headers=headers, timeout=10,
                    )
        except Exception as e:
            logger.error(f"Poll commands failed: {e}")

    # ── Main Loop ─────────────────────────────────────────────────────────────

    def run(self):
        logger.info("Windows Agent started.")
        while True:
            try:
                net  = self.collect_network_stats()
                auth = self.collect_auth_events() + self.collect_outgoing_lateral_events()
                self.send_telemetry(net, auth)
                self.poll_commands()
                time.sleep(POLL_INTERVAL)
            except KeyboardInterrupt:
                logger.info("Agent stopped.")
                break
            except Exception as e:
                logger.error(f"Loop error: {e}")
                time.sleep(POLL_INTERVAL)


if __name__ == "__main__":
    if not is_admin():
        print("Requesting Administrator privileges...")
        run_as_admin()
        sys.exit()

    agent = WindowsAgent()
    agent.run()
