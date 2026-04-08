from datetime import datetime, timedelta
import logging
from collections import defaultdict
from .graph_engine import LateralGraph
from .rule_loader import RuleLoader

logger = logging.getLogger("DetectionRules")

class RuleEngine:
    def __init__(self):
        self.graph = LateralGraph()
        self.rule_loader = RuleLoader()
        self.event_history = defaultdict(list)  # Track events for burst detection
        self.host_baseline = defaultdict(set)   # Track first-time access
        # Advanced rule tracking
        self.raw_auth_events = []               # Raw auth event cache for advanced rules
        self.failed_logins_by_src = defaultdict(list)    # BF: src_ip -> [timestamps]
        self.failed_logins_by_user = defaultdict(list)   # BF: user -> [timestamps]
        self.kerberos_ticket_requests = defaultdict(list) # Kerberoasting: user -> [SPN requests]
        self.privilege_events = defaultdict(list)         # PE: agent_id -> [4672 events]
        self.alerts_fired = set()                         # Composite: dedup by rule_id+source
    
    def process_events(self, events):
        """Builds graph from recent events."""
        # Clear rolling caches so they don't grow infinitely and so UI resets work natively.
        self.raw_auth_events.clear()
        
        from .database import SessionLocal, Host
        db = SessionLocal()
        
        try:
            for e in events:
                # Assuming 'events' are parsed dicts, or DB objects
                # Normalize them first
                if isinstance(e, dict):
                    src = e.get("src_ip") or e.get("hostname")
                    dst = e.get("target_machine")
                    user = e.get("user") or e.get("target_user_name")
                    ts = e.get("timestamp")
                    eid = e.get("event_id")
                else:
                    # Handle DB object
                    import json
                    data = e.raw_data if isinstance(e.raw_data, dict) else json.loads(e.raw_data)
                    src = data.get("ip_address")  # Source IP
                    dst = data.get("target_machine")  # Target hostname
                    user = data.get("target_user_name")
                    ts = e.timestamp
                    eid = data.get("event_id")
                    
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

                # Fallback: unresolved src IP still creates an edge so alerts fire
                if not src and dst:
                    src = "External"

                if src and dst and user:
                    logger.info(f"[GRAPH] Adding edge: {src} -> {dst} (user: {user})")
                    self.graph.add_event(src, dst, user, ts, eid)
                else:
                    logger.warning(f"[GRAPH] Skipping event - missing fields: src={src}, dst={dst}, user={user}")
                
                # Append to raw payload tracking
                self.raw_auth_events.append(data)
            
            self.graph.prune_old_events()
        finally:
            db.close()

    def run_rules(self):
        alerts = []

        # ── Legacy / graph-based rules ──────────────────────────────────────────
        alerts.extend(self.rule_pv001_pivot())
        alerts.extend(self.rule_pv002_server_lateral())
        alerts.extend(self.rule_cr001_cred_reuse())
        alerts.extend(self.rule_any_lateral_movement())

        # ── Dynamic YAML-backed rules ────────────────────────────────────────────
        alerts.extend(self.rule_pv003_direct_dc_access())
        alerts.extend(self.rule_pv004_auth_burst())
        alerts.extend(self.rule_pv005_connection_spike())
        alerts.extend(self.rule_pv006_offhours_admin())
        alerts.extend(self.rule_pv007_first_time_access())
        alerts.extend(self.rule_pv009_cross_subnet())

        # ── SOC-grade graph rules ────────────────────────────────────────────────
        alerts.extend(self.rule_pv010_multihop_pivot())
        alerts.extend(self.rule_cr002_impossible_travel())
        alerts.extend(self.rule_cr003_service_account_interactive())
        alerts.extend(self.rule_au003_simultaneous_usage())
        alerts.extend(self.rule_ctx003_non_jumphost_admin())
        alerts.extend(self.rule_dc001_multiple_hosts_to_dc())
        alerts.extend(self.rule_dc003_pivot_then_dc())
        alerts.extend(self.rule_hc002_composite_attack())

        # ── ADVANCED: Pass-the-Hash / Pass-the-Ticket ──────────────────────────
        alerts.extend(self.rule_pth001_network_logon_ntlm())
        alerts.extend(self.rule_pth002_admin_share_ntlm())
        alerts.extend(self.rule_ptt001_kerberos_ticket_anomaly())
        alerts.extend(self.rule_ptt002_golden_ticket())

        # ── ADVANCED: Brute Force ─────────────────────────────────────────────
        alerts.extend(self.rule_bf001_password_spray())
        alerts.extend(self.rule_bf002_account_lockout_spike())
        alerts.extend(self.rule_bf003_rdp_brute_force())

        # ── ADVANCED: Privilege Escalation ────────────────────────────────────
        alerts.extend(self.rule_pe001_special_privileges_sequence())
        alerts.extend(self.rule_pe002_explicit_credential_usage()
        )
        alerts.extend(self.rule_pe003_lsass_access())

        # ── ADVANCED: Persistence & Execution ────────────────────────────────
        alerts.extend(self.rule_exec001_scheduled_task())
        alerts.extend(self.rule_exec002_service_install())
        alerts.extend(self.rule_exec003_wmi_remote())
        alerts.extend(self.rule_exec004_powershell_remoting())
        alerts.extend(self.rule_exec005_psexec_pattern())

        # ── ADVANCED: Kerberos Attacks ────────────────────────────────────────
        alerts.extend(self.rule_kerb001_kerberoasting())
        alerts.extend(self.rule_kerb002_asrep_roasting())
        alerts.extend(self.rule_kerb003_dcsync())

        # ── ADVANCED: Reconnaissance ──────────────────────────────────────────
        alerts.extend(self.rule_recon001_ldap_enum())
        alerts.extend(self.rule_recon002_smb_null_session())
        alerts.extend(self.rule_recon003_port_scan())

        # ── ADVANCED: Composite attack chains ────────────────────────────────
        alerts.extend(self.rule_hc001_spray_pivot_dc_chain(alerts))
        alerts.extend(self.rule_hc003_dump_then_lateral(alerts))
        alerts.extend(self.rule_hc004_kerberoast_then_lateral(alerts))

        # ── ADVANCED: Threat Intelligence (TI) ────────────────────────────────
        alerts.extend(self.rule_ti001_malicious_ip())

        # ── ADVANCED: User Entity Behavior Analytics (UEBA) ───────────────────
        alerts.extend(self.rule_ueba_anomaly())

        return alerts
        
    def rule_ueba_anomaly(self):
        """
        UEBA-001 [HIGH]: ML-Based Anomaly Detection (Isolation Forest)
        Uses a trained sklearn IsolationForest model to score the current
        authentication window against the established behavioural baseline.
        Anomaly scores < -0.10 trigger an alert with a human-readable explanation.

        Replaces the previous fixed-threshold (mean_interval / stdev) heuristic
        with a model that self-adapts to each environment's login patterns.
        """
        try:
            from .ml_engine import get_detector
            detector = get_detector()
        except ImportError:
            logger.warning("[UEBA] ml_engine not available — skipping ML rule")
            return []

        alerts = []
        events = self._get_recent_auth_events(window_minutes=10)

        if len(events) < 3:
            return []  # Not enough data to score

        result = detector.score(events)

        if result["is_anomaly"]:
            alerts.append(
                f"UEBA-001 [HIGH]: {result['reason']}"
            )
            logger.info(
                f"[UEBA] ML anomaly detected — score={result['score']:.3f}, "
                f"burst={result['features'].get('Burst count (last 60 s)', 0):.0f}, "
                f"unique_targets={result['features'].get('Unique target hosts', 0):.0f}"
            )

        return alerts

    def rule_ti001_malicious_ip(self):
        """
        TI-001 [CRITICAL]: Logon Attempt from Known Malicious IP
        Simulates an external Threat Intelligence feed check against a blacklist.
        """
        alerts = []
        # Simulated TI Blacklist (APT actors, C2 servers, etc.)
        MALICIOUS_IPS = {"185.15.22.1", "45.33.32.156", "192.168.100.200", "5.188.62.1", "203.0.113.50"}
        
        for e in self.raw_auth_events:
            if getattr(e, "ip_address", None) in MALICIOUS_IPS:
                reason = f"TI-001 [CRITICAL]: Logon attempt from known malicious IP {e.ip_address} against {e.target_machine}!"
                self._add_unique_alert(alerts, reason)
                self.graph.add_edge(e.ip_address, e.target_machine, "TI_MATCH", count=1)
                
        return alerts

    def rule_any_lateral_movement(self):
        """
        ANY-LATERAL: Detect ANY authentication between different hosts
        Works with any network/hostnames - no hardcoded IPs needed
        """
        detected = []
        
        # Debug logging
        edge_count = len(self.graph.graph.edges())
        logger.info(f"[ANY-LATERAL] Graph has {edge_count} edges")
        
        # Check if graph has any edges (lateral movement)
        if edge_count > 0:
            # Generate one alert PER unique (src, dst) pair so dedup is edge-specific
            seen_pairs = set()
            for u, v, data in self.graph.graph.edges(data=True):
                user = data.get("user", "unknown")
                pair = (u, v)
                if pair in seen_pairs:
                    continue
                seen_pairs.add(pair)
                msg = f"LATERAL-MOVEMENT: SSH/auth from {u} to {v} (user: {user})"
                detected.append(msg)
                logger.info(f"[ANY-LATERAL] Edge alert: {u} → {v} user={user}")
        else:
            logger.warning("[ANY-LATERAL] No edges in graph - no lateral movement detected")
        
        return detected

    def rule_pv001_pivot(self):
        """
        PV-001: Workstation -> DC Pivot
        Detects: Workstation -> Server -> DC
        """
        # Simplification: We iterate nodes to find DCs and Workstations
        # In prod, we'd have a Host Role mapping.
        # For now, regex or string match on hostname
        detected = []
        
        # We look for paths of length 2 ending at a DC
        # Workstation (A) -> Server (B) -> DC (C)
        
        # 1. Ideantify DCs in graph
        dc_nodes = [n for n in self.graph.graph.nodes if "DC" in n.upper()]
        workstation_nodes = [n for n in self.graph.graph.nodes if "WORKSTATION" in n.upper()]
        
        for dc in dc_nodes:
            for ws in workstation_nodes:
                # Check for path A -> ... -> C
                paths = self.graph.find_paths(ws, dc)
                for p in paths:
                    # p is [ws, server, dc] (length 3 nodes, 2 hops)
                    if len(p) >= 3:
                        msg = f"PV-001: Pivot detected! Path: {' -> '.join(p)}"
                        detected.append(msg)
        
        return detected

    def rule_pv002_server_lateral(self):
        """
        PV-002: Server -> Server Lateral
        """
        # Define what constitutes a "server"
        server_nodes = [n for n in self.graph.graph.nodes if "SRV" in n.upper() or "SERVER" in n.upper()]
        
        detected = []
        for s1 in server_nodes:
            for s2 in server_nodes:
                if s1 == s2: continue
                # Direct check s1 -> s2
                if self.graph.graph.has_edge(s1, s2):
                    edges = self.graph.graph.get_edge_data(s1, s2)
                    # Check if edge is recent? Graph is already pruned.
                    msg = f"PV-002: Server to Server movement: {s1} -> {s2}"
                    detected.append(msg)
        return detected

    def rule_cr001_cred_reuse(self):
        """
        CR-001: Credential Reuse
        Same user accessing > 3 hosts in window.
        """
        user_host_counts = {}
        for u, v, data in self.graph.graph.edges(data=True):
            user = data.get("user")
            if not user: continue
            
            if user not in user_host_counts:
                user_host_counts[user] = set()
            user_host_counts[user].add(v)
            
        detected = []
        for user, hosts in user_host_counts.items():
            if len(hosts) > 3:
                msg = f"CR-001: Credential Reuse Detected. User '{user}' accessed {len(hosts)} hosts: {', '.join(hosts)}"
                detected.append(msg)
        return detected

    # ========== NEW DYNAMIC RULES ==========

    def rule_pv003_direct_dc_access(self):
        """
        PV-003: Workstation Direct DC Access
        Detects workstations directly accessing DCs (should use jump hosts)
        """
        if not self.rule_loader.get_rule_by_id('PV-003'):
            return []
        
        detected = []
        dc_nodes = [n for n in self.graph.graph.nodes if self.rule_loader.get_host_type(n) == 'domain_controller']
        ws_nodes = [n for n in self.graph.graph.nodes if self.rule_loader.get_host_type(n) == 'workstation']
        
        for ws in ws_nodes:
            for dc in dc_nodes:
                if self.graph.graph.has_edge(ws, dc):
                    # Check allowlist
                    if self.rule_loader.is_allowlisted_host(hostname=ws):
                        continue
                    
                    msg = f"PV-003: Direct DC Access! Workstation {ws} -> DC {dc} (policy violation)"
                    detected.append(msg)
        
        return detected

    def rule_pv004_auth_burst(self):
        """
        PV-004: Authentication Burst with Success
        Detects brute-force: multiple failures followed by success
        """
        rule = self.rule_loader.get_rule_by_id('PV-004')
        if not rule:
            return []
        
        # Note: This requires tracking failed login events (EventID 4625)
        # For now, we detect rapid authentication attempts to same target
        detected = []
        
        # Group events by source+destination
        auth_attempts = defaultdict(list)
        for u, v, data in self.graph.graph.edges(data=True):
            key = f"{u}->{v}"
            auth_attempts[key].append(data)
        
        threshold = rule['conditions'].get('failed_attempts_threshold', 5)
        
        for key, attempts in auth_attempts.items():
            if len(attempts) >= threshold:
                source, dest = key.split('->')
                msg = f"PV-004: Auth Burst Detected! {len(attempts)} attempts from {source} to {dest}"
                detected.append(msg)
        
        return detected

    def rule_pv005_connection_spike(self):
        """
        PV-005: SMB/RDP Connection Spike
        Detects single host connecting to many targets (worm-like)
        """
        rule = self.rule_loader.get_rule_by_id('PV-005')
        if not rule:
            return []
        
        detected = []
        threshold = rule['conditions'].get('unique_destinations_threshold', 5)
        
        # Count unique destinations per source
        source_targets = defaultdict(set)
        for u, v, data in self.graph.graph.edges(data=True):
            source_targets[u].add(v)
        
        for source, targets in source_targets.items():
            if len(targets) >= threshold:
                # Check allowlist (backup servers, scanners legitimately touch many hosts)
                if self.rule_loader.is_allowlisted_host(hostname=source):
                    continue
                
                msg = f"PV-005: Connection Spike! {source} connected to {len(targets)} hosts: {', '.join(list(targets)[:5])}..."
                detected.append(msg)
        
        return detected

    def rule_pv006_offhours_admin(self):
        """
        PV-006: Off-Hours Admin Login
        Detects privileged logins outside business hours
        """
        rule = self.rule_loader.get_rule_by_id('PV-006')
        if not rule:
            return []
        
        # Check if currently in maintenance window
        if self.rule_loader.is_maintenance_window():
            return []
        
        detected = []
        current_hour = datetime.utcnow().hour
        privileged_users = rule['conditions'].get('privileged_users', [])
        
        # Define off-hours (22:00 - 06:00)
        if current_hour >= 22 or current_hour <= 6:
            for u, v, data in self.graph.graph.edges(data=True):
                user = data.get("user", "").lower()
                if any(pu.lower() in user for pu in privileged_users):
                    # Check user allowlist
                    if self.rule_loader.is_allowlisted_user(user):
                        continue
                    
                    msg = f"PV-006: Off-Hours Admin Login! User '{user}' at {data.get('timestamp')} ({u} -> {v})"
                    detected.append(msg)
        
        return detected

    def rule_pv007_first_time_access(self):
        """
        PV-007: First-Time Admin Access
        Detects admin accessing a host for the first time
        """
        rule = self.rule_loader.get_rule_by_id('PV-007')
        if not rule:
            return []
        
        detected = []
        privileged_users = rule['conditions'].get('privileged_users', [])
        
        for u, v, data in self.graph.graph.edges(data=True):
            user = data.get("user", "").lower()
            if any(pu.lower() in user for pu in privileged_users):
                # Check if this is first time
                baseline_key = f"{user}->{v}"
                if baseline_key not in self.host_baseline[user]:
                    self.host_baseline[user].add(baseline_key)
                    msg = f"PV-007: First-Time Access! Admin '{user}' accessed {v} for first time"
                    detected.append(msg)
        
        return detected

    def rule_pv009_cross_subnet(self):
        """
        PV-009: Cross-Subnet Lateral Movement
        Detects movement across network boundaries
        """
        rule = self.rule_loader.get_rule_by_id('PV-009')
        if not rule:
            return []
        
        detected = []
        
        # This requires IP information in graph
        # For now, detect based on hostname patterns or tags
        for u, v, data in self.graph.graph.edges(data=True):
            # Simple heuristic: DMZ servers shouldn't connect to internal
            if 'DMZ' in u.upper() and 'DMZ' not in v.upper():
                msg = f"PV-009: Cross-Subnet Movement! DMZ host {u} -> Internal {v}"
                detected.append(msg)
        
        return detected

    # ========== EXTENDED SOC-GRADE RULES ==========

    def rule_pv010_multihop_pivot(self):
        """
        PV-010: Multi-Hop Pivot Chain (3+ hops)
        Detects extended pivot chains indicating manual attacker movement
        """
        rule = self.rule_loader.get_rule_by_id('PV-010')
        if not rule:
            return []
        
        detected = []
        
        # Look for paths with 4+ nodes (3+ hops)
        dc_nodes = [n for n in self.graph.graph.nodes if self.rule_loader.get_host_type(n) == 'domain_controller']
        ws_nodes = [n for n in self.graph.graph.nodes if self.rule_loader.get_host_type(n) == 'workstation']
        
        for ws in ws_nodes:
            for dc in dc_nodes:
                paths = self.graph.find_paths(ws, dc)
                for path in paths:
                    if len(path) >= 4:  # 4 nodes = 3 hops
                        msg = f"PV-010: Multi-Hop Pivot! Extended chain detected: {' -> '.join(path)} ({len(path)-1} hops)"
                        detected.append(msg)
        
        return detected

    def rule_cr002_impossible_travel(self):
        """
        CR-002: Impossible Travel (Internal)
        Same user from different subnets within impossible timeframe
        """
        rule = self.rule_loader.get_rule_by_id('CR-002')
        if not rule:
            return []
        
        detected = []
        time_threshold = timedelta(minutes=rule['conditions'].get('time_window_minutes', 5))
        
        # Group events by user
        user_events = defaultdict(list)
        for u, v, data in self.graph.graph.edges(data=True):
            user = data.get("user")
            timestamp = data.get("timestamp")
            if user and timestamp:
                user_events[user].append({
                    'source': u,
                    'dest': v,
                    'time': timestamp
                })
        
        # Check for impossible travel
        for user, events in user_events.items():
            if len(events) < 2:
                continue
            
            # Sort by time
            events.sort(key=lambda x: x['time'])
            
            for i in range(len(events) - 1):
                time_diff = events[i+1]['time'] - events[i]['time']
                
                if time_diff <= time_threshold:
                    # Check if from different locations (simple heuristic)
                    if events[i]['source'] != events[i+1]['source']:
                        msg = f"CR-002: Impossible Travel! User '{user}' at {events[i]['source']} then {events[i+1]['source']} within {time_diff.total_seconds():.0f}s"
                        detected.append(msg)
        
        return detected

    def rule_cr003_service_account_interactive(self):
        """
        CR-003: Service Account Interactive Login
        Service accounts should not be used interactively
        """
        rule = self.rule_loader.get_rule_by_id('CR-003')
        if not rule:
            return []
        
        detected = []
        service_patterns = rule['conditions'].get('service_account_patterns', ['svc_', 'service_', 'sa_'])
        
        for u, v, data in self.graph.graph.edges(data=True):
            user = data.get("user", "").lower()
            
            # Check if service account
            is_service = any(pattern in user for pattern in service_patterns)
            
            if is_service:
                msg = f"CR-003: Service Account Interactive Login! Service account '{user}' used for interactive login: {u} -> {v}"
                detected.append(msg)
        
        return detected

    def rule_au003_simultaneous_usage(self):
        """
        AU-003: Simultaneous Multi-Host Usage
        Same account active on multiple servers simultaneously (humanly impossible)
        """
        rule = self.rule_loader.get_rule_by_id('AU-003')
        if not rule:
            return []
        
        detected = []
        threshold = rule['conditions'].get('simultaneous_hosts_threshold', 3)
        overlap_seconds = rule['conditions'].get('time_overlap_seconds', 30)
        
        # Group events by user with timestamps
        user_events = defaultdict(list)
        for u, v, data in self.graph.graph.edges(data=True):
            user = data.get("user")
            timestamp = data.get("timestamp")
            if user and timestamp:
                user_events[user].append({
                    'dest': v,
                    'time': timestamp
                })
        
        # Check for overlapping sessions
        for user, events in user_events.items():
            if len(events) < threshold:
                continue
            
            # Check for time overlaps
            for i in range(len(events)):
                overlapping = [events[i]]
                for j in range(len(events)):
                    if i != j:
                        time_diff = abs((events[i]['time'] - events[j]['time']).total_seconds())
                        if time_diff <= overlap_seconds:
                            overlapping.append(events[j])
                
                if len(overlapping) >= threshold:
                    hosts = list(set([e['dest'] for e in overlapping]))
                    msg = f"AU-003: Simultaneous Usage! User '{user}' active on {len(hosts)} hosts simultaneously: {', '.join(hosts[:5])}"
                    detected.append(msg)
                    break  # Avoid duplicate alerts
        
        return detected

    def rule_ctx003_non_jumphost_admin(self):
        """
        CTX-003: Non-Jump-Host Admin Access
        Admin protocols not via approved jump hosts
        """
        rule = self.rule_loader.get_rule_by_id('CTX-003')
        if not rule:
            return []
        
        detected = []
        
        # Get critical destinations (DCs, servers)
        critical_nodes = [n for n in self.graph.graph.nodes 
                         if self.rule_loader.get_host_type(n) in ['domain_controller', 'server']]
        
        for critical in critical_nodes:
            # Check all incoming edges
            for u, v in self.graph.graph.in_edges(critical):
                # If source is NOT a jump host
                if not self.rule_loader.is_allowlisted_host(hostname=u):
                    # And source is a workstation
                    if self.rule_loader.get_host_type(u) == 'workstation':
                        msg = f"CTX-003: Non-Jump-Host Access! Workstation {u} -> {critical} (should use jump host)"
                        detected.append(msg)
        
        return detected

    def rule_dc001_multiple_hosts_to_dc(self):
        """
        DC-001: Multiple Hosts to DC Spike
        Unusual number of hosts connecting to DC (reconnaissance)
        """
        rule = self.rule_loader.get_rule_by_id('DC-001')
        if not rule:
            return []
        
        detected = []
        threshold = rule['conditions'].get('unique_sources_threshold', 10)
        
        # Find all DCs
        dc_nodes = [n for n in self.graph.graph.nodes 
                   if self.rule_loader.get_host_type(n) == 'domain_controller']
        
        for dc in dc_nodes:
            # Count unique sources
            sources = set()
            for u, v in self.graph.graph.in_edges(dc):
                sources.add(u)
            
            if len(sources) >= threshold:
                msg = f"DC-001: DC Access Spike! {len(sources)} different hosts accessed DC {dc} (possible reconnaissance)"
                detected.append(msg)
        
        return detected

    def rule_dc003_pivot_then_dc(self):
        """
        DC-003: Pivot Chain Culminating at DC
        Correlation rule: Any pivot followed by DC access
        """
        rule = self.rule_loader.get_rule_by_id('DC-003')
        if not rule:
            return []
        
        detected = []
        
        # Find DCs
        dc_nodes = [n for n in self.graph.graph.nodes 
                   if self.rule_loader.get_host_type(n) == 'domain_controller']
        
        # For each DC, check if there's a path from any workstation through servers
        ws_nodes = [n for n in self.graph.graph.nodes 
                   if self.rule_loader.get_host_type(n) == 'workstation']
        
        for dc in dc_nodes:
            for ws in ws_nodes:
                paths = self.graph.find_paths(ws, dc)
                for path in paths:
                    if len(path) >= 3:  # Pivot chain exists
                        msg = f"DC-003: Pivot Culminating at DC! Attack path to domain controller: {' -> '.join(path)}"
                        detected.append(msg)
        
        return detected

    def rule_hc002_composite_attack(self):
        """
        HC-002: High-Confidence Composite Attack
        Pivot + off-hours + privileged account = near-certain compromise
        """
        rule = self.rule_loader.get_rule_by_id('HC-002')
        if not rule:
            return []
        
        detected = []
        
        # Check if currently off-hours
        current_hour = datetime.utcnow().hour
        is_off_hours = (current_hour >= 22 or current_hour <= 6)
        
        # Check for maintenance window
        if self.rule_loader.is_maintenance_window():
            return []
        
        if not is_off_hours:
            return []
        
        # Look for pivot chains with privileged accounts
        privileged_users = ['admin', 'administrator', 'domain_admin', 'root']
        
        dc_nodes = [n for n in self.graph.graph.nodes 
                   if self.rule_loader.get_host_type(n) == 'domain_controller']
        ws_nodes = [n for n in self.graph.graph.nodes 
                   if self.rule_loader.get_host_type(n) == 'workstation']
        
        for dc in dc_nodes:
            for ws in ws_nodes:
                paths = self.graph.find_paths(ws, dc)
                for path in paths:
                    if len(path) >= 3:  # Pivot exists
                        # Check if using privileged account
                        for u, v in zip(path[:-1], path[1:]):
                            edges = self.graph.graph.get_edge_data(u, v)
                            if edges:
                                for key, data in edges.items():
                                    user = data.get('user', '').lower()
                                    if any(pu in user for pu in privileged_users):
                                        msg = f"HC-002: HIGH-CONFIDENCE ATTACK! Pivot chain + off-hours + admin account '{user}': {' -> '.join(path)}"
                                        detected.append(msg)
                                        break
        
        return detected

    # ===========================================================================
    # ADVANCED RULES — Pass-the-Hash / Pass-the-Ticket
    # ===========================================================================

    def _get_recent_auth_events(self, window_minutes=10):
        """Pull recent auth events from the database as parsed dicts."""
        from .database import SessionLocal, Event
        import json
        from datetime import datetime, timedelta
        db = SessionLocal()
        try:
            last_event = db.query(Event).filter(Event.event_type == "auth").order_by(Event.id.desc()).first()
            if not last_event:
                return []
            
            cutoff = last_event.timestamp - timedelta(minutes=window_minutes)
            rows = db.query(Event).filter(
                Event.event_type == "auth",
                Event.timestamp >= cutoff
            ).all()
            events = []
            for row in rows:
                try:
                    data = row.raw_data if isinstance(row.raw_data, dict) else json.loads(row.raw_data or '{}')
                    data['_agent_id'] = row.agent_id
                    data['_ts'] = row.timestamp
                    events.append(data)
                except Exception:
                    pass
            return events
        finally:
            db.close()

    def rule_pth001_network_logon_ntlm(self):
        """
        PTH-001: Pass-the-Hash Detection.
        Network logon (type 3) using NTLM from a non-local source IP.
        logon_type=3 + NTLM + remote source = hash replay, not real password.
        """
        events = self._get_recent_auth_events(window_minutes=5)
        alerts = []
        seen = set()
        for e in events:
            eid = e.get('event_id')
            logon_type = e.get('logon_type')
            auth_pkg = str(e.get('authentication_package', '')).upper()
            src_ip = e.get('ip_address', '')
            user = e.get('target_user_name', '')
            if eid == 4624 and logon_type == 3 and 'NTLM' in auth_pkg:
                if src_ip and src_ip not in ('', '-', '127.0.0.1', '::1', 'LOCAL'):
                    key = f"pth001-{src_ip}-{user}"
                    if key not in seen:
                        seen.add(key)
                        alerts.append(
                            f"PTH-001 [CRITICAL]: Pass-the-Hash suspected — "
                            f"NTLM network logon (type 3) by '{user}' from {src_ip}. "
                            f"NTLM on network logon = hash replay, not real password. "
                            f"[MITRE T1550.002]"
                        )
        return alerts

    def rule_pth002_admin_share_ntlm(self):
        """
        PTH-002: Admin Share access via NTLM (ADMIN$, C$, IPC$).
        Common post-PtH lateral movement pattern.
        """
        events = self._get_recent_auth_events(window_minutes=5)
        alerts = []
        seen = set()
        ADMIN_SHARES = {'ADMIN$', 'C$', 'IPC$', 'D$', 'E$'}
        for e in events:
            eid = e.get('event_id')
            logon_type = e.get('logon_type')
            auth_pkg = str(e.get('authentication_package', '')).upper()
            user = e.get('target_user_name', '')
            share = str(e.get('share_name', '') or e.get('object_name', '')).upper().strip('\\').strip('/')
            src_ip = e.get('ip_address', '')
            if eid == 4624 and logon_type == 3 and 'NTLM' in auth_pkg:
                if any(admin_share in share for admin_share in ADMIN_SHARES):
                    key = f"pth002-{src_ip}-{user}-{share}"
                    if key not in seen:
                        seen.add(key)
                        alerts.append(
                            f"PTH-002 [CRITICAL]: Admin share '{share}' via NTLM by '{user}' "
                            f"from {src_ip}. Post-PtH lateral movement. [MITRE T1550.002]"
                        )
        return alerts

    def rule_ptt001_kerberos_ticket_anomaly(self):
        """
        PTT-001: Pass-the-Ticket - RC4-encrypted Kerberos ticket (Event 4769).
        RC4 (0x17) tickets are the attacker's preferred format for stolen/forged tickets.
        """
        events = self._get_recent_auth_events(window_minutes=15)
        alerts = []
        seen = set()
        for e in events:
            eid = e.get('event_id')
            ticket_encryption = str(e.get('ticket_encryption_type', '')).lower()
            user = e.get('target_user_name', '')
            src_ip = e.get('ip_address', '')
            failure_code = str(e.get('failure_code', '0x0')).lower()
            if eid == 4769 and ('0x17' in ticket_encryption or ticket_encryption == '23'):
                if failure_code in ('0x0', '0', '') and src_ip not in ('', '-', '127.0.0.1'):
                    key = f"ptt001-{src_ip}-{user}"
                    if key not in seen:
                        seen.add(key)
                        alerts.append(
                            f"PTT-001 [CRITICAL]: RC4 Kerberos ticket by '{user}' from {src_ip}. "
                            f"RC4 downgrade = Pass-the-Ticket indicator. [MITRE T1550.003]"
                        )
        return alerts

    def rule_ptt002_golden_ticket(self):
        """
        PTT-002: Golden Ticket - non-standard user with both 4769 and 4672 in 5 minutes.
        """
        events = self._get_recent_auth_events(window_minutes=5)
        users_4672 = set()
        users_4769 = set()
        for e in events:
            eid = e.get('event_id')
            user = e.get('target_user_name', '').lower()
            if eid == 4672 and user:
                users_4672.add(user)
            if eid == 4769 and user:
                users_4769.add(user)
        privileged = ['admin', 'administrator', 'domain admin', 'krbtgt', 'system']
        alerts = []
        for user in users_4672 & users_4769:
            if not any(p in user for p in privileged):
                alerts.append(
                    f"PTT-002 [CRITICAL]: Non-admin '{user}' has Kerberos ticket (4769) + "
                    f"special privileges (4672) simultaneously. Golden Ticket pattern. "
                    f"[MITRE T1558.001]"
                )
        return alerts

    # ===========================================================================
    # ADVANCED RULES — Brute Force
    # ===========================================================================

    def rule_bf001_password_spray(self):
        """
        BF-001: Password Spray - same source failing against many different accounts (EventID 4625).
        """
        events = self._get_recent_auth_events(window_minutes=10)
        failures_by_src = defaultdict(set)
        for e in events:
            eid = e.get('event_id')
            src_ip = e.get('ip_address', '')
            user = e.get('target_user_name', '')
            if eid == 4625 and src_ip and user:
                failures_by_src[src_ip].add(user)
        alerts = []
        seen = set()
        for src_ip, users in failures_by_src.items():
            if len(users) >= 5:
                key = f"bf001-{src_ip}"
                if key not in seen:
                    seen.add(key)
                    sample = ', '.join(list(users)[:3]) + ('...' if len(users) > 3 else '')
                    alerts.append(
                        f"BF-001 [HIGH]: Password spray from {src_ip} — "
                        f"{len(users)} unique accounts targeted ({sample}) in 10 min. "
                        f"[MITRE T1110.003]"
                    )
        return alerts

    def rule_bf002_account_lockout_spike(self):
        """
        BF-002: Account lockout spike (EventID 4740) - multiple lockouts = active brute force.
        """
        events = self._get_recent_auth_events(window_minutes=30)
        lockouts_by_src = defaultdict(set)
        for e in events:
            eid = e.get('event_id')
            user = e.get('target_user_name', '')
            src = e.get('caller_computer_name', '') or e.get('ip_address', 'unknown')
            if eid == 4740 and user:
                lockouts_by_src[src].add(user)
        alerts = []
        seen = set()
        for src, users in lockouts_by_src.items():
            if len(users) >= 3:
                key = f"bf002-{src}"
                if key not in seen:
                    seen.add(key)
                    alerts.append(
                        f"BF-002 [HIGH]: {len(users)} accounts locked out from '{src}': "
                        f"{', '.join(list(users)[:5])}. Brute force in progress. "
                        f"[MITRE T1110.001]"
                    )
        return alerts

    def rule_bf003_rdp_brute_force(self):
        """
        BF-003: RDP Brute Force - Event 4625 with logon_type=10 (RemoteInteractive = RDP).
        """
        events = self._get_recent_auth_events(window_minutes=5)
        rdp_failures = defaultdict(int)
        for e in events:
            eid = e.get('event_id')
            logon_type = e.get('logon_type')
            src_ip = e.get('ip_address', '')
            if eid == 4625 and logon_type == 10 and src_ip:
                rdp_failures[src_ip] += 1
        alerts = []
        seen = set()
        for src_ip, count in rdp_failures.items():
            if count >= 10:
                key = f"bf003-{src_ip}"
                if key not in seen:
                    seen.add(key)
                    alerts.append(
                        f"BF-003 [HIGH]: RDP brute-force — {count} failed RDP logons from "
                        f"{src_ip} in 5 min. [MITRE T1110.001 / T1021.001]"
                    )
        return alerts

    # ===========================================================================
    # ADVANCED RULES — Privilege Escalation
    # ===========================================================================

    def rule_pe001_special_privileges_sequence(self):
        """
        PE-001: Event 4624 (logon) immediately followed by 4672 (special privileges) for non-baseline user.
        """
        events = self._get_recent_auth_events(window_minutes=10)
        SYSTEM_ACCOUNTS = {'system', 'local service', 'network service', 'administrator', 'admin', ''}
        logon_users = {}
        privilege_users = set()
        for e in events:
            eid = e.get('event_id')
            user = (e.get('target_user_name') or e.get('subject_user_name') or '').lower().strip()
            if eid == 4624 and user and user not in SYSTEM_ACCOUNTS:
                logon_users[user] = e.get('_ts') or datetime.utcnow()
            if eid == 4672 and user:
                privilege_users.add(user)
        alerts = []
        seen = set()
        for user in privilege_users:
            if user not in SYSTEM_ACCOUNTS and user in logon_users:
                key = f"pe001-{user}"
                if key not in seen:
                    seen.add(key)
                    alerts.append(
                        f"PE-001 [HIGH]: Privilege escalation — '{user}' logged on (4624) then "
                        f"received special privileges (4672). Non-baseline elevated access. "
                        f"[MITRE T1078.002]"
                    )
        return alerts

    def rule_pe002_explicit_credential_usage(self):
        """
        PE-002: EventID 4648 - explicit credentials used while already logged in (runas / PtH).
        """
        events = self._get_recent_auth_events(window_minutes=10)
        alerts = []
        seen = set()
        SKIP = {'', '-', 'system', 'local service', 'network service'}
        for e in events:
            eid = e.get('event_id')
            subj = (e.get('subject_user_name') or '').lower()
            target = (e.get('target_user_name') or '').lower()
            machine = e.get('target_server_name') or e.get('target_machine') or ''
            if eid == 4648 and subj not in SKIP and target not in SKIP and subj != target and machine:
                key = f"pe002-{subj}-{target}-{machine}"
                if key not in seen:
                    seen.add(key)
                    alerts.append(
                        f"PE-002 [HIGH]: Explicit credential use — '{subj}' used '{target}' "
                        f"credentials to access '{machine}'. Runas/PtH/over-pass-the-hash. "
                        f"[MITRE T1134.003]"
                    )
        return alerts

    def rule_pe003_lsass_access(self):
        """
        PE-003: LSASS Process Access (Credential Dumping).
        Sysmon Event 10 target = lsass.exe or agent reporting lsass in target_process_name.
        """
        events = self._get_recent_auth_events(window_minutes=5)
        alerts = []
        seen = set()
        for e in events:
            target_proc = str(e.get('target_process_name', '') or '').lower()
            source_proc = str(e.get('source_process_name', '') or e.get('process_name', '')).lower()
            access_rights = str(e.get('access_rights', '') or '').lower()
            agent_id = e.get('_agent_id', '')
            if 'lsass' in target_proc and source_proc not in ('', 'lsass.exe', 'system'):
                key = f"pe003-{agent_id}-{source_proc}"
                if key not in seen:
                    seen.add(key)
                    alerts.append(
                        f"PE-003 [CRITICAL]: LSASS access by '{source_proc}' "
                        f"(rights: '{access_rights or 'unknown'}'). "
                        f"Credential dumping (Mimikatz/procdump pattern). [MITRE T1003.001]"
                    )
        return alerts

    # ===========================================================================
    # ADVANCED RULES — Persistence & Execution
    # ===========================================================================

    def rule_exec001_scheduled_task(self):
        """EXEC-001: New scheduled task created (EventID 4698) - persistence/lateral execution."""
        events = self._get_recent_auth_events(window_minutes=30)
        alerts = []
        seen = set()
        for e in events:
            eid = e.get('event_id')
            task_name = e.get('task_name') or e.get('target_object', '')
            user = e.get('subject_user_name') or e.get('target_user_name', '')
            agent_id = e.get('_agent_id', '')
            if eid == 4698 and task_name:
                key = f"exec001-{agent_id}-{task_name}"
                if key not in seen:
                    seen.add(key)
                    alerts.append(
                        f"EXEC-001 [HIGH]: Scheduled task created — '{task_name}' by '{user}'. "
                        f"Used for persistence and lateral execution. [MITRE T1053.005]"
                    )
        return alerts

    def rule_exec002_service_install(self):
        """EXEC-002: New service installed (EventID 7045) - persistence indicator."""
        events = self._get_recent_auth_events(window_minutes=30)
        alerts = []
        seen = set()
        BENIGN = {'windows update', 'wuauserv', 'bits', 'spooler', 'winrm', 'w32tm'}
        SUSPICIOUS = ['psexe', 'remcom', 'paexec', 'winexe', 'smbexec', 'meterpreter', 'beacon']
        for e in events:
            eid = e.get('event_id')
            svc_name = str(e.get('service_name') or e.get('param1', '')).lower()
            svc_file = str(e.get('service_file_name') or e.get('image_path', '')).lower()
            agent_id = e.get('_agent_id', '')
            if eid == 7045 and svc_name and svc_name not in BENIGN:
                is_suspicious = any(p in svc_name or p in svc_file for p in SUSPICIOUS)
                key = f"exec002-{agent_id}-{svc_name}"
                if key not in seen:
                    seen.add(key)
                    sev = "CRITICAL" if is_suspicious else "HIGH"
                    alerts.append(
                        f"EXEC-002 [{sev}]: Service installed — '{svc_name}' (image: '{svc_file}'). "
                        f"{'Matches known attack tool.' if is_suspicious else 'Unexpected service.'} "
                        f"[MITRE T1543.003]"
                    )
        return alerts

    def rule_exec003_wmi_remote(self):
        """EXEC-003: WMI remote execution - wmiprvse.exe spawning suspicious children."""
        events = self._get_recent_auth_events(window_minutes=15)
        alerts = []
        seen = set()
        SUSPICIOUS = {'cmd.exe', 'powershell.exe', 'mshta.exe', 'wscript.exe', 'cscript.exe',
                      'certutil.exe', 'regsvr32.exe', 'rundll32.exe', 'bitsadmin.exe'}
        for e in events:
            parent = str(e.get('parent_process_name', '') or '').lower()
            proc = str(e.get('process_name', '') or '').lower()
            src_ip = e.get('ip_address', '')
            agent_id = e.get('_agent_id', '')
            if 'wmiprvse' in parent and any(s in proc for s in SUSPICIOUS):
                key = f"exec003-{agent_id}-{proc}"
                if key not in seen:
                    seen.add(key)
                    alerts.append(
                        f"EXEC-003 [CRITICAL]: WMI remote execution — '{proc}' by wmiprvse "
                        f"from '{src_ip or 'unknown'}'. Fileless lateral movement. [MITRE T1047]"
                    )
        return alerts

    def rule_exec004_powershell_remoting(self):
        """EXEC-004: PowerShell Remoting (WinRM) - wsmprovhost.exe = incoming PSRemote session."""
        events = self._get_recent_auth_events(window_minutes=15)
        alerts = []
        seen = set()
        for e in events:
            proc = str(e.get('process_name', '') or '').lower()
            user = e.get('target_user_name', '')
            src_ip = e.get('ip_address', '')
            agent_id = e.get('_agent_id', '')
            if 'wsmprovhost' in proc:
                key = f"exec004-{agent_id}-{src_ip}"
                if key not in seen:
                    seen.add(key)
                    alerts.append(
                        f"EXEC-004 [HIGH]: PowerShell Remoting (WinRM) — '{user}' from "
                        f"{src_ip or 'unknown'}. Incoming PSRemoting = lateral command execution. "
                        f"[MITRE T1021.006]"
                    )
        return alerts

    def rule_exec005_psexec_pattern(self):
        """EXEC-005: PsExec/remote admin tool - PSEXESVC or known lateral exec service names."""
        events = self._get_recent_auth_events(window_minutes=15)
        alerts = []
        seen = set()
        PSEXEC_INDICATORS = ['psexesvc', 'paexec', 'remcom', 'winexesvc', 'smbexec']
        for e in events:
            svc_name = str(e.get('service_name') or e.get('param1', '')).lower()
            svc_file = str(e.get('service_file_name') or '').lower()
            agent_id = e.get('_agent_id', '')
            if any(p in svc_name or p in svc_file for p in PSEXEC_INDICATORS):
                key = f"exec005-{agent_id}-{svc_name}"
                if key not in seen:
                    seen.add(key)
                    alerts.append(
                        f"EXEC-005 [CRITICAL]: PsExec detected — service '{svc_name}' "
                        f"(image: '{svc_file}'). Remote admin tool used for lateral movement. "
                        f"[MITRE T1570 / T1021.002]"
                    )
        return alerts

    # ===========================================================================
    # ADVANCED RULES — Kerberos Attacks
    # ===========================================================================

    def rule_kerb001_kerberoasting(self):
        """
        KERB-001: Kerberoasting - multiple RC4 service ticket requests (Event 4769) by same user.
        RC4-encrypted tickets are crackable offline (hashcat -m 13100).
        """
        events = self._get_recent_auth_events(window_minutes=5)
        rc4_by_user = defaultdict(list)
        for e in events:
            eid = e.get('event_id')
            ticket_type = str(e.get('ticket_encryption_type', '')).lower()
            user = e.get('target_user_name', '')
            spn = e.get('service_name') or e.get('target_machine', '')
            if eid == 4769 and ('0x17' in ticket_type or ticket_type == '23') and user and spn:
                rc4_by_user[user].append(spn)
        alerts = []
        seen = set()
        for user, spns in rc4_by_user.items():
            if len(spns) >= 3:
                key = f"kerb001-{user}"
                if key not in seen:
                    seen.add(key)
                    alerts.append(
                        f"KERB-001 [CRITICAL]: Kerberoasting — '{user}' requested RC4 tickets for "
                        f"{len(spns)} SPNs: {', '.join(spns[:3])}{'...' if len(spns) > 3 else ''}. "
                        f"Crackable offline. [MITRE T1558.003]"
                    )
        return alerts

    def rule_kerb002_asrep_roasting(self):
        """
        KERB-002: AS-REP Roasting - TGT requests for multiple accounts from same source (Event 4768).
        """
        events = self._get_recent_auth_events(window_minutes=10)
        tgt_by_src = defaultdict(set)
        for e in events:
            eid = e.get('event_id')
            user = e.get('target_user_name', '')
            src_ip = e.get('ip_address', '')
            failure_code = str(e.get('failure_code', '')).lower()
            if eid == 4768 and user and src_ip and failure_code in ('0x0', '0', ''):
                tgt_by_src[src_ip].add(user)
        alerts = []
        seen = set()
        for src_ip, users in tgt_by_src.items():
            if len(users) >= 2:
                key = f"kerb002-{src_ip}"
                if key not in seen:
                    seen.add(key)
                    alerts.append(
                        f"KERB-002 [HIGH]: AS-REP Roasting — {len(users)} TGT requests from "
                        f"{src_ip}: {', '.join(list(users)[:3])}. [MITRE T1558.004]"
                    )
        return alerts

    def rule_kerb003_dcsync(self):
        """
        KERB-003: DCSync - Event 4662 with DS-Replication access rights from non-DC host.
        Extracts ALL domain password hashes without touching LSASS.
        """
        events = self._get_recent_auth_events(window_minutes=10)
        alerts = []
        seen = set()
        REPLICATION_MASKS = {'0x100', '0x40000', '1131f70', '1131f72'}
        for e in events:
            eid = e.get('event_id')
            access_mask = str(e.get('access_mask', '')).lower()
            obj_type = str(e.get('object_type', '')).lower()
            user = e.get('subject_user_name', '') or e.get('target_user_name', '')
            if eid == 4662 and 'domaindns' in obj_type:
                if any(mask in access_mask for mask in REPLICATION_MASKS):
                    key = f"kerb003-{user}"
                    if key not in seen:
                        seen.add(key)
                        alerts.append(
                            f"KERB-003 [CRITICAL]: DCSync — '{user}' requested domain replication "
                            f"(mask: {access_mask}). ALL domain hashes exposed. "
                            f"IMMEDIATE ACTION REQUIRED. [MITRE T1003.006]"
                        )
        return alerts

    # ===========================================================================
    # ADVANCED RULES — Reconnaissance
    # ===========================================================================

    def rule_recon001_ldap_enum(self):
        """RECON-001: LDAP Enumeration - excessive LDAP connections to port 389/636/3268."""
        from .database import SessionLocal, Event
        import json
        db = SessionLocal()
        try:
            cutoff = datetime.utcnow() - timedelta(minutes=5)
            rows = db.query(Event).filter(
                Event.event_type == "network_snapshot",
                Event.timestamp >= cutoff
            ).all()
            ldap_by_agent = defaultdict(int)
            for row in rows:
                try:
                    data = row.raw_data if isinstance(row.raw_data, dict) else json.loads(row.raw_data or '{}')
                    conns = data if isinstance(data, list) else []
                    for conn in conns:
                        raddr = str(conn.get('raddr', ''))
                        if ':389' in raddr or ':636' in raddr or ':3268' in raddr:
                            ldap_by_agent[row.agent_id] += 1
                except Exception:
                    pass
            alerts = []
            seen = set()
            for agent_id, count in ldap_by_agent.items():
                if count >= 50:
                    key = f"recon001-{agent_id}"
                    if key not in seen:
                        seen.add(key)
                        alerts.append(
                            f"RECON-001 [MEDIUM]: LDAP enumeration — '{agent_id}' made {count} "
                            f"LDAP connections in 5 min. AD enumeration suspected. "
                            f"[MITRE T1018 / T1087]"
                        )
            return alerts
        finally:
            db.close()

    def rule_recon002_smb_null_session(self):
        """RECON-002: SMB Null Session - ANONYMOUS LOGON to IPC$ for share enumeration."""
        events = self._get_recent_auth_events(window_minutes=10)
        alerts = []
        seen = set()
        for e in events:
            eid = e.get('event_id')
            user = (e.get('target_user_name') or '').strip().upper()
            logon_type = e.get('logon_type')
            src_ip = e.get('ip_address', '')
            if eid == 4624 and user == 'ANONYMOUS LOGON' and logon_type == 3:
                key = f"recon002-{src_ip}"
                if key not in seen:
                    seen.add(key)
                    alerts.append(
                        f"RECON-002 [MEDIUM]: SMB null session from {src_ip}. "
                        f"Anonymous IPC$ = share/user enumeration without credentials. "
                        f"[MITRE T1135 / T1087]"
                    )
        return alerts

    def rule_recon003_port_scan(self):
        """RECON-003: Port scan - source connecting to many unique ports on same remote host."""
        from .database import SessionLocal, Event
        import json
        db = SessionLocal()
        try:
            cutoff = datetime.utcnow() - timedelta(minutes=2)
            rows = db.query(Event).filter(
                Event.event_type == "network_snapshot",
                Event.timestamp >= cutoff
            ).all()
            port_map = defaultdict(set)
            for row in rows:
                try:
                    data = row.raw_data if isinstance(row.raw_data, dict) else json.loads(row.raw_data or '{}')
                    conns = data if isinstance(data, list) else []
                    for conn in conns:
                        raddr = str(conn.get('raddr', ''))
                        if raddr and ':' in raddr:
                            parts = raddr.rsplit(':', 1)
                            remote_ip = parts[0]
                            port = parts[1] if len(parts) > 1 else ''
                            if port.isdigit():
                                port_map[(row.agent_id, remote_ip)].add(int(port))
                except Exception:
                    pass
            alerts = []
            seen = set()
            for (agent_id, remote_ip), ports in port_map.items():
                if len(ports) >= 20:
                    key = f"recon003-{agent_id}-{remote_ip}"
                    if key not in seen:
                        seen.add(key)
                        alerts.append(
                            f"RECON-003 [MEDIUM]: Port scan — '{agent_id}' contacted {len(ports)} "
                            f"unique ports on {remote_ip} in 2 min. [MITRE T1046]"
                        )
            return alerts
        finally:
            db.close()

    # ===========================================================================
    # ADVANCED RULES — Composite Attack Chains
    # ===========================================================================

    def rule_hc001_spray_pivot_dc_chain(self, prior_alerts):
        """HC-001: Full attack chain - Password Spray + Lateral Movement + DC Access."""
        txt = ' '.join(prior_alerts)
        has_spray  = 'BF-001' in txt
        has_pivot  = any(r in txt for r in ['PV-001', 'PV-003', 'PV-010'])
        has_dc     = any(r in txt for r in ['DC-001', 'DC-003'])
        if has_spray and has_pivot and has_dc:
            return [
                "HC-001 [CRITICAL]: FULL ATTACK CHAIN — Password Spray + Lateral Movement + "
                "DC Access detected. Complete network compromise. "
                "IMMEDIATE INCIDENT RESPONSE REQUIRED. [MITRE T1110 + T1021 + T1078]"
            ]
        return []

    def rule_hc003_dump_then_lateral(self, prior_alerts):
        """HC-003: LSASS credential dump followed by lateral movement using stolen hashes."""
        txt = ' '.join(prior_alerts)
        has_dump    = 'PE-003' in txt
        has_lateral = any(r in txt for r in ['PTH-001', 'PTH-002', 'PV-001', 'PV-004'])
        if has_dump and has_lateral:
            return [
                "HC-003 [CRITICAL]: Credential dump + lateral movement chain. "
                "LSASS accessed then hashes used for lateral movement. "
                "Force domain-wide password reset. [MITRE T1003 + T1550.002]"
            ]
        return []

    def rule_hc004_kerberoast_then_lateral(self, prior_alerts):
        """HC-004: Kerberoasting followed by lateral movement with cracked service account credentials."""
        txt = ' '.join(prior_alerts)
        has_kerb    = 'KERB-001' in txt
        has_lateral = any(r in txt for r in ['CR-001', 'PTT-001', 'PV-001'])
        if has_kerb and has_lateral:
            return [
                "HC-004 [CRITICAL]: Kerberoasting + lateral movement chain. "
                "Service account credentials cracked and used for movement. "
                "Rotate all service account passwords. [MITRE T1558.003 + T1021]"
            ]
        return []
