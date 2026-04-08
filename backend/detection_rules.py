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
        self.host_baseline = defaultdict(set)  # Track first-time access
    
    def process_events(self, events):
        """Builds graph from recent events."""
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

                if src and dst and user:
                    logger.info(f"[GRAPH] Adding edge: {src} -> {dst} (user: {user})")
                    self.graph.add_event(src, dst, user, ts, eid)
                else:
                    logger.warning(f"[GRAPH] Skipping event - missing fields: src={src}, dst={dst}, user={user}")
            
            self.graph.prune_old_events()
        finally:
            db.close()

    def run_rules(self):
        alerts = []
        
        # Run legacy hardcoded rules (backward compatibility)
        alerts.extend(self.rule_pv001_pivot())
        alerts.extend(self.rule_pv002_server_lateral())
        alerts.extend(self.rule_cr001_cred_reuse())
        
        # NEW: Simple rule for ANY lateral movement (works with any hostnames)
        alerts.extend(self.rule_any_lateral_movement())
        
        # Run dynamic rules (NEW - expanded set)
        alerts.extend(self.rule_pv003_direct_dc_access())
        alerts.extend(self.rule_pv004_auth_burst())
        alerts.extend(self.rule_pv005_connection_spike())
        alerts.extend(self.rule_pv006_offhours_admin())
        alerts.extend(self.rule_pv007_first_time_access())
        alerts.extend(self.rule_pv009_cross_subnet())
        
        # NEW: Extended SOC-grade rules
        alerts.extend(self.rule_pv010_multihop_pivot())
        alerts.extend(self.rule_cr002_impossible_travel())
        alerts.extend(self.rule_cr003_service_account_interactive())
        alerts.extend(self.rule_au003_simultaneous_usage())
        alerts.extend(self.rule_ctx003_non_jumphost_admin())
        alerts.extend(self.rule_dc001_multiple_hosts_to_dc())
        alerts.extend(self.rule_dc003_pivot_then_dc())
        alerts.extend(self.rule_hc002_composite_attack())
        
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
            # Collect all unique lateral movements
            movements = set()
            for u, v, data in self.graph.graph.edges(data=True):
                user = data.get("user", "unknown")
                movement = f"{u} → {v} (user: {user})"
                movements.add(movement)
            
            # Generate ONE summary alert for all lateral movements
            if movements:
                movement_list = ", ".join(list(movements)[:3])  # Show first 3
                if len(movements) > 3:
                    movement_list += f" and {len(movements) - 3} more"
                
                msg = f"LATERAL-MOVEMENT: Detected {len(movements)} lateral movement(s): {movement_list}"
                logger.info(f"[ANY-LATERAL] Generating summary alert for {len(movements)} movements")
                detected.append(msg)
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
