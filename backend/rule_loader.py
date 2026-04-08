import yaml
import logging
from pathlib import Path
from typing import Dict, List, Any, Optional
from datetime import datetime, time as datetime_time
import ipaddress

logger = logging.getLogger("RuleLoader")

class RuleLoader:
    """
    Loads and validates detection rules from YAML configuration.
    Provides dynamic rule management without code changes.
    """
    
    def __init__(self, config_path: str = "backend/detection_rules.yaml"):
        self.config_path = Path(config_path)
        self.rules = []
        self.allowlists = {}
        self.engine_config = {}
        self.load_rules()
    
    def load_rules(self):
        """Load rules from YAML file."""
        try:
            if not self.config_path.exists():
                logger.error(f"Rule config not found: {self.config_path}")
                return
            
            with open(self.config_path, 'r') as f:
                config = yaml.safe_load(f)
            
            # Load rules
            self.rules = [rule for rule in config.get('rules', []) if rule.get('enabled', True)]
            logger.info(f"Loaded {len(self.rules)} enabled rules")
            
            # Load allowlists
            self.allowlists = config.get('allowlists', {})
            logger.info(f"Loaded allowlists: {len(self.allowlists.get('jump_hosts', []))} jump hosts, "
                       f"{len(self.allowlists.get('privileged_users', []))} privileged users")
            
            # Load engine config
            self.engine_config = config.get('engine_config', {})
            
        except Exception as e:
            logger.error(f"Failed to load rules: {e}")
            self.rules = []
    
    def get_rules_by_category(self, category: str) -> List[Dict]:
        """Get all rules for a specific category."""
        return [r for r in self.rules if r.get('category') == category]
    
    def get_rule_by_id(self, rule_id: str) -> Optional[Dict]:
        """Get a specific rule by ID."""
        for rule in self.rules:
            if rule.get('rule_id') == rule_id:
                return rule
        return None
    
    def is_allowlisted_host(self, hostname: str = None, ip: str = None) -> bool:
        """Check if a host is in any allowlist."""
        # Check jump hosts
        for jh in self.allowlists.get('jump_hosts', []):
            if hostname and jh.get('hostname') == hostname:
                return True
            if ip and jh.get('ip') == ip:
                return True
        
        # Check backup servers
        for bs in self.allowlists.get('backup_servers', []):
            if hostname and bs.get('hostname') == hostname:
                return True
            if ip and bs.get('ip') == ip:
                return True
        
        # Check scanners
        for sc in self.allowlists.get('scanners', []):
            if hostname and sc.get('hostname') == hostname:
                return True
            if ip and sc.get('ip') == ip:
                return True
        
        return False
    
    def is_allowlisted_user(self, username: str) -> bool:
        """Check if a user is in privileged allowlist."""
        for user in self.allowlists.get('privileged_users', []):
            if user.get('username') == username:
                return True
        return False
    
    def is_maintenance_window(self, check_time: datetime = None) -> bool:
        """Check if current time is within a maintenance window."""
        if check_time is None:
            check_time = datetime.utcnow()
        
        for window in self.allowlists.get('maintenance_windows', []):
            # Check day of week
            days = window.get('days', [])
            current_day = check_time.strftime('%A')
            
            if current_day in days or 'all' in days:
                # Check time range
                start_str = window.get('start_time', '00:00')
                end_str = window.get('end_time', '23:59')
                
                start_time = datetime_time(*map(int, start_str.split(':')))
                end_time = datetime_time(*map(int, end_str.split(':')))
                current_time = check_time.time()
                
                if start_time <= current_time <= end_time:
                    logger.info(f"Maintenance window active: {window.get('name')}")
                    return True
        
        return False
    
    def check_subnet_match(self, ip: str, subnet_list: List[str]) -> bool:
        """Check if IP matches any subnet in list."""
        try:
            ip_obj = ipaddress.ip_address(ip)
            for subnet_str in subnet_list:
                network = ipaddress.ip_network(subnet_str, strict=False)
                if ip_obj in network:
                    return True
        except ValueError:
            pass
        return False
    
    def get_host_type(self, hostname: str) -> str:
        """Determine host type from hostname."""
        hostname_upper = hostname.upper()
        
        if 'DC' in hostname_upper or 'DOMAIN' in hostname_upper:
            return 'domain_controller'
        elif 'WORKSTATION' in hostname_upper or 'DESKTOP' in hostname_upper or 'WKS' in hostname_upper:
            return 'workstation'
        elif 'SERVER' in hostname_upper or 'SRV' in hostname_upper or 'SVR' in hostname_upper:
            return 'server'
        else:
            return 'unknown'
    
    def reload_rules(self):
        """Reload rules from file without restart."""
        logger.info("Reloading detection rules...")
        self.load_rules()
    
    def get_enabled_rule_count(self) -> int:
        """Get count of enabled rules."""
        return len(self.rules)
    
    def get_rule_summary(self) -> Dict[str, Any]:
        """Get summary statistics of loaded rules."""
        summary = {
            'total_rules': len(self.rules),
            'by_category': {},
            'by_severity': {},
            'allowlist_stats': {
                'jump_hosts': len(self.allowlists.get('jump_hosts', [])),
                'backup_servers': len(self.allowlists.get('backup_servers', [])),
                'privileged_users': len(self.allowlists.get('privileged_users', [])),
                'maintenance_windows': len(self.allowlists.get('maintenance_windows', []))
            }
        }
        
        for rule in self.rules:
            # Count by category
            category = rule.get('category', 'unknown')
            summary['by_category'][category] = summary['by_category'].get(category, 0) + 1
            
            # Count by severity
            severity = rule.get('severity', 'unknown')
            summary['by_severity'][severity] = summary['by_severity'].get(severity, 0) + 1
        
        return summary
