import logging
import subprocess
import uuid

logger = logging.getLogger("Enforcer")

class WindowsEnforcer:
    def __init__(self):
        self.applied_rules = {}  # Track rule IDs for rollback
    
    def execute(self, command_type: str, params: dict):
        logger.info(f"Executing command: {command_type} with {params}")
        
        if command_type == "QUARANTINE_HOST" or command_type == "ISOLATE":
            return self.quarantine_host(params.get("reason", "API User Requested Isolation"))
        elif command_type == "BLOCK_IP":
            return self.block_ip(params.get("ip"))
        elif command_type.startswith("ROLLBACK_"):
            return self.rollback_command(command_type, params)
        else:
            logger.warning(f"Unknown command type: {command_type}")
            return False

    def quarantine_host(self, reason):
        """
        Isolates the host by blocking lateral movement protocols.
        Tracks rule IDs for later removal.
        """
        try:
            logger.warning(f"QUARANTINE TRIGGERED: {reason}")
            
            # Generate unique rule names for tracking
            rule_ids = []
            base_id = str(uuid.uuid4())[:8]
            
            rules = [
                {
                    "name": f"LM_Block_SMB_In_{base_id}",
                    "cmd": f"netsh advfirewall firewall add rule name=\"LM_Block_SMB_In_{base_id}\" dir=in action=block protocol=TCP localport=445"
                },
                {
                    "name": f"LM_Block_SMB_Out_{base_id}",
                    "cmd": f"netsh advfirewall firewall add rule name=\"LM_Block_SMB_Out_{base_id}\" dir=out action=block protocol=TCP remoteport=445"
                },
                {
                    "name": f"LM_Block_RDP_In_{base_id}",
                    "cmd": f"netsh advfirewall firewall add rule name=\"LM_Block_RDP_In_{base_id}\" dir=in action=block protocol=TCP localport=3389"
                },
                {
                    "name": f"LM_Block_WinRM_In_{base_id}",
                    "cmd": f"netsh advfirewall firewall add rule name=\"LM_Block_WinRM_In_{base_id}\" dir=in action=block protocol=TCP localport=5985"
                },
                {
                    "name": f"LM_Block_PSRemote_{base_id}",
                    "cmd": f"netsh advfirewall firewall add rule name=\"LM_Block_PSRemote_{base_id}\" dir=in action=block protocol=TCP localport=5986"
                }
            ]
            
            for rule in rules:
                subprocess.run(rule["cmd"], shell=True, check=True)
                rule_ids.append(rule["name"])
                logger.info(f"Applied rule: {rule['name']}")
            
            # Store rule IDs for rollback
            self.applied_rules[base_id] = rule_ids
            
            logger.info(f"Quarantine rules applied successfully. Base ID: {base_id}")
            return {"success": True, "rule_ids": rule_ids, "base_id": base_id}
        except Exception as e:
            logger.error(f"Failed to apply quarantine: {e}")
            return {"success": False, "error": str(e)}

    def block_ip(self, ip_address):
        try:
            rule_id = f"LM_Block_IP_{ip_address.replace('.', '_')}"
            cmd = f"netsh advfirewall firewall add rule name=\"{rule_id}\" dir=in action=block remoteip={ip_address}"
            subprocess.run(cmd, shell=True, check=True)
            logger.info(f"Blocked IP {ip_address}")
            return {"success": True, "rule_ids": [rule_id]}
        except Exception as e:
            logger.error(f"Failed to block IP: {e}")
            return {"success": False, "error": str(e)}

    def rollback_command(self, command_type: str, params: dict):
        """
        Rollback a previous enforcement command by removing firewall rules.
        """
        try:
            rule_ids = params.get("rule_ids", [])
            logger.info(f"Rolling back command. Removing {len(rule_ids)} rules...")
            
            for rule_name in rule_ids:
                try:
                    cmd = f"netsh advfirewall firewall delete rule name=\"{rule_name}\""
                    subprocess.run(cmd, shell=True, check=True)
                    logger.info(f"Removed rule: {rule_name}")
                except Exception as e:
                    logger.warning(f"Failed to remove rule {rule_name}: {e}")
            
            logger.info(f"Rollback completed for {len(rule_ids)} rules")
            return {"success": True}
        except Exception as e:
            logger.error(f"Rollback failed: {e}")
            return {"success": False, "error": str(e)}
