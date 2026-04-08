import logging
import subprocess
import uuid

logger = logging.getLogger("LinuxEnforcer")

class LinuxEnforcer:
    def __init__(self):
        self.applied_rules = {}  # Track rule names for rollback
    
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
        Isolates the host by blocking lateral movement protocols using iptables.
        """
        try:
            logger.warning(f"QUARANTINE TRIGGERED: {reason}")
            
            rule_ids = []
            base_id = str(uuid.uuid4())[:8]
            
            # Use iptables to block SMB (445), SSH (22), and RDP (3389)
            # -w waits for the lock if multiple rules are added simultaneously
            rules = [
                {
                    "name": f"LM_Block_SMB_In_{base_id}",
                    "cmd": "sudo iptables -w -I INPUT -p tcp --dport 445 -j DROP"
                },
                {
                    "name": f"LM_Block_SSH_In_{base_id}",
                    "cmd": "sudo iptables -w -I INPUT -p tcp --dport 22 -j DROP"
                },
                {
                    "name": f"LM_Block_RDP_In_{base_id}",
                    "cmd": "sudo iptables -w -I INPUT -p tcp --dport 3389 -j DROP"
                }
            ]
            
            for rule in rules:
                subprocess.run(rule["cmd"], shell=True, check=True)
                rule_ids.append(rule["name"])
                logger.info(f"Applied iptables rule: {rule['name']}")
            
            self.applied_rules[base_id] = rule_ids
            
            logger.info(f"Quarantine iptables rules applied successfully. Base ID: {base_id}")
            return {"success": True, "rule_ids": rule_ids, "base_id": base_id}
        except Exception as e:
            logger.error(f"Failed to apply quarantine: {e}")
            return {"success": False, "error": str(e)}

    def block_ip(self, ip_address):
        try:
            rule_id = f"LM_Block_IP_{ip_address.replace('.', '_')}"
            cmd = f"sudo iptables -w -I INPUT -s {ip_address} -j DROP"
            subprocess.run(cmd, shell=True, check=True)
            logger.info(f"Blocked IP {ip_address}")
            return {"success": True, "rule_ids": [rule_id]}
        except Exception as e:
            logger.error(f"Failed to block IP: {e}")
            return {"success": False, "error": str(e)}

    def rollback_command(self, command_type: str, params: dict):
        logger.warning("Rollback not yet implemented for iptables")
        return {"success": False, "error": "Not implemented"}
