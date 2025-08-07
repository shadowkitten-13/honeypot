"""
Simple alert management for the honeypot system.
"""

import json
from datetime import datetime
from typing import Dict, Any, Optional

from .logger import Logger


class AlertManager:
    """Simple alert manager for honeypot events."""
    
    def __init__(self):
        self.logger = Logger("alert_manager")
        self.enabled = True
    
    async def send_connection_alert(self, source_ip: str, service: str, port: int):
        """Send alert for connection attempt."""
        if not self.enabled:
            return
        
        alert_data = {
            "type": "connection_attempt",
            "source_ip": source_ip,
            "service": service,
            "port": port,
            "timestamp": datetime.now().isoformat(),
            "severity": "info"
        }
        
        self.logger.warning(f"Connection alert: {source_ip} -> {service}:{port}", **alert_data)
    
    async def send_authentication_alert(self, source_ip: str, service: str, 
                                      username: str, password: str, success: bool):
        """Send alert for authentication attempt."""
        if not self.enabled:
            return
        
        alert_data = {
            "type": "authentication_attempt",
            "source_ip": source_ip,
            "service": service,
            "username": username,
            "password": password,
            "success": success,
            "timestamp": datetime.now().isoformat(),
            "severity": "warning" if success else "info"
        }
        
        self.logger.warning(f"Auth alert: {source_ip} -> {service} ({username})", **alert_data)
    
    async def send_command_alert(self, source_ip: str, service: str, command: str):
        """Send alert for command execution."""
        if not self.enabled:
            return
        
        alert_data = {
            "type": "command_execution",
            "source_ip": source_ip,
            "service": service,
            "command": command,
            "timestamp": datetime.now().isoformat(),
            "severity": "info"
        }
        
        self.logger.info(f"Command alert: {source_ip} -> {service} ({command})", **alert_data)


# Global alert manager instance
_alert_manager = None


def get_alert_manager() -> AlertManager:
    """Get the global alert manager instance."""
    global _alert_manager
    if _alert_manager is None:
        _alert_manager = AlertManager()
    return _alert_manager 