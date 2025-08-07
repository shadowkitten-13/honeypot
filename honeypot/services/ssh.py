# SSH Service
from ..logger import Logger

class SSHServer:
    
    def __init__(self, host: str = "0.0.0.0", port: int = 22):
        self.host = host
        self.port = port
        self.running = False
        self.logger = Logger("ssh_service")
    
    def start(self):
        """Start the SSH service."""
        self.logger.info(f"SSH service placeholder started on {self.host}:{self.port}")
        self.running = True
    
    def stop(self):
        """Stop the SSH service."""
        self.logger.info("SSH service placeholder stopped")
        self.running = False
    
    def get_status(self):
        """Get service status."""
        return {
            "running": self.running,
            "host": self.host,
            "port": self.port
        } 