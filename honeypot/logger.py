# Logging system for honeypot

import json
import logging
import os
from datetime import datetime
from pathlib import Path
from typing import Any, Dict, Optional


class Logger:
    """Logger class for honeypot system with JSON formatting."""
    
    def __init__(self, name: str = "honeypot"):
        self.name = name
        self.logger = self._setup_logger()
    
    def _setup_logger(self) -> logging.Logger:
        """Set up simple file logger."""
        # Create logs directory
        logs_dir = Path("logs")
        logs_dir.mkdir(exist_ok=True)
        
        # Create logger
        logger = logging.getLogger(self.name)
        logger.setLevel(logging.INFO)
        
        # Clear existing handlers
        logger.handlers.clear()
        
        # File handler for honeypot logs
        file_handler = logging.FileHandler(logs_dir / "honeypot.log")
        file_handler.setLevel(logging.INFO)
        
        # JSON formatter
        formatter = logging.Formatter('%(message)s')
        file_handler.setFormatter(formatter)
        logger.addHandler(file_handler)
        
        # Console handler
        console_handler = logging.StreamHandler()
        console_handler.setLevel(logging.INFO)
        console_formatter = logging.Formatter('%(asctime)s - %(name)s - %(levelname)s - %(message)s')
        console_handler.setFormatter(console_formatter)
        logger.addHandler(console_handler)
        
        return logger
    
    def _log_json(self, level: str, message: str, **kwargs):
        """Log message in JSON format."""
        log_data = {
            "timestamp": datetime.now().isoformat(),
            "level": level.upper(),
            "logger": self.name,
            "message": message,
            **kwargs
        }
        
        self.logger.info(json.dumps(log_data))
    
    def info(self, message: str, **kwargs):
        """Log info message."""
        self._log_json("info", message, **kwargs)
    
    def error(self, message: str, **kwargs):
        """Log error message."""
        self._log_json("error", message, **kwargs)
    
    def warning(self, message: str, **kwargs):
        """Log warning message."""
        self._log_json("warning", message, **kwargs)
    
    def debug(self, message: str, **kwargs):
        """Log debug message."""
        self._log_json("debug", message, **kwargs)
    
    def connection_attempt(self, source_ip: str, session_id: str, **kwargs):
        """Log connection attempt."""
        self._log_json("info", "Connection attempt", 
                      event_type="connection_attempt",
                      source_ip=source_ip,
                      session_id=session_id,
                      **kwargs)
    
    def authentication_attempt(self, source_ip: str, username: str, password: str, success: bool, **kwargs):
        """Log authentication attempt."""
        self._log_json("info", "Authentication attempt",
                      event_type="authentication_attempt",
                      source_ip=source_ip,
                      username=username,
                      password=password,
                      success=success,
                      **kwargs)
    
    def command_execution(self, source_ip: str, command: str, session_id: str, **kwargs):
        """Log command execution."""
        self._log_json("info", "Command executed",
                      event_type="command_execution",
                      source_ip=source_ip,
                      command=command,
                      session_id=session_id,
                      **kwargs)
    
    def file_upload_attempt(self, source_ip: str, filename: str, file_size: int, **kwargs):
        """Log file upload attempt."""
        self._log_json("warning", "File upload attempt",
                      event_type="file_upload_attempt",
                      source_ip=source_ip,
                      filename=filename,
                      file_size=file_size,
                      **kwargs)


# Convenience functions
def get_logger(name: str) -> Logger:
    """Get a logger instance."""
    return Logger(name)


def get_structured_logger(name: str) -> Logger:
    """Get a structured logger instance (alias for compatibility)."""
    return Logger(name)


def log_connection_attempt(source_ip: str, session_id: str, **kwargs):
    """Log connection attempt."""
    logger = Logger("honeypot")
    logger.connection_attempt(source_ip, session_id, **kwargs)


def log_authentication_attempt(source_ip: str, username: str, password: str, success: bool, **kwargs):
    """Log authentication attempt."""
    logger = Logger("honeypot")
    logger.authentication_attempt(source_ip, username, password, success, **kwargs)


def log_command_execution(source_ip: str, command: str, session_id: str, **kwargs):
    """Log command execution."""
    logger = Logger("honeypot")
    logger.command_execution(source_ip, command, session_id, **kwargs)


def log_file_upload_attempt(source_ip: str, filename: str, file_size: int, **kwargs):
    """Log file upload attempt."""
    logger = Logger("honeypot")
    logger.file_upload_attempt(source_ip, filename, file_size, **kwargs)