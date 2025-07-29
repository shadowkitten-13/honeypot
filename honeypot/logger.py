"""
Advanced logging system for the honeypot with structured logging,
multiple formats, and comprehensive monitoring capabilities.
"""

import json
import logging
import logging.handlers
import sys
import time
from datetime import datetime
from pathlib import Path
from typing import Any, Dict, Optional, Union

import structlog
from pythonjsonlogger import jsonlogger

from .config import get_settings


class HoneypotJSONFormatter(jsonlogger.JsonFormatter):
    """Custom JSON formatter for honeypot logs."""
    
    def add_fields(self, log_record, record, message_dict):
        """Add custom fields to the log record."""
        super().add_fields(log_record, record, message_dict)
        
        # Add honeypot-specific fields
        log_record['timestamp'] = datetime.utcnow().isoformat()
        log_record['level'] = record.levelname
        log_record['logger'] = record.name
        
        # Add source information
        if hasattr(record, 'source_ip'):
            log_record['source_ip'] = record.source_ip
        if hasattr(record, 'service'):
            log_record['service'] = record.service
        if hasattr(record, 'session_id'):
            log_record['session_id'] = record.session_id
        if hasattr(record, 'command'):
            log_record['command'] = record.command
        if hasattr(record, 'payload'):
            log_record['payload'] = record.payload


class StructuredLogger:
    """Structured logger with advanced features for honeypot monitoring."""
    
    def __init__(self, name: str = "honeypot"):
        self.name = name
        self.settings = get_settings()
        self.logger = self._setup_logger()
        
    def _setup_logger(self) -> structlog.BoundLogger:
        """Set up structured logger with processors."""
        
        # Configure structlog
        structlog.configure(
            processors=[
                structlog.stdlib.filter_by_level,
                structlog.stdlib.add_logger_name,
                structlog.stdlib.add_log_level,
                structlog.stdlib.PositionalArgumentsFormatter(),
                structlog.processors.TimeStamper(fmt="iso"),
                structlog.processors.StackInfoRenderer(),
                structlog.processors.format_exc_info,
                structlog.processors.UnicodeDecoder(),
                structlog.processors.JSONRenderer()
            ],
            context_class=dict,
            logger_factory=structlog.stdlib.LoggerFactory(),
            wrapper_class=structlog.stdlib.BoundLogger,
            cache_logger_on_first_use=True,
        )
        
        return structlog.get_logger(self.name)
    
    def _add_context(self, **kwargs) -> structlog.BoundLogger:
        """Add context to the logger."""
        return self.logger.bind(**kwargs)
    
    def connection_attempt(self, source_ip: str, service: str, port: int, 
                          user_agent: Optional[str] = None, **kwargs):
        """Log a connection attempt."""
        context = {
            'event_type': 'connection_attempt',
            'source_ip': source_ip,
            'service': service,
            'port': port,
            'timestamp': datetime.utcnow().isoformat()
        }
        if user_agent:
            context['user_agent'] = user_agent
        context.update(kwargs)
        
        self.logger.info("Connection attempt detected", **context)
    
    def authentication_attempt(self, source_ip: str, service: str, 
                              username: str, password: str, success: bool, **kwargs):
        """Log an authentication attempt."""
        context = {
            'event_type': 'authentication_attempt',
            'source_ip': source_ip,
            'service': service,
            'username': username,
            'password': password,
            'success': success,
            'timestamp': datetime.utcnow().isoformat()
        }
        context.update(kwargs)
        
        level = 'warning' if success else 'info'
        getattr(self.logger, level)("Authentication attempt", **context)
    
    def command_execution(self, source_ip: str, service: str, command: str, 
                         session_id: str, **kwargs):
        """Log a command execution."""
        context = {
            'event_type': 'command_execution',
            'source_ip': source_ip,
            'service': service,
            'command': command,
            'session_id': session_id,
            'timestamp': datetime.utcnow().isoformat()
        }
        context.update(kwargs)
        
        self.logger.info("Command executed", **context)
    
    def file_upload(self, source_ip: str, service: str, filename: str, 
                   file_size: int, file_hash: str, **kwargs):
        """Log a file upload."""
        context = {
            'event_type': 'file_upload',
            'source_ip': source_ip,
            'service': service,
            'filename': filename,
            'file_size': file_size,
            'file_hash': file_hash,
            'timestamp': datetime.utcnow().isoformat()
        }
        context.update(kwargs)
        
        self.logger.warning("File upload detected", **context)
    
    def attack_detected(self, source_ip: str, service: str, attack_type: str, 
                       payload: str, severity: str = "medium", **kwargs):
        """Log an attack detection."""
        context = {
            'event_type': 'attack_detected',
            'source_ip': source_ip,
            'service': service,
            'attack_type': attack_type,
            'payload': payload,
            'severity': severity,
            'timestamp': datetime.utcnow().isoformat()
        }
        context.update(kwargs)
        
        self.logger.error("Attack detected", **context)
    
    def session_start(self, source_ip: str, service: str, session_id: str, **kwargs):
        """Log session start."""
        context = {
            'event_type': 'session_start',
            'source_ip': source_ip,
            'service': service,
            'session_id': session_id,
            'timestamp': datetime.utcnow().isoformat()
        }
        context.update(kwargs)
        
        self.logger.info("Session started", **context)
    
    def session_end(self, source_ip: str, service: str, session_id: str, 
                   duration: float, **kwargs):
        """Log session end."""
        context = {
            'event_type': 'session_end',
            'source_ip': source_ip,
            'service': service,
            'session_id': session_id,
            'duration': duration,
            'timestamp': datetime.utcnow().isoformat()
        }
        context.update(kwargs)
        
        self.logger.info("Session ended", **context)
    
    def system_event(self, event_type: str, message: str, **kwargs):
        """Log system events."""
        context = {
            'event_type': event_type,
            'message': message,
            'timestamp': datetime.utcnow().isoformat()
        }
        context.update(kwargs)
        
        self.logger.info(message, **context)
    
    def error(self, message: str, error: Exception, **kwargs):
        """Log errors with exception details."""
        context = {
            'event_type': 'error',
            'message': message,
            'error_type': type(error).__name__,
            'error_message': str(error),
            'timestamp': datetime.utcnow().isoformat()
        }
        context.update(kwargs)
        
        self.logger.error(message, **context)
    
    def info(self, message: str, **kwargs):
        """Log an info message."""
        context = {
            'event_type': 'info',
            'timestamp': datetime.utcnow().isoformat()
        }
        context.update(kwargs)
        
        self.logger.info(message, **context)
    
    def warning(self, message: str, **kwargs):
        """Log a warning message."""
        context = {
            'event_type': 'warning',
            'timestamp': datetime.utcnow().isoformat()
        }
        context.update(kwargs)
        
        self.logger.warning(message, **context)
    
    def debug(self, message: str, **kwargs):
        """Log a debug message."""
        context = {
            'event_type': 'debug',
            'timestamp': datetime.utcnow().isoformat()
        }
        context.update(kwargs)
        
        self.logger.debug(message, **context)


class LogManager:
    """Manages multiple loggers and log rotation."""
    
    def __init__(self):
        self.settings = get_settings()
        self.loggers: Dict[str, logging.Logger] = {}
        self._setup_logging()
    
    def _setup_logging(self):
        """Set up the logging system with multiple handlers."""
        
        # Create logs directory
        self.settings.logs_dir.mkdir(parents=True, exist_ok=True)
        
        # Configure root logger
        root_logger = logging.getLogger()
        root_logger.setLevel(getattr(logging, self.settings.logging.level.upper()))
        
        # Clear existing handlers
        root_logger.handlers.clear()
        
        # Console handler
        console_handler = logging.StreamHandler(sys.stdout)
        console_handler.setLevel(logging.INFO)
        
        if self.settings.logging.json_format:
            console_formatter = HoneypotJSONFormatter(
                '%(timestamp)s %(level)s %(name)s %(message)s'
            )
        else:
            console_formatter = logging.Formatter(self.settings.logging.format)
        
        console_handler.setFormatter(console_formatter)
        root_logger.addHandler(console_handler)
        
        # File handler with rotation
        file_handler = logging.handlers.RotatingFileHandler(
            self.settings.logs_dir / "honeypot.log",
            maxBytes=self.settings.logging.max_size,
            backupCount=self.settings.logging.backup_count
        )
        file_handler.setLevel(logging.DEBUG)
        
        if self.settings.logging.json_format:
            file_formatter = HoneypotJSONFormatter(
                '%(timestamp)s %(level)s %(name)s %(message)s'
            )
        else:
            file_formatter = logging.Formatter(self.settings.logging.format)
        
        file_handler.setFormatter(file_formatter)
        root_logger.addHandler(file_handler)
        
        # Error log handler
        error_handler = logging.handlers.RotatingFileHandler(
            self.settings.logs_dir / "honeypot_errors.log",
            maxBytes=self.settings.logging.max_size,
            backupCount=self.settings.logging.backup_count
        )
        error_handler.setLevel(logging.ERROR)
        error_handler.setFormatter(file_formatter)
        root_logger.addHandler(error_handler)
        
        # Security events log handler
        security_handler = logging.handlers.RotatingFileHandler(
            self.settings.logs_dir / "security_events.log",
            maxBytes=self.settings.logging.max_size,
            backupCount=self.settings.logging.backup_count
        )
        security_handler.setLevel(logging.WARNING)
        security_handler.setFormatter(file_formatter)
        root_logger.addHandler(security_handler)
    
    def get_logger(self, name: str) -> logging.Logger:
        """Get a logger instance."""
        if name not in self.loggers:
            self.loggers[name] = logging.getLogger(name)
        return self.loggers[name]
    
    def get_structured_logger(self, name: str) -> StructuredLogger:
        """Get a structured logger instance."""
        return StructuredLogger(name)


class LogFilter(logging.Filter):
    """Custom log filter for honeypot events."""
    
    def __init__(self, name: str = "", event_types: Optional[list] = None):
        super().__init__(name)
        self.event_types = event_types or []
    
    def filter(self, record):
        """Filter log records based on event type."""
        if not self.event_types:
            return True
        
        # Check if record has event_type attribute
        if hasattr(record, 'event_type'):
            return record.event_type in self.event_types
        
        # Check message content for event type
        if hasattr(record, 'msg') and isinstance(record.msg, dict):
            return record.msg.get('event_type') in self.event_types
        
        return True


# Global log manager instance
log_manager = LogManager()


def get_logger(name: str) -> logging.Logger:
    """Get a standard logger instance."""
    return log_manager.get_logger(name)


def get_structured_logger(name: str) -> StructuredLogger:
    """Get a structured logger instance."""
    return log_manager.get_structured_logger(name)


def log_connection_attempt(source_ip: str, service: str, port: int, **kwargs):
    """Convenience function to log connection attempts."""
    logger = get_structured_logger("honeypot.connections")
    logger.connection_attempt(source_ip, service, port, **kwargs)


def log_authentication_attempt(source_ip: str, service: str, username: str, 
                              password: str, success: bool, **kwargs):
    """Convenience function to log authentication attempts."""
    logger = get_structured_logger("honeypot.auth")
    logger.authentication_attempt(source_ip, service, username, password, success, **kwargs)


def log_command_execution(source_ip: str, service: str, command: str, 
                         session_id: str, **kwargs):
    """Convenience function to log command executions."""
    logger = get_structured_logger("honeypot.commands")
    logger.command_execution(source_ip, service, command, session_id, **kwargs)


def log_attack_detected(source_ip: str, service: str, attack_type: str, 
                       payload: str, severity: str = "medium", **kwargs):
    """Convenience function to log attack detections."""
    logger = get_structured_logger("honeypot.security")
    logger.attack_detected(source_ip, service, attack_type, payload, severity, **kwargs)