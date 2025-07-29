"""
Database models and ORM setup for the honeypot system.
Handles event storage, session tracking, and analytics data.
"""

import hashlib
import json
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

from sqlalchemy import (
    Boolean, Column, DateTime, Float, ForeignKey, Integer, String, Text,
    create_engine, event, func
)
from sqlalchemy.ext.declarative import declarative_base
from sqlalchemy.orm import relationship, sessionmaker
from sqlalchemy.pool import StaticPool

from .config import get_settings

Base = declarative_base()


class ConnectionEvent(Base):
    """Model for storing connection events."""
    
    __tablename__ = "connection_events"
    
    id = Column(Integer, primary_key=True, index=True)
    timestamp = Column(DateTime(timezone=True), default=datetime.now(timezone.utc))
    source_ip = Column(String(45), index=True)  # IPv6 compatible
    service = Column(String(50), index=True)
    port = Column(Integer)
    user_agent = Column(Text, nullable=True)
    geolocation_data = Column(Text, nullable=True)  # JSON string
    session_id = Column(String(100), nullable=True, index=True)
    
    # Relationships
    auth_attempts = relationship("AuthenticationAttempt", back_populates="connection")
    commands = relationship("CommandExecution", back_populates="connection")
    file_uploads = relationship("FileUpload", back_populates="connection")
    
    def to_dict(self) -> Dict[str, Any]:
        """Convert to dictionary."""
        return {
            "id": self.id,
            "timestamp": self.timestamp.isoformat() if self.timestamp else None,
            "source_ip": self.source_ip,
            "service": self.service,
            "port": self.port,
            "user_agent": self.user_agent,
            "geolocation_data": json.loads(self.geolocation_data) if self.geolocation_data else None,
            "session_id": self.session_id
        }


class AuthenticationAttempt(Base):
    """Model for storing authentication attempts."""
    
    __tablename__ = "authentication_attempts"
    
    id = Column(Integer, primary_key=True, index=True)
    timestamp = Column(DateTime(timezone=True), default=datetime.now(timezone.utc))
    connection_id = Column(Integer, ForeignKey("connection_events.id"))
    username = Column(String(100), index=True)
    password = Column(String(255))  # Store hashed passwords
    success = Column(Boolean, default=False)
    service = Column(String(50), index=True)
    
    # Relationships
    connection = relationship("ConnectionEvent", back_populates="auth_attempts")
    
    def to_dict(self) -> Dict[str, Any]:
        """Convert to dictionary."""
        return {
            "id": self.id,
            "timestamp": self.timestamp.isoformat() if self.timestamp else None,
            "connection_id": self.connection_id,
            "username": self.username,
            "password": self.password,
            "success": self.success,
            "service": self.service
        }


class CommandExecution(Base):
    """Model for storing command executions."""
    
    __tablename__ = "command_executions"
    
    id = Column(Integer, primary_key=True, index=True)
    timestamp = Column(DateTime(timezone=True), default=datetime.now(timezone.utc))
    connection_id = Column(Integer, ForeignKey("connection_events.id"))
    session_id = Column(String(100), index=True)
    command = Column(Text)
    service = Column(String(50), index=True)
    output = Column(Text, nullable=True)
    execution_time = Column(Float, nullable=True)  # in seconds
    
    # Relationships
    connection = relationship("ConnectionEvent", back_populates="commands")
    
    def to_dict(self) -> Dict[str, Any]:
        """Convert to dictionary."""
        return {
            "id": self.id,
            "timestamp": self.timestamp.isoformat() if self.timestamp else None,
            "connection_id": self.connection_id,
            "session_id": self.session_id,
            "command": self.command,
            "service": self.service,
            "output": self.output,
            "execution_time": self.execution_time
        }


class FileUpload(Base):
    """Model for storing file uploads."""
    
    __tablename__ = "file_uploads"
    
    id = Column(Integer, primary_key=True, index=True)
    timestamp = Column(DateTime(timezone=True), default=datetime.now(timezone.utc))
    connection_id = Column(Integer, ForeignKey("connection_events.id"))
    filename = Column(String(255), index=True)
    file_size = Column(Integer)
    file_hash = Column(String(64), index=True)  # SHA-256 hash
    file_path = Column(String(500))  # Path to stored file
    service = Column(String(50), index=True)
    content_type = Column(String(100), nullable=True)
    malware_scan_result = Column(Text, nullable=True)  # JSON string
    
    # Relationships
    connection = relationship("ConnectionEvent", back_populates="file_uploads")
    
    def to_dict(self) -> Dict[str, Any]:
        """Convert to dictionary."""
        return {
            "id": self.id,
            "timestamp": self.timestamp.isoformat() if self.timestamp else None,
            "connection_id": self.connection_id,
            "filename": self.filename,
            "file_size": self.file_size,
            "file_hash": self.file_hash,
            "file_path": self.file_path,
            "service": self.service,
            "content_type": self.content_type,
            "malware_scan_result": json.loads(self.malware_scan_result) if self.malware_scan_result else None
        }


class AttackEvent(Base):
    """Model for storing attack events."""
    
    __tablename__ = "attack_events"
    
    id = Column(Integer, primary_key=True, index=True)
    timestamp = Column(DateTime(timezone=True), default=datetime.now(timezone.utc))
    source_ip = Column(String(45), index=True)
    service = Column(String(50), index=True)
    attack_type = Column(String(100), index=True)
    payload = Column(Text)
    severity = Column(String(20), index=True)
    connection_id = Column(Integer, ForeignKey("connection_events.id"), nullable=True)
    
    def to_dict(self) -> Dict[str, Any]:
        """Convert to dictionary."""
        return {
            "id": self.id,
            "timestamp": self.timestamp.isoformat() if self.timestamp else None,
            "source_ip": self.source_ip,
            "service": self.service,
            "attack_type": self.attack_type,
            "payload": self.payload,
            "severity": self.severity,
            "connection_id": self.connection_id
        }


class Session(Base):
    """Model for storing session information."""
    
    __tablename__ = "sessions"
    
    id = Column(Integer, primary_key=True, index=True)
    session_id = Column(String(100), unique=True, index=True)
    start_time = Column(DateTime(timezone=True), default=datetime.now(timezone.utc))
    end_time = Column(DateTime(timezone=True), nullable=True)
    duration = Column(Float, nullable=True)  # in seconds
    source_ip = Column(String(45), index=True)
    service = Column(String(50), index=True)
    connection_id = Column(Integer, ForeignKey("connection_events.id"))
    commands_executed = Column(Integer, default=0)
    files_uploaded = Column(Integer, default=0)
    
    def to_dict(self) -> Dict[str, Any]:
        """Convert to dictionary."""
        return {
            "id": self.id,
            "session_id": self.session_id,
            "start_time": self.start_time.isoformat() if self.start_time else None,
            "end_time": self.end_time.isoformat() if self.end_time else None,
            "duration": self.duration,
            "source_ip": self.source_ip,
            "service": self.service,
            "connection_id": self.connection_id,
            "commands_executed": self.commands_executed,
            "files_uploaded": self.files_uploaded
        }


class IPReputation(Base):
    """Model for storing IP reputation data."""
    
    __tablename__ = "ip_reputation"
    
    id = Column(Integer, primary_key=True, index=True)
    ip_address = Column(String(45), unique=True, index=True)
    first_seen = Column(DateTime(timezone=True), default=datetime.now(timezone.utc))
    last_seen = Column(DateTime(timezone=True), default=datetime.now(timezone.utc))
    connection_count = Column(Integer, default=1)
    attack_count = Column(Integer, default=0)
    is_blacklisted = Column(Boolean, default=False)
    threat_score = Column(Integer, default=0)  # 0-100
    geolocation_data = Column(Text, nullable=True)  # JSON string
    asn_info = Column(Text, nullable=True)  # JSON string
    
    def to_dict(self) -> Dict[str, Any]:
        """Convert to dictionary."""
        return {
            "id": self.id,
            "ip_address": self.ip_address,
            "first_seen": self.first_seen.isoformat() if self.first_seen else None,
            "last_seen": self.last_seen.isoformat() if self.last_seen else None,
            "connection_count": self.connection_count,
            "attack_count": self.attack_count,
            "is_blacklisted": self.is_blacklisted,
            "threat_score": self.threat_score,
            "geolocation_data": json.loads(self.geolocation_data) if self.geolocation_data else None,
            "asn_info": json.loads(self.asn_info) if self.asn_info else None
        }


class SystemMetrics(Base):
    """Model for storing system metrics."""
    
    __tablename__ = "system_metrics"
    
    id = Column(Integer, primary_key=True, index=True)
    timestamp = Column(DateTime(timezone=True), default=datetime.now(timezone.utc))
    metric_name = Column(String(100), index=True)
    metric_value = Column(Float)
    metric_unit = Column(String(20), nullable=True)
    tags = Column(Text, nullable=True)  # JSON string
    
    def to_dict(self) -> Dict[str, Any]:
        """Convert to dictionary."""
        return {
            "id": self.id,
            "timestamp": self.timestamp.isoformat() if self.timestamp else None,
            "metric_name": self.metric_name,
            "metric_value": self.metric_value,
            "metric_unit": self.metric_unit,
            "tags": json.loads(self.tags) if self.tags else None
        }


class DatabaseManager:
    """Database manager for the honeypot system."""
    
    def __init__(self):
        self.settings = get_settings()
        self.engine = None
        self.SessionLocal = None
        self._setup_database()
    
    def _setup_database(self):
        """Set up database connection and session."""
        database_url = self.settings.database.url
        
        if database_url.startswith("sqlite"):
            # SQLite configuration
            self.engine = create_engine(
                database_url,
                connect_args={"check_same_thread": False},
                poolclass=StaticPool,
                echo=self.settings.database.echo
            )
        else:
            # PostgreSQL configuration
            self.engine = create_engine(
                database_url,
                pool_size=self.settings.database.pool_size,
                max_overflow=self.settings.database.max_overflow,
                echo=self.settings.database.echo
            )
        
        self.SessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=self.engine)
    
    def create_tables(self):
        """Create all database tables."""
        Base.metadata.create_all(bind=self.engine)
    
    def get_session(self):
        """Get a database session."""
        return self.SessionLocal()
    
    def close_session(self, session):
        """Close a database session."""
        session.close()


class HoneypotRepository:
    """Repository class for honeypot data operations."""
    
    def __init__(self, db_manager: DatabaseManager):
        self.db_manager = db_manager
    
    def log_connection(self, source_ip: str, service: str, port: int, 
                      user_agent: Optional[str] = None, geolocation_data: Optional[Dict] = None,
                      session_id: Optional[str] = None) -> ConnectionEvent:
        """Log a connection event."""
        session = self.db_manager.get_session()
        try:
            connection = ConnectionEvent(
                source_ip=source_ip,
                service=service,
                port=port,
                user_agent=user_agent,
                geolocation_data=json.dumps(geolocation_data) if geolocation_data else None,
                session_id=session_id
            )
            session.add(connection)
            session.commit()
            session.refresh(connection)
            return connection
        finally:
            self.db_manager.close_session(session)
    
    def log_authentication(self, connection_id: int, username: str, password: str, 
                          success: bool, service: str) -> AuthenticationAttempt:
        """Log an authentication attempt."""
        session = self.db_manager.get_session()
        try:
            # Hash the password for storage
            password_hash = hashlib.sha256(password.encode()).hexdigest()
            
            auth_attempt = AuthenticationAttempt(
                connection_id=connection_id,
                username=username,
                password=password_hash,
                success=success,
                service=service
            )
            session.add(auth_attempt)
            session.commit()
            session.refresh(auth_attempt)
            return auth_attempt
        finally:
            self.db_manager.close_session(session)
    
    def log_command(self, connection_id: int, session_id: str, command: str, 
                   service: str, output: Optional[str] = None, 
                   execution_time: Optional[float] = None) -> CommandExecution:
        """Log a command execution."""
        session = self.db_manager.get_session()
        try:
            cmd_exec = CommandExecution(
                connection_id=connection_id,
                session_id=session_id,
                command=command,
                service=service,
                output=output,
                execution_time=execution_time
            )
            session.add(cmd_exec)
            session.commit()
            session.refresh(cmd_exec)
            return cmd_exec
        finally:
            self.db_manager.close_session(session)
    
    def log_file_upload(self, connection_id: int, filename: str, file_size: int,
                       file_hash: str, file_path: str, service: str,
                       content_type: Optional[str] = None,
                       malware_scan_result: Optional[Dict] = None) -> FileUpload:
        """Log a file upload."""
        session = self.db_manager.get_session()
        try:
            file_upload = FileUpload(
                connection_id=connection_id,
                filename=filename,
                file_size=file_size,
                file_hash=file_hash,
                file_path=file_path,
                service=service,
                content_type=content_type,
                malware_scan_result=json.dumps(malware_scan_result) if malware_scan_result else None
            )
            session.add(file_upload)
            session.commit()
            session.refresh(file_upload)
            return file_upload
        finally:
            self.db_manager.close_session(session)
    
    def log_attack(self, source_ip: str, service: str, attack_type: str,
                  payload: str, severity: str = "medium",
                  connection_id: Optional[int] = None) -> AttackEvent:
        """Log an attack event."""
        session = self.db_manager.get_session()
        try:
            attack_event = AttackEvent(
                source_ip=source_ip,
                service=service,
                attack_type=attack_type,
                payload=payload,
                severity=severity,
                connection_id=connection_id
            )
            session.add(attack_event)
            session.commit()
            session.refresh(attack_event)
            return attack_event
        finally:
            self.db_manager.close_session(session)
    
    def get_connection_stats(self, hours: int = 24) -> Dict[str, Any]:
        """Get connection statistics for the last N hours."""
        session = self.db_manager.get_session()
        try:
            from datetime import timedelta
            cutoff_time = datetime.now(timezone.utc) - timedelta(hours=hours)
            
            # Total connections
            total_connections = session.query(func.count(ConnectionEvent.id)).filter(
                ConnectionEvent.timestamp >= cutoff_time
            ).scalar()
            
            # Connections by service
            service_stats = session.query(
                ConnectionEvent.service,
                func.count(ConnectionEvent.id)
            ).filter(
                ConnectionEvent.timestamp >= cutoff_time
            ).group_by(ConnectionEvent.service).all()
            
            # Top source IPs
            top_ips = session.query(
                ConnectionEvent.source_ip,
                func.count(ConnectionEvent.id)
            ).filter(
                ConnectionEvent.timestamp >= cutoff_time
            ).group_by(ConnectionEvent.source_ip).order_by(
                func.count(ConnectionEvent.id).desc()
            ).limit(10).all()
            
            # Convert service stats to individual counts
            service_counts = dict(service_stats)
            
            # Count unique IPs
            unique_ips = session.query(func.count(func.distinct(ConnectionEvent.source_ip))).filter(
                ConnectionEvent.timestamp >= cutoff_time
            ).scalar()
            
            return {
                "total_connections": total_connections,
                "unique_ips": unique_ips,
                "ssh_attempts": service_counts.get("ssh", 0),
                "ftp_attempts": service_counts.get("ftp", 0),
                "telnet_attempts": service_counts.get("telnet", 0),
                "http_attempts": service_counts.get("http", 0),
                "service_stats": service_counts,
                "top_source_ips": dict(top_ips),
                "time_period_hours": hours
            }
        finally:
            self.db_manager.close_session(session)


# Global database manager instance
db_manager = DatabaseManager()
repository = HoneypotRepository(db_manager)


def get_db_manager() -> DatabaseManager:
    """Get the global database manager instance."""
    return db_manager


def get_repository() -> HoneypotRepository:
    """Get the global repository instance."""
    return repository


def init_database():
    """Initialize the database with tables."""
    db_manager.create_tables() 