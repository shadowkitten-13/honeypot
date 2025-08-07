"""
Simple database management for the honeypot system.
"""

import json
import sqlite3
from datetime import datetime, timedelta
from typing import Dict, Any, List
from pathlib import Path


class DatabaseRepository:
    """Simple database repository for honeypot data."""
    
    def __init__(self, db_path: str = "honeypot.db"):
        self.db_path = db_path
        
        # Ensure the directory exists
        import os
        db_dir = os.path.dirname(self.db_path)
        if db_dir and not os.path.exists(db_dir):
            os.makedirs(db_dir, exist_ok=True)
        
        self.init_database()
    
    def init_database(self):
        """Initialize database tables."""
        conn = sqlite3.connect(self.db_path)
        cursor = conn.cursor()
        
        # Create connections table
        cursor.execute("""
            CREATE TABLE IF NOT EXISTS connections (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                source_ip TEXT NOT NULL,
                service TEXT NOT NULL,
                port INTEGER NOT NULL,
                timestamp DATETIME DEFAULT CURRENT_TIMESTAMP,
                session_id TEXT,
                username TEXT,
                password TEXT,
                command TEXT,
                data TEXT
            )
        """)
        
        conn.commit()
        conn.close()
    
    def log_connection(self, source_ip: str, service: str, port: int, 
                      session_id: str = None, username: str = None, 
                      password: str = None, command: str = None, data: str = None):
        """Log a connection attempt."""
        try:
            conn = sqlite3.connect(self.db_path, timeout=20.0)
            cursor = conn.cursor()
            
            cursor.execute("""
                INSERT INTO connections 
                (source_ip, service, port, session_id, username, password, command, data)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            """, (source_ip, service, port, session_id, username, password, command, data))
            
            conn.commit()
            conn.close()
        except Exception as e:
            # Don't raise the exception - just log it and continue
            pass
    
    def get_connection_stats(self, hours: int = 24) -> Dict[str, Any]:
        """Get connection statistics for the last N hours."""
        try:
            conn = sqlite3.connect(self.db_path, timeout=20.0)
            cursor = conn.cursor()
            
            # Calculate time range
            since = datetime.now() - timedelta(hours=hours)
            
            # Get total connections
            cursor.execute("""
                SELECT COUNT(*) FROM connections 
                WHERE timestamp >= ?
            """, (since,))
            total_connections = cursor.fetchone()[0]
            
            # Get unique IPs
            cursor.execute("""
                SELECT COUNT(DISTINCT source_ip) FROM connections 
                WHERE timestamp >= ?
            """, (since,))
            unique_ips = cursor.fetchone()[0]
            
            # Get service-specific stats
            services = ['ssh', 'ftp', 'telnet', 'http']
            service_stats = {}
            
            for service in services:
                cursor.execute("""
                    SELECT COUNT(*) FROM connections 
                    WHERE service = ? AND timestamp >= ?
                """, (service, since))
                service_stats[f"{service}_attempts"] = cursor.fetchone()[0]
            
            conn.close()
            
            stats = {
                "total_connections": total_connections,
                "unique_ips": unique_ips,
                **service_stats
            }
            return stats
        except Exception as e:
            return {
                "total_connections": 0,
                "unique_ips": 0,
                "ssh_attempts": 0,
                "ftp_attempts": 0,
                "telnet_attempts": 0,
                "http_attempts": 0
            }


# Global repository instance
_repository = None


def get_repository() -> DatabaseRepository:
    """Get the global repository instance."""
    global _repository
    if _repository is None:
        _repository = DatabaseRepository()
    return _repository


def init_database():
    """Initialize the database."""
    get_repository().init_database() 