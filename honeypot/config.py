"""
Configuration management for the honeypot system.
"""

import os
from dataclasses import dataclass, field

@dataclass
class DatabaseConfig:
    """Database configuration settings."""
    url: str = "sqlite:///./honeypot.db"


@dataclass
class ServicesConfig:
    """Services configuration settings."""
    ssh_enabled: bool = True
    http_enabled: bool = True
    ftp_enabled: bool = True
    telnet_enabled: bool = True
    
    ssh_host: str = "0.0.0.0"
    ssh_port: int = 22
    
    http_host: str = "0.0.0.0"
    http_port: int = 80
    
    ftp_host: str = "0.0.0.0"
    ftp_port: int = 21
    
    telnet_host: str = "0.0.0.0"
    telnet_port: int = 23


@dataclass
class Settings:
    """Main application settings."""
    environment: str = "production"
    debug: bool = False
    database: DatabaseConfig = field(default_factory=DatabaseConfig)
    services: ServicesConfig = field(default_factory=ServicesConfig)


def get_settings() -> Settings:
    """Get application settings from environment variables."""
    return Settings(
        environment=os.getenv("ENVIRONMENT", "production"),
        debug=os.getenv("DEBUG", "false").lower() == "true",
        database=DatabaseConfig(
            url=os.getenv("DATABASE_URL", "sqlite:///./honeypot.db")
        ),
        services=ServicesConfig(
            ssh_enabled=os.getenv("SSH_ENABLED", "true").lower() == "true",
            http_enabled=os.getenv("HTTP_ENABLED", "true").lower() == "true",
            ftp_enabled=os.getenv("FTP_ENABLED", "true").lower() == "true",
            telnet_enabled=os.getenv("TELNET_ENABLED", "true").lower() == "true"
        )
    ) 