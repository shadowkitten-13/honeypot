"""
Configuration management for the honeypot system.
Handles environment variables, validation, and default settings.
"""

import os
from typing import Dict, List, Optional, Union
from pathlib import Path

from pydantic import Field, validator
from pydantic_settings import BaseSettings


class DatabaseSettings(BaseSettings):
    """Database configuration settings."""
    
    url: str = Field(default="sqlite:///./honeypot.db", env="DATABASE_URL")
    echo: bool = Field(default=False, env="DATABASE_ECHO")
    pool_size: int = Field(default=10, env="DATABASE_POOL_SIZE")
    max_overflow: int = Field(default=20, env="DATABASE_MAX_OVERFLOW")
    
    class Config:
        env_prefix = "DB_"


class LoggingSettings(BaseSettings):
    """Logging configuration settings."""
    
    level: str = Field(default="INFO", env="LOG_LEVEL")
    format: str = Field(
        default="%(asctime)s - %(name)s - %(levelname)s - %(message)s",
        env="LOG_FORMAT"
    )
    file_path: str = Field(default="./logs/honeypot.log", env="LOG_FILE_PATH")
    max_size: int = Field(default=10485760, env="LOG_MAX_SIZE")  # 10MB
    backup_count: int = Field(default=5, env="LOG_BACKUP_COUNT")
    json_format: bool = Field(default=True, env="LOG_JSON_FORMAT")
    
    class Config:
        env_prefix = "LOG_"


class AlertSettings(BaseSettings):
    """Alert configuration settings."""
    
    enabled: bool = Field(default=True, env="ALERT_ENABLED")
    email_enabled: bool = Field(default=False, env="ALERT_EMAIL_ENABLED")
    webhook_enabled: bool = Field(default=False, env="ALERT_WEBHOOK_ENABLED")
    slack_enabled: bool = Field(default=False, env="ALERT_SLACK_ENABLED")
    
    # Email settings
    smtp_server: str = Field(default="smtp.gmail.com", env="SMTP_SERVER")
    smtp_port: int = Field(default=587, env="SMTP_PORT")
    smtp_username: Optional[str] = Field(default=None, env="SMTP_USERNAME")
    smtp_password: Optional[str] = Field(default=None, env="SMTP_PASSWORD")
    alert_email: Optional[str] = Field(default=None, env="ALERT_EMAIL")
    
    # Webhook settings
    webhook_url: Optional[str] = Field(default=None, env="WEBHOOK_URL")
    
    # Slack settings
    slack_webhook_url: Optional[str] = Field(default=None, env="SLACK_WEBHOOK_URL")
    slack_channel: str = Field(default="#honeypot-alerts", env="SLACK_CHANNEL")
    
    # Alert thresholds
    connection_threshold: int = Field(default=5, env="ALERT_CONNECTION_THRESHOLD")
    time_window_minutes: int = Field(default=10, env="ALERT_TIME_WINDOW")
    
    class Config:
        env_prefix = "ALERT_"


class SecuritySettings(BaseSettings):
    """Security configuration settings."""
    
    # Isolation settings
    container_mode: bool = Field(default=True, env="CONTAINER_MODE")
    read_only_fs: bool = Field(default=True, env="READ_ONLY_FS")
    non_root_user: bool = Field(default=True, env="NON_ROOT_USER")
    
    # Network isolation
    block_egress: bool = Field(default=True, env="BLOCK_EGRESS")
    allowed_egress_ips: List[str] = Field(default=[], env="ALLOWED_EGRESS_IPS")
    
    # Rate limiting
    max_connections_per_ip: int = Field(default=10, env="MAX_CONNECTIONS_PER_IP")
    rate_limit_window: int = Field(default=60, env="RATE_LIMIT_WINDOW")
    
    # File upload security
    max_upload_size: int = Field(default=10485760, env="MAX_UPLOAD_SIZE")  # 10MB
    allowed_file_types: List[str] = Field(
        default=[".txt", ".log", ".conf", ".sh", ".py"],
        env="ALLOWED_FILE_TYPES"
    )
    
    class Config:
        env_prefix = "SECURITY_"


class ServiceSettings(BaseSettings):
    """Individual service configuration settings."""
    
    # SSH Service
    ssh_enabled: bool = Field(default=True, env="SSH_ENABLED")
    ssh_host: str = Field(default="0.0.0.0", env="SSH_HOST")
    ssh_port: int = Field(default=2222, env="SSH_PORT")
    ssh_banner: str = Field(
        default="SSH-2.0-OpenSSH_8.2p1 Ubuntu-4ubuntu0.5",
        env="SSH_BANNER"
    )
    ssh_max_attempts: int = Field(default=3, env="SSH_MAX_ATTEMPTS")
    
    # HTTP Service
    http_enabled: bool = Field(default=False, env="HTTP_ENABLED")
    http_host: str = Field(default="0.0.0.0", env="HTTP_HOST")
    http_port: int = Field(default=8080, env="HTTP_PORT")
    https_enabled: bool = Field(default=False, env="HTTPS_ENABLED")
    https_port: int = Field(default=8443, env="HTTPS_PORT")
    http_server_banner: str = Field(default="Apache/2.4.41", env="HTTP_SERVER_BANNER")
    
    # FTP Service
    ftp_enabled: bool = Field(default=True, env="FTP_ENABLED")
    ftp_host: str = Field(default="0.0.0.0", env="FTP_HOST")
    ftp_port: int = Field(default=2121, env="FTP_PORT")
    ftp_banner: str = Field(default="vsFTPd 3.0.3", env="FTP_BANNER")
    
    # Telnet Service
    telnet_enabled: bool = Field(default=True, env="TELNET_ENABLED")
    telnet_host: str = Field(default="0.0.0.0", env="TELNET_HOST")
    telnet_port: int = Field(default=2323, env="TELNET_PORT")
    telnet_banner: str = Field(default="Ubuntu 20.04.3 LTS", env="TELNET_BANNER")
    
    class Config:
        env_prefix = "SERVICE_"


class DeceptionSettings(BaseSettings):
    """Deception and fake data configuration."""
    
    # Filesystem deception
    fake_filesystem_enabled: bool = Field(default=True, env="FAKE_FILESYSTEM_ENABLED")
    fake_users: List[str] = Field(
        default=["admin", "root", "user", "test", "guest"],
        env="FAKE_USERS"
    )
    fake_passwords: List[str] = Field(
        default=["admin123", "password", "123456", "root", "test"],
        env="FAKE_PASSWORDS"
    )
    
    # Response delays (in seconds)
    min_delay: float = Field(default=0.1, env="MIN_DELAY")
    max_delay: float = Field(default=2.0, env="MAX_DELAY")
    
    # Fake data generation
    fake_hostname: str = Field(default="server01", env="FAKE_HOSTNAME")
    fake_domain: str = Field(default="example.com", env="FAKE_DOMAIN")
    fake_ip_range: str = Field(default="192.168.1.0/24", env="FAKE_IP_RANGE")
    
    class Config:
        env_prefix = "DECEPTION_"


class MonitoringSettings(BaseSettings):
    """Monitoring and metrics configuration."""
    
    # Prometheus metrics
    metrics_enabled: bool = Field(default=True, env="METRICS_ENABLED")
    metrics_port: int = Field(default=9090, env="METRICS_PORT")
    
    # Dashboard
    dashboard_enabled: bool = Field(default=True, env="DASHBOARD_ENABLED")
    dashboard_port: int = Field(default=8081, env="DASHBOARD_PORT")
    
    # Health checks
    health_check_interval: int = Field(default=30, env="HEALTH_CHECK_INTERVAL")
    
    # Geolocation
    geoip_enabled: bool = Field(default=True, env="GEOIP_ENABLED")
    geoip_database_path: str = Field(
        default="./data/GeoLite2-City.mmdb",
        env="GEOIP_DATABASE_PATH"
    )
    
    class Config:
        env_prefix = "MONITORING_"


class Settings(BaseSettings):
    """Main configuration class that combines all settings."""
    
    # Environment
    environment: str = Field(default="development", env="ENVIRONMENT")
    debug: bool = Field(default=False, env="DEBUG")
    
    # Base paths
    base_dir: Path = Field(default=Path(__file__).parent.parent, env="BASE_DIR")
    data_dir: Path = Field(default=Path("./data"), env="DATA_DIR")
    logs_dir: Path = Field(default=Path("./logs"), env="LOGS_DIR")
    
    # Sub-configurations
    database: DatabaseSettings = DatabaseSettings()
    logging: LoggingSettings = LoggingSettings()
    alerts: AlertSettings = AlertSettings()
    security: SecuritySettings = SecuritySettings()
    services: ServiceSettings = ServiceSettings()
    deception: DeceptionSettings = DeceptionSettings()
    monitoring: MonitoringSettings = MonitoringSettings()
    
    @validator("base_dir", "data_dir", "logs_dir", pre=True)
    def create_directories(cls, v):
        """Create directories if they don't exist."""
        if isinstance(v, str):
            v = Path(v)
        v.mkdir(parents=True, exist_ok=True)
        return v
    
    @validator("environment")
    def validate_environment(cls, v):
        """Validate environment setting."""
        allowed = ["development", "testing", "production"]
        if v not in allowed:
            raise ValueError(f"Environment must be one of {allowed}")
        return v
    
    class Config:
        env_file = ".env"
        env_file_encoding = "utf-8"
        case_sensitive = False


# Global settings instance
settings = Settings()


def get_settings() -> Settings:
    """Get the global settings instance."""
    return settings


def reload_settings() -> Settings:
    """Reload settings from environment variables."""
    global settings
    settings = Settings()
    return settings