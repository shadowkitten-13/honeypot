"""
Advanced alerting system for the honeypot with multiple notification channels,
threat intelligence integration, and intelligent alert escalation.
"""

import asyncio
import json
import smtplib
import ssl
from datetime import datetime, timedelta
from email.mime.multipart import MIMEMultipart
from email.mime.text import MIMEText
from typing import Any, Dict, List, Optional, Union
from urllib.parse import urlencode

import aiohttp
import httpx
from pydantic import BaseModel

from .config import get_settings
from .logger import get_structured_logger


class AlertLevel:
    """Alert severity levels."""
    INFO = "info"
    WARNING = "warning"
    CRITICAL = "critical"
    EMERGENCY = "emergency"


class AlertType:
    """Alert types for different events."""
    CONNECTION = "connection"
    AUTHENTICATION = "authentication"
    COMMAND = "command"
    FILE_UPLOAD = "file_upload"
    ATTACK = "attack"
    SYSTEM = "system"


class AlertData(BaseModel):
    """Alert data model."""
    alert_type: str
    severity: str
    source_ip: str
    service: str
    message: str
    timestamp: datetime
    metadata: Optional[Dict[str, Any]] = None


class EmailAlertSender:
    """Email alert sender with SMTP support."""
    
    def __init__(self):
        self.settings = get_settings()
        self.logger = get_structured_logger("honeypot.alerts.email")
    
    async def send_alert(self, alert_data: AlertData) -> bool:
        """Send email alert."""
        if not self.settings.alerts.email_enabled:
            return False
        
        try:
            msg = MIMEMultipart()
            msg["From"] = self.settings.alerts.smtp_username
            msg["To"] = self.settings.alerts.alert_email
            msg["Subject"] = f"🚨 Honeypot Alert: {alert_data.severity.upper()}"
            
            # Create HTML body
            html_body = self._create_html_body(alert_data)
            msg.attach(MIMEText(html_body, "html"))
            
            # Create plain text body
            text_body = self._create_text_body(alert_data)
            msg.attach(MIMEText(text_body, "plain"))
            
            # Send email
            context = ssl.create_default_context()
            
            with smtplib.SMTP(self.settings.alerts.smtp_server, self.settings.alerts.smtp_port) as server:
                server.starttls(context=context)
                server.login(self.settings.alerts.smtp_username, self.settings.alerts.smtp_password)
                server.send_message(msg)
            
            self.logger.info("Email alert sent successfully", 
                           alert_type=alert_data.alert_type,
                           severity=alert_data.severity,
                           source_ip=alert_data.source_ip)
            return True
            
        except Exception as e:
            self.logger.error("Failed to send email alert", 
                            error=str(e),
                            alert_type=alert_data.alert_type)
            return False
    
    def _create_html_body(self, alert_data: AlertData) -> str:
        """Create HTML email body."""
        return f"""
        <html>
        <head>
            <style>
                body {{ font-family: Arial, sans-serif; margin: 20px; }}
                .alert {{ border: 2px solid #ff4444; padding: 15px; border-radius: 5px; }}
                .critical {{ border-color: #ff0000; background-color: #ffe6e6; }}
                .warning {{ border-color: #ff8800; background-color: #fff3e6; }}
                .info {{ border-color: #0088ff; background-color: #e6f3ff; }}
                .metadata {{ background-color: #f5f5f5; padding: 10px; margin: 10px 0; border-radius: 3px; }}
            </style>
        </head>
        <body>
            <div class="alert {alert_data.severity}">
                <h2>🚨 Honeypot Security Alert</h2>
                <p><strong>Type:</strong> {alert_data.alert_type.title()}</p>
                <p><strong>Severity:</strong> {alert_data.severity.upper()}</p>
                <p><strong>Source IP:</strong> {alert_data.source_ip}</p>
                <p><strong>Service:</strong> {alert_data.service}</p>
                <p><strong>Time:</strong> {alert_data.timestamp.strftime('%Y-%m-%d %H:%M:%S UTC')}</p>
                <p><strong>Message:</strong> {alert_data.message}</p>
                
                {self._format_metadata_html(alert_data.metadata) if alert_data.metadata else ''}
            </div>
        </body>
        </html>
        """
    
    def _create_text_body(self, alert_data: AlertData) -> str:
        """Create plain text email body."""
        metadata_text = ""
        if alert_data.metadata:
            metadata_text = "\nMetadata:\n" + "\n".join([f"  {k}: {v}" for k, v in alert_data.metadata.items()])
        
        return f"""
Honeypot Security Alert
=======================

Type: {alert_data.alert_type.title()}
Severity: {alert_data.severity.upper()}
Source IP: {alert_data.source_ip}
Service: {alert_data.service}
Time: {alert_data.timestamp.strftime('%Y-%m-%d %H:%M:%S UTC')}
Message: {alert_data.message}
{metadata_text}
        """
    
    def _format_metadata_html(self, metadata: Dict[str, Any]) -> str:
        """Format metadata as HTML."""
        if not metadata:
            return ""
        
        items = []
        for key, value in metadata.items():
            if isinstance(value, dict):
                value = json.dumps(value, indent=2)
            items.append(f"<tr><td><strong>{key}:</strong></td><td>{value}</td></tr>")
        
        return f"""
        <div class="metadata">
            <h3>Additional Information:</h3>
            <table>
                {"".join(items)}
            </table>
        </div>
        """


class WebhookAlertSender:
    """Webhook alert sender for external integrations."""
    
    def __init__(self):
        self.settings = get_settings()
        self.logger = get_structured_logger("honeypot.alerts.webhook")
    
    async def send_alert(self, alert_data: AlertData) -> bool:
        """Send webhook alert."""
        if not self.settings.alerts.webhook_enabled or not self.settings.alerts.webhook_url:
            return False
        
        try:
            payload = {
                "alert_type": alert_data.alert_type,
                "severity": alert_data.severity,
                "source_ip": alert_data.source_ip,
                "service": alert_data.service,
                "message": alert_data.message,
                "timestamp": alert_data.timestamp.isoformat(),
                "metadata": alert_data.metadata or {}
            }
            
            async with httpx.AsyncClient() as client:
                response = await client.post(
                    self.settings.alerts.webhook_url,
                    json=payload,
                    headers={"Content-Type": "application/json"},
                    timeout=10.0
                )
                response.raise_for_status()
            
            self.logger.info("Webhook alert sent successfully",
                           alert_type=alert_data.alert_type,
                           severity=alert_data.severity,
                           source_ip=alert_data.source_ip)
            return True
            
        except Exception as e:
            self.logger.error("Failed to send webhook alert",
                            error=str(e),
                            alert_type=alert_data.alert_type)
            return False


class SlackAlertSender:
    """Slack alert sender for team notifications."""
    
    def __init__(self):
        self.settings = get_settings()
        self.logger = get_structured_logger("honeypot.alerts.slack")
    
    async def send_alert(self, alert_data: AlertData) -> bool:
        """Send Slack alert."""
        if not self.settings.alerts.slack_enabled or not self.settings.alerts.slack_webhook_url:
            return False
        
        try:
            # Determine emoji based on severity
            emoji_map = {
                AlertLevel.INFO: "ℹ️",
                AlertLevel.WARNING: "⚠️",
                AlertLevel.CRITICAL: "🚨",
                AlertLevel.EMERGENCY: "🔥"
            }
            emoji = emoji_map.get(alert_data.severity, "🔔")
            
            # Create Slack message
            color_map = {
                AlertLevel.INFO: "#36a64f",
                AlertLevel.WARNING: "#ffa500",
                AlertLevel.CRITICAL: "#ff0000",
                AlertLevel.EMERGENCY: "#8b0000"
            }
            color = color_map.get(alert_data.severity, "#36a64f")
            
            payload = {
                "channel": self.settings.alerts.slack_channel,
                "text": f"{emoji} Honeypot Security Alert",
                "attachments": [
                    {
                        "color": color,
                        "fields": [
                            {
                                "title": "Type",
                                "value": alert_data.alert_type.title(),
                                "short": True
                            },
                            {
                                "title": "Severity",
                                "value": alert_data.severity.upper(),
                                "short": True
                            },
                            {
                                "title": "Source IP",
                                "value": alert_data.source_ip,
                                "short": True
                            },
                            {
                                "title": "Service",
                                "value": alert_data.service,
                                "short": True
                            },
                            {
                                "title": "Message",
                                "value": alert_data.message,
                                "short": False
                            }
                        ],
                        "footer": "Honeypot Security System",
                        "ts": int(alert_data.timestamp.timestamp())
                    }
                ]
            }
            
            # Add metadata if available
            if alert_data.metadata:
                metadata_text = "\n".join([f"• {k}: {v}" for k, v in alert_data.metadata.items()])
                payload["attachments"][0]["fields"].append({
                    "title": "Additional Information",
                    "value": metadata_text,
                    "short": False
                })
            
            async with httpx.AsyncClient() as client:
                response = await client.post(
                    self.settings.alerts.slack_webhook_url,
                    json=payload,
                    timeout=10.0
                )
                response.raise_for_status()
            
            self.logger.info("Slack alert sent successfully",
                           alert_type=alert_data.alert_type,
                           severity=alert_data.severity,
                           source_ip=alert_data.source_ip)
            return True
            
        except Exception as e:
            self.logger.error("Failed to send Slack alert",
                            error=str(e),
                            alert_type=alert_data.alert_type)
            return False


class ThreatIntelligence:
    """Threat intelligence integration for IP reputation checking."""
    
    def __init__(self):
        self.settings = get_settings()
        self.logger = get_structured_logger("honeypot.threat_intel")
        self.cache = {}  # Simple in-memory cache
    
    async def check_ip_reputation(self, ip_address: str) -> Dict[str, Any]:
        """Check IP reputation using multiple sources."""
        # Check cache first
        if ip_address in self.cache:
            cache_time, data = self.cache[ip_address]
            if datetime.now() - cache_time < timedelta(hours=1):
                return data
        
        try:
            # Check multiple threat intelligence sources
            results = await asyncio.gather(
                self._check_abuseipdb(ip_address),
                self._check_virustotal(ip_address),
                self._check_ipqualityscore(ip_address),
                return_exceptions=True
            )
            
            # Combine results
            reputation_data = {
                "ip_address": ip_address,
                "timestamp": datetime.now().isoformat(),
                "sources": {},
                "overall_score": 0,
                "is_malicious": False
            }
            
            for i, result in enumerate(results):
                if isinstance(result, Exception):
                    self.logger.warning(f"Threat intelligence source {i} failed",
                                      error=str(result),
                                      ip_address=ip_address)
                    continue
                
                if result:
                    source_name = list(result.keys())[0]
                    reputation_data["sources"][source_name] = result[source_name]
            
            # Calculate overall score
            scores = []
            for source_data in reputation_data["sources"].values():
                if "score" in source_data:
                    scores.append(source_data["score"])
            
            if scores:
                reputation_data["overall_score"] = sum(scores) / len(scores)
                reputation_data["is_malicious"] = reputation_data["overall_score"] > 50
            
            # Cache the result
            self.cache[ip_address] = (datetime.now(), reputation_data)
            
            return reputation_data
            
        except Exception as e:
            self.logger.error("Failed to check IP reputation",
                            error=str(e),
                            ip_address=ip_address)
            return {"ip_address": ip_address, "error": str(e)}
    
    async def _check_abuseipdb(self, ip_address: str) -> Optional[Dict[str, Any]]:
        """Check IP reputation using AbuseIPDB."""
        # This would require an API key
        # For now, return None to indicate no check performed
        return None
    
    async def _check_virustotal(self, ip_address: str) -> Optional[Dict[str, Any]]:
        """Check IP reputation using VirusTotal."""
        # This would require an API key
        # For now, return None to indicate no check performed
        return None
    
    async def _check_ipqualityscore(self, ip_address: str) -> Optional[Dict[str, Any]]:
        """Check IP reputation using IPQualityScore."""
        # This would require an API key
        # For now, return None to indicate no check performed
        return None


class AlertManager:
    """Main alert manager that coordinates all alert channels."""
    
    def __init__(self):
        self.settings = get_settings()
        self.logger = get_structured_logger("honeypot.alerts")
        
        # Initialize alert senders
        self.email_sender = EmailAlertSender()
        self.webhook_sender = WebhookAlertSender()
        self.slack_sender = SlackAlertSender()
        
        # Initialize threat intelligence
        self.threat_intel = ThreatIntelligence()
        
        # Alert tracking for rate limiting
        self.alert_history = {}
        self.rate_limit_window = timedelta(minutes=self.settings.alerts.time_window_minutes)
    
    async def send_alert(self, alert_data: AlertData) -> bool:
        """Send alert through all configured channels."""
        if not self.settings.alerts.enabled:
            return False
        
        # Check rate limiting
        if self._is_rate_limited(alert_data):
            self.logger.info("Alert rate limited",
                           alert_type=alert_data.alert_type,
                           source_ip=alert_data.source_ip)
            return False
        
        # Add threat intelligence data
        if alert_data.source_ip:
            threat_data = await self.threat_intel.check_ip_reputation(alert_data.source_ip)
            if threat_data and "error" not in threat_data:
                if not alert_data.metadata:
                    alert_data.metadata = {}
                alert_data.metadata["threat_intelligence"] = threat_data
        
        # Send alerts through all channels
        results = await asyncio.gather(
            self.email_sender.send_alert(alert_data),
            self.webhook_sender.send_alert(alert_data),
            self.slack_sender.send_alert(alert_data),
            return_exceptions=True
        )
        
        # Log results
        success_count = sum(1 for r in results if isinstance(r, bool) and r)
        self.logger.info("Alert sent",
                        alert_type=alert_data.alert_type,
                        severity=alert_data.severity,
                        source_ip=alert_data.source_ip,
                        success_count=success_count,
                        total_channels=len(results))
        
        return success_count > 0
    
    def _is_rate_limited(self, alert_data: AlertData) -> bool:
        """Check if alert should be rate limited."""
        key = f"{alert_data.source_ip}:{alert_data.alert_type}"
        now = datetime.now()
        
        if key in self.alert_history:
            last_alert_time = self.alert_history[key]
            if now - last_alert_time < self.rate_limit_window:
                return True
        
        self.alert_history[key] = now
        return False
    
    async def send_connection_alert(self, source_ip: str, service: str, port: int,
                                  user_agent: Optional[str] = None, **kwargs):
        """Send connection alert."""
        alert_data = AlertData(
            alert_type=AlertType.CONNECTION,
            severity=AlertLevel.INFO,
            source_ip=source_ip,
            service=service,
            message=f"New connection to {service} service on port {port}",
            timestamp=datetime.now(),
            metadata={
                "port": port,
                "user_agent": user_agent,
                **kwargs
            }
        )
        await self.send_alert(alert_data)
    
    async def send_authentication_alert(self, source_ip: str, service: str,
                                      username: str, success: bool, **kwargs):
        """Send authentication alert."""
        severity = AlertLevel.WARNING if success else AlertLevel.INFO
        message = f"{'Successful' if success else 'Failed'} authentication attempt"
        
        alert_data = AlertData(
            alert_type=AlertType.AUTHENTICATION,
            severity=severity,
            source_ip=source_ip,
            service=service,
            message=message,
            timestamp=datetime.now(),
            metadata={
                "username": username,
                "success": success,
                **kwargs
            }
        )
        await self.send_alert(alert_data)
    
    async def send_command_alert(self, source_ip: str, service: str, command: str,
                               session_id: str, **kwargs):
        """Send command execution alert."""
        alert_data = AlertData(
            alert_type=AlertType.COMMAND,
            severity=AlertLevel.WARNING,
            source_ip=source_ip,
            service=service,
            message=f"Command executed: {command}",
            timestamp=datetime.now(),
            metadata={
                "command": command,
                "session_id": session_id,
                **kwargs
            }
        )
        await self.send_alert(alert_data)
    
    async def send_file_upload_alert(self, source_ip: str, service: str, filename: str,
                                   file_size: int, file_hash: str, **kwargs):
        """Send file upload alert."""
        alert_data = AlertData(
            alert_type=AlertType.FILE_UPLOAD,
            severity=AlertLevel.CRITICAL,
            source_ip=source_ip,
            service=service,
            message=f"File upload detected: {filename}",
            timestamp=datetime.now(),
            metadata={
                "filename": filename,
                "file_size": file_size,
                "file_hash": file_hash,
                **kwargs
            }
        )
        await self.send_alert(alert_data)
    
    async def send_attack_alert(self, source_ip: str, service: str, attack_type: str,
                              payload: str, severity: str = AlertLevel.CRITICAL, **kwargs):
        """Send attack detection alert."""
        alert_data = AlertData(
            alert_type=AlertType.ATTACK,
            severity=severity,
            source_ip=source_ip,
            service=service,
            message=f"Attack detected: {attack_type}",
            timestamp=datetime.now(),
            metadata={
                "attack_type": attack_type,
                "payload": payload,
                **kwargs
            }
        )
        await self.send_alert(alert_data)


# Global alert manager instance
alert_manager = AlertManager()


def get_alert_manager() -> AlertManager:
    """Get the global alert manager instance."""
    return alert_manager


# Convenience functions for backward compatibility
async def send_email_alert(ip: str, service: str = "unknown", **kwargs):
    """Legacy email alert function."""
    await alert_manager.send_connection_alert(ip, service, 0, **kwargs)


async def send_alert(alert_type: str, source_ip: str, service: str, message: str,
                    severity: str = AlertLevel.INFO, **kwargs):
    """Generic alert function."""
    alert_data = AlertData(
        alert_type=alert_type,
        severity=severity,
        source_ip=source_ip,
        service=service,
        message=message,
        timestamp=datetime.now(),
        metadata=kwargs
    )
    await alert_manager.send_alert(alert_data)