"""
Telnet honeypot service with realistic server emulation.
"""

import asyncio
import socket
import threading
import time
from datetime import datetime
from typing import Any, Dict, Optional

from ..alert import get_alert_manager
from ..config import get_settings
from ..database import get_repository
from ..logger import get_structured_logger
from ..utils.deception import FakeFilesystem
from ..utils.geoip import get_geoip_data


class TelnetService:
    """Telnet honeypot service."""
    
    def __init__(self):
        self.settings = get_settings()
        self.logger = get_structured_logger("honeypot.telnet")
        self.alert_manager = get_alert_manager()
        self.repository = get_repository()
        self.fake_fs = FakeFilesystem()
        
        self.server_socket = None
        self.running = False
    
    def start(self):
        """Start the Telnet service."""
        try:
            self.server_socket = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            self.server_socket.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            self.server_socket.bind((self.settings.services.telnet_host, self.settings.services.telnet_port))
            self.server_socket.listen(100)
            
            self.running = True
            self.logger.info("Telnet honeypot started",
                           host=self.settings.services.telnet_host,
                           port=self.settings.services.telnet_port)
            
            print(f"[Telnet Honeypot] Listening on {self.settings.services.telnet_host}:{self.settings.services.telnet_port}")
            
            while self.running:
                try:
                    client_socket, client_address = self.server_socket.accept()
                    client_thread = threading.Thread(
                        target=self._handle_client,
                        args=(client_socket, client_address)
                    )
                    client_thread.daemon = True
                    client_thread.start()
                
                except KeyboardInterrupt:
                    self.stop()
                    break
                except Exception as e:
                    self.logger.error("Error accepting Telnet connection", error=str(e))
        
        except Exception as e:
            self.logger.error("Failed to start Telnet server", error=str(e))
            raise
    
    def _handle_client(self, client_socket: socket.socket, client_address: tuple):
        """Handle Telnet client connection."""
        try:
            # Send welcome banner
            banner = f"{self.settings.services.telnet_banner}\r\n\r\nlogin: "
            client_socket.send(banner.encode())
            
            # Log connection
            self._log_connection(client_address[0])
            
            # Handle login
            self._handle_login(client_socket, client_address[0])
        
        except Exception as e:
            self.logger.error("Telnet client handling error", error=str(e))
        
        finally:
            try:
                client_socket.close()
            except:
                pass
    
    def _handle_login(self, client_socket: socket.socket, client_ip: str):
        """Handle Telnet login process."""
        try:
            # Get username
            username_data = client_socket.recv(1024).decode('utf-8', errors='ignore')
            username = username_data.strip()
            
            # Send password prompt
            client_socket.send("Password: ".encode())
            
            # Get password
            password_data = client_socket.recv(1024).decode('utf-8', errors='ignore')
            password = password_data.strip()
            
            # Log authentication attempt
            self._log_authentication(client_ip, username, password)
            
            # Check credentials (accept admin:admin for honeypot)
            if username == "admin" and password == "admin":
                client_socket.send("Welcome to Ubuntu 20.04.3 LTS\r\n".encode())
                client_socket.send("Last login: {} from {}\r\n".format(
                    datetime.now().strftime('%a %b %d %H:%M:%S %Y'),
                    client_ip
                ).encode())
                client_socket.send("admin@server:~$ ".encode())
                
                # Simple shell simulation
                try:
                    while True:
                        data = client_socket.recv(1024).decode('utf-8', errors='ignore')
                        if not data or 'exit' in data.lower():
                            break
                        client_socket.send("bash: {}: command not found\r\nadmin@server:~$ ".format(data.strip()).encode())
                except:
                    pass
            else:
                client_socket.send("Login incorrect\r\n".encode())
                client_socket.send("login: ".encode())
                time.sleep(2)
            
            client_socket.close()
        
        except Exception as e:
            self.logger.error("Telnet login handling error", error=str(e))
    
    def _log_connection(self, client_ip: str):
        """Log Telnet connection."""
        geo_data = get_geoip_data(client_ip) if self.settings.monitoring.geoip_enabled else None
        
        # Log to database
        self.repository.log_connection(
            source_ip=client_ip,
            service="telnet",
            port=self.settings.services.telnet_port,
            geolocation_data=geo_data
        )
        
        # # Send alert
        # asyncio.create_task(
        #     self.alert_manager.send_connection_alert(
        #         source_ip=client_ip,
        #         service="telnet",
        #         port=self.settings.services.telnet_port
        #     )
        # )
    
    def _log_authentication(self, client_ip: str, username: str, password: str):
        """Log authentication attempt."""
        # Log to database
        connection = self.repository.log_connection(
            source_ip=client_ip,
            service="telnet",
            port=self.settings.services.telnet_port
        )
        
        self.repository.log_authentication(
            connection_id=connection.id,
            username=username,
            password=password,
            success=False,
            service="telnet"
        )
        
        # Send alert
        # asyncio.create_task(
        #     self.alert_manager.send_authentication_alert(
        #         source_ip=client_ip,
        #         service="telnet",
        #         username=username,
        #         password=password,
        #         success=False
        #     )
        # )
    
    def stop(self):
        """Stop the Telnet service."""
        self.running = False
        if self.server_socket:
            self.server_socket.close()
        
        self.logger.info("Telnet honeypot stopped") 