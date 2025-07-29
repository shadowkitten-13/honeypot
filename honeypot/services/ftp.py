"""
FTP honeypot service with realistic server emulation.
"""

import asyncio
import hashlib
import os
import random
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


class FTPService:
    """FTP honeypot service."""
    
    def __init__(self):
        self.settings = get_settings()
        self.logger = get_structured_logger("honeypot.ftp")
        self.alert_manager = get_alert_manager()
        self.repository = get_repository()
        self.fake_fs = FakeFilesystem()
        
        self.server_socket = None
        self.running = False
    
    def start(self):
        """Start the FTP service."""
        try:
            self.server_socket = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            self.server_socket.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            self.server_socket.bind((self.settings.services.ftp_host, self.settings.services.ftp_port))
            self.server_socket.listen(100)
            
            self.running = True
            self.logger.info("FTP honeypot started",
                           host=self.settings.services.ftp_host,
                           port=self.settings.services.ftp_port)
            
            print(f"[FTP Honeypot] Listening on {self.settings.services.ftp_host}:{self.settings.services.ftp_port}")
            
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
                    self.logger.error("Error accepting FTP connection", error=str(e))
        
        except Exception as e:
            self.logger.error("Failed to start FTP server", error=str(e))
            raise
    
    def _handle_client(self, client_socket: socket.socket, client_address: tuple):
        """Handle FTP client connection."""
        try:
            # Send welcome banner
            client_socket.send(f"220 {self.settings.services.ftp_banner}\r\n".encode())
            
            # Log connection
            self._log_connection(client_address[0])
            
            # Handle FTP commands
            while self.running:
                try:
                    data = client_socket.recv(1024).decode('utf-8', errors='ignore')
                    if not data:
                        break
                    
                    command = data.strip().upper()
                    self._handle_command(client_socket, command, client_address[0])
                
                except Exception as e:
                    self.logger.error("FTP command handling error", error=str(e))
                    break
        
        except Exception as e:
            self.logger.error("FTP client handling error", error=str(e))
        
        finally:
            try:
                client_socket.close()
            except:
                pass
    
    def _handle_command(self, client_socket: socket.socket, command: str, client_ip: str):
        """Handle FTP command."""
        if command.startswith("USER"):
            client_socket.send("331 Please specify the password.\r\n".encode())
        elif command.startswith("PASS"):
            client_socket.send("230 Login successful.\r\n".encode())
        elif command.startswith("QUIT"):
            client_socket.send("221 Goodbye.\r\n".encode())
            client_socket.close()
        elif command.startswith("LIST") or command.startswith("NLST"):
            client_socket.send("150 Here comes the directory listing.\r\n".encode())
            listing = self._generate_directory_listing()
            client_socket.send(listing.encode())
            client_socket.send("226 Directory send OK.\r\n".encode())
        elif command.startswith("PWD"):
            client_socket.send('257 "/" is the current directory.\r\n'.encode())
        elif command.startswith("CWD"):
            client_socket.send("250 Directory successfully changed.\r\n".encode())
        elif command.startswith("TYPE"):
            client_socket.send("200 Type set to I.\r\n".encode())
        elif command.startswith("PASV"):
            client_socket.send("227 Entering Passive Mode (127,0,0,1,123,45).\r\n".encode())
        elif command.startswith("PORT"):
            client_socket.send("200 PORT command successful.\r\n".encode())
        else:
            client_socket.send("500 Unknown command.\r\n".encode())
    
    def _log_connection(self, client_ip: str):
        """Log FTP connection."""
        geo_data = get_geoip_data(client_ip) if self.settings.monitoring.geoip_enabled else None
        
        # Log to database
        self.repository.log_connection(
            source_ip=client_ip,
            service="ftp",
            port=self.settings.services.ftp_port,
            geolocation_data=geo_data
        )
        
        # Send alert
        # asyncio.create_task(
        #     self.alert_manager.send_connection_alert(
        #         source_ip=client_ip,
        #         service="ftp",
        #         port=self.settings.services.ftp_port
        #     )
        # )
    
    def _generate_directory_listing(self) -> str:
        """Generate fake directory listing."""
        files = [
            "drwxr-xr-x 2 user user 4096 Jan 15 10:30 .",
            "drwxr-xr-x 3 user user 4096 Jan 15 10:30 ..",
            "-rw-r--r-- 1 user user 1234 Jan 15 10:30 README.txt",
            "-rw-r--r-- 1 user user 5678 Jan 15 10:30 config.conf",
            "drwxr-xr-x 2 user user 4096 Jan 15 10:30 public",
            "drwxr-xr-x 2 user user 4096 Jan 15 10:30 private"
        ]
        return "\r\n".join(files) + "\r\n"
    
    def stop(self):
        """Stop the FTP service."""
        self.running = False
        if self.server_socket:
            self.server_socket.close()
        
        self.logger.info("FTP honeypot stopped")