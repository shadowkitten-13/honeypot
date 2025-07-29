#!/usr/bin/env python3
"""
Simplified SSH honeypot using only standard library dependencies.
"""

import socket
import threading
import time
import hashlib
import os
import random
from datetime import datetime
from typing import Dict, List, Tuple, Optional

from ...config import get_settings
from ...logger import get_structured_logger
from ...database import get_repository
from ...utils.geoip import get_geoip_data


class SimpleSSHServer:
    """Simple SSH server using only standard library."""
    
    def __init__(self):
        self.settings = get_settings()
        self.logger = get_structured_logger("honeypot.ssh")
        self.repository = get_repository()
        
        # SSH banner and version
        self.ssh_banner = "SSH-2.0-OpenSSH_8.2p1 Ubuntu-4ubuntu0.5"
        
        # Fake user credentials
        self.users = {
            "admin": "admin",
            "root": "password123",
            "ubuntu": "ubuntu",
            "user": "user123"
        }
        
        # Fake filesystem
        self.filesystem = {
            "/home/admin": {
                "type": "dir",
                "contents": ["config.txt", "backup.tar.gz", "logs/", "data/"]
            },
            "/home/admin/config.txt": {
                "type": "file",
                "content": "Server configuration\nPort: 22\nHost: localhost\n"
            },
            "/home/admin/backup.tar.gz": {
                "type": "file",
                "content": "Fake backup file content"
            },
            "/etc/passwd": {
                "type": "file",
                "content": "root:x:0:0:root:/root:/bin/bash\nadmin:x:1000:1000:Admin User:/home/admin:/bin/bash\n"
            },
            "/etc/shadow": {
                "type": "file",
                "content": "root:$6$salt$hash:18000:0:99999:7:::\nadmin:$6$salt$hash:18000:0:99999:7:::\n"
            }
        }
        
        self.server_socket = None
        self.running = False
    
    def start(self):
        """Start the SSH server."""
        try:
            self.server_socket = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            self.server_socket.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            self.server_socket.bind((self.settings.services.ssh_host, self.settings.services.ssh_port))
            self.server_socket.listen(100)
            
            self.running = True
            self.logger.info("Simple SSH honeypot started",
                           host=self.settings.services.ssh_host,
                           port=self.settings.services.ssh_port)
            
            print(f"[SSH Honeypot] Listening on {self.settings.services.ssh_host}:{self.settings.services.ssh_port}")
            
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
                    self.logger.error("Error accepting connection", error=str(e))
        
        except Exception as e:
            self.logger.error("Failed to start SSH server", error=str(e))
            raise
    
    def _handle_client(self, client_socket: socket.socket, client_address: Tuple[str, int]):
        """Handle SSH client connection."""
        client_ip = client_address[0]
        
        try:
            # Log connection
            self._log_connection(client_ip)
            
            # Send SSH banner
            client_socket.send(f"{self.ssh_banner}\r\n".encode())
            
            # Simulate SSH handshake
            data = client_socket.recv(1024).decode('utf-8', errors='ignore')
            if not data.startswith("SSH-2.0-"):
                client_socket.close()
                return
            
            # Send key exchange
            client_socket.send(b"\x00\x00\x00\x00\x00\x00\x00\x00")
            
            # Authentication phase
            if self._handle_authentication(client_socket, client_ip):
                # Start shell session
                self._handle_shell(client_socket, client_ip)
        
        except Exception as e:
            self.logger.error("SSH client handling error", error=str(e), source_ip=client_ip)
        finally:
            client_socket.close()
    
    def _handle_authentication(self, client_socket: socket.socket, client_ip: str) -> bool:
        """Handle SSH authentication."""
        try:
            # Send authentication banner
            client_socket.send(b"Ubuntu 20.04.3 LTS\r\n")
            client_socket.send(f"admin@{self.settings.services.ssh_host}'s password: ".encode())
            
            # Get password
            password_data = client_socket.recv(1024).decode('utf-8', errors='ignore')
            password = password_data.strip()
            
            # Check credentials
            if password in self.users.values():
                username = "admin"  # Default user
                self._log_authentication(client_ip, username, password, True)
                client_socket.send(b"Welcome to Ubuntu 20.04.3 LTS (GNU/Linux 5.4.0-74-generic x86_64)\r\n")
                return True
            else:
                self._log_authentication(client_ip, "unknown", password, False)
                client_socket.send(b"Permission denied, please try again.\r\n")
                return False
        
        except Exception as e:
            self.logger.error("Authentication error", error=str(e), source_ip=client_ip)
            return False
    
    def _handle_shell(self, client_socket: socket.socket, client_ip: str):
        """Handle interactive shell session."""
        try:
            client_socket.send(b"admin@server:~$ ")
            
            while True:
                data = client_socket.recv(1024).decode('utf-8', errors='ignore')
                if not data:
                    break
                
                command = data.strip()
                if command.lower() in ['exit', 'quit', 'logout']:
                    break
                
                # Execute command
                output = self._execute_command(command)
                client_socket.send(output.encode())
                client_socket.send(b"admin@server:~$ ")
                
                # Log command
                self._log_command(client_ip, command)
        
        except Exception as e:
            self.logger.error("Shell handling error", error=str(e), source_ip=client_ip)
    
    def _execute_command(self, command: str) -> str:
        """Execute a shell command and return output."""
        cmd_parts = command.split()
        if not cmd_parts:
            return ""
        
        cmd = cmd_parts[0].lower()
        args = cmd_parts[1:] if len(cmd_parts) > 1 else []
        
        if cmd == "ls":
            return self._handle_ls(args)
        elif cmd == "pwd":
            return "/home/admin\n"
        elif cmd == "whoami":
            return "admin\n"
        elif cmd == "id":
            return "uid=1000(admin) gid=1000(admin) groups=1000(admin)\n"
        elif cmd == "ps":
            return self._handle_ps()
        elif cmd == "top":
            return self._handle_top()
        elif cmd == "df":
            return self._handle_df()
        elif cmd == "cat":
            return self._handle_cat(args)
        elif cmd == "uname":
            return "Linux server 5.4.0-74-generic #83-Ubuntu SMP Sat May 8 02:35:39 UTC 2021 x86_64 x86_64 x86_64 GNU/Linux\n"
        elif cmd == "hostname":
            return "server\n"
        elif cmd == "uptime":
            return " 14:30:45 up 2 days,  3:45,  1 user,  load average: 0.52, 0.58, 0.59\n"
        elif cmd == "clear":
            return "\033[2J\033[H"
        else:
            return f"bash: {cmd}: command not found\n"
    
    def _handle_ls(self, args: List[str]) -> str:
        """Handle ls command."""
        path = args[0] if args else "/home/admin"
        if path in self.filesystem and self.filesystem[path]["type"] == "dir":
            contents = self.filesystem[path]["contents"]
            return "  ".join(contents) + "\n"
        return f"ls: cannot access '{path}': No such file or directory\n"
    
    def _handle_ps(self) -> str:
        """Handle ps command."""
        return """  PID TTY          TIME CMD
    1 ?        00:00:01 systemd
  123 ?        00:00:00 sshd
  456 ?        00:00:00 bash
  789 ?        00:00:00 ps\n"""
    
    def _handle_top(self) -> str:
        """Handle top command."""
        return """top - 14:30:45 up 2 days,  3:45,  1 user,  load average: 0.52, 0.58, 0.59
Tasks:  95 total,   1 running,  94 sleeping,   0 stopped,   0 zombie
%Cpu(s):  2.3 us,  1.2 sy,  0.0 ni, 96.3 id,  0.2 wa,  0.0 hi,  0.0 si,  0.0 st
MiB Mem :   2048.0 total,    512.0 free,    768.0 used,    768.0 buff/cache
MiB Swap:   1024.0 total,   1024.0 free,      0.0 used.   1024.0 avail Mem

  PID USER      PR  NI    VIRT    RES    SHR S  %CPU  %MEM     TIME+ COMMAND
    1 root      20   0  168000  12345   6789 S   0.0   0.6   0:01.23 systemd
  123 root      20   0  145000   9876   5432 S   0.0   0.5   0:00.45 sshd
  456 admin     20   0   12345   3456   2345 S   0.0   0.2   0:00.12 bash\n"""
    
    def _handle_df(self) -> str:
        """Handle df command."""
        return """Filesystem     1K-blocks    Used Available Use% Mounted on
/dev/sda1       20971520 8388608  12582912  40% /
tmpfs            1048576       0   1048576   0% /dev/shm
tmpfs            2097152       0   2097152   0% /tmp\n"""
    
    def _handle_cat(self, args: List[str]) -> str:
        """Handle cat command."""
        if not args:
            return "cat: missing file operand\n"
        
        filename = args[0]
        if filename in self.filesystem and self.filesystem[filename]["type"] == "file":
            return self.filesystem[filename]["content"] + "\n"
        return f"cat: {filename}: No such file or directory\n"
    
    def _log_connection(self, client_ip: str):
        """Log SSH connection."""
        geo_data = get_geoip_data(client_ip) if self.settings.monitoring.geoip_enabled else None
        
        self.repository.log_connection(
            source_ip=client_ip,
            service="ssh",
            port=self.settings.services.ssh_port,
            geolocation_data=geo_data
        )
    
    def _log_authentication(self, client_ip: str, username: str, password: str, success: bool):
        """Log authentication attempt."""
        connection = self.repository.log_connection(
            source_ip=client_ip,
            service="ssh",
            port=self.settings.services.ssh_port
        )
        
        self.repository.log_authentication(
            connection_id=connection.id,
            username=username,
            password=password,
            success=success,
            service="ssh"
        )
    
    def _log_command(self, client_ip: str, command: str):
        """Log command execution."""
        connection = self.repository.log_connection(
            source_ip=client_ip,
            service="ssh",
            port=self.settings.services.ssh_port
        )
        
        self.repository.log_command(
            connection_id=connection.id,
            session_id=f"ssh-{client_ip}-{int(time.time())}",
            command=command,
            service="ssh"
        )
    
    def stop(self):
        """Stop the SSH server."""
        self.running = False
        if self.server_socket:
            self.server_socket.close()
        
        self.logger.info("Simple SSH honeypot stopped")


# Export the class
SSHServer = SimpleSSHServer
