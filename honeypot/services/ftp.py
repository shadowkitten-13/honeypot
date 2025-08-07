# FTP Service
import socket
import threading
import uuid
from datetime import datetime
from typing import Dict, Any
from ..logger import Logger
from ..database import get_repository


class FTPService:
    
    def __init__(self, host: str = "0.0.0.0", port: int = 21):
        self.host = host    # Listen on all interfaces
        self.port = port    # Default port 21
        self.logger = Logger("ftp_honeypot") # Structured logging
        self.repository = None  # Database repository
        self.server_socket = None  
        self.running = False
        self.active_sessions = {} # Track connected clients
        
        # Initialize database repository
        try:
            self.repository = get_repository()
        except Exception as e:
            self.logger.error(f"Failed to initialize database repository: {e}")
    
    def start(self):
        """Start the FTP honeypot server."""
        try:
            # Create TCP socket
            self.server_socket = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            self.server_socket.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            
            # Bind and listen
            self.server_socket.bind((self.host, self.port))
            self.server_socket.listen(100)
            
            self.running = True
            self.logger.info(f"FTP honeypot started on {self.host}:{self.port}")
            
            # Accept connections
            while self.running:
                try:
                    client_socket, client_address = self.server_socket.accept()
                    client_thread = threading.Thread(
                        target=self._handle_client,
                        args=(client_socket, client_address),
                        daemon=True
                    )
                    client_thread.start()
                except Exception as e:
                    if self.running:
                        self.logger.error(f"Error accepting connection: {e}")
            
        except Exception as e:
            self.logger.error(f"Failed to start FTP honeypot: {str(e)}")
    
    def stop(self):
        """Stop the FTP honeypot server."""
        self.running = False
        if self.server_socket:
            self.server_socket.close()
        self.logger.info("FTP honeypot stopped")
    
    def _handle_client(self, client_socket: socket.socket, client_address: tuple):
        """Handle a single FTP client connection."""
        session_id = str(uuid.uuid4())
        client_ip = client_address[0]
        
        # Initialize session
        self.active_sessions[session_id] = {
            "client_ip": client_ip,
            "username": None,
            "authenticated": False,
            "current_dir": "/",
            "start_time": datetime.now()
        }
        
        try:
            # Log connection
            self.logger.connection_attempt(client_ip, session_id)
            
            # Log to database
            if self.repository:
                try:
                    self.repository.log_connection(
                        source_ip=client_ip,
                        service="ftp",
                        port=self.port,
                        session_id=session_id
                    )
                except Exception as e:
                    self.logger.error(f"Failed to log connection: {e}")
            
            # Send welcome banner
            self._send_response(client_socket, "220 FTP server ready.")
            
            # Command processing loop
            while self.running:
                try:
                    data = client_socket.recv(1024).decode('utf-8', errors='ignore')
                    if not data:
                        break
                    
                    command_line = data.strip()
                    if command_line:
                        self._handle_command(client_socket, command_line, session_id)
                
                except Exception as e:
                    self.logger.error(f"Command handling error: {e}")
                    break
        
        except Exception as e:
            self.logger.error(f"Client handling error: {e}")
        
        finally:
            # Cleanup
            if session_id in self.active_sessions:
                del self.active_sessions[session_id]
            try:
                client_socket.close()
            except:
                pass
    
    def _handle_command(self, client_socket: socket.socket, command_line: str, session_id: str):
        """Handle FTP commands."""
        session = self.active_sessions[session_id]
        client_ip = session["client_ip"]
        
        # Parse command
        parts = command_line.split(' ', 1)
        command = parts[0].upper().strip()
        argument = parts[1].strip() if len(parts) > 1 else ""
        
        # Log command
        self.logger.command_execution(client_ip, command, session_id, argument=argument)
        
        # Log to database
        if self.repository:
            try:
                self.repository.log_connection(
                    source_ip=client_ip,
                    service="ftp",
                    port=self.port,
                    session_id=session_id,
                    username=session.get("username"),
                    command=command,
                    data=argument
                )
            except Exception as e:
                self.logger.error(f"Failed to log command: {e}")
        
        # Handle commands
        if command == "USER":
            session["username"] = argument
            self._send_response(client_socket, "331 Please specify the password.")
        
        elif command == "PASS":
            session["authenticated"] = True
            self.logger.authentication_attempt(client_ip, session["username"], argument, True)
            self._send_response(client_socket, "230 Login successful.")
        
        elif command == "QUIT":
            self._send_response(client_socket, "221 Goodbye.")
            client_socket.close()
        
        elif command == "SYST":
            self._send_response(client_socket, "215 UNIX Type: L8")
        
        elif command == "PWD":
            self._send_response(client_socket, f'257 "{session["current_dir"]}" is the current directory.')
        
        elif command == "CWD":
            session["current_dir"] = argument
            self._send_response(client_socket, "250 Directory successfully changed.")
        
        elif command == "LIST":
            # Send directory listing directly on control connection
            self._send_response(client_socket, "150 Here comes the directory listing.")
            listing = "drwxr-xr-x 2 user user 4096 Jan 15 10:30 .\r\n"
            listing += "drwxr-xr-x 2 user user 4096 Jan 15 10:30 ..\r\n"
            listing += "-rw-r--r-- 1 user user 1024 Jan 15 10:30 readme.txt\r\n"
            listing += "-rw-r--r-- 1 user user 2048 Jan 15 10:35 config.txt\r\n"
            listing += "drwxr-xr-x 2 user user 4096 Jan 15 10:40 documents\r\n"
            client_socket.send(listing.encode())
            self._send_response(client_socket, "226 Directory send OK.")
        
        elif command == "NLST":
            # Send name list directly on control connection
            self._send_response(client_socket, "150 Here comes the directory listing.")
            listing = ".\r\n..\r\nreadme.txt\r\nconfig.txt\r\ndocuments\r\n"
            client_socket.send(listing.encode())
            self._send_response(client_socket, "226 Directory send OK.")
        
        elif command == "TYPE":
            if argument in ["I", "A"]:  # I=Binary, A=ASCII
                self._send_response(client_socket, f"200 Type set to {argument}.")
            elif argument == "L":  # Local byte size
                self._send_response(client_socket, "200 Type set to L8.")
            else:
                self._send_response(client_socket, "504 Command not implemented for that parameter.")
        
        elif command == "PASV":
            # Simulate passive mode response (fake IP and port)
            self._send_response(client_socket, "227 Entering Passive Mode (127,0,0,1,123,45).")
        
        elif command == "NOOP":
            self._send_response(client_socket, "200 OK")
        
        else:
            self._send_response(client_socket, "500 Unknown command.")
    
    def _send_response(self, client_socket: socket.socket, message: str):
        """Send response to client."""
        try:
            client_socket.send(f"{message}\r\n".encode())
        except Exception as e:
            self.logger.error(f"Failed to send response: {e}")
    
    def get_status(self) -> Dict[str, Any]:
        """Get FTP service status."""
        return {
            "running": self.running,
            "host": self.host,
            "port": self.port,
            "connections": len(self.active_sessions)
        } 