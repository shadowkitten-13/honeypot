# FTP Service
import socket
import threading
import uuid
import random
import time
from datetime import datetime, timedelta
from typing import Dict, Any, List, Optional
try:
    from ..logger import Logger
    from ..database import get_repository
except ImportError:
    # Handle direct import for testing
    import sys
    import os
    sys.path.append(os.path.join(os.path.dirname(__file__), '..'))
    from logger import Logger
    from database import get_repository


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
        
        # Initialize realistic fake filesystem
        self._init_fake_filesystem()
        
        # Track dynamic file operations (deletions, uploads, etc.)
        self.deleted_files = set()  # Track deleted files across sessions
        self.uploaded_files = {}    # Track uploaded files with metadata
        self.file_counter = 0       # For generating unique file IDs
    
    def _init_fake_filesystem(self):
        """Initialize a realistic fake filesystem with corporate-style files."""
        self.fake_filesystem = {
            "/": {
                "type": "directory",
                "permissions": "drwxr-xr-x",
                "owner": "root",
                "group": "root",
                "size": 4096,
                "modified": datetime.now() - timedelta(days=30),
                "contents": {
                    "backup": {"type": "directory", "permissions": "drwxr-xr-x", "owner": "ftp", "group": "ftp", "size": 4096, "modified": datetime.now() - timedelta(days=5)},
                    "private": {"type": "directory", "permissions": "drwxr-xr-x", "owner": "admin", "group": "admin", "size": 4096, "modified": datetime.now() - timedelta(days=2)},
                    "uploads": {"type": "directory", "permissions": "drwxr-xr-x", "owner": "ftp", "group": "ftp", "size": 4096, "modified": datetime.now() - timedelta(hours=12)},
                    "public": {"type": "directory", "permissions": "drwxr-xr-x", "owner": "ftp", "group": "ftp", "size": 4096, "modified": datetime.now() - timedelta(days=1)},
                    "readme.txt": {"type": "file", "permissions": "-rw-r--r--", "owner": "ftp", "group": "ftp", "size": 1024, "modified": datetime.now() - timedelta(days=10)},
                    "config.txt": {"type": "file", "permissions": "-rw-r--r--", "owner": "ftp", "group": "ftp", "size": 2048, "modified": datetime.now() - timedelta(days=5)},
                    "index.html": {"type": "file", "permissions": "-rw-r--r--", "owner": "ftp", "group": "ftp", "size": 1536, "modified": datetime.now() - timedelta(days=3)}
                }
            },
            "/backup": {
                "type": "directory",
                "permissions": "drwxr-xr-x",
                "owner": "ftp",
                "group": "ftp",
                "size": 4096,
                "modified": datetime.now() - timedelta(days=5),
                "contents": {
                    "database_backup.sql.gz": {"type": "file", "permissions": "-rw-r--r--", "owner": "ftp", "group": "ftp", "size": 52428800, "modified": datetime.now() - timedelta(days=1)},
                    "system_backup.tar.gz": {"type": "file", "permissions": "-rw-r--r--", "owner": "ftp", "group": "ftp", "size": 104857600, "modified": datetime.now() - timedelta(days=2)},
                    "config_backup.zip": {"type": "file", "permissions": "-rw-r--r--", "owner": "ftp", "group": "ftp", "size": 2097152, "modified": datetime.now() - timedelta(days=3)},
                    "logs_backup.tar": {"type": "file", "permissions": "-rw-r--r--", "owner": "ftp", "group": "ftp", "size": 15728640, "modified": datetime.now() - timedelta(days=4)}
                }
            },
            "/private": {
                "type": "directory",
                "permissions": "drwxr-xr-x",
                "owner": "admin",
                "group": "admin",
                "size": 4096,
                "modified": datetime.now() - timedelta(days=2),
                "contents": {
                    "passwords.txt": {"type": "file", "permissions": "-rw-r--r--", "owner": "admin", "group": "admin", "size": 512, "modified": datetime.now() - timedelta(hours=6)},
                    "admin_credentials.db": {"type": "file", "permissions": "-rw-r--r--", "owner": "admin", "group": "admin", "size": 8192, "modified": datetime.now() - timedelta(hours=12)},
                    "ssh_keys.tar.gz": {"type": "file", "permissions": "-rw-r--r--", "owner": "admin", "group": "admin", "size": 4096, "modified": datetime.now() - timedelta(days=1)},
                    "internal_docs.pdf": {"type": "file", "permissions": "-rw-r--r--", "owner": "admin", "group": "admin", "size": 1048576, "modified": datetime.now() - timedelta(days=2)}
                }
            },
            "/uploads": {
                "type": "directory",
                "permissions": "drwxr-xr-x",
                "owner": "ftp",
                "group": "ftp",
                "size": 4096,
                "modified": datetime.now() - timedelta(hours=12),
                "contents": {
                    "user_upload.txt": {"type": "file", "permissions": "-rw-r--r--", "owner": "ftp", "group": "ftp", "size": 256, "modified": datetime.now() - timedelta(hours=2)},
                    "temp_file.dat": {"type": "file", "permissions": "-rw-r--r--", "owner": "ftp", "group": "ftp", "size": 1024, "modified": datetime.now() - timedelta(hours=1)}
                }
            },
            "/public": {
                "type": "directory",
                "permissions": "drwxr-xr-x",
                "owner": "ftp",
                "group": "ftp",
                "size": 4096,
                "modified": datetime.now() - timedelta(days=1),
                "contents": {
                    "downloads.txt": {"type": "file", "permissions": "-rw-r--r--", "owner": "ftp", "group": "ftp", "size": 768, "modified": datetime.now() - timedelta(days=1)},
                    "public_files.zip": {"type": "file", "permissions": "-rw-r--r--", "owner": "ftp", "group": "ftp", "size": 5120, "modified": datetime.now() - timedelta(days=2)}
                }
            }
        }
    
    def _get_welcome_banner(self) -> str:
        """Get a realistic corporate-style welcome banner."""
        banners = [
            "220-FileZilla Server 1.6.0\r\n220-Welcome to Corporate FTP Server\r\n220-Please login with USER and PASS.\r\n220 ",
            "220-ProFTPD 1.3.6e Server (Corporate FTP) [::ffff:127.0.0.1]\r\n220-Welcome to the corporate file server\r\n220-Please authenticate to continue\r\n220 ",
            "220-vsFTPd 3.0.3 (Corporate File Server)\r\n220-Welcome to the secure file transfer service\r\n220-Login required for access\r\n220 "
        ]
        return random.choice(banners)
    
    def _get_login_success_message(self, username: str) -> str:
        """Get a realistic login success message."""
        messages = [
            f"230-Welcome {username}!\r\n230-You have successfully logged in to the corporate FTP server.\r\n230-Your session will be logged for security purposes.\r\n230 ",
            f"230-Login successful for user: {username}\r\n230-Access granted to corporate file repository\r\n230-All activities are monitored and logged\r\n230 ",
            f"230-User {username} authenticated successfully\r\n230-Welcome to the secure file transfer system\r\n230-Please be aware that all transfers are logged\r\n230 "
        ]
        return random.choice(messages)
    
    def _get_directory_change_message(self, path: str) -> str:
        """Get a realistic directory change message."""
        if path == "/backup":
            return "250-Current directory is /backup\r\n250-Backup files and system archives\r\n250 "
        elif path == "/private":
            return "250-Current directory is /private\r\n250-Administrative and sensitive files\r\n250 "
        elif path == "/uploads":
            return "250-Current directory is /uploads\r\n250-User upload directory\r\n250 "
        elif path == "/public":
            return "250-Current directory is /public\r\n250-Publicly accessible files\r\n250 "
        else:
            return "250 Directory successfully changed."
    
    def _get_file_info(self, path: str) -> Optional[Dict[str, Any]]:
        """Get file information from the fake filesystem."""
        if path == "/":
            return self.fake_filesystem.get("/")
        
        parts = path.strip("/").split("/")
        current = self.fake_filesystem.get("/")
        
        for part in parts:
            if current and "contents" in current and part in current["contents"]:
                current = current["contents"][part]
            else:
                return None
        
        return current
    
    def _is_file_deleted(self, file_path: str) -> bool:
        """Check if a file has been deleted."""
        return file_path in self.deleted_files
    
    def _delete_file(self, file_path: str):
        """Mark a file as deleted."""
        self.deleted_files.add(file_path)
        self.logger.info(f"File marked as deleted: {file_path}")
    
    def _add_uploaded_file(self, file_path: str, size: int, owner: str = "ftp"):
        """Add an uploaded file to the tracking system."""
        self.file_counter += 1
        file_id = f"upload_{self.file_counter}"
        
        self.uploaded_files[file_path] = {
            "id": file_id,
            "type": "file",
            "permissions": "-rw-r--r--",
            "owner": owner,
            "group": owner,
            "size": size,
            "modified": datetime.now(),
            "uploaded": True
        }
        self.logger.info(f"File marked as uploaded: {file_path} (size: {size})")
    
    def _get_uploaded_file_info(self, file_path: str) -> Optional[Dict[str, Any]]:
        """Get information about an uploaded file."""
        return self.uploaded_files.get(file_path)
    
    def _format_file_listing(self, path: str) -> str:
        """Format a realistic Unix-style file listing with dynamic content."""
        file_info = self._get_file_info(path)
        if not file_info or file_info["type"] != "directory":
            return ""
        
        listing = ""
        contents = file_info.get("contents", {})
        
        # Add . and .. entries
        listing += f"{file_info['permissions']} 2 {file_info['owner']} {file_info['group']} {file_info['size']} {file_info['modified'].strftime('%b %d %H:%M')} .\r\n"
        listing += f"{file_info['permissions']} 2 {file_info['owner']} {file_info['group']} {file_info['size']} {file_info['modified'].strftime('%b %d %H:%M')} ..\r\n"
        
        # Add directory contents (excluding deleted files)
        for name, info in contents.items():
            # Check if this file has been deleted
            file_path = f"{path.rstrip('/')}/{name}"
            if not self._is_file_deleted(file_path):
                listing += f"{info['permissions']} 1 {info['owner']} {info['group']} {info['size']} {info['modified'].strftime('%b %d %H:%M')} {name}\r\n"
        
        # Add uploaded files for this directory
        for file_path, file_info in self.uploaded_files.items():
            if file_path.startswith(path) and file_info.get("uploaded", False):
                filename = file_path.split("/")[-1]
                listing += f"{file_info['permissions']} 1 {file_info['owner']} {file_info['group']} {file_info['size']} {file_info['modified'].strftime('%b %d %H:%M')} {filename}\r\n"
        
        return listing
    
    def _get_file_size(self, file_path: str) -> Optional[int]:
        """Get file size, checking both static and uploaded files."""
        # Check if file is deleted
        if self._is_file_deleted(file_path):
            return None
        
        # Check uploaded files first
        uploaded_info = self._get_uploaded_file_info(file_path)
        if uploaded_info:
            return uploaded_info["size"]
        
        # Check static filesystem
        file_info = self._get_file_info(file_path)
        if file_info and file_info["type"] == "file":
            return file_info["size"]
        
        return None
    
    def _get_file_mtime(self, file_path: str) -> Optional[datetime]:
        """Get file modification time, checking both static and uploaded files."""
        # Check if file is deleted
        if self._is_file_deleted(file_path):
            return None
        
        # Check uploaded files first
        uploaded_info = self._get_uploaded_file_info(file_path)
        if uploaded_info:
            return uploaded_info["modified"]
        
        # Check static filesystem
        file_info = self._get_file_info(file_path)
        if file_info and file_info["type"] == "file":
            return file_info["modified"]
        
        return None
    
    def _simulate_transfer_delay(self, file_size: int):
        """Simulate realistic transfer delays based on file size."""
        # Simulate network delay: 1ms per KB + random variation
        delay = (file_size / 1024) * 0.001 + random.uniform(0.1, 0.5)
        time.sleep(min(delay, 2.0))  # Cap at 2 seconds
    
    def _generate_fake_file_content(self, file_path: str, file_size: int) -> str:
        """Generate realistic fake file content based on file type and size."""
        filename = file_path.split("/")[-1].lower()
        
        # Generate content based on file type
        if filename.endswith(".txt"):
            if "password" in filename:
                return self._generate_fake_passwords_file(file_size)
            elif "readme" in filename:
                return self._generate_fake_readme_file(file_size)
            elif "config" in filename:
                return self._generate_fake_config_file(file_size)
            else:
                return self._generate_fake_text_file(file_size)
        
        elif filename.endswith((".sql", ".db")):
            return self._generate_fake_database_file(file_size)
        
        elif filename.endswith((".gz", ".tar", ".zip")):
            return self._generate_fake_archive_file(file_size)
        
        elif filename.endswith(".pdf"):
            return self._generate_fake_pdf_file(file_size)
        
        elif filename.endswith(".html"):
            return self._generate_fake_html_file(file_size)
        
        else:
            return self._generate_fake_binary_file(file_size)
    
    def _generate_fake_passwords_file(self, size: int) -> str:
        """Generate fake passwords file content."""
        content = "# Password file - DO NOT SHARE\n"
        content += "# Last updated: " + datetime.now().strftime("%Y-%m-%d %H:%M:%S") + "\n\n"
        content += "admin:Admin123!\n"
        content += "root:RootPass456!\n"
        content += "user:UserPass789!\n"
        content += "ftp:FtpUser2023!\n"
        content += "web:WebServerPass!\n"
        content += "db:DatabasePass123!\n"
        content += "backup:BackupPass456!\n"
        content += "monitor:MonitorPass789!\n"
        
        # Pad to requested size
        while len(content) < size:
            content += "# " + "A" * random.randint(20, 50) + "\n"
        
        return content[:size]
    
    def _generate_fake_readme_file(self, size: int) -> str:
        """Generate fake readme file content."""
        content = "# Corporate FTP Server\n\n"
        content += "Welcome to the corporate file transfer server.\n\n"
        content += "## Directory Structure\n"
        content += "- /backup: System backups and archives\n"
        content += "- /private: Administrative files\n"
        content += "- /uploads: User upload directory\n"
        content += "- /public: Publicly accessible files\n\n"
        content += "## Usage\n"
        content += "Use standard FTP commands to navigate and transfer files.\n"
        content += "All activities are logged for security purposes.\n\n"
        content += "## Security\n"
        content += "Please ensure you have proper authorization before accessing sensitive files.\n"
        
        # Pad to requested size
        while len(content) < size:
            content += "# " + "B" * random.randint(20, 50) + "\n"
        
        return content[:size]
    
    def _generate_fake_config_file(self, size: int) -> str:
        """Generate fake configuration file content."""
        content = "# FTP Server Configuration\n\n"
        content += "[Server]\n"
        content += "host = 0.0.0.0\n"
        content += "port = 21\n"
        content += "max_connections = 100\n"
        content += "timeout = 300\n\n"
        content += "[Security]\n"
        content += "require_ssl = false\n"
        content += "anonymous_access = false\n"
        content += "log_all_activities = true\n\n"
        content += "[Directories]\n"
        content += "root_path = /var/ftp\n"
        content += "backup_path = /var/ftp/backup\n"
        content += "upload_path = /var/ftp/uploads\n"
        
        # Pad to requested size
        while len(content) < size:
            content += "# " + "C" * random.randint(20, 50) + "\n"
        
        return content[:size]
    
    def _generate_fake_database_file(self, size: int) -> str:
        """Generate fake database file content."""
        content = "-- Database backup file\n"
        content += "-- Generated: " + datetime.now().strftime("%Y-%m-%d %H:%M:%S") + "\n\n"
        content += "CREATE TABLE users (\n"
        content += "    id INTEGER PRIMARY KEY,\n"
        content += "    username VARCHAR(50),\n"
        content += "    email VARCHAR(100),\n"
        content += "    created_at TIMESTAMP\n"
        content += ");\n\n"
        content += "INSERT INTO users VALUES (1, 'admin', 'admin@corp.com', '2023-01-01');\n"
        content += "INSERT INTO users VALUES (2, 'user1', 'user1@corp.com', '2023-01-02');\n"
        content += "INSERT INTO users VALUES (3, 'user2', 'user2@corp.com', '2023-01-03');\n"
        
        # Pad to requested size
        while len(content) < size:
            content += "-- " + "D" * random.randint(20, 50) + "\n"
        
        return content[:size]
    
    def _generate_fake_archive_file(self, size: int) -> str:
        """Generate fake archive file content."""
        content = "PK\x03\x04"  # ZIP header
        content += "A" * (size - 4)  # Fill with dummy data
        return content
    
    def _generate_fake_pdf_file(self, size: int) -> str:
        """Generate fake PDF file content."""
        content = "%PDF-1.4\n"
        content += "1 0 obj\n"
        content += "<<\n"
        content += "/Type /Catalog\n"
        content += "/Pages 2 0 R\n"
        content += ">>\n"
        content += "endobj\n"
        content += "2 0 obj\n"
        content += "<<\n"
        content += "/Type /Pages\n"
        content += "/Kids [3 0 R]\n"
        content += "/Count 1\n"
        content += ">>\n"
        content += "endobj\n"
        content += "3 0 obj\n"
        content += "<<\n"
        content += "/Type /Page\n"
        content += "/Parent 2 0 R\n"
        content += "/MediaBox [0 0 612 792]\n"
        content += "/Contents 4 0 R\n"
        content += ">>\n"
        content += "endobj\n"
        content += "4 0 obj\n"
        content += "<<\n"
        content += "/Length 44\n"
        content += ">>\n"
        content += "stream\n"
        content += "BT\n"
        content += "/F1 12 Tf\n"
        content += "72 720 Td\n"
        content += "(Internal Document) Tj\n"
        content += "ET\n"
        content += "endstream\n"
        content += "endobj\n"
        content += "xref\n"
        content += "0 5\n"
        content += "0000000000 65535 f \n"
        content += "0000000009 00000 n \n"
        content += "0000000058 00000 n \n"
        content += "0000000115 00000 n \n"
        content += "0000000204 00000 n \n"
        content += "trailer\n"
        content += "<<\n"
        content += "/Size 5\n"
        content += "/Root 1 0 R\n"
        content += ">>\n"
        content += "startxref\n"
        content += "%%EOF\n"
        
        # Pad to requested size
        while len(content) < size:
            content += "% " + "E" * random.randint(20, 50) + "\n"
        
        return content[:size]
    
    def _generate_fake_html_file(self, size: int) -> str:
        """Generate fake HTML file content."""
        content = "<!DOCTYPE html>\n"
        content += "<html>\n"
        content += "<head>\n"
        content += "    <title>Corporate FTP Server</title>\n"
        content += "</head>\n"
        content += "<body>\n"
        content += "    <h1>Welcome to Corporate FTP</h1>\n"
        content += "    <p>This is the main page for file transfers.</p>\n"
        content += "    <ul>\n"
        content += "        <li><a href='/backup'>Backup Files</a></li>\n"
        content += "        <li><a href='/public'>Public Files</a></li>\n"
        content += "        <li><a href='/uploads'>Upload Area</a></li>\n"
        content += "    </ul>\n"
        content += "</body>\n"
        content += "</html>\n"
        
        # Pad to requested size
        while len(content) < size:
            content += "<!-- " + "F" * random.randint(20, 50) + " -->\n"
        
        return content[:size]
    
    def _generate_fake_text_file(self, size: int) -> str:
        """Generate fake text file content."""
        content = "This is a sample text file.\n"
        content += "Generated on: " + datetime.now().strftime("%Y-%m-%d %H:%M:%S") + "\n"
        content += "File size: " + str(size) + " bytes\n\n"
        content += "Lorem ipsum dolor sit amet, consectetur adipiscing elit.\n"
        content += "Sed do eiusmod tempor incididunt ut labore et dolore magna aliqua.\n"
        
        # Pad to requested size
        while len(content) < size:
            content += "Line " + str(random.randint(1, 1000)) + ": " + "G" * random.randint(20, 50) + "\n"
        
        return content[:size]
    
    def _generate_fake_binary_file(self, size: int) -> str:
        """Generate fake binary file content."""
        content = ""
        for _ in range(size):
            content += chr(random.randint(0, 255))
        return content
    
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
            welcome_banner = self._get_welcome_banner()
            client_socket.send(welcome_banner.encode())
            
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
            login_message = self._get_login_success_message(session["username"])
            client_socket.send(login_message.encode())
        
        elif command == "QUIT":
            self._send_response(client_socket, "221 Goodbye.")
            client_socket.close()
        
        elif command == "SYST":
            self._send_response(client_socket, "215 UNIX Type: L8")
        
        elif command == "PWD":
            self._send_response(client_socket, f'257 "{session["current_dir"]}" is the current directory.')
        
        elif command == "CWD":
            # Enhanced directory change with realistic messages
            new_dir = argument
            if new_dir.startswith("/"):
                session["current_dir"] = new_dir
            else:
                session["current_dir"] = session["current_dir"].rstrip("/") + "/" + new_dir
            
            # Check if directory exists in fake filesystem
            dir_info = self._get_file_info(session["current_dir"])
            if dir_info and dir_info["type"] == "directory":
                change_message = self._get_directory_change_message(session["current_dir"])
                client_socket.send(change_message.encode())
            else:
                self._send_response(client_socket, "550 Failed to change directory.")
        
        elif command == "LIST":
            # Enhanced directory listing with realistic format
            if not session.get("authenticated", False):
                self._send_response(client_socket, "530 Please login with USER and PASS.")
                return
            
            self._send_response(client_socket, "150 Here comes the directory listing.")
            listing = self._format_file_listing(session["current_dir"])
            if listing:
                client_socket.send(listing.encode())
                self._send_response(client_socket, "226 Directory send OK.")
            else:
                self._send_response(client_socket, "550 Failed to open directory.")
        
        elif command == "NLST":
            # Enhanced name list
            if not session.get("authenticated", False):
                self._send_response(client_socket, "530 Please login with USER and PASS.")
                return
            
            self._send_response(client_socket, "150 Here comes the directory listing.")
            dir_info = self._get_file_info(session["current_dir"])
            if dir_info and dir_info["type"] == "directory":
                contents = dir_info.get("contents", {})
                listing = ".\r\n..\r\n"
                for name in contents.keys():
                    # Check if file is deleted
                    file_path = f"{session['current_dir'].rstrip('/')}/{name}"
                    if not self._is_file_deleted(file_path):
                        listing += f"{name}\r\n"
                
                # Add uploaded files
                for file_path in self.uploaded_files.keys():
                    if file_path.startswith(session["current_dir"]):
                        filename = file_path.split("/")[-1]
                        listing += f"{filename}\r\n"
                
                client_socket.send(listing.encode())
                self._send_response(client_socket, "226 Directory send OK.")
            else:
                self._send_response(client_socket, "550 Failed to open directory.")
        
        elif command == "TYPE":
            if argument in ["I", "A"]:  # I=Binary, A=ASCII
                self._send_response(client_socket, f"200 Type set to {argument}.")
            elif argument == "L":  # Local byte size
                self._send_response(client_socket, "200 Type set to L8.")
            else:
                self._send_response(client_socket, "504 Command not implemented for that parameter.")
        
        elif command == "PASV":
            # Enhanced passive mode with random port
            port1 = random.randint(200, 255)
            port2 = random.randint(0, 255)
            self._send_response(client_socket, f"227 Entering Passive Mode (127,0,0,1,{port1},{port2}).")
        
        elif command == "NOOP":
            self._send_response(client_socket, "200 OK")
        
        elif command == "FEAT":
            # Show server features
            features = "211-Features:\r\n"
            features += " MDTM\r\n"
            features += " SIZE\r\n"
            features += " REST STREAM\r\n"
            features += " UTF8\r\n"
            features += "211 End"
            client_socket.send(features.encode())
        
        elif command == "MDTM":
            # File modification time
            if not session.get("authenticated", False):
                self._send_response(client_socket, "530 Please login with USER and PASS.")
                return
            
            file_path = argument
            if not file_path.startswith("/"):
                file_path = session["current_dir"].rstrip("/") + "/" + file_path
            
            mtime = self._get_file_mtime(file_path)
            if mtime:
                mtime_str = mtime.strftime("%Y%m%d%H%M%S")
                self._send_response(client_socket, f"213 {mtime_str}")
            else:
                self._send_response(client_socket, "550 Could not get file modification time.")
        
        elif command == "SIZE":
            # File size
            if not session.get("authenticated", False):
                self._send_response(client_socket, "530 Please login with USER and PASS.")
                return
            
            file_path = argument
            if not file_path.startswith("/"):
                file_path = session["current_dir"].rstrip("/") + "/" + file_path
            
            file_size = self._get_file_size(file_path)
            if file_size is not None:
                self._send_response(client_socket, f"213 {file_size}")
            else:
                self._send_response(client_socket, "550 Could not get file size.")
        
        elif command == "HELP":
            # Command help
            help_text = "214-The following commands are recognized:\r\n"
            help_text += " USER PASS QUIT SYST PWD CWD LIST NLST TYPE PASV NOOP\r\n"
            help_text += " FEAT MDTM SIZE HELP RETR STOR DELE RNFR RNTO\r\n"
            help_text += "214 Help OK."
            client_socket.send(help_text.encode())
        
        elif command == "RETR":
            # File download simulation
            if not session.get("authenticated", False):
                self._send_response(client_socket, "530 Please login with USER and PASS.")
                return
            
            file_path = argument
            if not file_path.startswith("/"):
                file_path = session["current_dir"].rstrip("/") + "/" + file_path
            
            # Check if file exists and is not deleted
            if self._is_file_deleted(file_path):
                self._send_response(client_socket, "550 Failed to open file.")
                return
            
            file_size = self._get_file_size(file_path)
            if file_size is not None:
                # Log file access attempt
                self.logger.info(f"File download attempt: {file_path} by {client_ip}")
                
                self._send_response(client_socket, f"150 Opening BINARY mode data connection for {file_path} ({file_size} bytes).")
                
                # Simulate transfer delay
                self._simulate_transfer_delay(file_size)
                
                # Send fake file content
                fake_content = self._generate_fake_file_content(file_path, file_size)
                client_socket.send(fake_content.encode())
                
                self._send_response(client_socket, "226 Transfer complete.")
            else:
                self._send_response(client_socket, "550 Failed to open file.")
        
        elif command == "STOR":
            # File upload simulation
            if not session.get("authenticated", False):
                self._send_response(client_socket, "530 Please login with USER and PASS.")
                return
            
            file_path = argument
            if not file_path.startswith("/"):
                file_path = session["current_dir"].rstrip("/") + "/" + file_path
            
            # Log file upload attempt
            self.logger.info(f"File upload attempt: {file_path} by {client_ip}")
            
            # Generate random file size for uploaded file
            file_size = random.randint(512, 8192)
            
            # Add to uploaded files tracking
            self._add_uploaded_file(file_path, file_size, session.get("username", "ftp"))
            
            self._send_response(client_socket, f"150 Ok to send data.")
            
            # Simulate upload delay
            time.sleep(random.uniform(0.5, 2.0))
            
            self._send_response(client_socket, "226 Transfer complete.")
        
        elif command == "DELE":
            # File deletion simulation
            if not session.get("authenticated", False):
                self._send_response(client_socket, "530 Please login with USER and PASS.")
                return
            
            file_path = argument
            if not file_path.startswith("/"):
                file_path = session["current_dir"].rstrip("/") + "/" + file_path
            
            # Check if file exists and is not already deleted
            if self._is_file_deleted(file_path):
                self._send_response(client_socket, "550 Delete operation failed.")
                return
            
            file_size = self._get_file_size(file_path)
            if file_size is not None:
                # Log file deletion attempt
                self.logger.info(f"File deletion attempt: {file_path} by {client_ip}")
                
                # Mark file as deleted
                self._delete_file(file_path)
                
                self._send_response(client_socket, "250 Delete operation successful.")
            else:
                self._send_response(client_socket, "550 Delete operation failed.")
        
        elif command == "RNFR":
            # Rename from
            if not session.get("authenticated", False):
                self._send_response(client_socket, "530 Please login with USER and PASS.")
                return
            
            session["rename_from"] = argument
            self._send_response(client_socket, "350 Ready for RNTO.")
        
        elif command == "RNTO":
            # Rename to
            if not session.get("authenticated", False):
                self._send_response(client_socket, "530 Please login with USER and PASS.")
                return
            
            if "rename_from" in session:
                # Log rename attempt
                self.logger.info(f"File rename attempt: {session['rename_from']} -> {argument} by {client_ip}")
                del session["rename_from"]
                self._send_response(client_socket, "250 Rename successful.")
            else:
                self._send_response(client_socket, "503 Bad sequence of commands.")
        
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
            "connections": len(self.active_sessions),
            "deleted_files": len(self.deleted_files),
            "uploaded_files": len(self.uploaded_files)
        } 