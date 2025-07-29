"""
Advanced SSH honeypot service with realistic emulation, interactive shell,
and comprehensive logging and alerting capabilities.
"""

import asyncio
import hashlib
import random
import re
import socket
import threading
import time
import uuid
from datetime import datetime
from typing import Any, Dict, List, Optional, Tuple

import paramiko
from paramiko import SSHException

from ...alert import AlertLevel, AlertType, get_alert_manager
from ...config import get_settings
from ...database import get_repository
from ...logger import get_structured_logger
from ...utils.deception import FakeFilesystem, FakeUserManager
from ...utils.geoip import get_geoip_data


class SSHCommandHandler:
    """Handles SSH command execution and response generation."""
    
    def __init__(self):
        self.settings = get_settings()
        self.logger = get_structured_logger("honeypot.ssh.commands")
        self.fake_fs = FakeFilesystem()
        self.fake_users = FakeUserManager()
        
        # Command response templates
        self.command_responses = {
            "ls": self._handle_ls,
            "pwd": self._handle_pwd,
            "whoami": self._handle_whoami,
            "id": self._handle_id,
            "ps": self._handle_ps,
            "top": self._handle_top,
            "df": self._handle_df,
            "free": self._handle_free,
            "cat": self._handle_cat,
            "head": self._handle_head,
            "tail": self._handle_tail,
            "grep": self._handle_grep,
            "find": self._handle_find,
            "netstat": self._handle_netstat,
            "ss": self._handle_ss,
            "iptables": self._handle_iptables,
            "systemctl": self._handle_systemctl,
            "service": self._handle_service,
            "uname": self._handle_uname,
            "hostname": self._handle_hostname,
            "uptime": self._handle_uptime,
            "w": self._handle_w,
            "last": self._handle_last,
            "history": self._handle_history,
            "env": self._handle_env,
            "echo": self._handle_echo,
            "date": self._handle_date,
            "cal": self._handle_cal,
            "clear": self._handle_clear,
            "exit": self._handle_exit,
            "logout": self._handle_exit,
            "quit": self._handle_exit,
        }
    
    def execute_command(self, command: str, current_user: str, current_dir: str) -> Tuple[str, int]:
        """Execute a command and return output and exit code."""
        start_time = time.time()
        
        # Parse command
        parts = command.strip().split()
        if not parts:
            return "", 0
        
        cmd = parts[0].lower()
        args = parts[1:] if len(parts) > 1 else []
        
        # Log command execution
        self.logger.info("Command executed",
                        command=command,
                        user=current_user,
                        directory=current_dir)
        
        # Handle command
        if cmd in self.command_responses:
            try:
                output = self.command_responses[cmd](args, current_user, current_dir)
                exit_code = 0
            except Exception as e:
                output = f"bash: {cmd}: {str(e)}"
                exit_code = 1
        else:
            output = f"bash: {cmd}: command not found"
            exit_code = 127
        
        # Add realistic delay
        execution_time = time.time() - start_time
        if execution_time < self.settings.deception.min_delay:
            time.sleep(self.settings.deception.min_delay - execution_time)
        
        return output, exit_code
    
    def _handle_ls(self, args: List[str], user: str, current_dir: str) -> str:
        """Handle ls command."""
        # Parse arguments
        show_hidden = "-a" in args or "-la" in args or "-al" in args
        long_format = "-l" in args or "-la" in args or "-al" in args
        
        # Get directory contents
        contents = self.fake_fs.list_directory(current_dir, show_hidden)
        
        if long_format:
            # Long format output
            output = f"total {len(contents)}\n"
            for item in contents:
                if item.startswith(".") and not show_hidden:
                    continue
                
                # Generate fake file stats
                size = random.randint(100, 10000)
                date = datetime.now().strftime("%b %d %H:%M")
                name = item
                
                if item.endswith("/"):
                    perms = "drwxr-xr-x"
                    size = 4096
                else:
                    perms = "-rw-r--r--"
                
                output += f"{perms} 1 {user} {user} {size:>8} {date} {name}\n"
        else:
            # Simple format
            visible_items = [item for item in contents if not item.startswith(".") or show_hidden]
            output = " ".join(visible_items) + "\n"
        
        return output
    
    def _handle_pwd(self, args: List[str], user: str, current_dir: str) -> str:
        """Handle pwd command."""
        return current_dir + "\n"
    
    def _handle_whoami(self, args: List[str], user: str, current_dir: str) -> str:
        """Handle whoami command."""
        return user + "\n"
    
    def _handle_id(self, args: List[str], user: str, current_dir: str) -> str:
        """Handle id command."""
        uid = random.randint(1000, 65535)
        gid = random.randint(1000, 65535)
        return f"uid={uid}({user}) gid={gid}({user}) groups={gid}({user})\n"
    
    def _handle_ps(self, args: List[str], user: str, current_dir: str) -> str:
        """Handle ps command."""
        output = "  PID TTY          TIME CMD\n"
        processes = [
            (1, "?", "00:00:01", "systemd"),
            (random.randint(100, 999), "pts/0", "00:00:00", "bash"),
            (random.randint(1000, 9999), "?", "00:00:00", "sshd"),
            (random.randint(10000, 99999), "?", "00:00:00", "apache2"),
            (random.randint(100000, 999999), "?", "00:00:00", "mysql"),
        ]
        
        for pid, tty, time_cmd, cmd in processes:
            output += f"{pid:>5} {tty:<12} {time_cmd} {cmd}\n"
        
        return output
    
    def _handle_top(self, args: List[str], user: str, current_dir: str) -> str:
        """Handle top command."""
        output = """top - 14:30:45 up 2 days,  3:45,  1 user,  load average: 0.52, 0.58, 0.59
Tasks: 125 total,   1 running, 124 sleeping,   0 stopped,   0 zombie
%Cpu(s):  2.3 us,  1.2 sy,  0.0 ni, 96.3 id,  0.2 wa,  0.0 hi,  0.0 si,  0.0 st
MiB Mem :   2048.0 total,    512.0 free,    768.0 used,    768.0 buff/cache
MiB Swap:   1024.0 total,   1024.0 free,      0.0 used.   1024.0 avail Mem

  PID USER      PR  NI    VIRT    RES    SHR S  %CPU  %MEM     TIME+ COMMAND
    1 root      20   0  225892   9344   6908 S   0.0   0.4   0:01.23 systemd
  123 root      20   0  123456   5678   3456 S   0.0   0.3   0:00.45 sshd
  456 www-data  20   0  234567   8901   6789 S   0.0   0.4   0:02.34 apache2
  789 mysql     20   0  345678  12345   9012 S   0.0   0.6   0:05.67 mysqld
 1234 user      20   0   45678   2345   1234 S   0.0   0.1   0:00.12 bash
"""
        return output
    
    def _handle_df(self, args: List[str], user: str, current_dir: str) -> str:
        """Handle df command."""
        output = """Filesystem     1K-blocks    Used Available Use% Mounted on
/dev/sda1       20971520 8388608  12582912  40% /
tmpfs            1048576       0   1048576   0% /dev/shm
tmpfs            2097152    1024   2096128   1% /run
tmpfs            5242880       0   5242880   0% /sys/fs/cgroup
"""
        return output
    
    def _handle_free(self, args: List[str], user: str, current_dir: str) -> str:
        """Handle free command."""
        output = """              total        used        free      shared  buff/cache   available
Mem:        2097152      786432      524288      102400      786432     1048576
Swap:       1048576           0     1048576
"""
        return output
    
    def _handle_cat(self, args: List[str], user: str, current_dir: str) -> str:
        """Handle cat command."""
        if not args:
            return ""
        
        filename = args[0]
        content = self.fake_fs.get_file_content(current_dir, filename)
        if content is None:
            return f"cat: {filename}: No such file or directory\n"
        
        return content + "\n"
    
    def _handle_head(self, args: List[str], user: str, current_dir: str) -> str:
        """Handle head command."""
        if not args:
            return ""
        
        filename = args[0]
        content = self.fake_fs.get_file_content(current_dir, filename)
        if content is None:
            return f"head: cannot open '{filename}' for reading: No such file or directory\n"
        
        lines = content.split('\n')
        return '\n'.join(lines[:10]) + '\n'
    
    def _handle_tail(self, args: List[str], user: str, current_dir: str) -> str:
        """Handle tail command."""
        if not args:
            return ""
        
        filename = args[0]
        content = self.fake_fs.get_file_content(current_dir, filename)
        if content is None:
            return f"tail: cannot open '{filename}' for reading: No such file or directory\n"
        
        lines = content.split('\n')
        return '\n'.join(lines[-10:]) + '\n'
    
    def _handle_grep(self, args: List[str], user: str, current_dir: str) -> str:
        """Handle grep command."""
        if len(args) < 2:
            return "grep: missing pattern\n"
        
        pattern = args[0]
        filename = args[1]
        content = self.fake_fs.get_file_content(current_dir, filename)
        if content is None:
            return f"grep: {filename}: No such file or directory\n"
        
        lines = content.split('\n')
        matches = []
        for i, line in enumerate(lines, 1):
            if pattern.lower() in line.lower():
                matches.append(f"{filename}:{i}:{line}")
        
        return '\n'.join(matches) + '\n' if matches else ""
    
    def _handle_find(self, args: List[str], user: str, current_dir: str) -> str:
        """Handle find command."""
        if not args:
            return "find: missing path\n"
        
        path = args[0]
        if path == "." or path == current_dir:
            files = self.fake_fs.list_directory(current_dir, True)
            return '\n'.join(f"./{f}" for f in files) + '\n'
        
        return f"find: '{path}': No such file or directory\n"
    
    def _handle_netstat(self, args: List[str], user: str, current_dir: str) -> str:
        """Handle netstat command."""
        output = """Active Internet connections (w/o servers)
Proto Recv-Q Send-Q Local Address           Foreign Address         State
tcp        0      0 192.168.1.100:22        10.0.0.50:12345         ESTABLISHED
tcp        0      0 192.168.1.100:80        10.0.0.51:54321         ESTABLISHED
tcp        0      0 127.0.0.1:3306          127.0.0.1:45678         ESTABLISHED

Active Internet connections (servers and established)
Proto Recv-Q Send-Q Local Address           Foreign Address         State
tcp        0      0 0.0.0.0:22              0.0.0.0:*               LISTEN
tcp        0      0 0.0.0.0:80              0.0.0.0:*               LISTEN
tcp        0      0 127.0.0.1:3306          0.0.0.0:*               LISTEN
"""
        return output
    
    def _handle_ss(self, args: List[str], user: str, current_dir: str) -> str:
        """Handle ss command."""
        output = """Netid  State   Recv-Q  Send-Q   Local Address:Port     Peer Address:Port
tcp    ESTAB   0       0        192.168.1.100:22        10.0.0.50:12345
tcp    ESTAB   0       0        192.168.1.100:80        10.0.0.51:54321
tcp    LISTEN  0       128      0.0.0.0:22              0.0.0.0:*
tcp    LISTEN  0       128      0.0.0.0:80              0.0.0.0:*
"""
        return output
    
    def _handle_iptables(self, args: List[str], user: str, current_dir: str) -> str:
        """Handle iptables command."""
        if not args or args[0] == "-L":
            output = """Chain INPUT (policy ACCEPT)
target     prot opt source               destination
ACCEPT     all  --  anywhere             anywhere
DROP       tcp  --  anywhere             anywhere            tcp dpt:telnet
ACCEPT     tcp  --  anywhere             anywhere            tcp dpt:ssh

Chain FORWARD (policy ACCEPT)
target     prot opt source               destination

Chain OUTPUT (policy ACCEPT)
target     prot opt source               destination
"""
            return output
        
        return "iptables: Permission denied (you must be root)\n"
    
    def _handle_systemctl(self, args: List[str], user: str, current_dir: str) -> str:
        """Handle systemctl command."""
        if not args:
            return "systemctl: missing command\n"
        
        if args[0] == "status":
            if len(args) > 1:
                service = args[1]
                return f"""● {service}.service - {service} service
   Loaded: loaded (/lib/systemd/system/{service}.service; enabled; vendor preset: enabled)
   Active: active (running) since Mon 2024-01-15 10:30:00 UTC; 2h 30min ago
 Main PID: {random.randint(1000, 9999)} ({service})
    Tasks: 5 (limit: 4915)
   Memory: 12.5M
   CGroup: /system.slice/{service}.service
           └─{random.randint(1000, 9999)} /usr/sbin/{service}
"""
            else:
                return "systemctl status: missing service name\n"
        
        return "systemctl: Permission denied (you must be root)\n"
    
    def _handle_service(self, args: List[str], user: str, current_dir: str) -> str:
        """Handle service command."""
        if len(args) < 2:
            return "service: missing arguments\n"
        
        service_name = args[0]
        action = args[1]
        
        if action == "status":
            return f"{service_name} start/running, process {random.randint(1000, 9999)}\n"
        elif action in ["start", "stop", "restart"]:
            return f"service: Permission denied (you must be root)\n"
        
        return f"service: unknown action '{action}'\n"
    
    def _handle_uname(self, args: List[str], user: str, current_dir: str) -> str:
        """Handle uname command."""
        if not args or "-a" in args:
            return f"Linux {self.settings.deception.fake_hostname} 5.4.0-42-generic #46-Ubuntu SMP Fri Jul 10 00:24:02 UTC 2020 x86_64 x86_64 x86_64 GNU/Linux\n"
        elif "-s" in args:
            return "Linux\n"
        elif "-n" in args:
            return f"{self.settings.deception.fake_hostname}\n"
        elif "-r" in args:
            return "5.4.0-42-generic\n"
        elif "-m" in args:
            return "x86_64\n"
        
        return "Linux\n"
    
    def _handle_hostname(self, args: List[str], user: str, current_dir: str) -> str:
        """Handle hostname command."""
        return f"{self.settings.deception.fake_hostname}\n"
    
    def _handle_uptime(self, args: List[str], user: str, current_dir: str) -> str:
        """Handle uptime command."""
        days = random.randint(1, 30)
        hours = random.randint(0, 23)
        minutes = random.randint(0, 59)
        load1 = round(random.uniform(0.1, 2.0), 2)
        load5 = round(random.uniform(0.1, 2.0), 2)
        load15 = round(random.uniform(0.1, 2.0), 2)
        
        return f" 14:30:45 up {days} days, {hours:2d}:{minutes:02d},  1 user,  load average: {load1}, {load5}, {load15}\n"
    
    def _handle_w(self, args: List[str], user: str, current_dir: str) -> str:
        """Handle w command."""
        output = """ 14:30:45 up 2 days,  3:45,  1 user,  load average: 0.52, 0.58, 0.59
USER     TTY      FROM             LOGIN@   IDLE   JCPU   PCPU WHAT
user     pts/0    10.0.0.50        14:25    5.00s  0.05s  0.00s w
"""
        return output
    
    def _handle_last(self, args: List[str], user: str, current_dir: str) -> str:
        """Handle last command."""
        output = """user     pts/0        10.0.0.50        Mon Jan 15 14:25   still logged in
user     pts/0        10.0.0.50        Mon Jan 15 10:30 - 12:45  (02:15)
user     pts/0        10.0.0.50        Mon Jan 15 08:15 - 10:20  (02:05)
reboot   system boot  5.4.0-42-generic  Mon Jan 15 08:14 - 14:30  (06:16)

wtmp begins Mon Jan 15 08:14:01 2024
"""
        return output
    
    def _handle_history(self, args: List[str], user: str, current_dir: str) -> str:
        """Handle history command."""
        commands = [
            "ls",
            "pwd",
            "whoami",
            "ps aux",
            "netstat -tuln",
            "cat /etc/passwd",
            "uname -a",
            "df -h",
            "free -m",
            "uptime"
        ]
        
        output = ""
        for i, cmd in enumerate(commands, 1):
            output += f"{i:>5}  {cmd}\n"
        
        return output
    
    def _handle_env(self, args: List[str], user: str, current_dir: str) -> str:
        """Handle env command."""
        output = f"""SHELL=/bin/bash
USER={user}
PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
PWD={current_dir}
LANG=en_US.UTF-8
HOME=/home/{user}
LOGNAME={user}
SSH_CLIENT=10.0.0.50 12345 22
SSH_CONNECTION=10.0.0.50 12345 192.168.1.100 22
SSH_TTY=/dev/pts/0
TERM=xterm-256color
"""
        return output
    
    def _handle_echo(self, args: List[str], user: str, current_dir: str) -> str:
        """Handle echo command."""
        return " ".join(args) + "\n"
    
    def _handle_date(self, args: List[str], user: str, current_dir: str) -> str:
        """Handle date command."""
        return datetime.now().strftime("%a %b %d %H:%M:%S UTC %Y\n")
    
    def _handle_cal(self, args: List[str], user: str, current_dir: str) -> str:
        """Handle cal command."""
        current_month = datetime.now().month
        current_year = datetime.now().year
        
        output = f"""    {datetime.now().strftime('%B %Y')}
Su Mo Tu We Th Fr Sa
                   1  2
 3  4  5  6  7  8  9
10 11 12 13 14 15 16
17 18 19 20 21 22 23
24 25 26 27 28 29 30
"""
        return output
    
    def _handle_clear(self, args: List[str], user: str, current_dir: str) -> str:
        """Handle clear command."""
        return "\033[2J\033[H"  # ANSI clear screen
    
    def _handle_exit(self, args: List[str], user: str, current_dir: str) -> str:
        """Handle exit command."""
        return "logout\n"


class SSHServerInterface(paramiko.ServerInterface):
    """SSH server interface implementation for the honeypot."""
    
    def __init__(self, client_address: Tuple[str, int]):
        self.client_address = client_address
        self.settings = get_settings()
        self.logger = get_structured_logger("honeypot.ssh.server")
        self.alert_manager = get_alert_manager()
        self.repository = get_repository()
        
        # Session tracking
        self.session_id = str(uuid.uuid4())
        self.current_user = None
        self.current_dir = "/home/user"
        self.connection_id = None
        
        # Command handler
        self.command_handler = SSHCommandHandler()
        
        # Authentication tracking
        self.auth_attempts = 0
        self.max_auth_attempts = self.settings.services.ssh_max_attempts
        
        # Log connection
        self._log_connection()
    
    def _log_connection(self):
        """Log the initial connection."""
        source_ip = self.client_address[0]
        
        # Get geolocation data
        geo_data = get_geoip_data(source_ip) if self.settings.monitoring.geoip_enabled else None
        
        # Log to database
        self.connection_id = self.repository.log_connection(
            source_ip=source_ip,
            service="ssh",
            port=self.settings.services.ssh_port,
            geolocation_data=geo_data,
            session_id=self.session_id
        ).id
        
        # Log to structured logger
        self.logger.connection_attempt(
            source_ip=source_ip,
            service="ssh",
            port=self.settings.services.ssh_port,
            geolocation_data=geo_data
        )
        
        # Send alert (commented out due to async issues)
        # asyncio.create_task(
        #     self.alert_manager.send_connection_alert(
        #         source_ip=source_ip,
        #         service="ssh",
        #         port=self.settings.services.ssh_port
        #     )
        # )
    
    def check_auth_password(self, username: str, password: str) -> int:
        """Handle password authentication."""
        source_ip = self.client_address[0]
        
        # Check if we've exceeded max attempts
        if self.auth_attempts >= self.max_auth_attempts:
            self.logger.warning("Max authentication attempts exceeded",
                              source_ip=source_ip,
                              username=username)
            return paramiko.AUTH_FAILED
        
        self.auth_attempts += 1
        
        # Check against fake credentials
        fake_users = self.settings.deception.fake_users
        fake_passwords = self.settings.deception.fake_passwords
        
        # Allow some common weak passwords for any username
        success = (username in fake_users and password in fake_passwords) or \
                  (password in ["admin", "root", "password", "123456", "admin123"])
        
        # Log authentication attempt
        self.repository.log_authentication(
            connection_id=self.connection_id,
            username=username,
            password=password,
            success=success,
            service="ssh"
        )
        
        self.logger.authentication_attempt(
            source_ip=source_ip,
            service="ssh",
            username=username,
            password=password,
            success=success
        )
        
        # Send alert for successful authentication (commented out due to async issues)
        # if success:
        #     asyncio.create_task(
        #         self.alert_manager.send_authentication_alert(
        #             source_ip=source_ip,
        #             service="ssh",
        #             username=username,
        #             success=True
        #         )
        #     )
        
        if success:
            
            self.current_user = username
            self.current_dir = f"/home/{username}"
            
            self.logger.session_start(
                source_ip=source_ip,
                service="ssh",
                session_id=self.session_id
            )
        
        return paramiko.AUTH_SUCCESSFUL if success else paramiko.AUTH_FAILED
    
    def check_auth_publickey(self, username: str, key: paramiko.PKey) -> int:
        """Handle public key authentication (always fail)."""
        source_ip = self.client_address[0]
        
        self.logger.warning("Public key authentication attempted",
                          source_ip=source_ip,
                          username=username,
                          key_type=key.get_name())
        
        return paramiko.AUTH_FAILED
    
    def get_allowed_auths(self, username: str) -> str:
        """Return allowed authentication methods."""
        return "password"
    
    def check_channel_request(self, kind: str, chanid: int) -> int:
        """Handle channel requests."""
        if kind == "session":
            return paramiko.OPEN_SUCCEEDED
        return paramiko.OPEN_FAILED_ADMINISTRATIVELY_PROHIBITED
    
    def check_channel_shell_request(self, channel: paramiko.Channel) -> bool:
        """Handle shell requests."""
        return True
    
    def check_channel_pty_request(self, channel: paramiko.Channel, term: str, 
                                 width: int, height: int, pixelwidth: int, 
                                 pixelheight: int, modes: bytes) -> bool:
        """Handle PTY requests."""
        return True
    
    def check_channel_window_change_request(self, channel: paramiko.Channel, 
                                          width: int, height: int, 
                                          pixelwidth: int, pixelheight: int) -> bool:
        """Handle window change requests."""
        return True


class SSHChannelHandler:
    """Handles SSH channel interactions."""
    
    def __init__(self, channel: paramiko.Channel, server: SSHServerInterface):
        self.channel = channel
        self.server = server
        self.logger = get_structured_logger("honeypot.ssh.channel")
        self.alert_manager = get_alert_manager()
        self.repository = get_repository()
        self.settings = get_settings()
        
        # Terminal setup
        self.prompt = f"{self.server.current_user}@{self.settings.deception.fake_hostname}:{self.server.current_dir}$ "
        
        # Send welcome message
        self._send_welcome()
    
    def _send_welcome(self):
        """Send welcome message and initial prompt."""
        welcome = f"""Welcome to Ubuntu 20.04.3 LTS (GNU/Linux 5.4.0-42-generic x86_64)

 * Documentation:  https://help.ubuntu.com/
 * Management:     https://landscape.canonical.com/
 * Support:        https://ubuntu.com/advantage

  System information as of {datetime.now().strftime('%a %b %d %H:%M:%S UTC %Y')}

  System load:  0.52              Users logged in:       1
  Usage of /:   40.0% of 20.47GB   IPv4 address for eth0: 192.168.1.100
  Memory usage: 37%                System uptime:         2 days, 3 hours, 45 minutes
  Swap usage:   0%

 * Super-optimized for small spaces - read how we shrank the memory
   footprint of MicroK8s to make it the smallest full K8s around.

   https://www.ubuntu.com/blog/what-is-microk8s

0 updates can be applied immediately.

Last login: {datetime.now().strftime('%a %b %d %H:%M:%S %Y')} from {self.server.client_address[0]}
{self.prompt}"""
        
        self.channel.send(welcome)
    
    def handle_channel(self):
        """Main channel handling loop."""
        try:
            while not self.channel.closed:
                if self.channel.recv_ready():
                    data = self.channel.recv(1024).decode('utf-8', errors='ignore')
                    
                    if not data:
                        break
                    
                    # Handle input
                    self._handle_input(data)
                
                time.sleep(0.1)
        
        except Exception as e:
            self.logger.error("Channel handling error",
                            error=str(e),
                            source_ip=self.server.client_address[0])
        
        finally:
            self._handle_session_end()
    
    def _handle_input(self, data: str):
        """Handle user input."""
        # Remove control characters and newlines
        command = data.strip().replace('\r', '').replace('\n', '')
        
        if not command:
            self.channel.send(self.prompt)
            return
        
        # Log command execution
        start_time = time.time()
        
        self.repository.log_command(
            connection_id=self.server.connection_id,
            session_id=self.server.session_id,
            command=command,
            service="ssh"
        )
        
        self.logger.command_execution(
            source_ip=self.server.client_address[0],
            service="ssh",
            command=command,
            session_id=self.server.session_id
        )
        
        # Send command alert (commented out due to async issues)
        # asyncio.create_task(
        #     self.alert_manager.send_command_alert(
        #         source_ip=self.server.client_address[0],
        #         service="ssh",
        #         command=command,
        #         session_id=self.server.session_id
        #     )
        # )
        
        # Execute command
        output, exit_code = self.command_handler.execute_command(
            command, self.server.current_user, self.server.current_dir
        )
        
        execution_time = time.time() - start_time
        
        # Send output
        if output:
            self.channel.send(output)
        
        # Send prompt
        self.channel.send(self.prompt)
    
    def _handle_session_end(self):
        """Handle session end."""
        source_ip = self.server.client_address[0]
        session_duration = time.time() - self.server.session_start_time if hasattr(self.server, 'session_start_time') else 0
        
        self.logger.session_end(
            source_ip=source_ip,
            service="ssh",
            session_id=self.server.session_id,
            duration=session_duration
        )


class SSHServer:
    """Main SSH server class."""
    
    def __init__(self):
        self.settings = get_settings()
        self.logger = get_structured_logger("honeypot.ssh")
        
        # Generate server key
        self.host_key = paramiko.RSAKey.generate(bits=2048)
        
        self.server_socket = None
        self.running = False
    
    def start(self):
        """Start the SSH server."""
        try:
            # Create server socket
            self.server_socket = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            self.server_socket.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            self.server_socket.bind((self.settings.services.ssh_host, self.settings.services.ssh_port))
            self.server_socket.listen(100)
            
            self.running = True
            self.logger.info("SSH honeypot started",
                           host=self.settings.services.ssh_host,
                           port=self.settings.services.ssh_port)
            
            print(f"[SSH Honeypot] Listening on {self.settings.services.ssh_host}:{self.settings.services.ssh_port}")
            
            # Accept connections
            while self.running:
                try:
                    client_socket, client_address = self.server_socket.accept()
                    
                    # Handle client in separate thread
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
        """Handle individual client connections."""
        try:
            # Create transport
            transport = paramiko.Transport(client_socket)
            transport.add_server_key(self.host_key)
            
            # Create server
            server = SSHServerInterface(client_address)
            transport.start_server(server=server)
            
            # Wait for authentication
            channel = transport.accept(20)
            if channel is None:
                transport.close()
                return
            
            # Handle channel
            channel_handler = SSHChannelHandler(channel, server)
            channel_handler.handle_channel()
            
        except Exception as e:
            self.logger.error("Client handling error",
                            error=str(e),
                            source_ip=client_address[0])
        
        finally:
            try:
                client_socket.close()
            except:
                pass
    
    def stop(self):
        """Stop the SSH server."""
        self.running = False
        if self.server_socket:
            self.server_socket.close()
        
        self.logger.info("SSH honeypot stopped")


def start_ssh_honeypot():
    """Start the SSH honeypot server."""
    server = SSHServer()
    server.start()


if __name__ == "__main__":
    start_ssh_honeypot()
