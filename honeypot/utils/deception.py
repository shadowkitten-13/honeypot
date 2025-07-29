"""
Deception utilities for creating realistic fake data and filesystem structures.
"""

import hashlib
import random
import string
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from ..config import get_settings


class FakeFilesystem:
    """Simulates a realistic filesystem structure with fake files and content."""
    
    def __init__(self):
        self.settings = get_settings()
        self._init_filesystem()
    
    def _init_filesystem(self):
        """Initialize the fake filesystem structure."""
        self.filesystem = {
            "/": {
                "type": "directory",
                "contents": ["bin", "boot", "dev", "etc", "home", "lib", "media", "mnt", "opt", "proc", "root", "run", "sbin", "srv", "sys", "tmp", "usr", "var"]
            },
            "/etc": {
                "type": "directory",
                "contents": ["passwd", "shadow", "group", "hosts", "resolv.conf", "fstab", "ssh", "apache2", "mysql", "nginx"]
            },
            "/etc/passwd": {
                "type": "file",
                "content": self._generate_passwd_content()
            },
            "/etc/shadow": {
                "type": "file",
                "content": self._generate_shadow_content()
            },
            "/etc/hosts": {
                "type": "file",
                "content": self._generate_hosts_content()
            },
            "/etc/resolv.conf": {
                "type": "file",
                "content": self._generate_resolv_content()
            },
            "/home": {
                "type": "directory",
                "contents": ["admin", "user", "test", "guest"]
            },
            "/home/admin": {
                "type": "directory",
                "contents": [".bashrc", ".profile", "Documents", "Downloads", "Desktop"]
            },
            "/home/admin/.bashrc": {
                "type": "file",
                "content": self._generate_bashrc_content()
            },
            "/home/user": {
                "type": "directory",
                "contents": [".bashrc", ".profile", "Documents", "Downloads"]
            },
            "/var/log": {
                "type": "directory",
                "contents": ["auth.log", "syslog", "apache2", "mysql", "nginx"]
            },
            "/var/log/auth.log": {
                "type": "file",
                "content": self._generate_auth_log_content()
            },
            "/var/log/syslog": {
                "type": "file",
                "content": self._generate_syslog_content()
            },
            "/proc": {
                "type": "directory",
                "contents": ["cpuinfo", "meminfo", "version", "uptime"]
            },
            "/proc/cpuinfo": {
                "type": "file",
                "content": self._generate_cpuinfo_content()
            },
            "/proc/meminfo": {
                "type": "file",
                "content": self._generate_meminfo_content()
            },
            "/proc/version": {
                "type": "file",
                "content": self._generate_version_content()
            },
            "/proc/uptime": {
                "type": "file",
                "content": self._generate_uptime_content()
            }
        }
    
    def _generate_passwd_content(self) -> str:
        """Generate realistic /etc/passwd content."""
        users = [
            "root:x:0:0:root:/root:/bin/bash",
            "daemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin",
            "bin:x:2:2:bin:/bin:/usr/sbin/nologin",
            "sys:x:3:3:sys:/dev:/usr/sbin/nologin",
            "sync:x:4:65534:sync:/bin:/bin/sync",
            "games:x:5:60:games:/usr/games:/usr/sbin/nologin",
            "man:x:6:12:man:/var/cache/man:/usr/sbin/nologin",
            "lp:x:7:7:lp:/var/spool/lpd:/usr/sbin/nologin",
            "mail:x:8:8:mail:/var/mail:/usr/sbin/nologin",
            "news:x:9:9:news:/var/spool/news:/usr/sbin/nologin",
            "uucp:x:10:10:uucp:/var/spool/uucp:/usr/sbin/nologin",
            "proxy:x:13:13:proxy:/bin:/usr/sbin/nologin",
            "www-data:x:33:33:www-data:/var/www:/usr/sbin/nologin",
            "backup:x:34:34:backup:/var/backups:/usr/sbin/nologin",
            "list:x:38:38:Mailing List Manager:/var/list:/usr/sbin/nologin",
            "irc:x:39:39:ircd:/var/run/ircd:/usr/sbin/nologin",
            "gnats:x:41:41:Gnats Bug-Reporting System (admin):/var/lib/gnats:/usr/sbin/nologin",
            "nobody:x:65534:65534:nobody:/nonexistent:/usr/sbin/nologin",
            "systemd-timesync:x:100:102:systemd Time Synchronization,,,:/run/systemd:/bin/false",
            "systemd-network:x:101:103:systemd Network Management,,,:/run/systemd/netif:/bin/false",
            "systemd-resolve:x:102:104:systemd Resolver,,,:/run/systemd/resolve:/bin/false",
            "systemd-bus-proxy:x:103:105:systemd Bus Proxy,,,:/run/systemd:/bin/false",
            "syslog:x:104:108::/home/syslog:/bin/false",
            "_apt:x:105:65534::/nonexistent:/bin/false",
            "messagebus:x:106:110::/var/run/dbus:/bin/false",
            "uuidd:x:107:111::/run/uuidd:/bin/false",
            "lightdm:x:108:112:Light Display Manager:/var/lib/lightdm:/bin/false",
            "whoopsie:x:109:114::/nonexistent:/bin/false",
            "avahi-autoipd:x:110:115:Avahi autoip daemon,,,:/var/lib/avahi-autoipd:/bin/false",
            "avahi:x:111:116:Avahi mDNS daemon,,,:/var/run/avahi-daemon:/bin/false",
            "dnsmasq:x:112:65534:dnsmasq,,,:/var/lib/misc:/bin/false",
            "colord:x:113:121:colord colour management daemon,,,:/var/lib/colord:/bin/false",
            "speech-dispatcher:x:114:29:Speech Dispatcher,,,:/var/run/speech-dispatcher:/bin/false",
            "kernoops:x:115:65534:Kernel Oops Tracking Daemon,,,:/:/bin/false",
            "pulse:x:116:122:PulseAudio daemon,,,:/var/run/pulse:/bin/false",
            "rtkit:x:117:123:RealtimeKit,,,:/proc:/bin/false",
            "saned:x:118:124::/var/lib/saned:/bin/false",
            "usbmux:x:119:46:usbmux daemon,,,:/var/lib/usbmux:/bin/false",
            "admin:x:1000:1000:Administrator,,,:/home/admin:/bin/bash",
            "user:x:1001:1001:Regular User,,,:/home/user:/bin/bash",
            "test:x:1002:1002:Test User,,,:/home/test:/bin/bash",
            "guest:x:1003:1003:Guest User,,,:/home/guest:/bin/bash"
        ]
        return "\n".join(users) + "\n"
    
    def _generate_shadow_content(self) -> str:
        """Generate realistic /etc/shadow content."""
        # Generate hashed passwords for common weak passwords
        weak_passwords = {
            "admin": "$6$rounds=656000$salt123$hash456",  # admin123
            "user": "$6$rounds=656000$salt456$hash789",   # password
            "test": "$6$rounds=656000$salt789$hash012",   # 123456
            "guest": "$6$rounds=656000$salt012$hash345"   # guest
        }
        
        shadow_entries = [
            "root:$6$rounds=656000$salt123$hash456:18000:0:99999:7:::",
            "daemon:*:18000:0:99999:7:::",
            "bin:*:18000:0:99999:7:::",
            "sys:*:18000:0:99999:7:::",
            "sync:*:18000:0:99999:7:::",
            "games:*:18000:0:99999:7:::",
            "man:*:18000:0:99999:7:::",
            "lp:*:18000:0:99999:7:::",
            "mail:*:18000:0:99999:7:::",
            "news:*:18000:0:99999:7:::",
            "uucp:*:18000:0:99999:7:::",
            "proxy:*:18000:0:99999:7:::",
            "www-data:*:18000:0:99999:7:::",
            "backup:*:18000:0:99999:7:::",
            "list:*:18000:0:99999:7:::",
            "irc:*:18000:0:99999:7:::",
            "gnats:*:18000:0:99999:7:::",
            "nobody:*:18000:0:99999:7:::",
            "systemd-timesync:*:18000:0:99999:7:::",
            "systemd-network:*:18000:0:99999:7:::",
            "systemd-resolve:*:18000:0:99999:7:::",
            "systemd-bus-proxy:*:18000:0:99999:7:::",
            "syslog:*:18000:0:99999:7:::",
            "_apt:*:18000:0:99999:7:::",
            "messagebus:*:18000:0:99999:7:::",
            "uuidd:*:18000:0:99999:7:::",
            "lightdm:*:18000:0:99999:7:::",
            "whoopsie:*:18000:0:99999:7:::",
            "avahi-autoipd:*:18000:0:99999:7:::",
            "avahi:*:18000:0:99999:7:::",
            "dnsmasq:*:18000:0:99999:7:::",
            "colord:*:18000:0:99999:7:::",
            "speech-dispatcher:*:18000:0:99999:7:::",
            "kernoops:*:18000:0:99999:7:::",
            "pulse:*:18000:0:99999:7:::",
            "rtkit:*:18000:0:99999:7:::",
            "saned:*:18000:0:99999:7:::",
            "usbmux:*:18000:0:99999:7:::",
            f"admin:{weak_passwords['admin']}:18000:0:99999:7:::",
            f"user:{weak_passwords['user']}:18000:0:99999:7:::",
            f"test:{weak_passwords['test']}:18000:0:99999:7:::",
            f"guest:{weak_passwords['guest']}:18000:0:99999:7:::"
        ]
        return "\n".join(shadow_entries) + "\n"
    
    def _generate_hosts_content(self) -> str:
        """Generate realistic /etc/hosts content."""
        return f"""127.0.0.1	localhost
127.0.1.1	{self.settings.deception.fake_hostname}

# The following lines are desirable for IPv6 capable hosts
::1     ip6-localhost ip6-loopback
fe00::0 ip6-localnet
ff00::0 ip6-mcastprefix
ff02::1 ip6-allnodes
ff02::2 ip6-allrouters
"""
    
    def _generate_resolv_content(self) -> str:
        """Generate realistic /etc/resolv.conf content."""
        return """# Dynamic resolv.conf(5) file for glibc resolver(3) generated by resolvconf(8)
#     DO NOT EDIT THIS FILE BY HAND -- YOUR CHANGES WILL BE OVERWRITTEN
# 127.0.0.53 is the systemd-resolved stub resolver.
# run "systemd-resolve --status" to see details about the actual nameservers.

nameserver 127.0.0.53
nameserver 8.8.8.8
nameserver 8.8.4.4
"""
    
    def _generate_bashrc_content(self) -> str:
        """Generate realistic .bashrc content."""
        return r"""# ~/.bashrc: executed by bash(1) for non-login shells.
# see /usr/share/doc/bash/examples/startup-files (in the package bash-doc)
# for examples

# If not running interactively, don't do anything
case $- in
    *i*) ;;
      *) return;;
esac

# don't put duplicate lines or lines starting with space in the history.
# See bash(1) for more options
HISTCONTROL=ignoreboth

# append to the history file, don't overwrite it
shopt -s histappend

# for setting history length see HISTSIZE and HISTFILESIZE in bash(1)
HISTSIZE=1000
HISTFILESIZE=2000

# check the window size after each command and, if necessary,
# update the values of LINES and COLUMNS.
shopt -s checkwinsize

# If set, the pattern "**" used in a pathname expansion context will
# match all files and zero or more directories and subdirectories.
#shopt -s globstar

# make less more friendly for non-text input files, see lesspipe(1)
[ -x /usr/bin/lesspipe ] && eval "$(SHELL=/bin/sh lesspipe)"

# set variable identifying the chroot you work in (used in the prompt below)
if [ -z "${debian_chroot:-}" ] && [ -r /etc/debian_chroot ]; then
    debian_chroot=$(cat /etc/debian_chroot)
fi

# set a fancy prompt (non-color, unless we know we "want" color)
case "$TERM" in
    xterm-color|*-256color) color_prompt=yes;;
esac

# uncomment for a colored prompt, if the terminal has the capability; turned
# off by default to not distract the user: the focus in a terminal window
# should be on the output of commands, not on the prompt
#force_color_prompt=yes

if [ -n "$force_color_prompt" ]; then
    if [ -x /usr/bin/tput ] && tput setaf 1 >&/dev/null; then
	# We have color support; assume it's compliant with Ecma-48
	# (ISO/IEC-6429). (Lack of such support is extremely rare, and such
	# a case would tend to support setf rather than setaf.)
	color_prompt=yes
    else
	color_prompt=
    fi
fi

if [ "$color_prompt" = yes ]; then
    PS1='${debian_chroot:+($debian_chroot)}\[\033[01;32m\]\u@\h\[\033[00m\]:\[\033[01;34m\]\w\[\033[00m\]\$ '
else
    PS1='${debian_chroot:+($debian_chroot)}\u@\h:\w\$ '
fi
unset color_prompt force_color_prompt

# If this is an xterm set the title to user@host:dir
case "$TERM" in
xterm*|rxvt*)
    PS1="\[\e]0;${debian_chroot:+($debian_chroot)}\u@\h: \w\a\]$PS1"
    ;;
*)
    ;;
esac

# enable color support of ls and also add handy aliases
if [ -x /usr/bin/dircolors ]; then
    test -r ~/.dircolors && eval "$(dircolors -b ~/.dircolors)" || eval "$(dircolors -b)"
    alias ls='ls --color=auto'
    #alias dir='dir --color=auto'
    #alias vdir='vdir --color=auto'

    #alias grep='grep --color=auto'
    #alias fgrep='fgrep --color=auto'
    #alias egrep='egrep --color=auto'
fi

# colored GCC warnings and errors
#export GCC_COLORS='error=01;31:warning=01;35:note=01;36:caret=01;32:locus=01:quote=01'

# some more ls aliases
alias ll='ls -alF'
alias la='ls -A'
alias l='ls -CF'

# Add an "alert" alias for long running commands.  Use like so:
#   sleep 10; alert
alias alert='notify-send --urgency=low -i "$([ $? = 0 ] && echo terminal || echo error)" "$(history|tail -n1|sed '\''s/^\s*[0-9]\+\s*//;s/[;&|]\s*alert$//'\'')"'

# Alias definitions.
# You may want to put all your additions into a separate file like
# ~/.bash_aliases, instead of adding them here directly.
# See /usr/share/doc/bash-doc/examples in the bash-doc package.

if [ -f ~/.bash_aliases ]; then
    . ~/.bash_aliases
fi

# enable programmable completion features (you don't need to enable
# this, if it's already enabled in /etc/bash.bashrc and /etc/profile
# sources /etc/bash.bashrc).
if ! shopt -oq posix; then
  if [ -f /usr/share/bash-completion/bash_completion ]; then
    . /usr/share/bash-completion/bash_completion
  elif [ -f /etc/bash_completion ]; then
    . /etc/bash_completion
  fi
fi
"""
    
    def _generate_auth_log_content(self) -> str:
        """Generate realistic auth.log content."""
        now = datetime.now()
        entries = []
        
        # Generate recent authentication attempts
        for i in range(20):
            time_offset = timedelta(minutes=random.randint(1, 60))
            log_time = now - time_offset
            
            if random.random() < 0.3:  # 30% success rate
                entries.append(f"{log_time.strftime('%b %d %H:%M:%S')} {self.settings.deception.fake_hostname} sshd[1234]: Accepted password for admin from 192.168.1.100 port 12345 ssh2")
            else:
                entries.append(f"{log_time.strftime('%b %d %H:%M:%S')} {self.settings.deception.fake_hostname} sshd[1234]: Failed password for invalid user admin from 192.168.1.100 port 12345 ssh2")
        
        return "\n".join(sorted(entries)) + "\n"
    
    def _generate_syslog_content(self) -> str:
        """Generate realistic syslog content."""
        now = datetime.now()
        entries = []
        
        # Generate various system log entries
        for i in range(50):
            time_offset = timedelta(minutes=random.randint(1, 120))
            log_time = now - time_offset
            
            log_types = [
                f"{log_time.strftime('%b %d %H:%M:%S')} {self.settings.deception.fake_hostname} kernel: [12345.678901] CPU: 0 PID: 1234 at /path/to/kernel/file.c:123",
                f"{log_time.strftime('%b %d %H:%M:%S')} {self.settings.deception.fake_hostname} systemd[1]: Started Daily apt download activities.",
                f"{log_time.strftime('%b %d %H:%M:%S')} {self.settings.deception.fake_hostname} systemd[1]: Reloading.",
                f"{log_time.strftime('%b %d %H:%M:%S')} {self.settings.deception.fake_hostname} rsyslogd: [origin software=\"rsyslogd\" swVersion=\"8.2001.0\" x-pid=\"1234\" x-info=\"https://www.rsyslog.com\"] start",
                f"{log_time.strftime('%b %d %H:%M:%S')} {self.settings.deception.fake_hostname} systemd[1]: Starting System Logging Service...",
                f"{log_time.strftime('%b %d %H:%M:%S')} {self.settings.deception.fake_hostname} systemd[1]: Started System Logging Service.",
            ]
            
            entries.append(random.choice(log_types))
        
        return "\n".join(sorted(entries)) + "\n"
    
    def _generate_cpuinfo_content(self) -> str:
        """Generate realistic /proc/cpuinfo content."""
        return """processor	: 0
vendor_id	: GenuineIntel
cpu family	: 6
model		: 142
model name	: Intel(R) Core(TM) i7-8565U CPU @ 1.80GHz
stepping	: 11
microcode	: 0xde
cpu MHz		: 1992.002
cache size	: 8192 KB
physical id	: 0
siblings	: 8
core id		: 0
cpu cores	: 4
apicid		: 0
initial apicid	: 0
fpu		: yes
fpu_exception	: yes
cpuid level	: 22
wp		: yes
flags		: fpu vme de pse tsc msr pae mce cx8 apic sep mtrr pge mca cmov pat pse36 clflush dts acpi mmx fxsr sse sse2 ss ht tm pbe syscall nx pdpe1gb rdtscp lm constant_tsc art arch_perfmon pebs bts rep_good nopl xtopology nonstop_tsc cpuid aperfmperf pni pclmulqdq dtes64 monitor ds_cpl vmx est tm2 ssse3 sdbg fma cx16 xtpr pdcm pcid sse4_1 sse4_2 x2apic movbe popcnt tsc_deadline_timer aes xsave avx f16c rdrand lahf_lm abm 3dnowprefetch cpuid_fault epb invpcid_single ssbd ibrs ibpb stibp ibrs_enhanced tpr_shadow vnmi flexpriority ept vpid ept_ad fsgsbase tsc_adjust bmi1 avx2 smep bmi2 erms invpcid mpx rdseed adx smap clflushopt intel_pt xsaveopt xsavec xgetbv1 xsaves dtherm ida arat pln pts hwp hwp_notify hwp_act_window hwp_epp md_clear flush_l1d arch_capabilities
bugs		: spectre_v1 spectre_v2 spec_store_bypass mds swapgs taa itlb_multihit srbds
bogomips	: 3984.00
clflush size	: 64
cache_alignment	: 64
address sizes	: 39 bits physical, 48 bits virtual
power management:
"""
    
    def _generate_meminfo_content(self) -> str:
        """Generate realistic /proc/meminfo content."""
        return """MemTotal:        2097152 kB
MemFree:         1048576 kB
MemAvailable:    1572864 kB
Buffers:          262144 kB
Cached:           524288 kB
SwapCached:            0 kB
Active:           786432 kB
Inactive:         524288 kB
Active(anon):     393216 kB
Inactive(anon):   131072 kB
Active(file):     393216 kB
Inactive(file):   393216 kB
Unevictable:           0 kB
Mlocked:               0 kB
SwapTotal:       1048576 kB
SwapFree:        1048576 kB
Dirty:                 0 kB
Writeback:             0 kB
AnonPages:        393216 kB
Mapped:           262144 kB
Shmem:            131072 kB
KReclaimable:     131072 kB
Slab:             196608 kB
SReclaimable:     131072 kB
SUnreclaim:        65536 kB
KernelStack:       16384 kB
PageTables:        16384 kB
NFS_Unstable:          0 kB
Bounce:                0 kB
WritebackTmp:          0 kB
CommitLimit:     2097152 kB
Committed_AS:    1048576 kB
VmallocTotal:   34359738367 kB
VmallocUsed:           0 kB
VmallocChunk:          0 kB
Percpu:             4096 kB
HardwareCorrupted:     0 kB
AnonHugePages:    262144 kB
ShmemHugePages:        0 kB
ShmemPmdMapped:        0 kB
FileHugePages:         0 kB
FilePmdMapped:         0 kB
HugePages_Total:       0
HugePages_Free:        0
HugePages_Rsvd:        0
HugePages_Surp:        0
Hugepagesize:       2048 kB
Hugetlb:               0 kB
DirectMap4k:      262144 kB
DirectMap2M:     2097152 kB
DirectMap1G:           0 kB
"""
    
    def _generate_version_content(self) -> str:
        """Generate realistic /proc/version content."""
        return "Linux version 5.4.0-42-generic (buildd@lgw01-amd64-038) (gcc version 9.3.0 (Ubuntu 9.3.0-10ubuntu2)) #46-Ubuntu SMP Fri Jul 10 00:24:02 UTC 2020"
    
    def _generate_uptime_content(self) -> str:
        """Generate realistic /proc/uptime content."""
        uptime_seconds = random.randint(86400, 2592000)  # 1-30 days
        idle_seconds = uptime_seconds * 0.8  # 80% idle
        return f"{uptime_seconds}.00 {idle_seconds}.00\n"
    
    def list_directory(self, path: str, show_hidden: bool = False) -> List[str]:
        """List directory contents."""
        if path not in self.filesystem:
            return []
        
        item = self.filesystem[path]
        if item["type"] != "directory":
            return []
        
        contents = item["contents"]
        if not show_hidden:
            contents = [item for item in contents if not item.startswith(".")]
        
        return contents
    
    def get_file_content(self, directory: str, filename: str) -> Optional[str]:
        """Get file content."""
        file_path = f"{directory}/{filename}" if directory != "/" else f"/{filename}"
        
        if file_path not in self.filesystem:
            return None
        
        item = self.filesystem[file_path]
        if item["type"] != "file":
            return None
        
        return item["content"]


class FakeUserManager:
    """Manages fake user accounts and credentials."""
    
    def __init__(self):
        self.settings = get_settings()
        self.users = self.settings.deception.fake_users
        self.passwords = self.settings.deception.fake_passwords
    
    def get_random_user(self) -> str:
        """Get a random fake user."""
        return random.choice(self.users)
    
    def get_random_password(self) -> str:
        """Get a random fake password."""
        return random.choice(self.passwords)
    
    def get_user_password_pair(self) -> Tuple[str, str]:
        """Get a random user-password pair."""
        return self.get_random_user(), self.get_random_password()
    
    def is_valid_credential(self, username: str, password: str) -> bool:
        """Check if credentials are valid (for honeypot purposes)."""
        # Allow some common weak passwords for any username
        weak_passwords = ["admin", "root", "password", "123456", "admin123", "test"]
        
        return (username in self.users and password in self.passwords) or \
               (password in weak_passwords)
    
    def generate_realistic_username(self) -> str:
        """Generate a realistic username."""
        patterns = [
            "admin", "user", "test", "guest", "demo", "temp",
            "john", "jane", "bob", "alice", "charlie", "diana",
            "manager", "operator", "technician", "analyst",
            "dev", "developer", "admin1", "user1", "test1"
        ]
        return random.choice(patterns)
    
    def generate_realistic_password(self) -> str:
        """Generate a realistic password."""
        patterns = [
            "password", "123456", "admin123", "root", "test",
            "admin", "user", "guest", "demo", "temp",
            "password123", "admin123", "root123", "test123",
            "qwerty", "abc123", "123456789", "password1"
        ]
        return random.choice(patterns)


class DeceptionEngine:
    """Main deception engine for creating realistic fake data."""
    
    def __init__(self):
        self.settings = get_settings()
        self.fake_fs = FakeFilesystem()
        self.fake_users = FakeUserManager()
    
    def generate_fake_ip(self) -> str:
        """Generate a fake IP address."""
        return f"192.168.{random.randint(1, 254)}.{random.randint(1, 254)}"
    
    def generate_fake_mac(self) -> str:
        """Generate a fake MAC address."""
        mac_parts = []
        for _ in range(6):
            mac_parts.append(f"{random.randint(0, 255):02x}")
        return ":".join(mac_parts)
    
    def generate_fake_hostname(self) -> str:
        """Generate a fake hostname."""
        prefixes = ["server", "host", "node", "machine", "system"]
        suffixes = ["01", "02", "03", "prod", "dev", "test", "staging"]
        
        prefix = random.choice(prefixes)
        suffix = random.choice(suffixes)
        
        return f"{prefix}-{suffix}"
    
    def generate_fake_domain(self) -> str:
        """Generate a fake domain name."""
        domains = [
            "example.com", "test.local", "internal.net", "corp.org",
            "company.com", "business.net", "enterprise.org"
        ]
        return random.choice(domains)
    
    def generate_fake_email(self, username: Optional[str] = None) -> str:
        """Generate a fake email address."""
        if username is None:
            username = self.fake_users.generate_realistic_username()
        
        domains = [
            "example.com", "test.com", "company.com", "business.net",
            "corp.org", "enterprise.com", "internal.net"
        ]
        
        domain = random.choice(domains)
        return f"{username}@{domain}"
    
    def generate_fake_process_list(self) -> List[Dict[str, Any]]:
        """Generate a realistic process list."""
        processes = [
            {"pid": 1, "name": "systemd", "user": "root", "cpu": 0.1, "mem": 0.5},
            {"pid": random.randint(100, 999), "name": "sshd", "user": "root", "cpu": 0.0, "mem": 0.2},
            {"pid": random.randint(1000, 9999), "name": "apache2", "user": "www-data", "cpu": 0.3, "mem": 1.2},
            {"pid": random.randint(10000, 99999), "name": "mysql", "user": "mysql", "cpu": 0.5, "mem": 2.1},
            {"pid": random.randint(100000, 999999), "name": "bash", "user": "user", "cpu": 0.0, "mem": 0.1},
        ]
        return processes
    
    def generate_fake_network_connections(self) -> List[Dict[str, Any]]:
        """Generate realistic network connections."""
        connections = [
            {"proto": "tcp", "local": "0.0.0.0:22", "remote": "0.0.0.0:*", "state": "LISTEN"},
            {"proto": "tcp", "local": "0.0.0.0:80", "remote": "0.0.0.0:*", "state": "LISTEN"},
            {"proto": "tcp", "local": "127.0.0.1:3306", "remote": "0.0.0.0:*", "state": "LISTEN"},
            {"proto": "tcp", "local": "192.168.1.100:22", "remote": "10.0.0.50:12345", "state": "ESTABLISHED"},
        ]
        return connections


# Global instances
fake_filesystem = FakeFilesystem()
fake_user_manager = FakeUserManager()
deception_engine = DeceptionEngine() 