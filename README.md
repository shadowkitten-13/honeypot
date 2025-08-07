# Multi-Service Honeypot System

### Manual FTP Testing
```bash
# Connect to FTP server
ftp localhost 2121

# Test commands
USER admin
PASS password123
SYST
PWD
CWD documents
TYPE I
NOOP
QUIT
```

### Dashboard Verification
1. Open http://localhost:8081
2. Verify all services show as "Active"
3. Check that FTP attempts appear in statistics
4. Monitor real-time updates

## File Structure

```
malware-boys-pentesting/
├── honeypot/
│   ├── main.py              # Main application entry point
│   ├── config.py            # Configuration management
│   ├── database.py          # Database operations
│   ├── logger.py            # Logging system
│   ├── alert.py             # Alert management
│   ├── static/
│   │   └── dashboard.html   # Dashboard HTML template
│   └── services/
│       ├── http.py          # HTTP service placeholder
│       ├── ftp.py           # FTP honeypot service
│       ├── ssh.py           # SSH service placeholder
│       └── telnet.py        # Telnet service placeholder
├── docker-compose.yml       # Docker orchestration
├── Dockerfile              # Container definition
├── requirements.txt        # Python dependencies
├── test_ftp.py            # FTP testing script
└── README.md              # This file
```

## 🔧 Configuration

### Environment Variables
```yaml
# docker-compose.yml
environment:
  - ENVIRONMENT=production
  - DEBUG=false
  - DATABASE_URL=sqlite:///./database/honeypot.db
  - SSH_ENABLED=true
  - HTTP_ENABLED=true
  - FTP_ENABLED=true
  - TELNET_ENABLED=true
  - LOG_LEVEL=INFO
```

### Port Mappings
```yaml
ports:
  - "8081:8080"  # Dashboard
  - "2121:21"    # FTP service
  - "2222:22"    # SSH service
  - "2323:23"    # Telnet service
  - "8083:80"    # HTTP service
```

## Logging

### Log Files
- **Application Logs**: `logs/honeypot.log`
- **Database**: `database/honeypot.db`

### Log Format
```json
{
  "timestamp": "2025-08-06T23:15:30.123456",
  "level": "INFO",
  "logger": "ftp_honeypot",
  "message": "Connection attempt",
  "event_type": "connection_attempt",
  "source_ip": "127.0.0.1",
  "session_id": "uuid-here"
}
```

- **Educational Purpose**: This honeypot is designed for learning and defensive monitoring
- **No Real Files**: All file operations are simulated
- **Accept All Credentials**: FTP accepts any username/password for monitoring
- **Logging**: All activity is logged for analysis
- **Isolation**: Runs in Docker container for security

