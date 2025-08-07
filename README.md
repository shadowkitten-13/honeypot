# 🐍 Multi-Service Honeypot System

A production-ready educational honeypot system for cybersecurity learning and threat monitoring.

## 🏗️ Architecture

### Services
- **HTTP Service**: Web server on port 8083 (external)
- **FTP Service**: File transfer protocol on port 2121 (external)
- **SSH Service**: Secure shell placeholder on port 2222 (external)
- **Telnet Service**: Telnet placeholder on port 2323 (external)
- **Dashboard**: Web interface on port 8081 (external)

### Components
- **FastAPI Dashboard**: Real-time monitoring interface
- **SQLite Database**: Connection and activity logging
- **JSON Logging**: Structured logging for analysis
- **Docker Containerization**: Easy deployment and isolation

## 🚀 Quick Start

### Prerequisites
- Docker and Docker Compose
- WSL (for Windows users)

### Installation
```bash
# Clone the repository
git clone <repository-url>
cd malware-boys-pentesting

# Start the honeypot system
docker-compose up --build -d

# Verify it's running
docker ps
```

### Access Points
- **Dashboard**: http://localhost:8081
- **FTP Service**: localhost:2121
- **HTTP Service**: http://localhost:8083
- **SSH Service**: localhost:2222
- **Telnet Service**: localhost:2323

## 🧪 Testing

### FTP Service Test
```bash
# Run the automated test script
python test_ftp.py
```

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

## 📊 Features

### FTP Honeypot
- ✅ Accepts any username/password combination
- ✅ Simulates realistic FTP server responses
- ✅ Logs all connections and commands
- ✅ Supports basic FTP commands (USER, PASS, LIST, PWD, CWD, etc.)
- ✅ Session management with unique IDs

### Dashboard
- ✅ Real-time service status monitoring
- ✅ Connection statistics and analytics
- ✅ Beautiful Apple-style UI design
- ✅ Auto-refreshing data every 10 seconds
- ✅ Responsive design for all devices

### Logging & Database
- ✅ Structured JSON logging
- ✅ SQLite database for persistence
- ✅ Connection attempt tracking
- ✅ Command execution logging
- ✅ Authentication attempt monitoring

## 📁 File Structure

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

## 📝 Logging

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

## 🐛 Troubleshooting

### Common Issues

#### Container Not Starting
```bash
# Check container status
docker ps -a

# View logs
docker logs honeypotting

# Restart with rebuild
docker-compose down
docker-compose up --build -d
```

#### FTP Connection Issues
```bash
# Verify port is listening
netstat -tlnp | grep 2121

# Test connection
telnet localhost 2121
```

#### Dashboard Not Accessible
```bash
# Check if container is running
docker ps

# Verify API endpoints
curl http://localhost:8081/api/health
```

## 🔒 Security Notes

- **Educational Purpose**: This honeypot is designed for learning and defensive monitoring
- **No Real Files**: All file operations are simulated
- **Accept All Credentials**: FTP accepts any username/password for monitoring
- **Logging**: All activity is logged for analysis
- **Isolation**: Runs in Docker container for security

## 📚 Documentation

- **[API Documentation](http://localhost:8081/docs)**: FastAPI auto-generated docs (when running)

## 🤝 Contributing

1. Fork the repository
2. Create a feature branch
3. Make your changes
4. Test thoroughly
5. Submit a pull request

## 📄 License

This project is for educational purposes only. Use responsibly and in accordance with applicable laws.

---

**Happy Honeypotting! 🚀** 