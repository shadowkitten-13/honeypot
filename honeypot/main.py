"""
Main application entry point for the honeypot system.
Orchestrates all services and provides the FastAPI web interface.
"""

import asyncio
import signal
import sys
import threading
from contextlib import asynccontextmanager
from typing import Dict, List, Any

import uvicorn
from fastapi import FastAPI, HTTPException, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import HTMLResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel

from .alert import get_alert_manager
from .config import get_settings
from .database import init_database, get_repository
from .logger import get_structured_logger
from .services.http import HTTPService
from .services.ssh import SSHServer
from .services.telnet import TelnetService
from .services.ftp import FTPService


class HoneypotManager:
    """Main honeypot manager that coordinates all services."""
    
    def __init__(self):
        self.settings = get_settings()
        self.logger = get_structured_logger("honeypot.main")
        self.alert_manager = get_alert_manager()
        self.repository = get_repository()
        
        # Service instances
        self.services = {}
        self.service_threads = {}
        self.running = False
        
        # Initialize services
        self._init_services()
    
    def _init_services(self):
        """Initialize all honeypot services."""
        # SSH Service
        if self.settings.services.ssh_enabled:
            self.services['ssh'] = SSHServer()
        
        # HTTP Service
        if self.settings.services.http_enabled:
            self.services['http'] = HTTPService()
        
        # FTP Service
        if self.settings.services.ftp_enabled:
            self.services['ftp'] = FTPService()
        
        # Telnet Service
        if self.settings.services.telnet_enabled:
            self.services['telnet'] = TelnetService()
    
    async def start(self):
        """Start all honeypot services."""
        if self.running:
            return
        
        self.logger.info("Starting honeypot system")
        
        # Initialize database
        init_database()
        
        # Start services in separate threads
        for service_name, service in self.services.items():
            try:
                if hasattr(service, 'start'):
                    thread = threading.Thread(
                        target=service.start,
                        name=f"honeypot-{service_name}",
                        daemon=True
                    )
                    thread.start()
                    self.service_threads[service_name] = thread
                    
                    self.logger.info(f"Started {service_name} service")
                
            except Exception as e:
                self.logger.error(f"Failed to start {service_name} service", error=str(e))
        
        self.running = True
        self.logger.info("Honeypot system started successfully")
    
    async def stop(self):
        """Stop all honeypot services."""
        if not self.running:
            return
        
        self.logger.info("Stopping honeypot system")
        
        # Stop services
        for service_name, service in self.services.items():
            try:
                if hasattr(service, 'stop'):
                    service.stop()
                    self.logger.info(f"Stopped {service_name} service")
                
            except Exception as e:
                self.logger.error(f"Failed to stop {service_name} service", error=str(e))
        
        # Wait for threads to finish
        for service_name, thread in self.service_threads.items():
            if thread.is_alive():
                thread.join(timeout=5)
        
        self.running = False
        self.logger.info("Honeypot system stopped")
    
    def get_status(self) -> Dict[str, Any]:
        """Get system status."""
        status = {
            "running": self.running,
            "services": {}
        }
        
        for service_name, service in self.services.items():
            service_status = {
                "enabled": True,
                "running": self.service_threads.get(service_name, {}).is_alive() if service_name in self.service_threads else False
            }
            status["services"][service_name] = service_status
        
        return status
    
    async def get_statistics(self, hours: int = 24) -> Dict[str, Any]:
        """Get system statistics."""
        try:
            stats = self.repository.get_connection_stats(hours)
            return stats
        except Exception as e:
            self.logger.error("Failed to get statistics", error=str(e))
            return {"error": str(e)}


# Global honeypot manager instance
honeypot_manager = HoneypotManager()


# FastAPI application
@asynccontextmanager
async def lifespan(app: FastAPI):
    """Application lifespan manager."""
    # Startup
    await honeypot_manager.start()
    yield
    # Shutdown
    await honeypot_manager.stop()


app = FastAPI(
    title="Honeypot Cybersecurity System",
    description="Production-ready educational honeypot system for cybersecurity learning and threat monitoring",
    version="1.0.0",
    lifespan=lifespan
)

# Add CORS middleware
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)


# API Models
class StatusResponse(BaseModel):
    """Status response model."""
    status: str
    message: str
    data: Dict[str, Any]


class StatisticsResponse(BaseModel):
    """Statistics response model."""
    status: str
    data: Dict[str, Any]


# API Routes
@app.get("/", response_class=HTMLResponse)
async def root():
    """Root endpoint with dashboard."""
    return """
    <!DOCTYPE html>
    <html>
    <head>
        <title>Honeypot Dashboard</title>
        <meta name="viewport" content="width=device-width, initial-scale=1.0">
        <style>
            * {
                margin: 0;
                padding: 0;
                box-sizing: border-box;
            }
            
            body {
                font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, sans-serif;
                background: linear-gradient(135deg, #667eea 0%, #764ba2 100%);
                min-height: 100vh;
                color: #333;
                line-height: 1.6;
            }
            
            .container {
                max-width: 1200px;
                margin: 0 auto;
                padding: 40px 20px;
            }
            
            .header {
                text-align: center;
                margin-bottom: 50px;
                color: white;
            }
            
            .header h1 {
                font-size: 3rem;
                font-weight: 300;
                margin-bottom: 10px;
                letter-spacing: -0.5px;
            }
            
            .header p {
                font-size: 1.2rem;
                opacity: 0.9;
                font-weight: 300;
            }
            
            .dashboard {
                display: grid;
                grid-template-columns: 1fr 1fr 1fr;
                grid-template-rows: auto auto;
                gap: 30px;
                margin-bottom: 50px;
            }
            
            .left-column {
                display: flex;
                flex-direction: column;
                gap: 30px;
            }
            
            .left-column .card {
                flex: 1;
                min-height: 200px;
            }
            
            .card {
                background: rgba(255, 255, 255, 0.95);
                backdrop-filter: blur(20px);
                border-radius: 20px;
                padding: 30px;
                box-shadow: 0 20px 40px rgba(0, 0, 0, 0.1);
                border: 1px solid rgba(255, 255, 255, 0.2);
                transition: transform 0.3s ease, box-shadow 0.3s ease;
            }
            
            .card:hover {
                transform: translateY(-5px);
                box-shadow: 0 30px 60px rgba(0, 0, 0, 0.15);
            }
            
            .card h2 {
                font-size: 1.5rem;
                font-weight: 600;
                margin-bottom: 20px;
                color: #1a1a1a;
                display: flex;
                align-items: center;
                gap: 10px;
            }
            
            .status-indicator {
                width: 12px;
                height: 12px;
                border-radius: 50%;
                display: inline-block;
            }
            
            .status-indicator.running {
                background: #34c759;
                box-shadow: 0 0 10px rgba(52, 199, 89, 0.5);
            }
            
            .status-indicator.stopped {
                background: #ff3b30;
                box-shadow: 0 0 10px rgba(255, 59, 48, 0.5);
            }
            
            .stat-grid {
                display: grid;
                grid-template-columns: repeat(2, 1fr);
                gap: 20px;
            }
            
            .stat-item {
                text-align: center;
                padding: 20px;
                background: rgba(0, 0, 0, 0.03);
                border-radius: 15px;
                border: 1px solid rgba(0, 0, 0, 0.05);
            }
            
            .stat-number {
                font-size: 2.5rem;
                font-weight: 700;
                color: #007aff;
                margin-bottom: 5px;
            }
            
            .stat-label {
                font-size: 0.9rem;
                color: #666;
                font-weight: 500;
                text-transform: uppercase;
                letter-spacing: 0.5px;
            }
            
            .service-item {
                display: flex;
                justify-content: space-between;
                align-items: center;
                padding: 15px 0;
                border-bottom: 1px solid rgba(0, 0, 0, 0.05);
            }
            
            .service-item:last-child {
                border-bottom: none;
            }
            
            .service-name {
                font-weight: 600;
                color: #1a1a1a;
            }
            
            .service-status {
                display: flex;
                align-items: center;
                gap: 8px;
                font-size: 0.9rem;
            }
            
            .chart-container {
                height: 200px;
                margin-top: 20px;
                background: rgba(0, 0, 0, 0.02);
                border-radius: 15px;
                display: flex;
                align-items: center;
                justify-content: center;
                color: #666;
                font-style: italic;
            }
            
            .loading {
                text-align: center;
                color: #666;
                font-style: italic;
            }
            
            @media (max-width: 768px) {
                .header h1 {
                    font-size: 2rem;
                }
                
                .dashboard {
                    grid-template-columns: 1fr;
                    gap: 20px;
                }
                
                .left-column {
                    flex-direction: column;
                }
                
                .stat-grid {
                    grid-template-columns: 1fr;
                }
            }
        </style>
    </head>
    <body>
        <div class="container">
            <div class="header">
                <h1>🐍 Honeypot Dashboard</h1>
                <p>Real-time cybersecurity monitoring</p>
            </div>
            
            <div class="dashboard">
                <!-- Left Column: System Status and Weekly Overview -->
                <div class="left-column">
                    <!-- System Status Card -->
                    <div class="card">
                        <h2>
                            <span class="status-indicator" id="system-status-indicator"></span>
                            System Status
                        </h2>
                        <div id="system-status" class="loading">
                            Loading system status...
                        </div>
                    </div>
                    
                    <!-- Weekly Overview Card -->
                    <div class="card">
                        <h2>Weekly Overview</h2>
                        <div class="chart-container" id="weekly-chart">
                            <div>Weekly activity chart will appear here</div>
                        </div>
                    </div>
                </div>
                
                <!-- Services Card -->
                <div class="card">
                    <h2>Active Services</h2>
                    <div id="services-list" class="loading">
                        Loading services...
                    </div>
                </div>
                
                <!-- Statistics Card -->
                <div class="card">
                    <h2>Last 24 Hours</h2>
                    <div class="stat-grid" id="stats-grid">
                        <div class="stat-item">
                            <div class="stat-number" id="total-connections">-</div>
                            <div class="stat-label">Connections</div>
                        </div>
                        <div class="stat-item">
                            <div class="stat-number" id="unique-ips">-</div>
                            <div class="stat-label">Unique IPs</div>
                        </div>
                        <div class="stat-item">
                            <div class="stat-number" id="ssh-attempts">-</div>
                            <div class="stat-label">SSH Attempts</div>
                        </div>
                        <div class="stat-item">
                            <div class="stat-number" id="ftp-attempts">-</div>
                            <div class="stat-label">FTP Attempts</div>
                        </div>
                        <div class="stat-item">
                            <div class="stat-number" id="telnet-attempts">-</div>
                            <div class="stat-label">TELNET Attempts</div>
                        </div>
                        <div class="stat-item">
                            <div class="stat-number" id="http-attempts">-</div>
                            <div class="stat-label">HTTP Attempts</div>
                        </div>
                    </div>
                </div>
            </div>
        </div>
        
        <script>
            async function updateDashboard() {
                try {
                    // Update system status
                    const statusResponse = await fetch('/api/status');
                    const statusData = await statusResponse.json();
                    
                    const systemStatusDiv = document.getElementById('system-status');
                    const systemIndicator = document.getElementById('system-status-indicator');
                    
                    if (statusData.data.running) {
                        systemIndicator.className = 'status-indicator running';
                        systemStatusDiv.innerHTML = '<strong>All systems operational</strong><br>Honeypot is actively monitoring';
                    } else {
                        systemIndicator.className = 'status-indicator stopped';
                        systemStatusDiv.innerHTML = '<strong>System offline</strong><br>Honeypot is not running';
                    }
                    
                    // Update services
                    const servicesDiv = document.getElementById('services-list');
                    servicesDiv.innerHTML = '';
                    
                    for (const [serviceName, serviceData] of Object.entries(statusData.data.services)) {
                        const serviceDiv = document.createElement('div');
                        serviceDiv.className = 'service-item';
                        
                        const statusClass = serviceData.running ? 'running' : 'stopped';
                        const statusText = serviceData.running ? 'Active' : 'Inactive';
                        
                        serviceDiv.innerHTML = `
                            <span class="service-name">${serviceName.toUpperCase()}</span>
                            <span class="service-status">
                                <span class="status-indicator ${statusClass}"></span>
                                ${statusText}
                            </span>
                        `;
                        servicesDiv.appendChild(serviceDiv);
                    }
                    
                    // Update statistics
                    const statsResponse = await fetch('/api/statistics?hours=24');
                    const statsData = await statsResponse.json();
                    
                    if (statsData.data && !statsData.data.error) {
                        document.getElementById('total-connections').textContent = statsData.data.total_connections || 0;
                        document.getElementById('unique-ips').textContent = statsData.data.unique_ips || 0;
                        document.getElementById('ssh-attempts').textContent = statsData.data.ssh_attempts || 0;
                        document.getElementById('ftp-attempts').textContent = statsData.data.ftp_attempts || 0;
                        document.getElementById('telnet-attempts').textContent = statsData.data.telnet_attempts || 0;
                        document.getElementById('http-attempts').textContent = statsData.data.http_attempts || 0;
                    } else {
                        // Set default values if no data
                        document.getElementById('total-connections').textContent = '0';
                        document.getElementById('unique-ips').textContent = '0';
                        document.getElementById('ssh-attempts').textContent = '0';
                        document.getElementById('ftp-attempts').textContent = '0';
                        document.getElementById('telnet-attempts').textContent = '0';
                        document.getElementById('http-attempts').textContent = '0';
                    }
                    
                } catch (error) {
                    console.error('Failed to update dashboard:', error);
                }
            }
            
            // Update dashboard every 10 seconds
            updateDashboard();
            setInterval(updateDashboard, 10000);
        </script>
    </body>
    </html>
    """


@app.get("/api/status", response_model=StatusResponse)
async def get_status():
    """Get system status."""
    try:
        status_data = honeypot_manager.get_status()
        return StatusResponse(
            status="success",
            message="System status retrieved successfully",
            data=status_data
        )
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))


@app.get("/api/statistics", response_model=StatisticsResponse)
async def get_statistics(hours: int = 24):
    """Get system statistics."""
    try:
        if hours < 1 or hours > 168:  # Max 1 week
            raise HTTPException(status_code=400, detail="Hours must be between 1 and 168")
        
        stats_data = await honeypot_manager.get_statistics(hours)
        return StatisticsResponse(
            status="success",
            data=stats_data
        )
    except HTTPException:
        raise
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))


@app.get("/api/health")
async def health_check():
    """Health check endpoint."""
    return {"status": "healthy", "timestamp": "2024-01-15T14:30:00Z"}


# Error handlers
@app.exception_handler(404)
async def not_found_handler(request: Request, exc: HTTPException):
    """Handle 404 errors."""
    return {"error": "Not found", "path": request.url.path}


@app.exception_handler(500)
async def internal_error_handler(request: Request, exc: HTTPException):
    """Handle 500 errors."""
    return {"error": "Internal server error", "detail": str(exc)}


# Signal handlers for graceful shutdown
def signal_handler(signum, frame):
    """Handle shutdown signals."""
    print("\nReceived shutdown signal. Stopping honeypot system...")
    # asyncio.create_task(honeypot_manager.stop())
    sys.exit(0)


signal.signal(signal.SIGINT, signal_handler)
signal.signal(signal.SIGTERM, signal_handler)


def main():
    """Main entry point."""
    settings = get_settings()
    
    print("🐍 Starting Honeypot Cybersecurity System")
    print(f"Environment: {settings.environment}")
    print(f"Debug mode: {settings.debug}")
    print(f"Database: {settings.database.url}")
    print(f"Database path: database/honeypot.db")
    
    # Start the FastAPI server
    uvicorn.run(
        "honeypot.main:app",
        host=settings.services.http_host,
        port=8080,
        reload=settings.debug,
        log_level="info" if not settings.debug else "debug"
    )


if __name__ == "__main__":
    main()