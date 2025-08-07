"""
Dashboard HTML for the honeypot system.
"""

def get_dashboard_html() -> str:
    """Return the dashboard HTML template."""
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