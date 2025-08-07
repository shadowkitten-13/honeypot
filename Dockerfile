# Dockerfile for Multi-Service Honeypot
FROM python:3.11.9-alpine3.19

# Install system dependencies
RUN apk add --no-cache \
    gcc \
    musl-dev \
    libffi-dev \
    && rm -rf /var/cache/apk/*

# Create non-root user
RUN addgroup -g 1000 honeypot && adduser -D -s /bin/sh -u 1000 -G honeypot honeypot

# Create application directories
RUN mkdir -p /app/honeypot /app/logs /app/data && \
    chown -R honeypot:honeypot /app

# Copy requirements and install dependencies
COPY requirements.txt /app/
WORKDIR /app
RUN pip install --no-cache-dir -r requirements.txt

# Copy application code
COPY honeypot/ /app/honeypot/
COPY run.py /app/

# Set permissions
RUN chown -R honeypot:honeypot /app

# Switch to non-root user
USER honeypot

# Expose ports for all services
EXPOSE 21 22 23 80 8080 8081

# Health check
HEALTHCHECK --interval=30s --timeout=10s --start-period=5s --retries=3 \
    CMD python -c "import urllib.request; urllib.request.urlopen('http://localhost:8080/api/health')" || exit 1

# Default command
CMD ["python", "run.py"]