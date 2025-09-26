# Docker Compose Usage Guide

This document explains how to use Docker Compose to run the API Security Playground.

## Quick Start

### 1. Basic Setup
```bash
# Clone the repository
git clone <repository-url>
cd API_Security_Playground

# Copy environment template
cp .env.example .env

# Start all services
docker-compose up -d

# View logs
docker-compose logs -f
```

### 2. Access the APIs
Once running, you can access:

- **Secure API**: http://localhost:8000
  - Documentation: http://localhost:8000/docs
  - Health: http://localhost:8000/health

- **Vulnerable API**: http://localhost:8001  
  - Documentation: http://localhost:8001/docs
  - Health: http://localhost:8001/health

- **Database**: localhost:5432
  - Database: `api_security_playground`
  - User: `apiuser`
  - Password: `securepassword123` (change in production)

- **Redis**: localhost:6379
  - Password: `redispassword123` (change in production)

## Service Profiles

### Default Services
The default profile includes:
- PostgreSQL database
- Redis cache
- Secure API (port 8000)
- Vulnerable API (port 8001)

### Optional Services

#### With Nginx Proxy
```bash
docker-compose --profile nginx up -d
```
This adds an Nginx reverse proxy on port 80.

#### With Monitoring
```bash
docker-compose --profile monitoring up -d
```
This adds:
- Prometheus metrics (port 9090)
- Grafana dashboard (port 3001)

#### All Services
```bash
docker-compose --profile nginx --profile monitoring up -d
```

## Environment Configuration

### Development (.env)
```bash
# Database
POSTGRES_PASSWORD=securepassword123
REDIS_PASSWORD=redispassword123

# JWT
JWT_SECRET_KEY=development-secret-key

# Application
DEBUG=true
LOG_LEVEL=DEBUG
```

### Production (.env)
```bash
# Database (use strong passwords)
POSTGRES_PASSWORD=your-very-secure-database-password
REDIS_PASSWORD=your-very-secure-redis-password

# JWT (use strong secret)
JWT_SECRET_KEY=your-super-secure-jwt-secret-with-at-least-32-characters

# Application
DEBUG=false
LOG_LEVEL=WARNING
ALLOWED_ORIGINS=["https://yourdomain.com"]

# Monitoring
GRAFANA_PASSWORD=your-secure-grafana-password
```

## Production Deployment

### 1. Use Production Compose File
```bash
# Copy production environment
cp .env.example .env
# Edit .env with production values

# Start with production configuration
docker-compose -f docker-compose.prod.yml up -d
```

### 2. Production Features
- Hardened PostgreSQL configuration
- Redis with persistence and security
- SSL/TLS termination at Nginx
- Security headers and rate limiting
- Read-only containers where possible
- No privileged escalation
- Log aggregation with Fluentd
- Monitoring with Prometheus/Grafana

### 3. Security Considerations
- Change all default passwords
- Use external secret management
- Enable SSL/TLS
- Configure proper firewall rules
- Regular security updates
- Monitor logs and metrics

## Service Management

### Start Services
```bash
# Start all default services
docker-compose up -d

# Start specific service
docker-compose up -d postgres

# Start with profiles
docker-compose --profile monitoring up -d
```

### Stop Services
```bash
# Stop all services
docker-compose down

# Stop and remove volumes (data loss!)
docker-compose down -v

# Stop specific service
docker-compose stop secure-api
```

### View Logs
```bash
# All services
docker-compose logs -f

# Specific service
docker-compose logs -f secure-api

# Last 100 lines
docker-compose logs --tail=100 vulnerable-api
```

### Scale Services
```bash
# Scale secure API to 3 instances
docker-compose up -d --scale secure-api=3
```

## Database Management

### Access Database
```bash
# Connect to PostgreSQL
docker-compose exec postgres psql -U apiuser -d api_security_playground

# Run SQL commands
docker-compose exec postgres psql -U apiuser -d api_security_playground -c "SELECT * FROM users;"
```

### Database Backup
```bash
# Backup
docker-compose exec postgres pg_dump -U apiuser api_security_playground > backup.sql

# Restore
docker-compose exec -T postgres psql -U apiuser api_security_playground < backup.sql
```

### Reset Database
```bash
# Stop services
docker-compose down

# Remove database volume
docker volume rm api_security_playground_postgres_data

# Restart services (will recreate database)
docker-compose up -d
```

## Redis Management

### Access Redis
```bash
# Connect to Redis CLI
docker-compose exec redis redis-cli -a redispassword123

# Check Redis info
docker-compose exec redis redis-cli -a redispassword123 info

# Monitor Redis commands
docker-compose exec redis redis-cli -a redispassword123 monitor
```

## Monitoring

### Prometheus Metrics
Access Prometheus at http://localhost:9090

Example queries:
- `http_requests_total` - Total HTTP requests
- `http_request_duration_seconds` - Request duration
- `rate_limit_exceeded_total` - Rate limit violations

### Grafana Dashboard
Access Grafana at http://localhost:3001
- Username: `admin`
- Password: `grafanapassword123` (change in production)

Pre-configured dashboards:
- API Performance Dashboard
- Security Events Dashboard
- Infrastructure Monitoring

## Troubleshooting

### Common Issues

#### Services Won't Start
```bash
# Check service status
docker-compose ps

# Check logs for errors
docker-compose logs

# Check system resources
docker system df
docker system prune
```

#### Database Connection Issues
```bash
# Check if database is ready
docker-compose exec postgres pg_isready -U apiuser

# Test connection
docker-compose exec secure-api curl -f http://localhost:8000/health

# Check network connectivity
docker-compose exec secure-api nc -zv postgres 5432
```

#### Permission Issues
```bash
# Fix log directory permissions
sudo chown -R 1000:1000 logs/

# Fix static directory permissions  
sudo chown -R 1000:1000 static/
```

#### Out of Memory
```bash
# Check container memory usage
docker stats

# Increase Docker memory limit
# Or reduce service memory requirements in compose file
```

### Health Checks
All services include health checks:

```bash
# Check health status
docker-compose ps

# Services should show "healthy" status
# If "unhealthy", check logs for issues
```

### Port Conflicts
If ports are already in use:

```bash
# Check what's using ports
netstat -tulpn | grep :8000
netstat -tulpn | grep :5432

# Change ports in docker-compose.yml
# Or stop conflicting services
```

## Development Workflow

### Code Changes
```bash
# Rebuild after code changes
docker-compose build

# Restart specific service
docker-compose restart secure-api

# View updated logs
docker-compose logs -f secure-api
```

### Database Schema Changes
```bash
# If you modify database models
docker-compose down
docker volume rm api_security_playground_postgres_data
docker-compose up -d
```

### Add New Dependencies
```bash
# After updating requirements.txt
docker-compose build --no-cache
docker-compose up -d
```

## Security Best Practices

### Development
- Use the provided .env.example as template
- Don't commit secrets to version control
- Use different passwords for each service
- Regularly update container images

### Production
- Use external secret management
- Enable SSL/TLS encryption
- Configure proper firewall rules
- Monitor logs and metrics
- Regular security updates
- Backup data regularly
- Use read-only containers
- Implement proper logging

### Vulnerable Version Safety
- Only run vulnerable version in isolated environments
- Never expose vulnerable version to public networks
- Use only for educational/testing purposes
- Monitor access to vulnerable endpoints

## Support

For issues with Docker deployment:
1. Check service logs: `docker-compose logs`
2. Verify configuration: `docker-compose config`
3. Check system resources: `docker system df`
4. Review troubleshooting section above
5. Check GitHub issues or documentation