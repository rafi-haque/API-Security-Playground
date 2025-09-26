#!/bin/bash

# API Security Playground - Production Deployment Script
# This script automates the deployment of the API Security Playground in production

set -e

# Colors for output
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
BLUE='\033[0;34m'
NC='\033[0m' # No Color

# Configuration
DOMAIN="${DOMAIN:-api-security.example.com}"
EMAIL="${EMAIL:-admin@example.com}"
ENV_FILE="${ENV_FILE:-.env.prod}"
COMPOSE_FILE="${COMPOSE_FILE:-docker-compose.prod.yml}"
BACKUP_DIR="${BACKUP_DIR:-./backups}"
LOG_FILE="${LOG_FILE:-./deploy.log}"

# Logging function
log() {
    echo "[$(date '+%Y-%m-%d %H:%M:%S')] $1" | tee -a "$LOG_FILE"
}

# Error handling
error_exit() {
    echo -e "${RED}ERROR: $1${NC}" >&2
    log "ERROR: $1"
    exit 1
}

# Print colored output
print_status() {
    echo -e "${BLUE}[INFO]${NC} $1"
    log "INFO: $1"
}

print_success() {
    echo -e "${GREEN}[SUCCESS]${NC} $1"
    log "SUCCESS: $1"
}

print_warning() {
    echo -e "${YELLOW}[WARNING]${NC} $1"
    log "WARNING: $1"
}

print_error() {
    echo -e "${RED}[ERROR]${NC} $1"
    log "ERROR: $1"
}

# Banner
print_banner() {
    echo -e "${BLUE}"
    echo "=========================================="
    echo "  API Security Playground - Deployment"
    echo "=========================================="
    echo -e "${NC}"
}

# Check prerequisites
check_prerequisites() {
    print_status "Checking prerequisites..."
    
    # Check if running as root (required for some operations)
    if [[ $EUID -eq 0 ]]; then
        print_warning "Running as root. This is not recommended for production."
    fi
    
    # Check required commands
    local required_commands=("docker" "docker-compose" "openssl" "curl")
    for cmd in "${required_commands[@]}"; do
        if ! command -v "$cmd" &> /dev/null; then
            error_exit "$cmd is required but not installed"
        fi
    done
    
    # Check Docker daemon
    if ! docker info &> /dev/null; then
        error_exit "Docker daemon is not running"
    fi
    
    # Check if ports are available
    local ports=(80 443 5432 6379)
    for port in "${ports[@]}"; do
        if netstat -tuln 2>/dev/null | grep -q ":$port "; then
            print_warning "Port $port is already in use"
        fi
    done
    
    print_success "Prerequisites check completed"
}

# Generate SSL certificates
generate_ssl_certs() {
    print_status "Setting up SSL certificates..."
    
    local cert_dir="./nginx/ssl"
    mkdir -p "$cert_dir"
    
    if [[ "$DOMAIN" == "api-security.example.com" ]]; then
        print_warning "Using default domain. Generating self-signed certificates."
        
        # Generate self-signed certificate for development
        openssl req -x509 -nodes -days 365 -newkey rsa:2048 \
            -keyout "$cert_dir/server.key" \
            -out "$cert_dir/server.crt" \
            -subj "/C=US/ST=State/L=City/O=Organization/CN=$DOMAIN" \
            2>/dev/null || error_exit "Failed to generate SSL certificate"
        
        print_success "Self-signed SSL certificate generated"
    else
        print_status "Production domain detected. You should use Let's Encrypt or provide your own certificates."
        print_status "Place your certificates at:"
        print_status "  - Certificate: $cert_dir/server.crt"
        print_status "  - Private Key: $cert_dir/server.key"
        
        # Check if certificates exist
        if [[ ! -f "$cert_dir/server.crt" ]] || [[ ! -f "$cert_dir/server.key" ]]; then
            print_warning "SSL certificates not found. Generating self-signed certificates as fallback."
            
            openssl req -x509 -nodes -days 365 -newkey rsa:2048 \
                -keyout "$cert_dir/server.key" \
                -out "$cert_dir/server.crt" \
                -subj "/C=US/ST=State/L=City/O=Organization/CN=$DOMAIN" \
                2>/dev/null || error_exit "Failed to generate SSL certificate"
        fi
    fi
    
    # Set proper permissions
    chmod 600 "$cert_dir/server.key"
    chmod 644 "$cert_dir/server.crt"
    
    print_success "SSL certificates configured"
}

# Create environment file
create_env_file() {
    print_status "Creating production environment file..."
    
    if [[ -f "$ENV_FILE" ]]; then
        print_warning "Environment file $ENV_FILE already exists. Creating backup."
        cp "$ENV_FILE" "${ENV_FILE}.backup.$(date +%s)"
    fi
    
    # Generate secure passwords and secrets
    local db_password=$(openssl rand -base64 32 | tr -d "=+/" | cut -c1-25)
    local jwt_secret=$(openssl rand -base64 64 | tr -d "=+/" | cut -c1-50)
    local redis_password=$(openssl rand -base64 32 | tr -d "=+/" | cut -c1-25)
    
    cat > "$ENV_FILE" << EOF
# Production Environment Configuration
# Generated on $(date)

# Domain Configuration
DOMAIN=$DOMAIN
API_DOMAIN=api.$DOMAIN

# Database Configuration
POSTGRES_USER=api_security_user
POSTGRES_PASSWORD=$db_password
POSTGRES_DB=api_security_db
POSTGRES_HOST=postgres
POSTGRES_PORT=5432

# Redis Configuration
REDIS_PASSWORD=$redis_password
REDIS_HOST=redis
REDIS_PORT=6379

# JWT Configuration
JWT_SECRET_KEY=$jwt_secret
JWT_ALGORITHM=HS256
JWT_ACCESS_TOKEN_EXPIRE_MINUTES=30

# Security Configuration
BCRYPT_ROUNDS=12
RATE_LIMIT_REQUESTS=100
RATE_LIMIT_WINDOW=60

# Email Configuration (Optional - for notifications)
SMTP_HOST=smtp.gmail.com
SMTP_PORT=587
SMTP_USERNAME=
SMTP_PASSWORD=
FROM_EMAIL=noreply@$DOMAIN

# Monitoring Configuration
ENABLE_MONITORING=true
LOG_LEVEL=INFO

# Application Configuration
DEBUG=false
TESTING=false
SECURE_COOKIES=true
CORS_ORIGINS=["https://$DOMAIN","https://api.$DOMAIN"]

# Backup Configuration
BACKUP_RETENTION_DAYS=30
BACKUP_S3_BUCKET=
AWS_ACCESS_KEY_ID=
AWS_SECRET_ACCESS_KEY=
EOF
    
    chmod 600 "$ENV_FILE"
    print_success "Environment file created: $ENV_FILE"
}

# Create backup directory
setup_backup_directory() {
    print_status "Setting up backup directory..."
    
    mkdir -p "$BACKUP_DIR"
    chmod 700 "$BACKUP_DIR"
    
    # Create backup script
    cat > "$BACKUP_DIR/backup.sh" << 'EOF'
#!/bin/bash
# Database backup script

BACKUP_DIR="/app/backups"
DATE=$(date +%Y%m%d_%H%M%S)
DB_CONTAINER="api_security_postgres"

# Create database backup
docker exec $DB_CONTAINER pg_dump -U $POSTGRES_USER $POSTGRES_DB > "$BACKUP_DIR/db_backup_$DATE.sql"

# Compress backup
gzip "$BACKUP_DIR/db_backup_$DATE.sql"

# Clean old backups (keep last 30 days)
find "$BACKUP_DIR" -name "db_backup_*.sql.gz" -mtime +30 -delete

echo "Backup completed: db_backup_$DATE.sql.gz"
EOF
    
    chmod +x "$BACKUP_DIR/backup.sh"
    print_success "Backup directory configured"
}

# Validate configuration
validate_configuration() {
    print_status "Validating configuration..."
    
    # Check environment file
    if [[ ! -f "$ENV_FILE" ]]; then
        error_exit "Environment file $ENV_FILE not found"
    fi
    
    # Check compose file
    if [[ ! -f "$COMPOSE_FILE" ]]; then
        error_exit "Docker compose file $COMPOSE_FILE not found"
    fi
    
    # Validate compose file syntax
    docker-compose -f "$COMPOSE_FILE" config -q || error_exit "Invalid docker-compose configuration"
    
    print_success "Configuration validation completed"
}

# Pull latest images
pull_images() {
    print_status "Pulling latest Docker images..."
    
    docker-compose -f "$COMPOSE_FILE" pull || error_exit "Failed to pull Docker images"
    
    print_success "Docker images updated"
}

# Deploy services
deploy_services() {
    print_status "Deploying services..."
    
    # Stop existing services if running
    if docker-compose -f "$COMPOSE_FILE" ps -q 2>/dev/null | xargs docker inspect >/dev/null 2>&1; then
        print_status "Stopping existing services..."
        docker-compose -f "$COMPOSE_FILE" down || print_warning "Failed to stop some services"
    fi
    
    # Start services
    docker-compose -f "$COMPOSE_FILE" up -d || error_exit "Failed to start services"
    
    print_success "Services deployed successfully"
}

# Wait for services to be healthy
wait_for_services() {
    print_status "Waiting for services to be healthy..."
    
    local max_attempts=60
    local attempt=0
    
    while [[ $attempt -lt $max_attempts ]]; do
        if docker-compose -f "$COMPOSE_FILE" ps | grep -q "Up (healthy)"; then
            print_success "Services are healthy"
            return 0
        fi
        
        if docker-compose -f "$COMPOSE_FILE" ps | grep -q "Exit\|Restarting"; then
            print_error "Some services failed to start"
            docker-compose -f "$COMPOSE_FILE" logs --tail=20
            error_exit "Service deployment failed"
        fi
        
        sleep 5
        ((attempt++))
        print_status "Waiting for services... ($attempt/$max_attempts)"
    done
    
    print_warning "Services may not be fully healthy yet. Check logs with: docker-compose -f $COMPOSE_FILE logs"
}

# Run database migrations
run_migrations() {
    print_status "Running database migrations..."
    
    # Wait for database to be ready
    sleep 10
    
    # Run migrations for both APIs
    docker-compose -f "$COMPOSE_FILE" exec -T secure-api alembic upgrade head || print_warning "Secure API migration failed"
    docker-compose -f "$COMPOSE_FILE" exec -T vulnerable-api alembic upgrade head || print_warning "Vulnerable API migration failed"
    
    print_success "Database migrations completed"
}

# Run health checks
run_health_checks() {
    print_status "Running health checks..."
    
    local endpoints=(
        "https://$DOMAIN/health"
        "https://$DOMAIN/vulnerable/health"
        "https://$DOMAIN/secure/health"
    )
    
    for endpoint in "${endpoints[@]}"; do
        if curl -k -f -s "$endpoint" > /dev/null; then
            print_success "Health check passed: $endpoint"
        else
            print_warning "Health check failed: $endpoint"
        fi
    done
}

# Setup monitoring and logging
setup_monitoring() {
    print_status "Setting up monitoring..."
    
    # Create log directories
    mkdir -p ./logs/{nginx,api,postgres,redis}
    
    # Set up log rotation
    cat > /etc/logrotate.d/api-security-playground << EOF
./logs/*/*.log {
    daily
    missingok
    rotate 30
    compress
    delaycompress
    notifempty
    sharedscripts
    postrotate
        docker-compose -f $COMPOSE_FILE restart nginx || true
    endscript
}
EOF
    
    print_success "Monitoring configured"
}

# Create maintenance scripts
create_maintenance_scripts() {
    print_status "Creating maintenance scripts..."
    
    # Update script
    cat > ./update.sh << 'EOF'
#!/bin/bash
# Update script for API Security Playground

set -e

echo "Updating API Security Playground..."

# Pull latest images
docker-compose -f docker-compose.prod.yml pull

# Recreate services with new images
docker-compose -f docker-compose.prod.yml up -d

# Run migrations
sleep 10
docker-compose -f docker-compose.prod.yml exec -T secure-api alembic upgrade head
docker-compose -f docker-compose.prod.yml exec -T vulnerable-api alembic upgrade head

echo "Update completed successfully!"
EOF
    
    # Status script
    cat > ./status.sh << 'EOF'
#!/bin/bash
# Status check script

docker-compose -f docker-compose.prod.yml ps
echo ""
echo "=== Service Health ==="
curl -k -s https://localhost/health | jq . 2>/dev/null || echo "Health check failed"
echo ""
echo "=== Resource Usage ==="
docker stats --no-stream --format "table {{.Container}}\t{{.CPUPerc}}\t{{.MemUsage}}"
EOF
    
    # Logs script
    cat > ./logs.sh << 'EOF'
#!/bin/bash
# View logs script

SERVICE=${1:-""}

if [[ -z "$SERVICE" ]]; then
    echo "Available services:"
    docker-compose -f docker-compose.prod.yml ps --services
    echo ""
    echo "Usage: $0 <service-name>"
    echo "Example: $0 nginx"
else
    docker-compose -f docker-compose.prod.yml logs -f "$SERVICE"
fi
EOF
    
    chmod +x ./update.sh ./status.sh ./logs.sh
    print_success "Maintenance scripts created"
}

# Print deployment summary
print_deployment_summary() {
    echo -e "${GREEN}"
    echo "=========================================="
    echo "   DEPLOYMENT COMPLETED SUCCESSFULLY!"
    echo "=========================================="
    echo -e "${NC}"
    
    echo "🌐 Your API Security Playground is now available at:"
    echo "   • Main Site: https://$DOMAIN"
    echo "   • Secure API: https://$DOMAIN/secure"
    echo "   • Vulnerable API: https://$DOMAIN/vulnerable"
    echo "   • API Documentation: https://$DOMAIN/docs"
    echo ""
    
    echo "📝 Important Files:"
    echo "   • Environment: $ENV_FILE"
    echo "   • Logs: $LOG_FILE"
    echo "   • Backups: $BACKUP_DIR"
    echo ""
    
    echo "🛠️  Maintenance Commands:"
    echo "   • Check Status: ./status.sh"
    echo "   • View Logs: ./logs.sh [service]"
    echo "   • Update: ./update.sh"
    echo "   • Backup: $BACKUP_DIR/backup.sh"
    echo ""
    
    echo "⚠️  Security Reminders:"
    echo "   • Change default passwords in $ENV_FILE"
    echo "   • Set up proper SSL certificates for production"
    echo "   • Configure firewall rules"
    echo "   • Set up monitoring and alerting"
    echo "   • Regular security updates"
    echo ""
    
    echo "📊 Next Steps:"
    echo "   1. Test all endpoints are working"
    echo "   2. Set up automated backups"
    echo "   3. Configure monitoring"
    echo "   4. Set up CI/CD pipeline"
    echo "   5. Run security tests"
}

# Cleanup function
cleanup() {
    if [[ -f "docker-compose.override.yml" ]]; then
        rm -f docker-compose.override.yml
    fi
}

# Main deployment function
main() {
    # Set trap for cleanup
    trap cleanup EXIT
    
    # Start deployment
    print_banner
    log "Starting deployment process"
    
    # Run deployment steps
    check_prerequisites
    generate_ssl_certs
    create_env_file
    setup_backup_directory
    validate_configuration
    pull_images
    deploy_services
    wait_for_services
    run_migrations
    run_health_checks
    setup_monitoring
    create_maintenance_scripts
    
    # Print summary
    print_deployment_summary
    log "Deployment completed successfully"
}

# Handle command line arguments
case "${1:-deploy}" in
    "deploy")
        main
        ;;
    "update")
        print_status "Running update..."
        pull_images
        deploy_services
        wait_for_services
        run_migrations
        print_success "Update completed"
        ;;
    "stop")
        print_status "Stopping services..."
        docker-compose -f "$COMPOSE_FILE" down
        print_success "Services stopped"
        ;;
    "restart")
        print_status "Restarting services..."
        docker-compose -f "$COMPOSE_FILE" restart
        print_success "Services restarted"
        ;;
    "status")
        docker-compose -f "$COMPOSE_FILE" ps
        ;;
    "logs")
        docker-compose -f "$COMPOSE_FILE" logs -f "${2:-}"
        ;;
    "backup")
        print_status "Running backup..."
        "$BACKUP_DIR/backup.sh"
        ;;
    "help"|"-h"|"--help")
        echo "API Security Playground Deployment Script"
        echo ""
        echo "Usage: $0 [command]"
        echo ""
        echo "Commands:"
        echo "  deploy    - Full deployment (default)"
        echo "  update    - Update services with latest images"
        echo "  stop      - Stop all services"
        echo "  restart   - Restart all services"
        echo "  status    - Show service status"
        echo "  logs      - Show logs (optionally for specific service)"
        echo "  backup    - Run database backup"
        echo "  help      - Show this help message"
        echo ""
        echo "Environment Variables:"
        echo "  DOMAIN        - Domain name (default: api-security.example.com)"
        echo "  EMAIL         - Admin email for SSL certificates"
        echo "  ENV_FILE      - Environment file path (default: .env.prod)"
        echo "  COMPOSE_FILE  - Docker compose file (default: docker-compose.prod.yml)"
        echo "  BACKUP_DIR    - Backup directory (default: ./backups)"
        echo ""
        echo "Examples:"
        echo "  DOMAIN=myapi.com EMAIL=admin@myapi.com $0 deploy"
        echo "  $0 logs nginx"
        echo "  $0 update"
        ;;
    *)
        error_exit "Unknown command: $1. Use '$0 help' for usage information."
        ;;
esac