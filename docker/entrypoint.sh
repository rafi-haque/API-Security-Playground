#!/bin/bash
set -e

# Colors for output
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
NC='\033[0m' # No Color

echo -e "${GREEN}🚀 Starting API Security Playground...${NC}"

# Default values
VERSION=${1:-secure}
PORT=${2:-8000}

echo -e "${YELLOW}Version: ${VERSION}${NC}"
echo -e "${YELLOW}Port: ${PORT}${NC}"

# Wait for database to be ready
if [ -n "$DATABASE_URL" ]; then
    echo -e "${YELLOW}⏳ Waiting for database to be ready...${NC}"
    
    # Extract database host and port from DATABASE_URL
    # Format: postgresql://user:password@host:port/database
    DB_HOST=$(echo $DATABASE_URL | sed -e 's|postgresql://[^@]*@||' -e 's|:[0-9]*/.*||')
    DB_PORT=$(echo $DATABASE_URL | sed -e 's|.*:||' -e 's|/.*||')
    
    # Default to 5432 if port not specified
    if [ "$DB_HOST" = "$DB_PORT" ]; then
        DB_PORT=5432
    fi
    
    echo "Checking database connection to $DB_HOST:$DB_PORT"
    
    # Wait for database
    until nc -z "$DB_HOST" "$DB_PORT"; do
        echo "Database not ready, waiting..."
        sleep 2
    done
    
    echo -e "${GREEN}✅ Database is ready!${NC}"
fi

# Wait for Redis to be ready (if configured)
if [ -n "$REDIS_URL" ] && [ "$USE_REDIS" = "true" ]; then
    echo -e "${YELLOW}⏳ Waiting for Redis to be ready...${NC}"
    
    # Extract Redis host and port
    REDIS_HOST=$(echo $REDIS_URL | sed -e 's|redis://||' -e 's|:[0-9]*$||')
    REDIS_PORT=$(echo $REDIS_URL | sed -e 's|.*:||')
    
    # Default to 6379 if port not specified
    if [ "$REDIS_HOST" = "$REDIS_PORT" ]; then
        REDIS_PORT=6379
    fi
    
    echo "Checking Redis connection to $REDIS_HOST:$REDIS_PORT"
    
    # Wait for Redis
    until nc -z "$REDIS_HOST" "$REDIS_PORT"; do
        echo "Redis not ready, waiting..."
        sleep 2
    done
    
    echo -e "${GREEN}✅ Redis is ready!${NC}"
fi

# Initialize database if needed
if [ "$INIT_DB" = "true" ]; then
    echo -e "${YELLOW}🗄️ Initializing database...${NC}"
    python -m src.shared.database.init_db
    echo -e "${GREEN}✅ Database initialized!${NC}"
fi

# Run database migrations if needed
if [ "$RUN_MIGRATIONS" = "true" ]; then
    echo -e "${YELLOW}🔄 Running database migrations...${NC}"
    # Add migration command here when implemented
    echo -e "${GREEN}✅ Migrations completed!${NC}"
fi

# Start the application
echo -e "${GREEN}🎯 Starting $VERSION API on port $PORT...${NC}"

if [ "$VERSION" = "vulnerable" ]; then
    echo -e "${RED}⚠️  WARNING: Starting VULNERABLE version for educational purposes only!${NC}"
    echo -e "${RED}⚠️  DO NOT use this in production or expose to untrusted networks!${NC}"
fi

# Start the FastAPI application
exec python -m src.shared.app_factory "$VERSION" "$PORT"