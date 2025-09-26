-- Initialize database with basic setup
CREATE EXTENSION IF NOT EXISTS "uuid-ossp";
CREATE EXTENSION IF NOT EXISTS "pgcrypto";

-- Create application user (if not exists)
DO $$
BEGIN
    IF NOT EXISTS (SELECT FROM pg_catalog.pg_roles WHERE rolname = 'apiuser') THEN
        CREATE ROLE apiuser WITH LOGIN PASSWORD 'securepassword123';
    END IF;
END
$$;

-- Grant necessary permissions
GRANT CONNECT ON DATABASE api_security_playground TO apiuser;
GRANT CREATE ON SCHEMA public TO apiuser;

-- Create initial tables will be handled by SQLAlchemy
-- This script just ensures the database is properly initialized

-- Insert default admin user (will be handled by application initialization)
-- This is just a placeholder for any additional setup needed