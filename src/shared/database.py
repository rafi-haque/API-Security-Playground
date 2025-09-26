"""
Database configuration for API Security Playground
Supports both vulnerable and secure database connections
"""
import os
from functools import lru_cache
from typing import Optional

from sqlalchemy import create_engine, text
from sqlalchemy.ext.declarative import declarative_base
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool


class DatabaseConfig:
    """Database configuration with security context"""
    
    def __init__(self):
        self.database_url = os.getenv("DATABASE_URL", "sqlite:///./api_security_playground.db")
        self.test_database_url = os.getenv("TEST_DATABASE_URL", "sqlite:///./test_api_security_playground.db")
        self.echo_sql = os.getenv("ECHO_SQL", "false").lower() == "true"
        
    @property
    def is_production(self) -> bool:
        return os.getenv("ENVIRONMENT", "development") == "production"


class VulnerableDatabase:
    """Intentionally vulnerable database configuration for demonstration"""
    
    def __init__(self, config: DatabaseConfig):
        self.config = config
        
        # Configure connection args based on database type
        connect_args = {}
        if config.database_url.startswith("sqlite"):
            connect_args = {"check_same_thread": False}
        
        # Vulnerable: No connection limits, potential for resource exhaustion
        self.engine = create_engine(
            config.database_url,
            echo=config.echo_sql,
            connect_args=connect_args,
            poolclass=StaticPool if config.database_url.startswith("sqlite") else None
        )
        self.SessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=self.engine)
    
    def execute_raw_query(self, query: str, params: Optional[dict] = None):
        """Vulnerable: Raw query execution with potential SQL injection"""
        with self.engine.connect() as conn:
            if params:
                # Vulnerable: String formatting instead of parameterized queries
                formatted_query = query.format(**params)
                return conn.execute(text(formatted_query))
            return conn.execute(text(query))


class SecureDatabase:
    """Secure database configuration with proper protections"""
    
    def __init__(self, config: DatabaseConfig):
        self.config = config
        
        # Configure connection args based on database type
        connect_args = {}
        if config.database_url.startswith("sqlite"):
            connect_args = {"check_same_thread": False}
        else:
            connect_args = {
                "sslmode": "require" if config.is_production else "prefer",
                "connect_timeout": 10
            }
            
        # Secure: Proper connection pooling and limits
        engine_kwargs = {
            "echo": config.echo_sql,
            "connect_args": connect_args
        }
        
        # Add pooling configuration for non-SQLite databases
        if not config.database_url.startswith("sqlite"):
            engine_kwargs.update({
                "pool_size": 20,
                "max_overflow": 30,
                "pool_timeout": 30,
                "pool_recycle": 3600,
                "pool_pre_ping": True
            })
        else:
            engine_kwargs["poolclass"] = StaticPool
            
        self.engine = create_engine(config.database_url, **engine_kwargs)
        self.SessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=self.engine)
    
    def execute_parameterized_query(self, query: str, params: Optional[dict] = None):
        """Secure: Parameterized query execution"""
        with self.engine.connect() as conn:
            return conn.execute(text(query), params or {})


# Base class for all models
Base = declarative_base()

# Global configuration instance
@lru_cache()
def get_database_config() -> DatabaseConfig:
    return DatabaseConfig()

# Database instances
vulnerable_db = VulnerableDatabase(get_database_config())
secure_db = SecureDatabase(get_database_config())


def get_vulnerable_db():
    """Dependency for vulnerable database sessions"""
    db = vulnerable_db.SessionLocal()
    try:
        yield db
    finally:
        db.close()


def get_secure_db():
    """Dependency for secure database sessions"""
    db = secure_db.SessionLocal()
    try:
        yield db
    finally:
        db.close()
