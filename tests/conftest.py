"""
Test configuration and fixtures for API Security Playground
Provides both vulnerable and secure test environments
"""
import os
import tempfile
from typing import Generator, Dict, Any

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from src.shared.database import Base, get_vulnerable_db, get_secure_db


@pytest.fixture(scope="session")
def test_database_url() -> str:
    """Test database URL for isolated testing"""
    return "sqlite:///./test.db"


@pytest.fixture(scope="session")
def vulnerable_test_engine(test_database_url):
    """Create vulnerable database engine for testing"""
    engine = create_engine(
        test_database_url,
        connect_args={"check_same_thread": False},
        poolclass=StaticPool,
        echo=True
    )
    Base.metadata.create_all(bind=engine)
    yield engine
    # Cleanup
    if os.path.exists("./test.db"):
        os.remove("./test.db")


@pytest.fixture(scope="session")
def secure_test_engine(test_database_url):
    """Create secure database engine for testing"""
    secure_db_url = test_database_url.replace("test.db", "test_secure.db")
    engine = create_engine(
        secure_db_url,
        connect_args={"check_same_thread": False},
        poolclass=StaticPool,
        echo=True
    )
    Base.metadata.create_all(bind=engine)
    yield engine
    # Cleanup
    if os.path.exists("./test_secure.db"):
        os.remove("./test_secure.db")


@pytest.fixture
def vulnerable_db_session(vulnerable_test_engine):
    """Create vulnerable database session for testing"""
    TestingSessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=vulnerable_test_engine)
    session = TestingSessionLocal()
    try:
        yield session
    finally:
        session.close()


@pytest.fixture
def secure_db_session(secure_test_engine):
    """Create secure database session for testing"""
    TestingSessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=secure_test_engine)
    session = TestingSessionLocal()
    try:
        yield session
    finally:
        session.close()


@pytest.fixture
def vulnerable_client(vulnerable_db_session) -> Generator[TestClient, None, None]:
    """FastAPI test client with vulnerable database"""
    # This will be implemented once we have the FastAPI app
    # For now, create placeholder that will be updated
    def override_get_db():
        try:
            yield vulnerable_db_session
        finally:
            vulnerable_db_session.close()
    
    # Placeholder - will be updated when app is created
    yield None


@pytest.fixture
def secure_client(secure_db_session) -> Generator[TestClient, None, None]:
    """FastAPI test client with secure database"""
    # This will be implemented once we have the FastAPI app
    # For now, create placeholder that will be updated
    def override_get_db():
        try:
            yield secure_db_session
        finally:
            secure_db_session.close()
    
    # Placeholder - will be updated when app is created
    yield None


@pytest.fixture
def sample_user_data() -> Dict[str, Any]:
    """Sample user data for testing"""
    return {
        "username": "testuser",
        "email": "test@example.com",
        "password": "testpassword123",
        "full_name": "Test User"
    }


@pytest.fixture
def sample_admin_data() -> Dict[str, Any]:
    """Sample admin data for testing"""
    return {
        "username": "admin",
        "email": "admin@example.com", 
        "password": "adminpassword123",
        "full_name": "Admin User",
        "is_admin": True
    }


@pytest.fixture
def sample_task_data() -> Dict[str, Any]:
    """Sample task data for testing"""
    return {
        "title": "Test Task",
        "description": "This is a test task for security testing",
        "priority": "medium",
        "status": "pending"
    }


@pytest.fixture
def jwt_secret_key() -> str:
    """JWT secret key for testing"""
    return "test-secret-key-for-jwt-signing"


@pytest.fixture
def vulnerable_jwt_secret() -> str:
    """Weak JWT secret for vulnerability testing"""
    return "weak"


@pytest.fixture
def malicious_payloads() -> Dict[str, list]:
    """Common malicious payloads for security testing"""
    return {
        "sql_injection": [
            "' OR '1'='1",
            "'; DROP TABLE users; --",
            "' UNION SELECT * FROM users --",
            "admin'--",
            "' OR 1=1 --"
        ],
        "xss": [
            "<script>alert('xss')</script>",
            "javascript:alert('xss')",
            "<img src=x onerror=alert('xss')>",
            "';alert(String.fromCharCode(88,83,83))//';alert(String.fromCharCode(88,83,83))//",
            "';alert(String.fromCharCode(88,83,83))//\";alert(String.fromCharCode(88,83,83))//--></SCRIPT>\">'><SCRIPT>alert(String.fromCharCode(88,83,83))</SCRIPT>"
        ],
        "command_injection": [
            "; ls -la",
            "&& cat /etc/passwd",
            "| whoami",
            "`id`",
            "$(id)"
        ],
        "path_traversal": [
            "../../../etc/passwd",
            "..\\..\\..\\windows\\system32\\drivers\\etc\\hosts",
            "....//....//....//etc/passwd",
            "%2e%2e%2f%2e%2e%2f%2e%2e%2fetc%2fpasswd"
        ],
        "nosql_injection": [
            "{'$ne': null}",
            "{'$regex': '.*'}",
            "{'$where': 'this.username == this.password'}"
        ]
    }


# Pytest configuration
def pytest_configure(config):
    """Configure pytest with custom markers"""
    config.addinivalue_line(
        "markers", "vulnerability: Tests that specifically check for security vulnerabilities"
    )
    config.addinivalue_line(
        "markers", "integration: Integration tests that test multiple components"
    )
    config.addinivalue_line(
        "markers", "contract: Contract tests that verify API specifications"
    )
    config.addinivalue_line(
        "markers", "slow: Tests that take a long time to run"
    )


@pytest.fixture(autouse=True) 
def setup_test_environment():
    """Set up test environment variables"""
    os.environ["TESTING"] = "true"
    os.environ["DATABASE_URL"] = "sqlite:///./test.db"
    os.environ["JWT_SECRET_KEY"] = "test-secret-key"
    yield
    # Cleanup
    for key in ["TESTING", "DATABASE_URL", "JWT_SECRET_KEY"]:
        if key in os.environ:
            del os.environ[key]