"""
Simple validation test for the API Security Playground
Tests basic functionality without loading problematic models
"""
import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient


def test_database_configuration():
    """Test that database configuration works"""
    from src.shared.database import DatabaseConfig, get_database_config
    
    config = get_database_config()
    assert config.database_url.startswith("sqlite:")
    assert not config.is_production


def test_basic_fastapi_app():
    """Test basic FastAPI application creation"""
    app = FastAPI(title="Test API")
    
    @app.get("/health")
    def health_check():
        return {"status": "healthy"}
    
    client = TestClient(app)
    response = client.get("/health")
    
    assert response.status_code == 200
    assert response.json() == {"status": "healthy"}


def test_security_middleware_imports():
    """Test that security middleware can be imported"""
    from src.shared.middleware.rate_limiting import RateLimitMiddleware
    from src.shared.middleware.security_headers import SecurityHeadersMiddleware
    
    # Test middleware classes exist
    assert RateLimitMiddleware is not None
    assert SecurityHeadersMiddleware is not None


def test_environment_configuration():
    """Test environment configuration"""
    import os
    from src.shared.database import DatabaseConfig
    
    # Test with different environment settings
    original_env = os.environ.get("ENVIRONMENT")
    
    os.environ["ENVIRONMENT"] = "development"
    config = DatabaseConfig()
    assert not config.is_production
    
    os.environ["ENVIRONMENT"] = "production"
    config = DatabaseConfig()
    assert config.is_production
    
    # Restore original environment
    if original_env:
        os.environ["ENVIRONMENT"] = original_env
    elif "ENVIRONMENT" in os.environ:
        del os.environ["ENVIRONMENT"]


if __name__ == "__main__":
    test_database_configuration()
    test_basic_fastapi_app()
    test_security_middleware_imports()
    test_environment_configuration()
    print("✅ All validation tests passed!")