"""
Application Factory Pattern
Creates and configures FastAPI applications for vulnerable and secure versions
"""
import os
import logging
from typing import Dict, Any, Optional
from contextlib import asynccontextmanager
from datetime import datetime
from uuid import uuid4

from fastapi import FastAPI, Request, Response
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from fastapi.openapi.utils import get_openapi
from fastapi.staticfiles import StaticFiles
import uvicorn

# Database
from src.shared.database import DatabaseConfig

# Middleware
from src.shared.middleware.rate_limiting import RateLimitMiddleware
from src.shared.middleware.security_headers import (
    SecurityHeadersMiddleware,
    CORSConfigurationMiddleware,
    ContentSecurityPolicyMiddleware,
    SecurityResponseMiddleware
)

# Services
from src.shared.services.security_logger import SecurityLogger, SecurityEvent, SecurityEventType, SecurityLevel

# Models (for database initialization)
from src.shared.models.base import Base

# API Routes
# Vulnerable routes
from src.vulnerable.api.auth import router as vulnerable_auth_router
from src.vulnerable.api.users import router as vulnerable_users_router
from src.vulnerable.api.tasks import router as vulnerable_tasks_router
from src.vulnerable.api.admin import router as vulnerable_admin_router

# Secure routes
from src.secure.api.auth import router as secure_auth_router
from src.secure.api.users import router as secure_users_router
from src.secure.api.tasks import router as secure_tasks_router
from src.secure.api.admin import router as secure_admin_router


class ApplicationFactory:
    """
    Factory class for creating FastAPI applications with different configurations
    """
    
    def __init__(self):
        self.security_logger = SecurityLogger()
        self._setup_logging()
    
    def _setup_logging(self):
        """Configure application logging"""
        logging.basicConfig(
            level=logging.INFO,
            format='%(asctime)s - %(name)s - %(levelname)s - %(message)s'
        )
        
        # Setup security logging
        self.security_logger.setup_file_logging("logs/security.log")
        self.security_logger.setup_audit_logging("logs/audit.log")
    
    def create_app(self, version: str = "secure", **kwargs) -> FastAPI:
        """
        Create FastAPI application with specified configuration
        
        Args:
            version: "vulnerable" or "secure"
            **kwargs: Additional configuration options
        """
        
        if version not in ["vulnerable", "secure"]:
            raise ValueError("Version must be 'vulnerable' or 'secure'")
        
        # Create lifespan context manager
        @asynccontextmanager
        async def lifespan(app: FastAPI):
            """Application lifespan events"""
            # Startup
            await self._startup_event(app, version)
            yield
            # Shutdown
            await self._shutdown_event(app, version)
        
        # Create FastAPI app
        app = FastAPI(
            title=self._get_app_title(version),
            description=self._get_app_description(version),
            version=self._get_app_version(),
            openapi_url=f"/openapi.json" if kwargs.get("enable_docs", True) else None,
            docs_url=f"/docs" if kwargs.get("enable_docs", True) else None,
            redoc_url=f"/redoc" if kwargs.get("enable_docs", True) else None,
            lifespan=lifespan
        )
        
        # Configure the application
        self._configure_middleware(app, version)
        self._configure_routes(app, version)
        self._configure_exception_handlers(app, version)
        self._configure_static_files(app, version)
        
        # Store app configuration
        app.state.version = version
        app.state.security_logger = self.security_logger
        
        return app
    
    def _get_app_title(self, version: str) -> str:
        """Get application title based on version"""
        if version == "vulnerable":
            return "API Security Playground - Vulnerable Version"
        else:
            return "API Security Playground - Secure Version"
    
    def _get_app_description(self, version: str) -> str:
        """Get application description based on version"""
        base_description = """
        Educational API Security Playground demonstrating OWASP API Security Top 10 vulnerabilities.
        
        This application provides examples of common API security vulnerabilities and their secure implementations.
        """
        
        if version == "vulnerable":
            return base_description + """
        
        ⚠️  **WARNING: VULNERABLE VERSION** ⚠️
        
        This version intentionally contains security vulnerabilities for educational purposes.
        - SQL Injection vulnerabilities
        - Authentication bypass possibilities  
        - Authorization flaws
        - Rate limiting weaknesses
        - Information disclosure issues
        - And more...
        
        **DO NOT use this version in production!**
        """
        else:
            return base_description + """
        
        ✅ **SECURE VERSION**
        
        This version demonstrates security best practices:
        - Parameterized queries to prevent SQL injection
        - Proper authentication and authorization
        - Rate limiting and abuse protection
        - Input validation and sanitization
        - Secure error handling
        - Comprehensive security headers
        """
    
    def _get_app_version(self) -> str:
        """Get application version"""
        return "1.0.0"
    
    def _configure_middleware(self, app: FastAPI, version: str):
        """Configure middleware stack for the application"""
        
        # 1. CORS Middleware (must be first)
        cors_config = CORSConfigurationMiddleware.get_cors_middleware(version)
        app.add_middleware(
            CORSMiddleware,
            **cors_config
        )
        
        # 2. Security Headers Middleware
        app.add_middleware(
            SecurityHeadersMiddleware,
            version=version
        )
        
        # 3. Rate Limiting Middleware
        rate_limits = self._get_rate_limits(version)
        app.add_middleware(
            RateLimitMiddleware,
            use_redis=os.getenv("USE_REDIS", "false").lower() == "true",
            redis_url=os.getenv("REDIS_URL", "redis://localhost:6379")
        )
        
        # 4. Request/Response Processing Middleware
        @app.middleware("http")
        async def process_request_response(request: Request, call_next):
            """Process requests and responses for security logging"""
            
            # Log security event
            security_event = SecurityEvent(
                event_id=str(uuid4()),
                timestamp=datetime.utcnow(),
                event_type=SecurityEventType.ACCESS_GRANTED,
                severity=SecurityLevel.LOW,
                source_ip=request.client.host if request.client else "unknown",
                user_id=getattr(request.state, "user_id", None),
                username=getattr(request.state, "username", None),
                user_agent=request.headers.get("user-agent", "unknown"),
                endpoint=str(request.url.path),
                method=request.method,
                message=f"API request to {request.method} {request.url.path}",
                details={
                    "version": version,
                    "query_params": dict(request.query_params) if request.query_params else None,
                    "headers": dict(request.headers)
                }
            )
            
            self.security_logger.log_security_event(security_event)
            
            # Process request
            response = await call_next(request)
            
            # Log response if it's an error
            if response.status_code >= 400:
                error_event = SecurityEvent(
                    event_id=str(uuid4()),
                    timestamp=datetime.utcnow(),
                    event_type=SecurityEventType.ACCESS_DENIED,
                    severity=SecurityLevel.MEDIUM,
                    source_ip=request.client.host if request.client else "unknown",
                    user_id=getattr(request.state, "user_id", None),
                    username=getattr(request.state, "username", None),
                    user_agent=request.headers.get("user-agent", "unknown"),
                    endpoint=str(request.url.path),
                    method=request.method,
                    message=f"API error response: {response.status_code}",
                    details={
                        "status_code": response.status_code,
                        "version": version
                    }
                )
                self.security_logger.log_security_event(error_event)
            
            return response
    
    def _get_rate_limits(self, version: str) -> Dict[str, Any]:
        """Get rate limiting configuration based on version"""
        if version == "vulnerable":
            # Vulnerable: Very high limits
            return {
                "default": {"requests": 10000, "window": 60},
                "/auth/login": {"requests": 1000, "window": 60},
                "/auth/register": {"requests": 500, "window": 60},
                "/admin/*": {"requests": 1000, "window": 60}
            }
        else:
            # Secure: Reasonable limits
            return {
                "default": {"requests": 100, "window": 60},
                "/auth/login": {"requests": 5, "window": 60},
                "/auth/register": {"requests": 3, "window": 300},
                "/admin/*": {"requests": 10, "window": 60},
                "/users/search": {"requests": 20, "window": 60},
                "/tasks/search": {"requests": 30, "window": 60}
            }
    
    def _configure_routes(self, app: FastAPI, version: str):
        """Configure API routes for the application"""
        
        if version == "vulnerable":
            # Vulnerable API routes with version prefix
            app.include_router(vulnerable_auth_router, prefix="/vulnerable/auth", tags=["Authentication"])
            app.include_router(vulnerable_users_router, prefix="/vulnerable/users", tags=["Users"])
            app.include_router(vulnerable_tasks_router, prefix="/vulnerable/tasks", tags=["Tasks"])
            app.include_router(vulnerable_admin_router, prefix="/vulnerable/admin", tags=["Admin"])
        else:
            # Secure API routes with version prefix
            app.include_router(secure_auth_router, prefix="/secure/auth", tags=["Authentication"])
            app.include_router(secure_users_router, prefix="/secure/users", tags=["Users"])
            app.include_router(secure_tasks_router, prefix="/secure/tasks", tags=["Tasks"])
            app.include_router(secure_admin_router, prefix="/secure/admin", tags=["Admin"])
        
        # Health check endpoint (same for both versions)
        @app.get("/health", tags=["Health"])
        async def health_check():
            """Health check endpoint"""
            return {
                "status": "healthy",
                "version": version,
                "timestamp": "2024-01-01T00:00:00Z"
            }
        
        # Version info endpoint
        @app.get("/version", tags=["Info"])
        async def version_info():
            """Get version information"""
            return {
                "version": version,
                "app_version": self._get_app_version(),
                "features": self._get_version_features(version)
            }
    
    def _get_version_features(self, version: str) -> Dict[str, bool]:
        """Get feature flags for the version"""
        if version == "vulnerable":
            return {
                "sql_injection_protection": False,
                "rate_limiting": False,  # Effectively disabled with high limits
                "input_validation": False,
                "secure_authentication": False,
                "authorization_checks": False,
                "security_headers": False,
                "audit_logging": False,
                "error_handling": False
            }
        else:
            return {
                "sql_injection_protection": True,
                "rate_limiting": True,
                "input_validation": True,
                "secure_authentication": True,
                "authorization_checks": True,
                "security_headers": True,
                "audit_logging": True,
                "error_handling": True
            }
    
    def _configure_exception_handlers(self, app: FastAPI, version: str):
        """Configure exception handlers for the application"""
        
        @app.exception_handler(404)
        async def not_found_handler(request: Request, exc):
            """Handle 404 errors"""
            
            if version == "vulnerable":
                # Vulnerable: Expose detailed information
                return JSONResponse(
                    status_code=404,
                    content={
                        "error": "Not Found",
                        "message": f"The requested URL {request.url.path} was not found on this server",
                        "timestamp": "2024-01-01T00:00:00Z",
                        "server_info": "FastAPI 0.100.0",
                        "debug": {
                            "method": request.method,
                            "headers": dict(request.headers),
                            "query_params": dict(request.query_params)
                        }
                    }
                )
            else:
                # Secure: Minimal information
                return JSONResponse(
                    status_code=404,
                    content={
                        "error": "Not Found",
                        "message": "The requested resource was not found"
                    }
                )
        
        @app.exception_handler(500)
        async def internal_error_handler(request: Request, exc):
            """Handle internal server errors"""
            
            # Log the error
            error_event = SecurityEvent(
                event_id=str(uuid4()),
                timestamp=datetime.utcnow(),
                event_type=SecurityEventType.ERROR,
                severity=SecurityLevel.HIGH,
                source_ip=request.client.host if request.client else "unknown",
                user_id=getattr(request.state, "user_id", None),
                username=getattr(request.state, "username", None),
                user_agent=request.headers.get("user-agent", "unknown"),
                endpoint=str(request.url.path),
                method=request.method,
                message=f"Internal server error: {str(exc)}",
                details={
                    "error": str(exc),
                    "version": version
                }
            )
            self.security_logger.log_security_event(error_event)
            
            if version == "vulnerable":
                # Vulnerable: Expose error details
                return JSONResponse(
                    status_code=500,
                    content={
                        "error": "Internal Server Error",
                        "message": str(exc),
                        "type": type(exc).__name__,
                        "traceback": "Enable debug mode for full traceback",
                        "server_info": "FastAPI 0.100.0 (Debug Mode)"
                    }
                )
            else:
                # Secure: Generic error message
                return JSONResponse(
                    status_code=500,
                    content={
                        "error": "Internal Server Error",
                        "message": "An unexpected error occurred"
                    }
                )
    
    def _configure_static_files(self, app: FastAPI, version: str):
        """Configure static file serving (if needed)"""
        
        # Create static directory if it doesn't exist
        static_dir = f"static/{version}"
        os.makedirs(static_dir, exist_ok=True)
        
        # Mount static files
        try:
            app.mount("/static", StaticFiles(directory=static_dir), name="static")
        except RuntimeError:
            # Directory might not exist or be empty
            pass
    
    async def _startup_event(self, app: FastAPI, version: str):
        """Application startup event"""
        
        # Log application startup
        startup_event = SecurityEvent(
            event_id=str(uuid4()),
            timestamp=datetime.utcnow(),
            event_type=SecurityEventType.APPLICATION_START,
            severity=SecurityLevel.LOW,
            source_ip=None,
            user_id=None,
            username=None,
            user_agent=None,
            endpoint=None,
            method=None,
            message=f"Application started - {version} version",
            details={
                "version": version,
                "app_version": self._get_app_version()
            }
        )
        self.security_logger.log_security_event(startup_event)
        
        # Initialize database (if needed)
        try:
            # This would be used if we need to create tables
            # database_url = get_database_url()
            # engine = create_database_engine(database_url)
            # Base.metadata.create_all(bind=engine)
            pass
        except Exception as e:
            self.security_logger.log_security_event(SecurityEvent(
                event_id=str(uuid4()),
                timestamp=datetime.utcnow(),
                event_type=SecurityEventType.ERROR,
                severity=SecurityLevel.CRITICAL,
                source_ip=None,
                user_id=None,
                username=None,
                user_agent=None,
                endpoint=None,
                method=None,
                message=f"Database error during startup: {str(e)}",
                details={"error": str(e), "context": "startup"}
            ))
    
    async def _shutdown_event(self, app: FastAPI, version: str):
        """Application shutdown event"""
        
        # Log application shutdown
        shutdown_event = SecurityEvent(
            event_id=str(uuid4()),
            timestamp=datetime.utcnow(),
            event_type=SecurityEventType.APPLICATION_STOP,
            severity=SecurityLevel.LOW,
            source_ip=None,
            user_id=None,
            username=None,
            user_agent=None,
            endpoint=None,
            method=None,
            message=f"Application shutdown - {version} version",
            details={
                "version": version,
                "app_version": self._get_app_version()
            }
        )
        self.security_logger.log_security_event(shutdown_event)


# Factory instance
app_factory = ApplicationFactory()


def create_vulnerable_app(**kwargs) -> FastAPI:
    """Create vulnerable version of the API"""
    return app_factory.create_app("vulnerable", **kwargs)


def create_secure_app(**kwargs) -> FastAPI:
    """Create secure version of the API"""
    return app_factory.create_app("secure", **kwargs)


def create_development_server(version: str = "secure", port: int = 8000) -> uvicorn.Config:
    """Create development server configuration"""
    
    if version == "vulnerable":
        app = create_vulnerable_app()
    else:
        app = create_secure_app()
    
    return uvicorn.Config(
        app,
        host="127.0.0.1",
        port=port,
        log_level="info",
        reload=True,
        reload_dirs=["src/"],
        access_log=True
    )


def run_development_server(version: str = "secure", port: int = 8000):
    """Run development server"""
    config = create_development_server(version, port)
    server = uvicorn.Server(config)
    server.run()


# Custom OpenAPI schema generation
def custom_openapi(app: FastAPI, version: str):
    """Generate custom OpenAPI schema with security information"""
    
    if app.openapi_schema:
        return app.openapi_schema
    
    openapi_schema = get_openapi(
        title=app.title,
        version=app.version,
        description=app.description,
        routes=app.routes,
    )
    
    # Add security definitions
    if version == "secure":
        openapi_schema["components"]["securitySchemes"] = {
            "BearerAuth": {
                "type": "http",
                "scheme": "bearer",
                "bearerFormat": "JWT"
            }
        }
        
        # Add security to all endpoints
        for path_data in openapi_schema["paths"].values():
            for operation in path_data.values():
                if isinstance(operation, dict) and "security" not in operation:
                    operation["security"] = [{"BearerAuth": []}]
    
    # Add version-specific information
    openapi_schema["info"]["x-version-type"] = version
    openapi_schema["info"]["x-security-level"] = "low" if version == "vulnerable" else "high"
    
    app.openapi_schema = openapi_schema
    return app.openapi_schema


if __name__ == "__main__":
    """Run the application directly"""
    import sys
    
    version = sys.argv[1] if len(sys.argv) > 1 else "secure"
    port = int(sys.argv[2]) if len(sys.argv) > 2 else 8000
    
    print(f"Starting {version} version on port {port}")
    run_development_server(version, port)