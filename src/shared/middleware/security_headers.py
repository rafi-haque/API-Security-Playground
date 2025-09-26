"""
Security Headers Middleware
CORS and comprehensive security headers configuration
"""
import re
from typing import Dict, List, Optional, Callable, Any
from fastapi import Request, Response
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from starlette.middleware.base import BaseHTTPMiddleware
import time


class SecurityHeadersMiddleware(BaseHTTPMiddleware):
    """
    Comprehensive security headers middleware for FastAPI applications
    Implements security best practices with configurable policies
    """
    
    def __init__(self,
                 app,
                 version: str = "secure",
                 enable_hsts: bool = True,
                 enable_csp: bool = True,
                 enable_frame_options: bool = True,
                 enable_content_type_options: bool = True,
                 enable_xss_protection: bool = True,
                 enable_referrer_policy: bool = True,
                 enable_permissions_policy: bool = True,
                 custom_headers: Optional[Dict[str, str]] = None):
        
        super().__init__(app)
        self.version = version
        self.enable_hsts = enable_hsts and version == "secure"  # Only secure version should have HSTS
        self.enable_csp = enable_csp
        self.enable_frame_options = enable_frame_options
        self.enable_content_type_options = enable_content_type_options
        self.enable_xss_protection = enable_xss_protection
        self.enable_referrer_policy = enable_referrer_policy
        self.enable_permissions_policy = enable_permissions_policy
        self.custom_headers = custom_headers or {}
        
        # Configure headers based on version (vulnerable vs secure)
        if version == "vulnerable":
            self._configure_vulnerable_headers()
        else:
            self._configure_secure_headers()
    
    def _configure_vulnerable_headers(self):
        """Configure intentionally weak security headers for vulnerable version"""
        
        self.headers = {
            # Vulnerable: Weak CSP policy
            "Content-Security-Policy": "default-src *; script-src * 'unsafe-inline' 'unsafe-eval'; style-src * 'unsafe-inline'",
            
            # Vulnerable: Allows framing from any origin
            "X-Frame-Options": "ALLOWALL",
            
            # Vulnerable: Exposes server information
            "Server": "FastAPI/0.100.0 (Python 3.11.5)",
            "X-Powered-By": "API Security Playground - Vulnerable Version",
            
            # Vulnerable: Weak referrer policy
            "Referrer-Policy": "unsafe-url",
            
            # Missing security headers that should be present
            # X-Content-Type-Options: intentionally omitted
            # Strict-Transport-Security: intentionally omitted
            # X-XSS-Protection: intentionally omitted
        }
    
    def _configure_secure_headers(self):
        """Configure strong security headers for secure version"""
        
        self.headers = {}
        
        # HSTS (HTTP Strict Transport Security)
        if self.enable_hsts:
            self.headers["Strict-Transport-Security"] = "max-age=31536000; includeSubDomains; preload"
        
        # Content Security Policy
        if self.enable_csp:
            csp_policy = [
                "default-src 'self'",
                "script-src 'self' 'unsafe-inline'",  # Some inline scripts for API docs
                "style-src 'self' 'unsafe-inline'",   # Some inline styles for API docs
                "img-src 'self' data: https:",
                "font-src 'self'",
                "connect-src 'self'",
                "media-src 'self'",
                "object-src 'none'",
                "child-src 'none'",
                "frame-src 'none'",
                "worker-src 'none'",
                "frame-ancestors 'none'",
                "form-action 'self'",
                "base-uri 'self'",
                "manifest-src 'self'"
            ]
            self.headers["Content-Security-Policy"] = "; ".join(csp_policy)
        
        # Frame Options
        if self.enable_frame_options:
            self.headers["X-Frame-Options"] = "DENY"
        
        # Content Type Options
        if self.enable_content_type_options:
            self.headers["X-Content-Type-Options"] = "nosniff"
        
        # XSS Protection
        if self.enable_xss_protection:
            self.headers["X-XSS-Protection"] = "1; mode=block"
        
        # Referrer Policy
        if self.enable_referrer_policy:
            self.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
        
        # Permissions Policy (formerly Feature Policy)
        if self.enable_permissions_policy:
            permissions = [
                "accelerometer=()",
                "ambient-light-sensor=()",
                "autoplay=()",
                "battery=()",
                "camera=()",
                "cross-origin-isolated=()",
                "display-capture=()",
                "document-domain=()",
                "encrypted-media=()",
                "execution-while-not-rendered=()",
                "execution-while-out-of-viewport=()",
                "fullscreen=()",
                "geolocation=()",
                "gyroscope=()",
                "keyboard-map=()",
                "magnetometer=()",
                "microphone=()",
                "midi=()",
                "navigation-override=()",
                "payment=()",
                "picture-in-picture=()",
                "publickey-credentials-get=()",
                "screen-wake-lock=()",
                "sync-xhr=()",
                "usb=()",
                "web-share=()",
                "xr-spatial-tracking=()"
            ]
            self.headers["Permissions-Policy"] = ", ".join(permissions)
        
        # Additional security headers
        self.headers.update({
            "X-Permitted-Cross-Domain-Policies": "none",
            "Clear-Site-Data": "\"cache\", \"cookies\", \"storage\"",  # Only on logout endpoints
            "Cross-Origin-Embedder-Policy": "require-corp",
            "Cross-Origin-Opener-Policy": "same-origin",
            "Cross-Origin-Resource-Policy": "same-origin"
        })
        
        # Add custom headers
        self.headers.update(self.custom_headers)
    
    async def dispatch(self, request: Request, call_next: Callable) -> Response:
        """
        Main middleware function to add security headers
        """
        # Process the request
        response = await call_next(request)
        
        # Add security headers
        for header_name, header_value in self.headers.items():
            # Special handling for certain headers
            if header_name == "Clear-Site-Data" and not self._should_clear_site_data(request):
                continue
            
            response.headers[header_name] = header_value
        
        # Add dynamic headers based on request/response
        self._add_dynamic_headers(request, response)
        
        return response
    
    def _should_clear_site_data(self, request: Request) -> bool:
        """Determine if Clear-Site-Data header should be added"""
        # Only clear site data on logout endpoints
        return request.url.path.endswith("/logout")
    
    def _add_dynamic_headers(self, request: Request, response: Response):
        """Add dynamic security headers based on request/response context"""
        
        # Add cache control headers for sensitive endpoints
        if self._is_sensitive_endpoint(request.url.path):
            response.headers["Cache-Control"] = "no-cache, no-store, must-revalidate"
            response.headers["Pragma"] = "no-cache"
            response.headers["Expires"] = "0"
        
        # Add CORS-related headers if needed (handled by CORS middleware usually)
        if self.version == "vulnerable":
            # Vulnerable version: overly permissive CORS
            response.headers["Access-Control-Allow-Origin"] = "*"
            response.headers["Access-Control-Allow-Methods"] = "*"
            response.headers["Access-Control-Allow-Headers"] = "*"
            response.headers["Access-Control-Allow-Credentials"] = "true"
        
        # Add timing headers for security monitoring
        if hasattr(request.state, "start_time"):
            processing_time = time.time() - request.state.start_time
            response.headers["X-Response-Time"] = f"{processing_time:.3f}s"
    
    def _is_sensitive_endpoint(self, path: str) -> bool:
        """Check if endpoint contains sensitive data that shouldn't be cached"""
        sensitive_patterns = [
            r"/auth/.*",
            r"/admin/.*",
            r"/users/.*/profile",
            r"/users/.*/.*",
            r"/tasks/.*/.*"
        ]
        
        for pattern in sensitive_patterns:
            if re.match(pattern, path):
                return True
        
        return False


class CORSConfigurationMiddleware:
    """
    CORS configuration middleware with different policies for vulnerable/secure versions
    """
    
    @staticmethod
    def get_cors_middleware(version: str = "secure"):
        """
        Get CORS middleware configuration based on version
        """
        if version == "vulnerable":
            # Vulnerable CORS configuration
            return {
                "allow_origins": ["*"],  # VULNERABLE: Allows all origins
                "allow_credentials": True,  # VULNERABLE: With wildcard origin
                "allow_methods": ["*"],  # VULNERABLE: Allows all methods
                "allow_headers": ["*"],  # VULNERABLE: Allows all headers
                "expose_headers": ["*"],  # VULNERABLE: Exposes all headers
                "max_age": 86400  # 24 hours
            }
        else:
            # Secure CORS configuration
            return {
                "allow_origins": [
                    "http://localhost:3000",   # LOCAL DEV: Allow HTTP for local development
                    "https://localhost:3000",
                    "http://127.0.0.1:3000",  # LOCAL DEV: Allow HTTP for local development  
                    "https://127.0.0.1:3000",
                    "https://api-security-playground.com"
                ],  # SECURE: Specific allowed origins
                "allow_credentials": True,
                "allow_methods": ["GET", "POST", "PUT", "DELETE", "OPTIONS"],  # SECURE: Specific methods
                "allow_headers": [
                    "Authorization",
                    "Content-Type",
                    "X-Requested-With",
                    "Accept",
                    "Origin",
                    "X-CSRF-Token"
                ],  # SECURE: Specific headers
                "expose_headers": [
                    "X-RateLimit-Limit",
                    "X-RateLimit-Remaining",
                    "X-RateLimit-Reset"
                ],  # SECURE: Only necessary headers
                "max_age": 3600  # 1 hour
            }


class ContentSecurityPolicyMiddleware:
    """
    Advanced CSP middleware with nonce support and violation reporting
    """
    
    def __init__(self, version: str = "secure", report_uri: Optional[str] = None):
        self.version = version
        self.report_uri = report_uri
        self.nonce_enabled = version == "secure"
    
    async def __call__(self, request: Request, call_next: Callable) -> Response:
        """
        CSP middleware with nonce support
        """
        # Generate nonce for this request
        if self.nonce_enabled:
            import secrets
            nonce = secrets.token_urlsafe(16)
            request.state.csp_nonce = nonce
        
        response = await call_next(request)
        
        # Build CSP header
        if self.version == "vulnerable":
            # Vulnerable CSP
            csp = "default-src * 'unsafe-inline' 'unsafe-eval' data: blob:;"
        else:
            # Secure CSP with nonce
            csp_directives = [
                "default-src 'self'",
                f"script-src 'self' 'nonce-{nonce}'" if self.nonce_enabled else "script-src 'self'",
                f"style-src 'self' 'nonce-{nonce}'" if self.nonce_enabled else "style-src 'self' 'unsafe-inline'",
                "img-src 'self' data: https:",
                "connect-src 'self'",
                "font-src 'self'",
                "object-src 'none'",
                "media-src 'self'",
                "frame-src 'none'",
                "child-src 'none'",
                "worker-src 'none'",
                "frame-ancestors 'none'",
                "form-action 'self'",
                "base-uri 'self'"
            ]
            
            if self.report_uri:
                csp_directives.append(f"report-uri {self.report_uri}")
            
            csp = "; ".join(csp_directives)
        
        response.headers["Content-Security-Policy"] = csp
        
        return response


class SecurityResponseMiddleware:
    """
    Additional security response processing middleware
    """
    
    def __init__(self, version: str = "secure"):
        self.version = version
    
    async def __call__(self, request: Request, call_next: Callable) -> Response:
        """
        Process security aspects of responses
        """
        response = await call_next(request)
        
        # Remove server information in secure version
        if self.version == "secure":
            if "server" in response.headers:
                del response.headers["server"]
            if "x-powered-by" in response.headers:
                del response.headers["x-powered-by"]
        else:
            # Vulnerable version: expose server information
            response.headers["Server"] = "FastAPI/0.100.0 (Vulnerable)"
            response.headers["X-Powered-By"] = "Python/3.11.5"
            response.headers["X-Debug-Mode"] = "enabled"
        
        # Handle error responses
        if response.status_code >= 400:
            self._handle_error_response(request, response)
        
        return response
    
    def _handle_error_response(self, request: Request, response: Response):
        """Handle error responses with appropriate security measures"""
        
        if self.version == "vulnerable":
            # Vulnerable: Expose detailed error information
            if hasattr(response, "_content"):
                # Add debugging information to error responses
                debug_info = {
                    "timestamp": time.time(),
                    "request_id": getattr(request.state, "request_id", "unknown"),
                    "user_agent": request.headers.get("user-agent"),
                    "referer": request.headers.get("referer")
                }
                response.headers["X-Debug-Info"] = str(debug_info)
        else:
            # Secure: Minimal error information
            response.headers["X-Content-Type-Options"] = "nosniff"
            response.headers["Cache-Control"] = "no-cache, no-store, must-revalidate"


def create_security_middleware_stack(version: str = "secure") -> List[Any]:
    """
    Create a complete security middleware stack for the specified version
    """
    middlewares = []
    
    # CORS middleware (must be first)
    cors_middleware = CORSConfigurationMiddleware.get_cors_middleware(version)
    middlewares.append(cors_middleware)
    
    # Security headers middleware
    security_headers = SecurityHeadersMiddleware(version=version)
    middlewares.append(security_headers)
    
    # CSP middleware
    csp_middleware = ContentSecurityPolicyMiddleware(version=version)
    middlewares.append(csp_middleware)
    
    # Response security middleware
    response_middleware = SecurityResponseMiddleware(version=version)
    middlewares.append(response_middleware)
    
    return middlewares


# Helper functions for manual header configuration
def get_vulnerable_headers() -> Dict[str, str]:
    """Get vulnerable security headers configuration"""
    return {
        "X-Frame-Options": "ALLOWALL",
        "X-XSS-Protection": "0",
        "Content-Security-Policy": "default-src * 'unsafe-inline' 'unsafe-eval'",
        "Referrer-Policy": "unsafe-url",
        "Server": "FastAPI (Vulnerable Mode)",
        "X-Powered-By": "API Security Playground - Educational Version"
    }


def get_secure_headers() -> Dict[str, str]:
    """Get secure headers configuration"""
    return {
        "Strict-Transport-Security": "max-age=31536000; includeSubDomains; preload",
        "X-Frame-Options": "DENY",
        "X-Content-Type-Options": "nosniff",
        "X-XSS-Protection": "1; mode=block",
        "Referrer-Policy": "strict-origin-when-cross-origin",
        "Content-Security-Policy": "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data: https:; connect-src 'self'; font-src 'self'; object-src 'none'; media-src 'self'; frame-src 'none'; worker-src 'none'; frame-ancestors 'none'; form-action 'self'; base-uri 'self'",
        "Permissions-Policy": "accelerometer=(), camera=(), geolocation=(), gyroscope=(), magnetometer=(), microphone=(), payment=(), usb=()"
    }