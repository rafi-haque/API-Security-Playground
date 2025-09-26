"""
Rate Limiting Middleware
Configurable rate limiting implementation for API security
"""
import time
from collections import defaultdict, deque
from typing import Dict, List, Callable, Optional
from datetime import datetime, timedelta
from fastapi import Request, Response, HTTPException, status
from fastapi.responses import JSONResponse
from starlette.middleware.base import BaseHTTPMiddleware
import asyncio
import redis
import json
import hashlib


class InMemoryRateLimiter:
    """
    In-memory rate limiter using sliding window algorithm
    For production, use Redis-based implementation
    """
    
    def __init__(self):
        self.requests = defaultdict(deque)
        self.last_cleanup = time.time()
    
    def is_allowed(self, key: str, limit: int, window: int) -> tuple[bool, dict]:
        """
        Check if request is allowed within rate limit
        Returns: (allowed, info_dict)
        """
        now = time.time()
        
        # Cleanup old requests periodically
        if now - self.last_cleanup > 60:  # Cleanup every minute
            self._cleanup_old_requests(now)
            self.last_cleanup = now
        
        # Get or create request queue for this key
        request_queue = self.requests[key]
        
        # Remove requests outside the window
        while request_queue and request_queue[0] <= now - window:
            request_queue.popleft()
        
        # Check if limit exceeded
        current_count = len(request_queue)
        allowed = current_count < limit
        
        if allowed:
            request_queue.append(now)
        
        # Calculate reset time
        if request_queue:
            reset_time = int(request_queue[0] + window)
        else:
            reset_time = int(now + window)
        
        info = {
            "limit": limit,
            "remaining": max(0, limit - current_count - (1 if allowed else 0)),
            "reset": reset_time,
            "retry_after": max(0, int(reset_time - now)) if not allowed else None
        }
        
        return allowed, info
    
    def _cleanup_old_requests(self, now: float):
        """Remove old request queues to prevent memory leaks"""
        keys_to_remove = []
        
        for key, queue in self.requests.items():
            # Remove requests older than 1 hour
            while queue and queue[0] <= now - 3600:
                queue.popleft()
            
            # Remove empty queues
            if not queue:
                keys_to_remove.append(key)
        
        for key in keys_to_remove:
            del self.requests[key]


class RedisRateLimiter:
    """
    Redis-based rate limiter for production use
    Uses sliding window log algorithm
    """
    
    def __init__(self, redis_url: str = "redis://localhost:6379/0"):
        try:
            self.redis_client = redis.from_url(redis_url, decode_responses=True)
            self.redis_available = True
        except Exception:
            self.redis_available = False
            self.fallback = InMemoryRateLimiter()
    
    def is_allowed(self, key: str, limit: int, window: int) -> tuple[bool, dict]:
        """
        Check if request is allowed within rate limit using Redis
        """
        if not self.redis_available:
            return self.fallback.is_allowed(key, limit, window)
        
        try:
            now = time.time()
            pipeline = self.redis_client.pipeline()
            
            # Remove old requests
            pipeline.zremrangebyscore(key, 0, now - window)
            
            # Count current requests
            pipeline.zcard(key)
            
            # Add current request timestamp
            pipeline.zadd(key, {str(now): now})
            
            # Set expiration for the key
            pipeline.expire(key, window)
            
            results = pipeline.execute()
            current_count = results[1]
            
            allowed = current_count < limit
            
            if not allowed:
                # Remove the request we just added since it's not allowed
                pipeline = self.redis_client.pipeline()
                pipeline.zrem(key, str(now))
                pipeline.execute()
            
            # Calculate reset time
            oldest_requests = self.redis_client.zrange(key, 0, 0, withscores=True)
            if oldest_requests:
                reset_time = int(oldest_requests[0][1] + window)
            else:
                reset_time = int(now + window)
            
            info = {
                "limit": limit,
                "remaining": max(0, limit - current_count - (1 if allowed else 0)),
                "reset": reset_time,
                "retry_after": max(0, int(reset_time - now)) if not allowed else None
            }
            
            return allowed, info
            
        except Exception:
            # Fallback to in-memory if Redis fails
            return self.fallback.is_allowed(key, limit, window)


class RateLimitMiddleware(BaseHTTPMiddleware):
    """
    Rate limiting middleware with configurable limits per endpoint
    """
    
    def __init__(self, 
                 app,
                 use_redis: bool = False,
                 redis_url: str = "redis://localhost:6379/0",
                 default_limit: int = 100,
                 default_window: int = 3600,
                 **kwargs):  # 1 hour
        
        super().__init__(app)
        self.default_limit = default_limit
        self.default_window = default_window
        
        if use_redis:
            self.limiter = RedisRateLimiter(redis_url)
        else:
            self.limiter = InMemoryRateLimiter()
        
        # Rate limit configurations for different endpoints
        self.endpoint_limits = {
            # Authentication endpoints - stricter limits
            "/auth/login": {"limit": 5, "window": 300},          # 5 per 5 minutes
            "/auth/register": {"limit": 3, "window": 3600},      # 3 per hour
            "/auth/password-reset/request": {"limit": 3, "window": 3600},  # 3 per hour
            "/auth/password-reset/confirm": {"limit": 5, "window": 3600},   # 5 per hour
            
            # User endpoints
            "/users/search": {"limit": 20, "window": 300},       # 20 per 5 minutes
            "/users/avatar/upload": {"limit": 5, "window": 3600}, # 5 per hour
            
            # Task endpoints
            "/tasks/search": {"limit": 30, "window": 300},       # 30 per 5 minutes
            "/tasks": {"limit": 100, "window": 3600},            # 100 per hour for CRUD
            
            # Admin endpoints - moderate limits
            "/admin/users": {"limit": 50, "window": 3600},       # 50 per hour
            "/admin/tasks": {"limit": 100, "window": 3600}       # 100 per hour
        }
    
    def get_client_id(self, request: Request) -> str:
        """
        Generate unique client identifier for rate limiting
        Uses IP address and optionally user ID for authenticated requests
        """
        # Get client IP
        client_ip = None
        
        # Check for forwarded headers (for proxy/load balancer scenarios)
        forwarded_for = request.headers.get("x-forwarded-for")
        if forwarded_for:
            client_ip = forwarded_for.split(",")[0].strip()
        else:
            client_ip = getattr(request.client, "host", "unknown")
        
        # For authenticated requests, include user info
        user_id = None
        if hasattr(request.state, "user") and request.state.user:
            user_id = str(request.state.user.id)
        
        # Create composite key
        if user_id:
            key = f"user:{user_id}:ip:{client_ip}"
        else:
            key = f"ip:{client_ip}"
        
        return key
    
    def get_rate_limit_config(self, path: str, method: str) -> dict:
        """
        Get rate limit configuration for specific endpoint
        """
        # Try exact path match first
        if path in self.endpoint_limits:
            return self.endpoint_limits[path]
        
        # Try pattern matching for parameterized paths
        for pattern, config in self.endpoint_limits.items():
            if self._path_matches_pattern(path, pattern):
                return config
        
        # Return default limits
        return {"limit": self.default_limit, "window": self.default_window}
    
    def _path_matches_pattern(self, path: str, pattern: str) -> bool:
        """
        Simple pattern matching for paths with parameters
        """
        # Handle basic patterns like /users/{user_id} vs /users/123
        import re
        
        # Convert pattern to regex (very basic implementation)
        regex_pattern = pattern.replace("{", "(?P<").replace("}", ">[^/]+)")
        regex_pattern = f"^{regex_pattern}$"
        
        try:
            return bool(re.match(regex_pattern, path))
        except:
            return False
    
    async def dispatch(self, request: Request, call_next: Callable) -> Response:
        """
        Main middleware function
        """
        # Get client identifier
        client_id = self.get_client_id(request)
        
        # Get rate limit configuration for this endpoint
        path = request.url.path
        method = request.method
        config = self.get_rate_limit_config(path, method)
        
        # Create rate limit key
        rate_limit_key = f"rate_limit:{method}:{path}:{client_id}"
        
        # Check rate limit
        allowed, info = self.limiter.is_allowed(
            rate_limit_key,
            config["limit"],
            config["window"]
        )
        
        if not allowed:
            # Rate limit exceeded
            response_data = {
                "error": "Rate limit exceeded",
                "message": f"Too many requests. Limit: {info['limit']} per {config['window']} seconds",
                "limit": info["limit"],
                "remaining": info["remaining"],
                "reset": info["reset"],
                "retry_after": info["retry_after"]
            }
            
            response = JSONResponse(
                status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                content=response_data
            )
            
            # Add rate limit headers
            response.headers["X-RateLimit-Limit"] = str(info["limit"])
            response.headers["X-RateLimit-Remaining"] = str(info["remaining"])
            response.headers["X-RateLimit-Reset"] = str(info["reset"])
            response.headers["Retry-After"] = str(info["retry_after"])
            
            return response
        
        # Process the request
        response = await call_next(request)
        
        # Add rate limit headers to successful responses
        response.headers["X-RateLimit-Limit"] = str(info["limit"])
        response.headers["X-RateLimit-Remaining"] = str(info["remaining"])
        response.headers["X-RateLimit-Reset"] = str(info["reset"])
        
        return response


class CustomRateLimiter:
    """
    Decorator for custom rate limiting on specific endpoints
    """
    
    def __init__(self, limit: int, window: int, key_func: Optional[Callable] = None):
        self.limit = limit
        self.window = window
        self.key_func = key_func
        self.limiter = InMemoryRateLimiter()  # Could be configurable
    
    def __call__(self, func):
        """
        Decorator function
        """
        async def wrapper(*args, **kwargs):
            # Extract request from arguments (FastAPI dependency injection)
            request = None
            for arg in args:
                if isinstance(arg, Request):
                    request = arg
                    break
            
            if not request:
                # If no request found, proceed without rate limiting
                return await func(*args, **kwargs)
            
            # Generate rate limit key
            if self.key_func:
                key = self.key_func(request)
            else:
                key = f"custom:{request.client.host if request.client else 'unknown'}"
            
            key = f"custom_rate_limit:{key}"
            
            # Check rate limit
            allowed, info = self.limiter.is_allowed(key, self.limit, self.window)
            
            if not allowed:
                raise HTTPException(
                    status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                    detail={
                        "error": "Rate limit exceeded",
                        "limit": info["limit"],
                        "remaining": info["remaining"],
                        "reset": info["reset"],
                        "retry_after": info["retry_after"]
                    }
                )
            
            return await func(*args, **kwargs)
        
        return wrapper


# Helper functions for specific rate limiting scenarios
def create_auth_rate_limiter():
    """
    Create rate limiter specifically for authentication endpoints
    """
    return CustomRateLimiter(
        limit=5,
        window=300,  # 5 minutes
        key_func=lambda req: f"auth:{req.client.host if req.client else 'unknown'}"
    )


def create_api_rate_limiter():
    """
    Create rate limiter for general API endpoints
    """
    return CustomRateLimiter(
        limit=100,
        window=3600,  # 1 hour
        key_func=lambda req: f"api:{req.client.host if req.client else 'unknown'}"
    )


def create_user_rate_limiter():
    """
    Create rate limiter based on authenticated user
    """
    def user_key_func(request: Request) -> str:
        if hasattr(request.state, "user") and request.state.user:
            return f"user:{request.state.user.id}"
        else:
            return f"ip:{request.client.host if request.client else 'unknown'}"
    
    return CustomRateLimiter(
        limit=200,
        window=3600,  # 1 hour
        key_func=user_key_func
    )


# Rate limiting configuration for different versions
VULNERABLE_RATE_LIMITS = {
    # Vulnerable version has very loose rate limits (demonstrates the vulnerability)
    "default": {"limit": 10000, "window": 3600},  # Practically no limit
    "/auth/login": {"limit": 1000, "window": 300},  # Still very high
    "/auth/register": {"limit": 100, "window": 3600},
}

SECURE_RATE_LIMITS = {
    # Secure version has proper rate limits
    "default": {"limit": 100, "window": 3600},
    "/auth/login": {"limit": 5, "window": 300},
    "/auth/register": {"limit": 3, "window": 3600},
    "/auth/password-reset/request": {"limit": 3, "window": 3600},
    "/users/search": {"limit": 20, "window": 300},
    "/tasks/search": {"limit": 30, "window": 300},
    "/admin/users": {"limit": 50, "window": 3600},
}


def create_rate_limit_middleware(version: str = "secure", use_redis: bool = False) -> RateLimitMiddleware:
    """
    Factory function to create rate limit middleware for different versions
    """
    if version == "vulnerable":
        limits = VULNERABLE_RATE_LIMITS
        default_limit = 10000
    else:
        limits = SECURE_RATE_LIMITS
        default_limit = 100
    
    middleware = RateLimitMiddleware(
        use_redis=use_redis,
        default_limit=default_limit,
        default_window=3600
    )
    
    # Override endpoint limits
    middleware.endpoint_limits = limits
    
    return middleware