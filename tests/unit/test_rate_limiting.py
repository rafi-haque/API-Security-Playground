"""
Unit tests for Rate Limiting Middleware
Tests rate limiting logic, Redis integration, memory fallback, etc.
"""
import pytest
from unittest.mock import Mock, patch
import time

from src.shared.middleware.rate_limiting import (
    InMemoryRateLimiter, RedisRateLimiter, CustomRateLimiter
)


class TestInMemoryRateLimiter:
    """Test cases for InMemoryRateLimiter"""
    
    @pytest.fixture
    def rate_limiter(self):
        """Create memory rate limiter for testing"""
        return InMemoryRateLimiter()
    
    def test_memory_rate_limiter_creation(self):
        """Test memory rate limiter initialization"""
        limiter = InMemoryRateLimiter()
        
        assert hasattr(limiter, 'requests')
        assert hasattr(limiter, 'last_cleanup')
    
    def test_allow_request_within_limit(self, rate_limiter):
        """Test allowing request within rate limit"""
        key = "test_client"
        limit = 10
        window = 60
        
        allowed, info = rate_limiter.is_allowed(key, limit, window)
        
        assert allowed is True
        assert info["limit"] == limit
        assert info["remaining"] == limit - 1
        assert "reset" in info
    
    def test_block_request_over_limit(self, rate_limiter):
        """Test blocking request over rate limit"""
        key = "test_client"
        limit = 2
        window = 60
        
        # Make requests up to limit
        for _ in range(limit):
            allowed, _ = rate_limiter.is_allowed(key, limit, window)
            assert allowed is True
        
        # Next request should be blocked
        allowed, info = rate_limiter.is_allowed(key, limit, window)
        
        assert allowed is False
        assert info["remaining"] == 0
        assert info["retry_after"] is not None
    
    def test_sliding_window_behavior(self, rate_limiter):
        """Test sliding window implementation"""
        key = "test_client"
        limit = 3
        window = 2  # 2 seconds
        
        # Make requests up to limit
        for _ in range(limit):
            allowed, _ = rate_limiter.is_allowed(key, limit, window)
            assert allowed is True
        
        # Should be blocked
        allowed, _ = rate_limiter.is_allowed(key, limit, window)
        assert allowed is False
        
        # Wait for window to slide
        time.sleep(2.1)
        
        # Should be allowed again
        allowed, _ = rate_limiter.is_allowed(key, limit, window)
        assert allowed is True
    
    def test_multiple_clients(self, rate_limiter):
        """Test rate limiting for multiple clients"""
        limit = 2
        window = 60
        
        # Both clients should be allowed initially
        allowed1, _ = rate_limiter.is_allowed("client1", limit, window)
        allowed2, _ = rate_limiter.is_allowed("client2", limit, window)
        
        assert allowed1 is True
        assert allowed2 is True
        
        # Each client has independent limits
        for _ in range(limit - 1):
            rate_limiter.is_allowed("client1", limit, window)
        
        # Client1 should be blocked, client2 should still be allowed
        allowed1, _ = rate_limiter.is_allowed("client1", limit, window)
        allowed2, _ = rate_limiter.is_allowed("client2", limit, window)
        
        assert allowed1 is False
        assert allowed2 is True


class TestRedisRateLimiter:
    """Test cases for RedisRateLimiter"""
    
    def test_redis_rate_limiter_fallback(self):
        """Test Redis rate limiter fallback to memory"""
        # Should fallback to memory limiter when Redis unavailable
        limiter = RedisRateLimiter("redis://invalid:6379/0")
        
        # Should either have fallback or handle Redis unavailability
        assert hasattr(limiter, 'fallback') or hasattr(limiter, 'redis_available')
        if hasattr(limiter, 'fallback'):
            assert isinstance(limiter.fallback, InMemoryRateLimiter)
    
    @patch('redis.from_url')
    def test_redis_rate_limiter_with_redis(self, mock_redis):
        """Test Redis rate limiter with working Redis"""
        mock_client = Mock()
        mock_redis.return_value = mock_client
        
        limiter = RedisRateLimiter()
        
        # Should have redis_client and redis_available attributes
        assert hasattr(limiter, 'redis_client')
        assert hasattr(limiter, 'redis_available')


class TestCustomRateLimiter:
    """Test cases for CustomRateLimiter"""
    
    def test_custom_rate_limiter_creation(self):
        """Test custom rate limiter initialization"""
        limiter = CustomRateLimiter(limit=10, window=60)
        
        # Should have basic rate limiter functionality
        assert limiter.limit == 10
        assert limiter.window == 60
        assert hasattr(limiter, 'limiter')
    
    def test_custom_rate_limiter_with_key_func(self):
        """Test custom rate limiter with key function"""
        def custom_key_func(request):
            return f"custom:{request.client.host}"
        
        limiter = CustomRateLimiter(limit=5, window=300, key_func=custom_key_func)
        
        assert limiter.limit == 5
        assert limiter.window == 300
        assert limiter.key_func == custom_key_func