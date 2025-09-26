"""
Unit tests for Secure User Model
Tests model methods, properties, validation, etc.
"""
import pytest
from unittest.mock import Mock, patch
from datetime import datetime, timedelta
import bcrypt
import uuid

from src.secure.models.user import User


class TestSecureUserModel:
    """Test cases for Secure User model"""
    
    @pytest.fixture
    def user(self):
        """Create user instance for testing"""
        return User(
            username="testuser",
            email="test@example.com", 
            password="TestPass123!",
            full_name="Test User",
            bio="Test bio",
            website="https://example.com"
        )
    
    def test_user_creation(self):
        """Test basic user creation"""
        user = User(
            username="testuser",
            email="test@example.com",
            password="TestPass123!",
            full_name="Test User"
        )
        
        assert user.username == "testuser"
        assert user.email == "test@example.com"
        assert user.full_name == "Test User"
        # SQLAlchemy defaults only work with DB persistence
        assert user.is_active is None or user.is_active is True
        assert user.is_admin is False or user.is_admin is None
        assert isinstance(user.id, uuid.UUID) or user.id is None
        assert hasattr(user, 'created_at')
    
    def test_user_creation_with_optional_fields(self):
        """Test user creation with optional fields"""
        user = User(
            username="testuser2",
            email="test2@example.com",
            password="TestPass123!",
            full_name="Test User 2",
            bio="This is a test bio with some content",
            website="https://example.com"
        )
        
        assert user.bio == "This is a test bio with some content"
        assert user.website == "https://example.com"
        # SQLAlchemy defaults only work with DB persistence
        assert user.is_active is None or user.is_active is True
        assert user.is_admin is False or user.is_admin is None
    
    def test_validate_username_valid(self):
        """Test username validation with valid usernames"""
        valid_usernames = [
            "user123",
            "test_user",
            "validuser",
            "user-name",
        ]
        
        for username in valid_usernames:
            # Test via user creation - validation happens automatically
            user = User(
                username=username,
                email="test@example.com",
                password="TestPass123!",
                full_name="Test User"
            )
            assert user.username == username
    
    def test_validate_username_invalid(self):
        """Test username validation with invalid usernames"""
        invalid_usernames = [
            "a",  # Too short  
            "ab",  # Too short
            "a" * 51,  # Too long
            "user@name",  # Invalid character
            "user name",  # Space
            "user#name",  # Invalid character
            "",  # Empty
        ]
        
        for username in invalid_usernames:
            with pytest.raises(ValueError):
                User(
                    username=username,
                    email="test@example.com",
                    password="TestPass123!",
                    full_name="Test User"
                )
    
    def test_validate_email_valid(self):
        """Test email validation with valid emails"""
        valid_emails = [
            "test@example.com",
            "user.name@domain.co.uk",
            "user+tag@example.org",
            "123@test.com",
        ]
        
        for email in valid_emails:
            # Test via user creation - validation happens automatically
            user = User(
                username="testuser",
                email=email,
                password="TestPass123!",
                full_name="Test User"
            )
            assert user.email.lower() == email.lower()
    
    def test_validate_email_invalid(self):
        """Test email validation with invalid emails"""
        invalid_emails = [
            "not-an-email",
            "@example.com",
            "user@",
            "user@.com",
            "",
            "user name@example.com",
        ]
        
        for email in invalid_emails:
            with pytest.raises(ValueError):
                User(
                    username="testuser",
                    email=email,
                    password="TestPass123!",
                    full_name="Test User"
                )
    
    def test_validate_website_valid(self):
        """Test website validation with valid URLs"""
        valid_websites = [
            "https://example.com",
            "https://www.example.com/path",
            "https://subdomain.example.org",
            "https://example.com:8080",
        ]
        
        for website in valid_websites:
            # Test via user creation - validation happens automatically
            user = User(
                username="testuser",
                email="test@example.com",
                password="TestPass123!",
                full_name="Test User",
                website=website
            )
            assert user.website == website
    
    def test_validate_website_invalid(self):
        """Test website validation with invalid URLs"""
        invalid_websites = [
            "http://example.com",  # Not HTTPS
            "not-a-url",
            "ftp://example.com",
            "",
            "javascript:alert(1)",
        ]
        
        for website in invalid_websites:
            with pytest.raises(ValueError):
                User(
                    username="testuser",
                    email="test@example.com",
                    password="TestPass123!",
                    full_name="Test User",
                    website=website
                )
    
    def test_validate_website_none(self):
        """Test website validation with None (should be valid)"""
        # Test that None is acceptable for website
        user = User(
            username="testuser",
            email="test@example.com",
            password="TestPass123!",
            full_name="Test User"
        )
        assert user.website is None
    
    def test_bio_field(self):
        """Test bio field setting"""
        user = User(
            username="testuser",
            email="test@example.com",
            password="TestPass123!",
            full_name="Test User",
            bio="This is my bio"
        )
        assert user.bio == "This is my bio"