"""
Unit tests for SecureAuthService
Tests the actual API as implemented in the auth service
"""
import pytest
import uuid
from unittest.mock import Mock, patch, MagicMock
from datetime import datetime, timedelta
from sqlalchemy.orm import Session

from src.secure.services.auth_service import SecureAuthService
from src.secure.models.user import User


class TestSecureAuthService:
    """Test cases for SecureAuthService"""
    
    @pytest.fixture
    def mock_db_session(self):
        """Mock database session"""
        return Mock(spec=Session)
    
    @pytest.fixture
    def auth_service(self, mock_db_session):
        """SecureAuthService instance with mocked dependencies"""
        return SecureAuthService(
            db_session=mock_db_session,
            jwt_secret="test-secret-key-for-testing"
        )
    
    @pytest.fixture
    def mock_user(self):
        """Mock user for testing"""
        user = Mock(spec=User)
        user.id = uuid.uuid4()
        user.username = "testuser"
        user.email = "test@example.com"
        user.is_active = True
        user.check_password.return_value = True
        user.is_account_locked.return_value = False
        user.record_successful_login.return_value = None
        user.record_failed_login.return_value = None
        user.to_dict.return_value = {"username": "testuser", "email": "test@example.com"}
        user.generate_password_reset_token.return_value = "reset_token_123"
        user.validate_reset_token.return_value = True
        user.set_password.return_value = None
        user.clear_reset_token.return_value = None
        return user
    
    def test_register_user_success(self, auth_service, mock_db_session):
        """Test successful user registration"""
        # Mock User class constructor
        with patch('src.secure.services.auth_service.User') as mock_user_class:
            mock_user = Mock()
            mock_user.id = uuid.uuid4()
            mock_user.username = "newuser"
            mock_user_class.return_value = mock_user
            
            result = auth_service.register_user(
                username="newuser",
                email="new@example.com",
                password="SecurePass123!",
                full_name="New User"
            )
            
            assert result["success"] is True
            assert "user" in result  # Returns "user" dict, not "user_id"
            assert result["message"] == "User registered successfully"
            mock_db_session.add.assert_called_once()
            mock_db_session.commit.assert_called_once()
    
    def test_authenticate_user_success(self, auth_service, mock_db_session, mock_user):
        """Test successful user authentication"""
        mock_db_session.query.return_value.filter.return_value.first.return_value = mock_user
        
        result = auth_service.authenticate_user("testuser", "correct_password")
        
        assert result["success"] is True
        assert "access_token" in result
        assert result["token_type"] == "bearer"
        assert "expires_in" in result
        assert "user" in result
        mock_user.record_successful_login.assert_called_once()
    
    def test_authenticate_user_invalid_credentials(self, auth_service, mock_db_session):
        """Test authentication with invalid credentials - user not found"""
        mock_db_session.query.return_value.filter.return_value.first.return_value = None
        
        with patch('bcrypt.checkpw') as mock_checkpw:
            result = auth_service.authenticate_user("nonexistent", "password")
        
        assert result["success"] is False
        assert result["code"] == "INVALID_CREDENTIALS"
        assert result["error"] == "Invalid credentials"
        mock_checkpw.assert_called_once()  # Timing attack prevention
    
    def test_authenticate_user_wrong_password(self, auth_service, mock_db_session, mock_user):
        """Test authentication with wrong password"""
        mock_user.check_password.return_value = False
        mock_db_session.query.return_value.filter.return_value.first.return_value = mock_user
        
        result = auth_service.authenticate_user("testuser", "wrong_password")
        
        assert result["success"] is False
        assert result["code"] == "INVALID_CREDENTIALS"
        mock_user.record_failed_login.assert_called_once()
    
    def test_authenticate_user_account_locked(self, auth_service, mock_db_session, mock_user):
        """Test authentication with locked account"""
        mock_user.is_account_locked.return_value = True
        mock_db_session.query.return_value.filter.return_value.first.return_value = mock_user
        
        result = auth_service.authenticate_user("testuser", "correct_password")
        
        assert result["success"] is False
        assert result["code"] == "ACCOUNT_LOCKED"
        assert result["error"] == "Account is temporarily locked"
    
    def test_authenticate_user_rate_limited(self, auth_service):
        """Test authentication when rate limited"""
        # Simulate rate limiting by setting up failed attempts
        auth_service._is_rate_limited = Mock(return_value=True)
        
        result = auth_service.authenticate_user("testuser", "password")
        
        assert result["success"] is False
        assert result["code"] == "RATE_LIMITED"
        assert "Too many login attempts" in result["error"]
    
    def test_verify_jwt_token_valid(self, auth_service, mock_db_session, mock_user):
        """Test JWT token verification with valid token"""
        # First authenticate to get a token
        mock_db_session.query.return_value.filter.return_value.first.return_value = mock_user
        auth_result = auth_service.authenticate_user("testuser", "password")
        token = auth_result["access_token"]
        
        # Now verify the token
        result = auth_service.verify_jwt_token(token)
        
        assert result is not None
        assert result["user_id"] == mock_user.id
        assert result["username"] == mock_user.username
        assert "token_id" in result
        assert result["user"] == mock_user
    
    def test_verify_jwt_token_invalid(self, auth_service):
        """Test JWT token verification with invalid token"""
        result = auth_service.verify_jwt_token("invalid.token.here")
        
        assert result is None
    
    def test_verify_jwt_token_blacklisted(self, auth_service, mock_db_session, mock_user):
        """Test JWT token verification with blacklisted token"""
        mock_db_session.query.return_value.filter.return_value.first.return_value = mock_user
        auth_result = auth_service.authenticate_user("testuser", "password")
        token = auth_result["access_token"]
        
        # Blacklist the token
        auth_service._blacklisted_tokens.add(token)
        
        result = auth_service.verify_jwt_token(token)
        
        assert result is None
    
    def test_reset_password_request(self, auth_service, mock_db_session, mock_user):
        """Test password reset request"""
        mock_db_session.query.return_value.filter.return_value.first.return_value = mock_user
        
        result = auth_service.reset_password_request("test@example.com")
        
        assert result["success"] is True
        assert "If an account with that email exists" in result["message"]
        mock_user.generate_password_reset_token.assert_called_once()
    
    def test_reset_password_request_nonexistent_email(self, auth_service, mock_db_session):
        """Test password reset request for nonexistent email"""
        mock_db_session.query.return_value.filter.return_value.first.return_value = None
        
        result = auth_service.reset_password_request("nonexistent@example.com")
        
        # Should still return success to prevent email enumeration
        assert result["success"] is True
        assert "If an account with that email exists" in result["message"]
    
    def test_reset_password_confirm_success(self, auth_service, mock_db_session, mock_user):
        """Test successful password reset confirmation"""
        mock_db_session.query.return_value.all.return_value = [mock_user]
        
        result = auth_service.reset_password_confirm("valid_token", "NewSecurePass123!")
        
        assert result["success"] is True
        assert result["message"] == "Password reset successfully"
        mock_user.set_password.assert_called_once_with("NewSecurePass123!")
        mock_user.clear_reset_token.assert_called_once()
    
    def test_reset_password_confirm_invalid_token(self, auth_service, mock_db_session, mock_user):
        """Test password reset confirmation with invalid token"""
        mock_user.validate_reset_token.return_value = False
        mock_db_session.query.return_value.all.return_value = [mock_user]
        
        result = auth_service.reset_password_confirm("invalid_token", "NewSecurePass123!")
        
        assert result["success"] is False
        assert result["code"] == "INVALID_TOKEN"
        assert result["error"] == "Invalid or expired reset token"
    
    def test_reset_password_confirm_validation_error(self, auth_service, mock_db_session, mock_user):
        """Test password reset confirmation with password validation error"""
        mock_user.set_password.side_effect = ValueError("Password too weak")
        mock_db_session.query.return_value.all.return_value = [mock_user]
        
        result = auth_service.reset_password_confirm("valid_token", "weak")
        
        assert result["success"] is False
        assert result["code"] == "VALIDATION_ERROR"
        assert result["error"] == "Password too weak"
    
    def test_logout_user_success(self, auth_service, mock_db_session, mock_user):
        """Test successful user logout"""
        # First authenticate to get a token
        mock_db_session.query.return_value.filter.return_value.first.return_value = mock_user
        auth_result = auth_service.authenticate_user("testuser", "password")
        token = auth_result["access_token"]
        
        result = auth_service.logout_user(token)
        
        assert result["success"] is True
        assert result["message"] == "Logged out successfully"
        assert token in auth_service._blacklisted_tokens
    
    def test_logout_user_invalid_token(self, auth_service):
        """Test logout with invalid token"""
        result = auth_service.logout_user("invalid.token.here")
        
        # Should still return success
        assert result["success"] is True
        assert result["message"] == "Logged out successfully"
    
    def test_check_admin_access_success(self, auth_service, mock_db_session, mock_user):
        """Test admin access check for admin user"""
        mock_user.can_perform_admin_action.return_value = True
        mock_db_session.query.return_value.filter.return_value.first.return_value = mock_user
        
        result = auth_service.check_admin_access(mock_user.id)
        
        assert result is True
    
    def test_check_admin_access_non_admin(self, auth_service, mock_db_session, mock_user):
        """Test admin access check for non-admin user"""
        mock_user.can_perform_admin_action.return_value = False
        mock_db_session.query.return_value.filter.return_value.first.return_value = mock_user
        
        result = auth_service.check_admin_access(mock_user.id)
        
        assert result is False
    
    def test_check_admin_access_user_not_found(self, auth_service, mock_db_session):
        """Test admin access check for nonexistent user"""
        mock_db_session.query.return_value.filter.return_value.first.return_value = None
        
        result = auth_service.check_admin_access(uuid.uuid4())
        
        assert result is False
    
    def test_rate_limiting_mechanics(self, auth_service, mock_db_session):
        """Test rate limiting internal mechanics"""
        client_ip = "192.168.1.1"
        username = "testuser"
        
        # Simulate multiple failed attempts
        for _ in range(6):  # More than max_attempts (5)
            auth_service._record_failed_attempt(username, client_ip)
        
        # Should now be rate limited
        assert auth_service._is_rate_limited(username, client_ip) is True
        
        # Clear attempts should reset
        auth_service._clear_failed_attempts(username, client_ip)
        assert auth_service._is_rate_limited(username, client_ip) is False
    
    def test_jwt_token_generation_includes_required_claims(self, auth_service, mock_db_session, mock_user):
        """Test that JWT tokens include all required claims"""
        mock_db_session.query.return_value.filter.return_value.first.return_value = mock_user
        
        result = auth_service.authenticate_user("testuser", "password")
        token = result["access_token"]
        
        # Decode token to check claims
        import jwt
        payload = jwt.decode(
            token, 
            "test-secret-key-for-testing", 
            algorithms=["HS256"],
            audience="api-users",
            issuer="api-security-playground"
        )
        
        assert "sub" in payload  # Subject (user ID)
        assert "username" in payload
        assert "jti" in payload  # JWT ID
        assert "iat" in payload  # Issued at
        assert "exp" in payload  # Expiration
        assert "iss" in payload  # Issuer
        assert "aud" in payload  # Audience
        
        assert payload["iss"] == "api-security-playground"
        assert payload["aud"] == "api-users"
        assert payload["username"] == "testuser"