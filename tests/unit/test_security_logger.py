"""
Unit tests for Security Logger
Tests security event logging, structured logging, statistics, etc.
"""
import pytest
from unittest.mock import Mock, patch, mock_open
from datetime import datetime
import json
import logging
import uuid

from src.shared.services.security_logger import (
    SecurityLogger, SecurityEvent, SecurityEventType, SecurityLevel,
    get_security_logger, log_login_attempt, log_access_attempt
)


class TestSecurityEvent:
    """Test cases for SecurityEvent class"""
    
    def test_security_event_creation(self):
        """Test basic security event creation"""
        event = SecurityEvent(
            event_id="test-123",
            timestamp=datetime.utcnow(),
            event_type=SecurityEventType.LOGIN_SUCCESS,
            severity=SecurityLevel.MEDIUM,
            source_ip="192.168.1.1",
            user_id="user123",
            username="testuser",
            user_agent="TestAgent/1.0",
            endpoint="/api/login",
            method="POST",
            message="User logged in successfully",
            details={"success": True}
        )
        
        assert event.event_type == SecurityEventType.LOGIN_SUCCESS
        assert event.user_id == "user123"
        assert event.username == "testuser"
        assert event.source_ip == "192.168.1.1"
        assert event.message == "User logged in successfully"
        assert event.severity == SecurityLevel.MEDIUM
        assert isinstance(event.timestamp, datetime)
        assert event.event_id == "test-123"
    
    def test_security_event_with_context(self):
        """Test security event with additional context"""
        details = {
            "attempt_count": 5,
            "blocked": True
        }
        
        event = SecurityEvent(
            event_id="test-456",
            timestamp=datetime.utcnow(),
            event_type=SecurityEventType.BRUTE_FORCE_ATTEMPT,
            severity=SecurityLevel.HIGH,
            source_ip="192.168.1.1",
            user_id="user123",
            username="testuser",
            user_agent="TestAgent/1.0",
            endpoint="/api/login",
            method="POST",
            message="Brute force attempt detected",
            details=details,
            session_id="sess123"
        )
        
        assert event.severity == SecurityLevel.HIGH
        assert event.details == details
        assert event.session_id == "sess123"
    
    def test_to_dict(self):
        """Test converting security event to dictionary"""
        event = SecurityEvent(
            event_id="test-789",
            timestamp=datetime.utcnow(),
            event_type=SecurityEventType.ACCESS_DENIED,
            severity=SecurityLevel.HIGH,
            source_ip="192.168.1.1",
            user_id="user123",
            username="testuser",
            user_agent="TestAgent/1.0",
            endpoint="/api/admin",
            method="GET",
            message="Access denied to admin endpoint",
            details={"reason": "insufficient_permissions"}
        )
        
        event_dict = event.to_dict()
        
        assert event_dict["event_type"] == "ACCESS_DENIED"
        assert event_dict["user_id"] == "user123"
        assert event_dict["username"] == "testuser"
        assert event_dict["source_ip"] == "192.168.1.1"
        assert event_dict["severity"] == "HIGH"
        assert "timestamp" in event_dict
        assert event_dict["event_id"] == "test-789"
    
    def test_to_json(self):
        """Test converting security event to JSON"""
        event = SecurityEvent(
            event_id="test-json",
            timestamp=datetime.utcnow(),
            event_type=SecurityEventType.LOGIN_FAILURE,
            severity=SecurityLevel.MEDIUM,
            source_ip="192.168.1.1",
            user_id="user123",
            username="testuser",
            user_agent="TestAgent/1.0",
            endpoint="/api/login",
            method="POST",
            message="Login failed",
            details={"reason": "invalid_password"}
        )
        
        json_str = event.to_json()
        parsed = json.loads(json_str)
        
        assert parsed["event_type"] == "LOGIN_FAILURE"
        assert parsed["user_id"] == "user123"
        assert parsed["source_ip"] == "192.168.1.1"


class TestSecurityLogger:
    """Test cases for SecurityLogger class"""
    
    @pytest.fixture
    def security_logger(self, tmp_path):
        """Create security logger for testing"""
        logger = SecurityLogger(
            version="test",
            log_dir=tmp_path,
            enable_console=False,
            enable_file=True,
            enable_json=True
        )
        return logger
    
    def test_security_logger_creation(self, tmp_path):
        """Test security logger creation"""
        logger = SecurityLogger(
            version="test",
            log_dir=tmp_path,
            enable_console=True,
            enable_file=True
        )
        
        assert logger.version == "test"
        assert logger.log_dir == tmp_path
        assert isinstance(logger.security_logger, logging.Logger)
        assert isinstance(logger.audit_logger, logging.Logger)
        assert isinstance(logger.error_logger, logging.Logger)
    
    def test_setup_file_logging(self, tmp_path):
        """Test setup_file_logging method"""
        logger = SecurityLogger(version="test", log_dir=tmp_path, enable_console=False)
        logger.setup_file_logging("security.log")
        
        # Should not raise an exception
        assert True
    
    def test_setup_audit_logging(self, tmp_path):
        """Test setup_audit_logging method"""
        logger = SecurityLogger(version="test", log_dir=tmp_path, enable_console=False)
        logger.setup_audit_logging("audit.log")
        
        # Should not raise an exception
        assert True
    
    def test_log_security_event(self, security_logger):
        """Test logging a security event"""
        event = SecurityEvent(
            event_id=str(uuid.uuid4()),
            timestamp=datetime.utcnow(),
            event_type=SecurityEventType.LOGIN_SUCCESS,
            severity=SecurityLevel.MEDIUM,
            source_ip="192.168.1.1",
            user_id="user123",
            username="testuser",
            user_agent="test-agent",
            endpoint="/login",
            method="POST",
            message="User login successful",
            details={"test": "data"}
        )
        
        # Should not raise an exception
        security_logger.log_security_event(event)
        
        # Check counters
        assert security_logger.event_counters["total_events"] > 0
    
    def test_log_authentication_event_success(self, security_logger):
        """Test logging successful authentication event"""
        security_logger.log_authentication_event(
            event_type=SecurityEventType.LOGIN_SUCCESS,
            user_id="user123",
            username="testuser",
            source_ip="192.168.1.1",
            success=True
        )
        
        assert security_logger.event_counters["total_events"] > 0
    
    def test_log_authentication_event_failure(self, security_logger):
        """Test logging failed authentication event"""
        security_logger.log_authentication_event(
            event_type=SecurityEventType.LOGIN_FAILURE,
            user_id="user123",
            username="testuser",
            source_ip="192.168.1.1",
            success=False,
            details={"failure_reason": "Invalid password"}
        )
        
        assert security_logger.event_counters["total_events"] > 0
    
    def test_log_authorization_event_granted(self, security_logger):
        """Test logging authorization granted event"""
        security_logger.log_authorization_event(
            event_type=SecurityEventType.ACCESS_GRANTED,
            user_id="user123",
            username="testuser",
            endpoint="/api/admin",
            method="GET",
            allowed=True,
            source_ip="192.168.1.1"
        )
        
        assert security_logger.event_counters["total_events"] > 0
    
    def test_log_authorization_event_denied(self, security_logger):
        """Test logging authorization denied event"""
        security_logger.log_authorization_event(
            event_type=SecurityEventType.ACCESS_DENIED,
            user_id="user123",
            username="testuser",
            endpoint="/api/admin",
            method="DELETE",
            allowed=False,
            source_ip="192.168.1.1",
            details={"reason": "Insufficient privileges"}
        )
        
        assert security_logger.event_counters["total_events"] > 0
    
    def test_log_security_violation_sql_injection(self, security_logger):
        """Test logging SQL injection security violation"""
        security_logger.log_security_violation(
            violation_type=SecurityEventType.SQL_INJECTION_ATTEMPT,
            source_ip="192.168.1.1",
            endpoint="/api/search",
            payload="'; DROP TABLE users; --",
            user_id="user123"
        )
        
        assert security_logger.event_counters["total_events"] > 0
        assert security_logger.event_counters["security_violations"] > 0
    
    def test_log_security_violation_xss(self, security_logger):
        """Test logging XSS security violation"""
        security_logger.log_security_violation(
            violation_type=SecurityEventType.XSS_ATTEMPT,
            source_ip="192.168.1.1",
            endpoint="/api/profile",
            payload="<script>alert('xss')</script>",
            user_id="user123"
        )
        
        assert security_logger.event_counters["security_violations"] > 0
    
    def test_log_security_violation_rate_limit(self, security_logger):
        """Test logging rate limit violation"""
        security_logger.log_security_violation(
            violation_type=SecurityEventType.RATE_LIMIT_EXCEEDED,
            source_ip="192.168.1.1",
            endpoint="/api/login",
            user_id="user123",
            details={"requests_per_minute": 100}
        )
        
        # RATE_LIMIT_EXCEEDED doesn't increment security_violations counter, only total_events
        assert security_logger.event_counters["total_events"] > 0
    
    def test_log_data_access(self, security_logger):
        """Test logging data access event"""
        security_logger.log_data_access(
            user_id="user123",
            username="testuser",
            data_type="user_profile",
            operation="READ",
            source_ip="192.168.1.1",
            details={"resource_id": "profile_456"}
        )
        
        assert security_logger.event_counters["total_events"] > 0
    
    def test_log_data_access_sensitive(self, security_logger):
        """Test logging sensitive data access"""
        security_logger.log_data_access(
            user_id="admin123",
            username="admin",
            data_type="user_passwords",
            operation="READ",
            source_ip="192.168.1.1",
            details={"resource_id": "all_users", "sensitive": True, "admin_action": True}
        )
        
        assert security_logger.event_counters["total_events"] > 0
    
    def test_log_error(self, security_logger):
        """Test error logging"""
        test_error = ValueError("Test error")
        
        security_logger.log_error(test_error, {"context": "test"})
        
        # log_error doesn't increment event_counters, it logs to error_logger directly
        # Just verify the method doesn't raise an exception
        assert True
    
    def test_get_statistics(self, security_logger):
        """Test getting logger statistics"""
        # Generate some events
        event = SecurityEvent(
            event_id=str(uuid.uuid4()),
            timestamp=datetime.utcnow(),
            event_type=SecurityEventType.LOGIN_SUCCESS,
            severity=SecurityLevel.MEDIUM,
            source_ip="192.168.1.1",
            user_id="user123",
            username="testuser",
            user_agent="test-agent",
            endpoint="/login",
            method="POST",
            message="User login successful",
            details={"test": "data"}
        )
        security_logger.log_security_event(event)
        
        # Log a violation
        security_logger.log_security_violation(
            violation_type=SecurityEventType.SQL_INJECTION_ATTEMPT,
            source_ip="192.168.1.1",
            endpoint="/api/test",
            payload="malicious"
        )
        
        stats = security_logger.get_statistics()
        
        # Statistics are under "counters" key
        assert "counters" in stats
        assert "version" in stats
        assert "uptime" in stats
        assert "log_directory" in stats
        
        counters = stats["counters"]
        assert "total_events" in counters
        assert "security_violations" in counters
        assert "critical_events" in counters
        assert "high_events" in counters
        assert counters["total_events"] > 0
        assert counters["security_violations"] > 0
    
    def test_critical_event_counter(self, security_logger):
        """Test critical event counter increment"""
        event = SecurityEvent(
            event_id=str(uuid.uuid4()),
            timestamp=datetime.utcnow(),
            event_type=SecurityEventType.PRIVILEGE_ESCALATION,
            severity=SecurityLevel.CRITICAL,
            source_ip="192.168.1.1",
            user_id="user123",
            username="testuser",
            user_agent="test-agent",
            endpoint="/admin",
            method="POST",
            message="Privilege escalation attempt",
            details={"test": "data"}
        )
        
        security_logger.log_security_event(event)
        
        assert security_logger.event_counters["critical_events"] > 0
    
    def test_high_event_counter(self, security_logger):
        """Test high severity event counter increment"""
        event = SecurityEvent(
            event_id=str(uuid.uuid4()),
            timestamp=datetime.utcnow(),
            event_type=SecurityEventType.BRUTE_FORCE_ATTEMPT,
            severity=SecurityLevel.HIGH,
            source_ip="192.168.1.1",
            user_id="user123",
            username="testuser",
            user_agent="test-agent",
            endpoint="/login",
            method="POST",
            message="Brute force attempt detected",
            details={"test": "data"}
        )
        
        security_logger.log_security_event(event)
        
        assert security_logger.event_counters["high_events"] > 0


class TestSecurityLoggerHelperFunctions:
    """Test cases for security logger helper functions"""
    
    def test_get_security_logger_secure(self):
        """Test getting secure version security logger"""
        logger = get_security_logger("secure")
        
        assert isinstance(logger, SecurityLogger)
        assert logger.version == "secure"
    
    def test_get_security_logger_vulnerable(self):
        """Test getting vulnerable version security logger"""
        logger = get_security_logger("vulnerable")
        
        assert isinstance(logger, SecurityLogger)
        assert logger.version == "vulnerable"
    
    def test_get_security_logger_caching(self):
        """Test that security logger instances are cached"""
        logger1 = get_security_logger("secure")
        logger2 = get_security_logger("secure")
        
        # Should return the same instance
        assert logger1 is logger2
    
    def test_log_login_attempt_success(self):
        """Test log_login_attempt helper function for success"""
        with patch('src.shared.services.security_logger.get_security_logger') as mock_get_logger:
            mock_logger = Mock()
            mock_get_logger.return_value = mock_logger
            
            log_login_attempt(
                username="testuser",
                success=True,
                source_ip="192.168.1.1",
                user_id="user123",
                version="secure"
            )
            
            mock_logger.log_authentication_event.assert_called_once()
            call_args = mock_logger.log_authentication_event.call_args
            
            # Check positional arguments
            event_type = call_args.args[0]
            user_id = call_args.args[1] 
            username = call_args.args[2]
            source_ip = call_args.args[3]
            
            assert username == "testuser"
            assert call_args.kwargs.get("success") is True
    
    def test_log_login_attempt_failure(self):
        """Test log_login_attempt helper function for failure"""
        with patch('src.shared.services.security_logger.get_security_logger') as mock_get_logger:
            mock_logger = Mock()
            mock_get_logger.return_value = mock_logger
            
            log_login_attempt(
                username="testuser",
                success=False,
                source_ip="192.168.1.1",
                version="vulnerable"
            )
            
            mock_logger.log_authentication_event.assert_called_once()
            call_args = mock_logger.log_authentication_event.call_args
            assert call_args[1]["success"] is False
    
    def test_log_access_attempt_allowed(self):
        """Test log_access_attempt helper function for allowed access"""
        with patch('src.shared.services.security_logger.get_security_logger') as mock_get_logger:
            mock_logger = Mock()
            mock_get_logger.return_value = mock_logger
            
            log_access_attempt(
                user_id="user123",
                username="testuser",
                endpoint="/api/profile",
                method="GET",
                allowed=True,
                source_ip="192.168.1.1"
            )
            
            mock_logger.log_authorization_event.assert_called_once()
            call_args = mock_logger.log_authorization_event.call_args
            
            # Check positional arguments: event_type, user_id, username, endpoint, method, source_ip, allowed
            allowed = call_args.args[6]  # 7th positional argument
            assert allowed is True
    
    def test_log_access_attempt_denied(self):
        """Test log_access_attempt helper function for denied access"""
        with patch('src.shared.services.security_logger.get_security_logger') as mock_get_logger:
            mock_logger = Mock()
            mock_get_logger.return_value = mock_logger
            
            log_access_attempt(
                user_id="user123",
                username="testuser",
                endpoint="/api/admin",
                method="DELETE",
                allowed=False,
                source_ip="192.168.1.1"
            )
            
            mock_logger.log_authorization_event.assert_called_once()
            call_args = mock_logger.log_authorization_event.call_args
            
            # Check positional arguments: event_type, user_id, username, endpoint, method, source_ip, allowed
            allowed = call_args.args[6]  # 7th positional argument
            assert allowed is False
    
    def test_log_sql_injection_attempt(self):
        """Test log_sql_injection_attempt helper function"""
        with patch('src.shared.services.security_logger.get_security_logger') as mock_get_logger:
            mock_logger = Mock()
            mock_get_logger.return_value = mock_logger
            
            from src.shared.services.security_logger import log_sql_injection_attempt
            
            log_sql_injection_attempt(
                payload="'; DROP TABLE users; --",
                source_ip="192.168.1.1",
                endpoint="/api/search",
                user_id="user123"
            )
            
            mock_logger.log_security_violation.assert_called_once()
            call_args = mock_logger.log_security_violation.call_args
            
            # Check positional arguments: violation_type is first
            violation_type = call_args.args[0]
            assert violation_type == SecurityEventType.SQL_INJECTION_ATTEMPT
            assert "DROP TABLE" in call_args.kwargs.get("payload", "")
    
    def test_log_xss_attempt(self):
        """Test log_xss_attempt helper function"""
        with patch('src.shared.services.security_logger.get_security_logger') as mock_get_logger:
            mock_logger = Mock()
            mock_get_logger.return_value = mock_logger
            
            from src.shared.services.security_logger import log_xss_attempt
            
            log_xss_attempt(
                payload="<script>alert('xss')</script>",
                source_ip="192.168.1.1",
                endpoint="/api/profile",
                user_id="user123"
            )
            
            mock_logger.log_security_violation.assert_called_once()
            call_args = mock_logger.log_security_violation.call_args
            
            # Check positional arguments: violation_type is first
            violation_type = call_args.args[0]
            assert violation_type == SecurityEventType.XSS_ATTEMPT
            assert "<script>" in call_args.kwargs.get("payload", "")


class TestSecurityEventTypes:
    """Test cases for SecurityEventType enum"""
    
    def test_authentication_events(self):
        """Test authentication event types"""
        auth_events = [
            SecurityEventType.LOGIN_SUCCESS,
            SecurityEventType.LOGIN_FAILURE,
            SecurityEventType.LOGOUT,
            SecurityEventType.PASSWORD_CHANGE,
            SecurityEventType.ACCOUNT_LOCKED
        ]
        
        for event_type in auth_events:
            assert isinstance(event_type, SecurityEventType)
            assert isinstance(event_type.value, str)
    
    def test_authorization_events(self):
        """Test authorization event types"""
        auth_events = [
            SecurityEventType.ACCESS_GRANTED,
            SecurityEventType.ACCESS_DENIED,
            SecurityEventType.PRIVILEGE_ESCALATION,
            SecurityEventType.ADMIN_ACTION
        ]
        
        for event_type in auth_events:
            assert isinstance(event_type, SecurityEventType)
    
    def test_security_violation_events(self):
        """Test security violation event types"""
        violation_events = [
            SecurityEventType.RATE_LIMIT_EXCEEDED,
            SecurityEventType.BRUTE_FORCE_ATTEMPT,
            SecurityEventType.SQL_INJECTION_ATTEMPT,
            SecurityEventType.XSS_ATTEMPT,
            SecurityEventType.SSRF_ATTEMPT,
            SecurityEventType.MASS_ASSIGNMENT_ATTEMPT,
            SecurityEventType.BOLA_ATTEMPT
        ]
        
        for event_type in violation_events:
            assert isinstance(event_type, SecurityEventType)
    
    def test_system_events(self):
        """Test system event types"""
        system_events = [
            SecurityEventType.APPLICATION_START,
            SecurityEventType.APPLICATION_STOP,
            SecurityEventType.ERROR,
            SecurityEventType.SECURITY_CONFIG_CHANGE
        ]
        
        for event_type in system_events:
            assert isinstance(event_type, SecurityEventType)


class TestSecurityLevels:
    """Test cases for SecurityLevel enum"""
    
    def test_security_levels(self):
        """Test all security levels"""
        levels = [
            SecurityLevel.LOW,
            SecurityLevel.MEDIUM,
            SecurityLevel.HIGH,
            SecurityLevel.CRITICAL
        ]
        
        for level in levels:
            assert isinstance(level, SecurityLevel)
            assert isinstance(level.value, str)