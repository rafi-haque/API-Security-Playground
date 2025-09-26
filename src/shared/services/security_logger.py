"""
Security Logging Service
Structured security event logging with comprehensive monitoring
"""
import json
import logging
import sys
from datetime import datetime
from typing import Dict, Any, Optional, List
from enum import Enum
from pathlib import Path
import hashlib
import os
from logging.handlers import RotatingFileHandler, TimedRotatingFileHandler
from dataclasses import dataclass, asdict
import uuid


class SecurityEventType(Enum):
    """Security event types for classification"""
    
    # Authentication Events
    LOGIN_SUCCESS = "LOGIN_SUCCESS"
    LOGIN_FAILURE = "LOGIN_FAILURE"
    LOGOUT = "LOGOUT"
    PASSWORD_CHANGE = "PASSWORD_CHANGE"
    PASSWORD_RESET_REQUEST = "PASSWORD_RESET_REQUEST"
    PASSWORD_RESET_CONFIRM = "PASSWORD_RESET_CONFIRM"
    ACCOUNT_LOCKED = "ACCOUNT_LOCKED"
    
    # Authorization Events
    ACCESS_GRANTED = "ACCESS_GRANTED"
    ACCESS_DENIED = "ACCESS_DENIED"
    PRIVILEGE_ESCALATION = "PRIVILEGE_ESCALATION"
    ADMIN_ACTION = "ADMIN_ACTION"
    
    # Security Violations
    RATE_LIMIT_EXCEEDED = "RATE_LIMIT_EXCEEDED"
    BRUTE_FORCE_ATTEMPT = "BRUTE_FORCE_ATTEMPT"
    SQL_INJECTION_ATTEMPT = "SQL_INJECTION_ATTEMPT"
    XSS_ATTEMPT = "XSS_ATTEMPT"
    SSRF_ATTEMPT = "SSRF_ATTEMPT"
    MASS_ASSIGNMENT_ATTEMPT = "MASS_ASSIGNMENT_ATTEMPT"
    BOLA_ATTEMPT = "BOLA_ATTEMPT"
    
    # System Events
    APPLICATION_START = "APPLICATION_START"
    APPLICATION_STOP = "APPLICATION_STOP"
    ERROR = "ERROR"
    SECURITY_CONFIG_CHANGE = "SECURITY_CONFIG_CHANGE"
    
    # Data Events
    SENSITIVE_DATA_ACCESS = "SENSITIVE_DATA_ACCESS"
    DATA_EXPORT = "DATA_EXPORT"
    DATA_MODIFICATION = "DATA_MODIFICATION"
    FILE_UPLOAD = "FILE_UPLOAD"


class SecurityLevel(Enum):
    """Security event severity levels"""
    
    LOW = "LOW"
    MEDIUM = "MEDIUM"
    HIGH = "HIGH"
    CRITICAL = "CRITICAL"


@dataclass
class SecurityEvent:
    """Security event data structure"""
    
    event_id: str
    timestamp: datetime
    event_type: SecurityEventType
    severity: SecurityLevel
    source_ip: Optional[str]
    user_id: Optional[str]
    username: Optional[str]
    user_agent: Optional[str]
    endpoint: Optional[str]
    method: Optional[str]
    message: str
    details: Dict[str, Any]
    session_id: Optional[str] = None
    correlation_id: Optional[str] = None
    
    def to_dict(self) -> Dict[str, Any]:
        """Convert event to dictionary for JSON serialization"""
        data = asdict(self)
        data['timestamp'] = self.timestamp.isoformat()
        data['event_type'] = self.event_type.value
        data['severity'] = self.severity.value
        return data
    
    def to_json(self) -> str:
        """Convert event to JSON string"""
        return json.dumps(self.to_dict(), default=str)


class SecurityLogger:
    """
    Main security logging service with multiple output formats and destinations
    """
    
    def __init__(self, 
                 log_dir: str = "logs",
                 app_name: str = "api_security_playground",
                 version: str = "secure",
                 enable_console: bool = True,
                 enable_file: bool = True,
                 enable_json: bool = True,
                 max_file_size: int = 10 * 1024 * 1024,  # 10MB
                 backup_count: int = 5):
        
        self.app_name = app_name
        self.version = version
        self.log_dir = Path(log_dir)
        self.log_dir.mkdir(exist_ok=True)
        
        # Create separate loggers for different purposes
        self.security_logger = logging.getLogger(f"{app_name}.security.{version}")
        self.audit_logger = logging.getLogger(f"{app_name}.audit.{version}")
        self.error_logger = logging.getLogger(f"{app_name}.error.{version}")
        
        # Set log levels
        self.security_logger.setLevel(logging.INFO)
        self.audit_logger.setLevel(logging.INFO)
        self.error_logger.setLevel(logging.ERROR)
        
        # Clear existing handlers
        self.security_logger.handlers.clear()
        self.audit_logger.handlers.clear()
        self.error_logger.handlers.clear()
        
        # Setup handlers
        if enable_console:
            self._setup_console_handlers()
        
        if enable_file:
            self._setup_file_handlers(max_file_size, backup_count)
        
        if enable_json:
            self._setup_json_handlers(max_file_size, backup_count)
        
        # Event counters for monitoring
        self.event_counters = {
            "total_events": 0,
            "critical_events": 0,
            "high_events": 0,
            "security_violations": 0,
            "failed_logins": 0
        }
    
    def _setup_console_handlers(self):
        """Setup console logging handlers"""
        
        # Security events console handler
        security_console = logging.StreamHandler(sys.stdout)
        security_console.setLevel(logging.INFO)
        security_formatter = logging.Formatter(
            '%(asctime)s [SECURITY] %(levelname)s: %(message)s',
            datefmt='%Y-%m-%d %H:%M:%S'
        )
        security_console.setFormatter(security_formatter)
        self.security_logger.addHandler(security_console)
        
        # Error console handler
        error_console = logging.StreamHandler(sys.stderr)
        error_console.setLevel(logging.ERROR)
        error_formatter = logging.Formatter(
            '%(asctime)s [ERROR] %(levelname)s: %(message)s',
            datefmt='%Y-%m-%d %H:%M:%S'
        )
        error_console.setFormatter(error_formatter)
        self.error_logger.addHandler(error_console)
    
    def setup_file_logging(self, log_file_path: str):
        """Setup file logging - compatibility method for app_factory"""
        log_path = Path(log_file_path)
        log_path.parent.mkdir(parents=True, exist_ok=True)
        self._setup_file_handlers(10 * 1024 * 1024, 5)  # 10MB, 5 backups
    
    def setup_audit_logging(self, audit_file_path: str):
        """Setup audit logging - compatibility method for app_factory"""
        audit_path = Path(audit_file_path)
        audit_path.parent.mkdir(parents=True, exist_ok=True)
        # Audit logging is already handled by _setup_file_handlers
    
    def _setup_file_handlers(self, max_size: int, backup_count: int):
        """Setup file logging handlers"""
        
        # Security events file handler
        security_file = RotatingFileHandler(
            self.log_dir / f"security_{self.version}.log",
            maxBytes=max_size,
            backupCount=backup_count
        )
        security_file.setLevel(logging.INFO)
        security_formatter = logging.Formatter(
            '%(asctime)s [%(name)s] %(levelname)s: %(message)s',
            datefmt='%Y-%m-%d %H:%M:%S'
        )
        security_file.setFormatter(security_formatter)
        self.security_logger.addHandler(security_file)
        
        # Audit events file handler
        audit_file = RotatingFileHandler(
            self.log_dir / f"audit_{self.version}.log",
            maxBytes=max_size,
            backupCount=backup_count
        )
        audit_file.setLevel(logging.INFO)
        audit_formatter = logging.Formatter(
            '%(asctime)s [AUDIT] %(message)s',
            datefmt='%Y-%m-%d %H:%M:%S'
        )
        audit_file.setFormatter(audit_formatter)
        self.audit_logger.addHandler(audit_file)
        
        # Error file handler
        error_file = RotatingFileHandler(
            self.log_dir / f"error_{self.version}.log",
            maxBytes=max_size,
            backupCount=backup_count
        )
        error_file.setLevel(logging.ERROR)
        error_formatter = logging.Formatter(
            '%(asctime)s [ERROR] %(levelname)s: %(message)s\\n%(exc_info)s',
            datefmt='%Y-%m-%d %H:%M:%S'
        )
        error_file.setFormatter(error_formatter)
        self.error_logger.addHandler(error_file)
    
    def _setup_json_handlers(self, max_size: int, backup_count: int):
        """Setup JSON logging handlers for structured logging"""
        
        class JSONFormatter(logging.Formatter):
            def format(self, record):
                log_entry = {
                    "timestamp": datetime.fromtimestamp(record.created).isoformat(),
                    "level": record.levelname,
                    "logger": record.name,
                    "message": record.getMessage(),
                    "module": record.module,
                    "function": record.funcName,
                    "line": record.lineno
                }
                
                if hasattr(record, 'security_event'):
                    log_entry.update(record.security_event)
                
                return json.dumps(log_entry)
        
        # JSON security events handler
        json_security_file = RotatingFileHandler(
            self.log_dir / f"security_{self.version}.json",
            maxBytes=max_size,
            backupCount=backup_count
        )
        json_security_file.setLevel(logging.INFO)
        json_security_file.setFormatter(JSONFormatter())
        self.security_logger.addHandler(json_security_file)
        
        # JSON audit events handler
        json_audit_file = RotatingFileHandler(
            self.log_dir / f"audit_{self.version}.json",
            maxBytes=max_size,
            backupCount=backup_count
        )
        json_audit_file.setLevel(logging.INFO)
        json_audit_file.setFormatter(JSONFormatter())
        self.audit_logger.addHandler(json_audit_file)
    
    def log_security_event(self, event: SecurityEvent):
        """Log a security event"""
        
        # Update counters
        self.event_counters["total_events"] += 1
        
        if event.severity == SecurityLevel.CRITICAL:
            self.event_counters["critical_events"] += 1
        elif event.severity == SecurityLevel.HIGH:
            self.event_counters["high_events"] += 1
        
        if event.event_type in [
            SecurityEventType.SQL_INJECTION_ATTEMPT,
            SecurityEventType.XSS_ATTEMPT,
            SecurityEventType.SSRF_ATTEMPT,
            SecurityEventType.BOLA_ATTEMPT,
            SecurityEventType.MASS_ASSIGNMENT_ATTEMPT
        ]:
            self.event_counters["security_violations"] += 1
        
        if event.event_type == SecurityEventType.LOGIN_FAILURE:
            self.event_counters["failed_logins"] += 1
        
        # Create log message
        message = f"[{event.event_type.value}] {event.message}"
        if event.user_id:
            message += f" | User: {event.username or event.user_id}"
        if event.source_ip:
            message += f" | IP: {event.source_ip}"
        if event.endpoint:
            message += f" | Endpoint: {event.method} {event.endpoint}"
        
        # Create log record with event data
        extra = {"security_event": event.to_dict()}
        
        # Log to appropriate logger based on event type
        if event.event_type in [SecurityEventType.ADMIN_ACTION, SecurityEventType.PRIVILEGE_ESCALATION]:
            self.audit_logger.info(message, extra=extra)
        elif event.severity in [SecurityLevel.HIGH, SecurityLevel.CRITICAL]:
            self.security_logger.warning(message, extra=extra)
        else:
            self.security_logger.info(message, extra=extra)
    
    def log_authentication_event(self, 
                                event_type: SecurityEventType,
                                user_id: Optional[str] = None,
                                username: Optional[str] = None,
                                source_ip: Optional[str] = None,
                                user_agent: Optional[str] = None,
                                success: bool = True,
                                details: Optional[Dict[str, Any]] = None):
        """Log authentication-related events"""
        
        if event_type == SecurityEventType.LOGIN_FAILURE:
            severity = SecurityLevel.MEDIUM
            message = f"Failed login attempt for user: {username or 'unknown'}"
        elif event_type == SecurityEventType.LOGIN_SUCCESS:
            severity = SecurityLevel.LOW
            message = f"Successful login for user: {username}"
        elif event_type == SecurityEventType.ACCOUNT_LOCKED:
            severity = SecurityLevel.HIGH
            message = f"Account locked for user: {username}"
        else:
            severity = SecurityLevel.LOW
            message = f"Authentication event: {event_type.value}"
        
        event = SecurityEvent(
            event_id=str(uuid.uuid4()),
            timestamp=datetime.utcnow(),
            event_type=event_type,
            severity=severity,
            source_ip=source_ip,
            user_id=user_id,
            username=username,
            user_agent=user_agent,
            endpoint="/auth",
            method="POST",
            message=message,
            details=details or {},
            session_id=None  # Could be added if session tracking is implemented
        )
        
        self.log_security_event(event)
    
    def log_authorization_event(self,
                              event_type: SecurityEventType,
                              user_id: str,
                              username: str,
                              endpoint: str,
                              method: str,
                              source_ip: Optional[str] = None,
                              allowed: bool = True,
                              details: Optional[Dict[str, Any]] = None):
        """Log authorization-related events"""
        
        if not allowed:
            severity = SecurityLevel.MEDIUM
            message = f"Access denied for user {username} to {method} {endpoint}"
        elif event_type == SecurityEventType.PRIVILEGE_ESCALATION:
            severity = SecurityLevel.HIGH
            message = f"Privilege escalation by user {username}"
        elif event_type == SecurityEventType.ADMIN_ACTION:
            severity = SecurityLevel.MEDIUM
            message = f"Admin action by user {username}: {details.get('action', 'unknown')}"
        else:
            severity = SecurityLevel.LOW
            message = f"Access granted for user {username} to {method} {endpoint}"
        
        event = SecurityEvent(
            event_id=str(uuid.uuid4()),
            timestamp=datetime.utcnow(),
            event_type=event_type,
            severity=severity,
            source_ip=source_ip,
            user_id=user_id,
            username=username,
            user_agent=None,
            endpoint=endpoint,
            method=method,
            message=message,
            details=details or {}
        )
        
        self.log_security_event(event)
    
    def log_security_violation(self,
                             violation_type: SecurityEventType,
                             source_ip: Optional[str] = None,
                             user_id: Optional[str] = None,
                             username: Optional[str] = None,
                             endpoint: Optional[str] = None,
                             method: Optional[str] = None,
                             payload: Optional[str] = None,
                             details: Optional[Dict[str, Any]] = None):
        """Log security violations and attacks"""
        
        severity_map = {
            SecurityEventType.SQL_INJECTION_ATTEMPT: SecurityLevel.CRITICAL,
            SecurityEventType.XSS_ATTEMPT: SecurityLevel.HIGH,
            SecurityEventType.SSRF_ATTEMPT: SecurityLevel.HIGH,
            SecurityEventType.BOLA_ATTEMPT: SecurityLevel.HIGH,
            SecurityEventType.MASS_ASSIGNMENT_ATTEMPT: SecurityLevel.MEDIUM,
            SecurityEventType.RATE_LIMIT_EXCEEDED: SecurityLevel.LOW,
            SecurityEventType.BRUTE_FORCE_ATTEMPT: SecurityLevel.HIGH
        }
        
        severity = severity_map.get(violation_type, SecurityLevel.MEDIUM)
        
        message = f"Security violation detected: {violation_type.value}"
        if payload:
            message += f" | Payload: {payload[:100]}{'...' if len(payload) > 100 else ''}"
        
        event_details = details or {}
        if payload:
            # Hash the payload for logging (don't store full payload)
            event_details["payload_hash"] = hashlib.sha256(payload.encode()).hexdigest()
            event_details["payload_length"] = len(payload)
        
        event = SecurityEvent(
            event_id=str(uuid.uuid4()),
            timestamp=datetime.utcnow(),
            event_type=violation_type,
            severity=severity,
            source_ip=source_ip,
            user_id=user_id,
            username=username,
            user_agent=None,
            endpoint=endpoint,
            method=method,
            message=message,
            details=event_details
        )
        
        self.log_security_event(event)
    
    def log_data_access(self,
                       user_id: str,
                       username: str,
                       data_type: str,
                       operation: str,
                       record_count: int = 1,
                       source_ip: Optional[str] = None,
                       endpoint: Optional[str] = None,
                       details: Optional[Dict[str, Any]] = None):
        """Log sensitive data access events"""
        
        message = f"Data access: {operation} {record_count} {data_type} record(s) by user {username}"
        
        event_details = details or {}
        event_details.update({
            "data_type": data_type,
            "operation": operation,
            "record_count": record_count
        })
        
        event = SecurityEvent(
            event_id=str(uuid.uuid4()),
            timestamp=datetime.utcnow(),
            event_type=SecurityEventType.SENSITIVE_DATA_ACCESS,
            severity=SecurityLevel.LOW,
            source_ip=source_ip,
            user_id=user_id,
            username=username,
            user_agent=None,
            endpoint=endpoint,
            method="GET",
            message=message,
            details=event_details
        )
        
        self.log_security_event(event)
    
    def log_error(self, error: Exception, context: Optional[Dict[str, Any]] = None):
        """Log application errors"""
        
        error_details = {
            "error_type": type(error).__name__,
            "error_message": str(error),
            "context": context or {}
        }
        
        self.error_logger.error(f"Application error: {error}", extra={"security_event": error_details}, exc_info=True)
    
    def get_statistics(self) -> Dict[str, Any]:
        """Get logging statistics"""
        return {
            "counters": self.event_counters,
            "uptime": datetime.utcnow().isoformat(),
            "version": self.version,
            "log_directory": str(self.log_dir)
        }


# Global logger instances
_vulnerable_logger = None
_secure_logger = None


def get_security_logger(version: str = "secure") -> SecurityLogger:
    """Get or create security logger instance"""
    global _vulnerable_logger, _secure_logger
    
    if version == "vulnerable":
        if _vulnerable_logger is None:
            _vulnerable_logger = SecurityLogger(
                version="vulnerable",
                enable_console=True,
                enable_file=True,
                enable_json=True
            )
        return _vulnerable_logger
    else:
        if _secure_logger is None:
            _secure_logger = SecurityLogger(
                version="secure",
                enable_console=True,
                enable_file=True,
                enable_json=True
            )
        return _secure_logger


# Convenience functions
def log_login_attempt(username: str, success: bool, source_ip: str, user_id: Optional[str] = None, version: str = "secure"):
    """Log login attempt"""
    logger = get_security_logger(version)
    event_type = SecurityEventType.LOGIN_SUCCESS if success else SecurityEventType.LOGIN_FAILURE
    logger.log_authentication_event(event_type, user_id, username, source_ip, success=success)


def log_access_attempt(user_id: str, username: str, endpoint: str, method: str, allowed: bool, source_ip: str, version: str = "secure"):
    """Log access attempt"""
    logger = get_security_logger(version)
    event_type = SecurityEventType.ACCESS_GRANTED if allowed else SecurityEventType.ACCESS_DENIED
    logger.log_authorization_event(event_type, user_id, username, endpoint, method, source_ip, allowed)


def log_sql_injection_attempt(payload: str, source_ip: str, endpoint: str, user_id: Optional[str] = None, version: str = "secure"):
    """Log SQL injection attempt"""
    logger = get_security_logger(version)
    logger.log_security_violation(
        SecurityEventType.SQL_INJECTION_ATTEMPT,
        source_ip=source_ip,
        user_id=user_id,
        endpoint=endpoint,
        payload=payload
    )


def log_xss_attempt(payload: str, source_ip: str, endpoint: str, user_id: Optional[str] = None, version: str = "secure"):
    """Log XSS attempt"""
    logger = get_security_logger(version)
    logger.log_security_violation(
        SecurityEventType.XSS_ATTEMPT,
        source_ip=source_ip,
        user_id=user_id,
        endpoint=endpoint,
        payload=payload
    )