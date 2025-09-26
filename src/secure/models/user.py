"""
Secure User Model
Proper security implementation with input validation and protection
"""
import secrets
import uuid
from datetime import datetime, timedelta
from typing import Optional, Dict, Any

from sqlalchemy import Column, String, Boolean, DateTime, Text, Integer
from sqlalchemy.dialects.postgresql import UUID
from sqlalchemy.orm import relationship, validates
from sqlalchemy.ext.hybrid import hybrid_property
import bcrypt
import re

from src.shared.database import Base


class SecureUser(Base):
    """Secure User model with proper security controls"""
    __tablename__ = "secure_users"
    
    # SECURE: UUID primary key (unpredictable, non-enumerable)
    id = Column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4, index=True)
    
    # SECURE: Length-limited fields with validation
    username = Column(String(50), unique=True, index=True, nullable=False)
    email = Column(String(254), unique=True, index=True, nullable=False)  # RFC 5321 limit
    full_name = Column(String(100), nullable=False)
    
    # SECURE: Proper password storage
    _password_hash = Column("password_hash", String(128), nullable=False)
    
    # SECURE: Administrative fields protected from mass assignment
    _is_admin = Column("is_admin", Boolean, default=False, nullable=False)
    is_active = Column(Boolean, default=True, nullable=False)
    _role = Column("role", String(20), default="user", nullable=False)
    
    # SECURE: Validated user content
    bio = Column(Text)  # Will be validated and sanitized
    website = Column(String(200))  # Will be validated for safe URLs
    avatar_url = Column(String(500))  # Will be validated against whitelist
    
    # SECURE: Audit fields
    created_at = Column(DateTime, default=datetime.utcnow, nullable=False)
    updated_at = Column(DateTime, default=datetime.utcnow, onupdate=datetime.utcnow, nullable=False)
    last_login = Column(DateTime)
    
    # SECURE: Rate limiting fields (not exposed)
    _failed_login_attempts = Column("failed_login_attempts", Integer, default=0)
    _locked_until = Column("locked_until", DateTime)
    
    # SECURE: Secure token management
    _password_reset_token = Column("password_reset_token", String(64))
    _password_reset_expires = Column("password_reset_expires", DateTime)
    
    # Relationships with proper validation
    tasks = relationship("SecureTask", back_populates="owner", cascade="all, delete-orphan")
    
    def __init__(self, username: str, email: str, password: str, full_name: str, **kwargs):
        """SECURE: Controlled initialization with validation"""
        self.username = username
        self.email = email
        self.full_name = full_name
        self.set_password(password)
        
        # Only allow safe fields from kwargs
        safe_fields = {'bio', 'website'}
        for key, value in kwargs.items():
            if key in safe_fields:
                setattr(self, key, value)
    
    @validates('username')
    def validate_username(self, key, username):
        """SECURE: Username validation"""
        if not username or len(username) < 3:
            raise ValueError("Username must be at least 3 characters long")
        if len(username) > 50:
            raise ValueError("Username must be less than 50 characters")
        if not re.match(r'^[a-zA-Z0-9_-]+$', username):
            raise ValueError("Username can only contain letters, numbers, hyphens, and underscores")
        return username
    
    @validates('email')
    def validate_email(self, key, email):
        """SECURE: Email validation"""
        if not email:
            raise ValueError("Email is required")
        
        email_regex = r'^[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}$'
        if not re.match(email_regex, email):
            raise ValueError("Invalid email format")
        
        if len(email) > 254:
            raise ValueError("Email is too long")
        
        return email.lower()
    
    @validates('full_name')
    def validate_full_name(self, key, full_name):
        """SECURE: Full name validation and sanitization"""
        if not full_name or len(full_name.strip()) < 1:
            raise ValueError("Full name is required")
        
        if len(full_name) > 100:
            raise ValueError("Full name is too long")
        
        # Basic XSS prevention
        dangerous_chars = ['<', '>', '"', "'", '&']
        if any(char in full_name for char in dangerous_chars):
            raise ValueError("Full name contains invalid characters")
        
        return full_name.strip()
    
    @validates('bio')
    def validate_bio(self, key, bio):
        """SECURE: Bio validation and XSS prevention"""
        if bio is None:
            return bio
        
        if len(bio) > 1000:
            raise ValueError("Bio is too long (max 1000 characters)")
        
        # XSS prevention - strip HTML tags
        import html
        bio = html.escape(bio)
        
        # Additional XSS prevention
        dangerous_patterns = [
            r'<script.*?>.*?</script>',
            r'javascript:',
            r'on\w+\s*=',
        ]
        
        for pattern in dangerous_patterns:
            if re.search(pattern, bio, re.IGNORECASE):
                raise ValueError("Bio contains potentially dangerous content")
        
        return bio
    
    @validates('website')
    def validate_website(self, key, website):
        """SECURE: Website URL validation (SSRF prevention)"""
        if website is None:
            return website
        
        if len(website) > 200:
            raise ValueError("Website URL is too long")
        
        # SSRF prevention - only allow HTTPS URLs from safe domains
        if not website.startswith('https://'):
            raise ValueError("Website must use HTTPS")
        
        # Parse URL to validate domain
        from urllib.parse import urlparse
        parsed = urlparse(website)
        
        # Block internal/private networks
        blocked_hosts = [
            'localhost', '127.0.0.1', '0.0.0.0',
            '10.', '172.', '192.168.',
            '169.254.169.254'  # AWS metadata
        ]
        
        for blocked in blocked_hosts:
            if parsed.hostname and (parsed.hostname.startswith(blocked) or blocked in parsed.hostname):
                raise ValueError("Website URL is not allowed")
        
        return website
    
    @validates('avatar_url')
    def validate_avatar_url(self, key, avatar_url):
        """SECURE: Avatar URL validation with whitelist"""
        if avatar_url is None:
            return avatar_url
        
        # Whitelist of allowed avatar domains
        allowed_domains = [
            'gravatar.com',
            'www.gravatar.com',
            'secure.gravatar.com',
            'images.unsplash.com',
            'avatars.githubusercontent.com'
        ]
        
        from urllib.parse import urlparse
        parsed = urlparse(avatar_url)
        
        if not parsed.hostname or parsed.hostname not in allowed_domains:
            raise ValueError(f"Avatar URL must be from an allowed domain: {', '.join(allowed_domains)}")
        
        if not avatar_url.startswith('https://'):
            raise ValueError("Avatar URL must use HTTPS")
        
        return avatar_url
    
    @hybrid_property
    def is_admin(self):
        """SECURE: Protected admin property"""
        return self._is_admin
    
    @hybrid_property
    def role(self):
        """SECURE: Protected role property"""
        return self._role
    
    def set_password(self, password: str):
        """SECURE: Strong password hashing with validation"""
        # Password strength validation
        if len(password) < 8:
            raise ValueError("Password must be at least 8 characters long")
        
        if len(password) > 128:
            raise ValueError("Password is too long")
        
        # Check for complexity
        if not re.search(r'[A-Z]', password):
            raise ValueError("Password must contain at least one uppercase letter")
        
        if not re.search(r'[a-z]', password):
            raise ValueError("Password must contain at least one lowercase letter")
        
        if not re.search(r'\d', password):
            raise ValueError("Password must contain at least one digit")
        
        # Hash with bcrypt (proper cost factor)
        salt = bcrypt.gensalt(rounds=12)
        self._password_hash = bcrypt.hashpw(password.encode('utf-8'), salt).decode('utf-8')
    
    def check_password(self, password: str) -> bool:
        """SECURE: Constant-time password verification"""
        if not self._password_hash:
            return False
        
        try:
            return bcrypt.checkpw(
                password.encode('utf-8'),
                self._password_hash.encode('utf-8')
            )
        except (ValueError, TypeError):
            return False
    
    def is_account_locked(self) -> bool:
        """SECURE: Account lockout check"""
        if self._locked_until is None:
            return False
        return datetime.utcnow() < self._locked_until
    
    def record_failed_login(self):
        """SECURE: Failed login tracking with lockout"""
        self._failed_login_attempts += 1
        
        # Lock account after 5 failed attempts
        if self._failed_login_attempts >= 5:
            self._locked_until = datetime.utcnow() + timedelta(minutes=30)
    
    def record_successful_login(self):
        """SECURE: Reset failed attempts on successful login"""
        self._failed_login_attempts = 0
        self._locked_until = None
        self.last_login = datetime.utcnow()
    
    def can_perform_admin_action(self) -> bool:
        """SECURE: Comprehensive admin permission check"""
        return self.is_active and self._is_admin and not self.is_account_locked()
    
    def generate_password_reset_token(self) -> str:
        """SECURE: Cryptographically secure reset token"""
        # Generate cryptographically secure token
        token = secrets.token_urlsafe(32)
        self._password_reset_token = token
        
        # Short expiration time
        self._password_reset_expires = datetime.utcnow() + timedelta(hours=1)
        
        return token
    
    def validate_reset_token(self, token: str) -> bool:
        """SECURE: Reset token validation"""
        if not self._password_reset_token or not self._password_reset_expires:
            return False
        
        if datetime.utcnow() > self._password_reset_expires:
            self.clear_reset_token()
            return False
        
        return secrets.compare_digest(self._password_reset_token, token)
    
    def clear_reset_token(self):
        """SECURE: Clear reset token after use"""
        self._password_reset_token = None
        self._password_reset_expires = None
    
    def to_dict(self, include_sensitive: bool = False) -> Dict[str, Any]:
        """SECURE: Controlled data serialization"""
        data = {
            "id": str(self.id),  # Convert UUID to string
            "username": self.username,
            "email": self.email,
            "full_name": self.full_name,
            "bio": self.bio,
            "website": self.website,
            "avatar_url": self.avatar_url,
            "is_active": self.is_active,
            "created_at": self.created_at.isoformat(),
            "last_login": self.last_login.isoformat() if self.last_login else None,
        }
        
        # Only include sensitive fields if explicitly requested (admin view)
        if include_sensitive:
            data.update({
                "is_admin": self._is_admin,
                "role": self._role,
                "failed_login_attempts": self._failed_login_attempts,
                "is_locked": self.is_account_locked(),
            })
        
        return data
    
    def update_profile(self, data: Dict[str, Any]):
        """SECURE: Controlled profile updates"""
        # Only allow safe fields to be updated
        allowed_fields = {'full_name', 'bio', 'website', 'avatar_url'}
        
        for key, value in data.items():
            if key in allowed_fields:
                # Use validator by setting attribute
                setattr(self, key, value)
        
        self.updated_at = datetime.utcnow()
    
    def __repr__(self):
        return f"<SecureUser(id={self.id}, username={self.username}, active={self.is_active})>"