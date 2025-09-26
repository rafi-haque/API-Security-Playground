"""
Vulnerable User Model
Intentionally insecure implementation for educational purposes
"""
from datetime import datetime
from typing import Optional, List

from sqlalchemy import Column, Integer, String, Boolean, DateTime, Text
from sqlalchemy.orm import relationship

from src.shared.database import Base


class VulnerableUser(Base):
    """Vulnerable User model with security flaws"""
    __tablename__ = "vulnerable_users"
    
    # VULNERABILITY: Sequential integer IDs (predictable, enumerable)
    id = Column(Integer, primary_key=True, index=True, autoincrement=True)
    
    # VULNERABILITY: No length limits on input fields
    username = Column(String, unique=True, index=True)  # No length limit
    email = Column(String, unique=True, index=True)     # No length limit
    full_name = Column(String)                          # No length limit
    
    # VULNERABILITY: Password stored as plain hash without proper validation
    password_hash = Column(String)  # Weak hashing, no validation
    
    # VULNERABILITY: Sensitive fields exposed
    is_admin = Column(Boolean, default=False)           # Mass assignment target
    is_active = Column(Boolean, default=True)
    role = Column(String, default="user")               # Mass assignment target
    
    # VULNERABILITY: No input validation on user-controlled fields
    bio = Column(Text)                                  # XSS storage
    website = Column(String)                            # SSRF target
    avatar_url = Column(String)                         # SSRF target
    
    # VULNERABILITY: Sensitive internal fields exposed
    created_at = Column(DateTime, default=datetime.utcnow)
    updated_at = Column(DateTime, default=datetime.utcnow, onupdate=datetime.utcnow)
    last_login = Column(DateTime)
    failed_login_attempts = Column(Integer, default=0)  # Exposed counter
    
    # VULNERABILITY: Weak session management
    session_token = Column(String)                      # Predictable tokens
    reset_token = Column(String)                        # Weak reset tokens
    reset_token_expires = Column(DateTime)
    
    # Relationships - VULNERABILITY: No proper ownership validation
    tasks = relationship("VulnerableTask", back_populates="owner", cascade="all, delete-orphan")
    
    def __init__(self, **kwargs):
        """VULNERABILITY: Mass assignment - accepts any keyword arguments"""
        for key, value in kwargs.items():
            if hasattr(self, key):
                setattr(self, key, value)
    
    def to_dict(self):
        """VULNERABILITY: Exposes all fields including sensitive ones"""
        return {
            "id": self.id,
            "username": self.username,
            "email": self.email,
            "full_name": self.full_name,
            "bio": self.bio,                           # XSS risk
            "website": self.website,                   # SSRF risk
            "avatar_url": self.avatar_url,             # SSRF risk
            "is_admin": self.is_admin,                 # Sensitive field exposed
            "is_active": self.is_active,
            "role": self.role,                         # Sensitive field exposed
            "created_at": self.created_at.isoformat() if self.created_at else None,
            "updated_at": self.updated_at.isoformat() if self.updated_at else None,
            "last_login": self.last_login.isoformat() if self.last_login else None,
            "failed_login_attempts": self.failed_login_attempts,  # Information disclosure
            "session_token": self.session_token,       # CRITICAL: Exposes session token
            "reset_token": self.reset_token,           # CRITICAL: Exposes reset token
        }
    
    def update_from_dict(self, data: dict):
        """VULNERABILITY: Mass assignment - updates any provided field"""
        for key, value in data.items():
            if hasattr(self, key):
                # No validation or filtering
                setattr(self, key, value)
        self.updated_at = datetime.utcnow()
    
    def check_password(self, password: str) -> bool:
        """VULNERABILITY: Weak password comparison"""
        # Simplified comparison - real implementation would use bcrypt
        import hashlib
        input_hash = hashlib.md5(password.encode()).hexdigest()
        return self.password_hash == input_hash  # Timing attack vulnerable
    
    def set_password(self, password: str):
        """VULNERABILITY: Weak password hashing"""
        # VULNERABILITY: No password strength validation
        # VULNERABILITY: Weak hashing (just example - real app would use bcrypt)
        import hashlib
        self.password_hash = hashlib.md5(password.encode()).hexdigest()  # Weak MD5
    
    def is_admin_user(self) -> bool:
        """VULNERABILITY: Simple admin check without proper validation"""
        return self.is_admin or self.role == "admin"
    
    def generate_reset_token(self) -> str:
        """VULNERABILITY: Predictable reset tokens"""
        import hashlib
        import time
        
        # VULNERABILITY: Predictable token generation
        token_data = f"{self.id}_{self.email}_{time.time()}"
        self.reset_token = hashlib.md5(token_data.encode()).hexdigest()
        
        # VULNERABILITY: Long expiration time
        from datetime import timedelta
        self.reset_token_expires = datetime.utcnow() + timedelta(hours=24)  # Too long
        
        return self.reset_token
    
    def __repr__(self):
        return f"<VulnerableUser(id={self.id}, username={self.username}, admin={self.is_admin})>"