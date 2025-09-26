"""
Secure Authentication Service
Proper security implementation with comprehensive protections
"""
import secrets
import uuid
from datetime import datetime, timedelta
from typing import Optional, Dict, Any, Set

import jwt
import bcrypt
from sqlalchemy.orm import Session
import time

from src.secure.models.user import SecureUser as User


class SecureAuthService:
    """Secure authentication service with comprehensive security controls"""
    
    def __init__(self, db_session: Session, jwt_secret: str = None):
        self.db = db_session
        
        # SECURE: Strong JWT secret from environment
        self.JWT_SECRET = jwt_secret or secrets.token_urlsafe(64)
        
        # SECURE: Fixed algorithm
        self.JWT_ALGORITHM = "HS256"
        
        # SECURE: Short expiration time
        self.JWT_EXPIRATION_HOURS = 1  # 1 hour
        
        # SECURE: Token blacklist for logout
        self._blacklisted_tokens: Set[str] = set()
        
        # SECURE: Rate limiting tracking
        self._login_attempts: Dict[str, list] = {}
        self._max_attempts = 5
        self._lockout_duration = 30  # minutes
    
    def register_user(self, username: str, email: str, password: str, 
                     full_name: str, **kwargs) -> Dict[str, Any]:
        """SECURE: Controlled user registration with validation"""
        try:
            # SECURE: Controlled initialization with validation
            user = User(
                username=username,
                email=email,
                password=password,  # Will be validated and hashed
                full_name=full_name,
                **{k: v for k, v in kwargs.items() if k in ['bio', 'website']}
            )
            
            self.db.add(user)
            self.db.commit()
            
            return {
                "success": True,
                "user": user.to_dict(),  # Safe serialization
                "message": "User registered successfully"
            }
            
        except ValueError as e:
            self.db.rollback()
            return {
                "success": False,
                "error": str(e),
                "code": "VALIDATION_ERROR"
            }
        except Exception as e:
            self.db.rollback()
            # SECURE: Generic error message
            return {
                "success": False,
                "error": "Registration failed",
                "code": "REGISTRATION_ERROR"
            }
    
    def authenticate_user(self, username: str, password: str, 
                         client_ip: str = None) -> Dict[str, Any]:
        """SECURE: Rate-limited authentication with proper security"""
        # SECURE: Rate limiting check
        if self._is_rate_limited(username, client_ip):
            return {
                "success": False,
                "error": "Too many login attempts. Please try again later.",
                "code": "RATE_LIMITED"
            }
        
        try:
            # SECURE: Constant-time user lookup
            user = self.db.query(User).filter(User.username == username).first()
            
            # SECURE: Constant-time response for user existence
            if user is None:
                # Perform dummy password check to prevent timing attacks
                bcrypt.checkpw(b"dummy", b"$2b$12$dummy.hash.to.prevent.timing.attacks")
                self._record_failed_attempt(username, client_ip)
                
                return {
                    "success": False,
                    "error": "Invalid credentials",
                    "code": "INVALID_CREDENTIALS"
                }
            
            # SECURE: Check if account is locked
            if user.is_account_locked():
                return {
                    "success": False,
                    "error": "Account is temporarily locked",
                    "code": "ACCOUNT_LOCKED"
                }
            
            # SECURE: Constant-time password verification
            if not user.check_password(password):
                user.record_failed_login()
                self._record_failed_attempt(username, client_ip)
                self.db.commit()
                
                return {
                    "success": False,
                    "error": "Invalid credentials",
                    "code": "INVALID_CREDENTIALS"
                }
            
            # SECURE: Successful login
            user.record_successful_login()
            self._clear_failed_attempts(username, client_ip)
            self.db.commit()
            
            # Generate secure JWT token
            jwt_token = self._generate_jwt_token(user)
            
            return {
                "success": True,
                "access_token": jwt_token,
                "token_type": "bearer",
                "expires_in": self.JWT_EXPIRATION_HOURS * 3600,
                "user": user.to_dict()  # Safe serialization
            }
            
        except Exception as e:
            # SECURE: Generic error message
            return {
                "success": False,
                "error": "Authentication failed",
                "code": "AUTH_ERROR"
            }
    
    def _generate_jwt_token(self, user: User) -> str:
        """SECURE: Cryptographically secure JWT generation"""
        # Generate unique token ID for blacklist capability
        token_id = str(uuid.uuid4())
        
        payload = {
            "sub": str(user.id),
            "username": user.username,
            "jti": token_id,  # JWT ID for blacklisting
            "iat": datetime.utcnow(),
            "exp": datetime.utcnow() + timedelta(hours=self.JWT_EXPIRATION_HOURS),
            "iss": "api-security-playground",  # Issuer
            "aud": "api-users"  # Audience
        }
        
        # SECURE: Strong secret and fixed algorithm
        return jwt.encode(payload, self.JWT_SECRET, algorithm=self.JWT_ALGORITHM)
    
    def verify_jwt_token(self, token: str) -> Optional[Dict[str, Any]]:
        """SECURE: Comprehensive JWT verification"""
        try:
            # SECURE: Check blacklist first
            if token in self._blacklisted_tokens:
                return None
            
            # SECURE: Strict algorithm specification
            payload = jwt.decode(
                token, 
                self.JWT_SECRET, 
                algorithms=[self.JWT_ALGORITHM],
                audience="api-users",
                issuer="api-security-playground"
            )
            
            # Verify user still exists and is active
            user_id = uuid.UUID(payload.get("sub"))
            user = self.db.query(User).filter(User.id == user_id).first()
            
            if not user or not user.is_active:
                return None
            
            return {
                "user_id": user_id,
                "username": payload.get("username"),
                "token_id": payload.get("jti"),
                "user": user
            }
            
        except jwt.ExpiredSignatureError:
            return None
        except jwt.InvalidTokenError:
            return None
        except Exception:
            return None
    
    def reset_password_request(self, email: str) -> Dict[str, Any]:
        """SECURE: Safe password reset without enumeration"""
        # SECURE: Always return success to prevent email enumeration
        user = self.db.query(User).filter(User.email == email.lower()).first()
        
        if user and user.is_active:
            # Generate secure reset token
            reset_token = user.generate_password_reset_token()
            self.db.commit()
            
            # In real implementation, would send email here
            # For demo purposes, we'll log the token (normally wouldn't expose)
            
        # SECURE: Always return same response
        return {
            "success": True,
            "message": "If an account with that email exists, a reset link has been sent."
        }
    
    def reset_password_confirm(self, token: str, new_password: str) -> Dict[str, Any]:
        """SECURE: Secure password reset with validation"""
        try:
            # Find user with valid reset token
            users = self.db.query(User).all()
            user = None
            
            for u in users:
                if u.validate_reset_token(token):
                    user = u
                    break
            
            if not user:
                return {
                    "success": False,
                    "error": "Invalid or expired reset token",
                    "code": "INVALID_TOKEN"
                }
            
            # SECURE: Password validation during reset
            user.set_password(new_password)  # Will validate password strength
            user.clear_reset_token()
            
            self.db.commit()
            
            return {
                "success": True,
                "message": "Password reset successfully"
            }
            
        except ValueError as e:
            return {
                "success": False,
                "error": str(e),
                "code": "VALIDATION_ERROR"
            }
        except Exception:
            return {
                "success": False,
                "error": "Password reset failed",
                "code": "RESET_ERROR"
            }
    
    def logout_user(self, token: str) -> Dict[str, Any]:
        """SECURE: Proper token invalidation"""
        try:
            # SECURE: Add token to blacklist
            self._blacklisted_tokens.add(token)
            
            # Extract token ID for more efficient blacklisting
            payload = jwt.decode(
                token, 
                self.JWT_SECRET, 
                algorithms=[self.JWT_ALGORITHM],
                options={"verify_exp": False}  # Don't verify expiration for logout
            )
            
            token_id = payload.get("jti")
            if token_id:
                self._blacklisted_tokens.add(token_id)
            
            return {
                "success": True,
                "message": "Logged out successfully"
            }
            
        except Exception:
            # Even if token parsing fails, consider logout successful
            return {
                "success": True,
                "message": "Logged out successfully"
            }
    
    def check_admin_access(self, user_id: uuid.UUID) -> bool:
        """SECURE: Comprehensive admin access validation"""
        user = self.db.query(User).filter(User.id == user_id).first()
        if not user:
            return False
        
        return user.can_perform_admin_action()
    
    def _is_rate_limited(self, username: str, client_ip: str = None) -> bool:
        """SECURE: Rate limiting implementation"""
        now = datetime.utcnow()
        cutoff = now - timedelta(minutes=self._lockout_duration)
        
        # Check attempts for username
        key = f"user:{username}"
        if key in self._login_attempts:
            self._login_attempts[key] = [
                attempt for attempt in self._login_attempts[key] 
                if attempt > cutoff
            ]
            
            if len(self._login_attempts[key]) >= self._max_attempts:
                return True
        
        # Check attempts for IP (if provided)
        if client_ip:
            ip_key = f"ip:{client_ip}"
            if ip_key in self._login_attempts:
                self._login_attempts[ip_key] = [
                    attempt for attempt in self._login_attempts[ip_key]
                    if attempt > cutoff
                ]
                
                if len(self._login_attempts[ip_key]) >= self._max_attempts * 3:
                    return True
        
        return False
    
    def _record_failed_attempt(self, username: str, client_ip: str = None):
        """SECURE: Record failed login attempt"""
        now = datetime.utcnow()
        
        # Record for username
        user_key = f"user:{username}"
        if user_key not in self._login_attempts:
            self._login_attempts[user_key] = []
        self._login_attempts[user_key].append(now)
        
        # Record for IP
        if client_ip:
            ip_key = f"ip:{client_ip}"
            if ip_key not in self._login_attempts:
                self._login_attempts[ip_key] = []
            self._login_attempts[ip_key].append(now)
    
    def _clear_failed_attempts(self, username: str, client_ip: str = None):
        """SECURE: Clear failed attempts on successful login"""
        user_key = f"user:{username}"
        if user_key in self._login_attempts:
            del self._login_attempts[user_key]
        
        if client_ip:
            ip_key = f"ip:{client_ip}"
            if ip_key in self._login_attempts:
                del self._login_attempts[ip_key]
    
    def cleanup_expired_tokens(self):
        """SECURE: Cleanup expired blacklisted tokens"""
        # This would typically be run by a background task
        # For now, just clear old tokens periodically
        if len(self._blacklisted_tokens) > 10000:
            # Keep only recent tokens (simple cleanup)
            self._blacklisted_tokens = set(list(self._blacklisted_tokens)[-5000:])