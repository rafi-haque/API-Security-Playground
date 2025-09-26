"""
Vulnerable Authentication Service
Intentionally insecure implementation for educational purposes
"""
import hashlib
import time
from datetime import datetime, timedelta
from typing import Optional, Dict, Any

import jwt
from sqlalchemy.orm import Session

from src.vulnerable.models.user import VulnerableUser as User


class VulnerableAuthService:
    """Vulnerable authentication service with security flaws"""
    
    # VULNERABILITY: Weak JWT secret
    JWT_SECRET = "weak-secret-123"
    
    # VULNERABILITY: No algorithm specification (allows algorithm confusion)
    JWT_ALGORITHM = None  # Accepts any algorithm
    
    # VULNERABILITY: Long expiration time
    JWT_EXPIRATION_HOURS = 168  # 7 days - too long
    
    def __init__(self, db_session: Session):
        self.db = db_session
    
    def register_user(self, user_data: Dict[str, Any]) -> Dict[str, Any]:
        """VULNERABILITY: No password strength validation, mass assignment"""
        try:
            # VULNERABILITY: Mass assignment - accepts any fields
            user = User(**user_data)
            
            # VULNERABILITY: No password strength validation
            if 'password' in user_data:
                user.set_password(user_data['password'])  # Weak hashing
            
            self.db.add(user)
            self.db.commit()
            
            return {
                "success": True,
                "user": user.to_dict(),  # Exposes sensitive fields
                "message": "User registered successfully"
            }
            
        except Exception as e:
            self.db.rollback()
            # VULNERABILITY: Exposes internal error details
            return {
                "success": False,
                "error": str(e),
                "traceback": str(e.__traceback__)  # Information disclosure
            }
    
    def authenticate_user(self, username: str, password: str) -> Optional[Dict[str, Any]]:
        """VULNERABILITY: No rate limiting, timing attacks, information disclosure"""
        try:
            # VULNERABILITY: No rate limiting on login attempts
            user = self.db.query(User).filter(User.username == username).first()
            
            if not user:
                # VULNERABILITY: Different response time reveals user existence
                time.sleep(0.1)  # Artificial delay that's still detectable
                return {
                    "success": False,
                    "error": f"User '{username}' does not exist",  # Information disclosure
                    "code": "USER_NOT_FOUND"
                }
            
            # VULNERABILITY: Timing attack - password check happens immediately
            if not user.check_password(password):
                user.failed_login_attempts += 1
                self.db.commit()
                
                return {
                    "success": False,
                    "error": "Invalid password",
                    "failed_attempts": user.failed_login_attempts,  # Information disclosure
                    "code": "INVALID_PASSWORD"
                }
            
            # VULNERABILITY: No account lockout mechanism
            user.failed_login_attempts = 0
            user.last_login = datetime.utcnow()
            
            # VULNERABILITY: Weak session token generation
            session_token = self._generate_weak_session_token(user.id)
            user.session_token = session_token
            
            self.db.commit()
            
            # Generate JWT token
            jwt_token = self._generate_jwt_token(user)
            
            return {
                "success": True,
                "access_token": jwt_token,
                "token_type": "bearer",
                "expires_in": self.JWT_EXPIRATION_HOURS * 3600,
                "user": user.to_dict(),  # Exposes sensitive fields
                "session_token": session_token  # VULNERABILITY: Exposes session token
            }
            
        except Exception as e:
            # VULNERABILITY: Exposes internal errors
            return {
                "success": False,
                "error": str(e),
                "sql_state": getattr(e, 'orig', None)  # May expose SQL errors
            }
    
    def _generate_jwt_token(self, user: User) -> str:
        """VULNERABILITY: Weak JWT generation"""
        payload = {
            "sub": str(user.id),
            "username": user.username,
            "is_admin": user.is_admin,  # Sensitive info in JWT
            "role": user.role,          # Sensitive info in JWT
            "iat": datetime.utcnow(),
            "exp": datetime.utcnow() + timedelta(hours=self.JWT_EXPIRATION_HOURS)
        }
        
        # VULNERABILITY: Weak secret and no algorithm specification
        return jwt.encode(payload, self.JWT_SECRET, algorithm="HS256")
    
    def _generate_weak_session_token(self, user_id: int) -> str:
        """VULNERABILITY: Predictable session token generation"""
        # VULNERABILITY: Predictable token based on user ID and timestamp
        token_data = f"{user_id}_{int(time.time())}"
        return hashlib.md5(token_data.encode()).hexdigest()
    
    def verify_jwt_token(self, token: str) -> Optional[Dict[str, Any]]:
        """VULNERABILITY: Weak JWT verification"""
        try:
            # VULNERABILITY: No algorithm specification (algorithm confusion attack)
            payload = jwt.decode(token, self.JWT_SECRET, algorithms=["HS256", "none"])
            
            # VULNERABILITY: No token blacklist or revocation check
            user_id = int(payload.get("sub"))
            user = self.db.query(User).filter(User.id == user_id).first()
            
            if not user:
                return None
            
            # VULNERABILITY: No session validation
            return {
                "user_id": user_id,
                "username": payload.get("username"),
                "is_admin": payload.get("is_admin", False),
                "role": payload.get("role", "user"),
                "user": user
            }
            
        except jwt.ExpiredSignatureError:
            # VULNERABILITY: Exposes token expiration details
            return {"error": "Token has expired", "expired": True}
        except jwt.InvalidTokenError as e:
            # VULNERABILITY: Exposes token validation details
            return {"error": str(e), "invalid_token": True}
    
    def reset_password_request(self, email: str) -> Dict[str, Any]:
        """VULNERABILITY: Password reset enumeration and weak tokens"""
        user = self.db.query(User).filter(User.email == email).first()
        
        if not user:
            # VULNERABILITY: Different response reveals email existence
            return {
                "success": False,
                "error": f"No account found with email {email}",
                "code": "EMAIL_NOT_FOUND"
            }
        
        # VULNERABILITY: Weak reset token
        reset_token = user.generate_reset_token()
        self.db.commit()
        
        return {
            "success": True,
            "message": "Password reset token generated",
            "reset_token": reset_token,  # VULNERABILITY: Exposes reset token directly
            "expires_at": user.reset_token_expires.isoformat()
        }
    
    def reset_password_confirm(self, token: str, new_password: str) -> Dict[str, Any]:
        """VULNERABILITY: No password validation on reset"""
        user = self.db.query(User).filter(User.reset_token == token).first()
        
        if not user:
            return {"success": False, "error": "Invalid reset token"}
        
        if user.reset_token_expires < datetime.utcnow():
            return {"success": False, "error": "Reset token has expired"}
        
        # VULNERABILITY: No password strength validation on reset
        user.set_password(new_password)
        user.reset_token = None
        user.reset_token_expires = None
        
        self.db.commit()
        
        return {"success": True, "message": "Password reset successfully"}
    
    def logout_user(self, token: str) -> Dict[str, Any]:
        """VULNERABILITY: No actual token invalidation"""
        # VULNERABILITY: Doesn't actually invalidate the token
        # JWT tokens continue to work until expiration
        
        return {
            "success": True,
            "message": "Logged out successfully",
            "note": "Token remains valid until expiration"  # Vulnerability disclosure
        }
    
    def check_admin_access(self, user_id: int) -> bool:
        """VULNERABILITY: Simple admin check without proper validation"""
        user = self.db.query(User).filter(User.id == user_id).first()
        if not user:
            return False
        
        # VULNERABILITY: Simple check that can be bypassed
        return user.is_admin or user.role == "admin"
    
    def elevate_user_privileges(self, user_id: int, target_user_id: int, new_role: str) -> Dict[str, Any]:
        """VULNERABILITY: No authorization check for privilege elevation"""
        target_user = self.db.query(User).filter(User.id == target_user_id).first()
        
        if not target_user:
            return {"success": False, "error": "User not found"}
        
        # VULNERABILITY: No check if requesting user has permission to elevate privileges
        target_user.role = new_role
        if new_role == "admin":
            target_user.is_admin = True
        
        self.db.commit()
        
        return {
            "success": True,
            "message": f"User {target_user.username} elevated to {new_role}",
            "user": target_user.to_dict()
        }