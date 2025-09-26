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
from sqlalchemy import text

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
        """VULNERABILITY: SQL Injection, no rate limiting, timing attacks, information disclosure"""
        try:
            # VULNERABILITY: Raw SQL query construction - SQL INJECTION!
            raw_sql = f"""
                SELECT id, username, email, full_name, bio, website, avatar_url, 
                       is_admin, is_active, role, created_at, updated_at, last_login, 
                       failed_login_attempts, session_token, reset_token, password_hash
                FROM vulnerable_users 
                WHERE username = '{username}' AND password_hash = '{hashlib.md5(password.encode()).hexdigest()}'
            """
            
            # VULNERABILITY: Execute raw SQL with user input
            result = self.db.execute(text(raw_sql))
            user_row = result.fetchone()
            
            if not user_row:
                # VULNERABILITY: Different response time reveals user existence
                time.sleep(0.1)  # Artificial delay that's still detectable
                return {
                    "success": False,
                    "error": f"Invalid username or password",  # Information disclosure
                    "code": "INVALID_CREDENTIALS",
                    "debug_sql": raw_sql  # VULNERABILITY: Exposes SQL query
                }
            
            # Create user object from raw SQL result
            user_data = {
                "id": user_row[0],
                "username": user_row[1],
                "email": user_row[2],
                "full_name": user_row[3],
                "bio": user_row[4],
                "website": user_row[5],
                "avatar_url": user_row[6],
                "is_admin": bool(user_row[7]),
                "is_active": bool(user_row[8]),
                "role": user_row[9],
                "created_at": user_row[10],
                "updated_at": user_row[11],
                "last_login": user_row[12],
                "failed_login_attempts": user_row[13],
                "session_token": user_row[14],
                "reset_token": user_row[15]
            }
            
            # VULNERABILITY: Weak session token generation
            session_token = self._generate_weak_session_token(user_data["id"])
            
            # Update session token in database (vulnerable raw SQL again)
            update_sql = f"UPDATE vulnerable_users SET session_token = '{session_token}', last_login = datetime('now') WHERE id = {user_data['id']}"
            self.db.execute(text(update_sql))
            self.db.commit()
            
            # Generate JWT token
            jwt_token = self._generate_jwt_token_from_data(user_data)
            
            return {
                "success": True,
                "access_token": jwt_token,
                "token_type": "bearer",
                "expires_in": self.JWT_EXPIRATION_HOURS * 3600,
                "user": user_data,  # Exposes sensitive fields
                "session_token": session_token,  # VULNERABILITY: Exposes session token
                "login_time": "2023-09-26T10:00:00Z"  # Static time for consistency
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
    
    def _generate_jwt_token_from_data(self, user_data: Dict[str, Any]) -> str:
        """VULNERABILITY: Weak JWT generation from user data"""
        payload = {
            "sub": str(user_data["id"]),
            "username": user_data["username"],
            "is_admin": user_data["is_admin"],  # Sensitive info in JWT
            "role": user_data["role"],          # Sensitive info in JWT
            "iat": int(time.time()),
            "exp": int(time.time()) + (self.JWT_EXPIRATION_HOURS * 3600)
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