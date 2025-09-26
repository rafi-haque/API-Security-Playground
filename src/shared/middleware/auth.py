"""
Shared Authorization Middleware
Reusable middleware for both vulnerable and secure versions
"""
from functools import wraps
from typing import Optional, Callable, Any
from fastapi import HTTPException, Depends, status
from fastapi.security import HTTPBearer, HTTPAuthorizationCredentials
from sqlalchemy.orm import Session


security = HTTPBearer()


class AuthMiddleware:
    """Shared authentication middleware"""
    
    def __init__(self, auth_service_class, get_db_func: Callable):
        self.auth_service_class = auth_service_class
        self.get_db = get_db_func
    
    def get_current_user(self, 
                        credentials: HTTPAuthorizationCredentials = Depends(security),
                        db: Session = None):
        """Extract current user from JWT token"""
        if db is None:
            db = next(self.get_db())
        
        try:
            auth_service = self.auth_service_class(db)
            token_data = auth_service.verify_jwt_token(credentials.credentials)
            
            if not token_data or 'user' not in token_data:
                raise HTTPException(
                    status_code=status.HTTP_401_UNAUTHORIZED,
                    detail="Invalid authentication credentials",
                    headers={"WWW-Authenticate": "Bearer"},
                )
            
            return token_data['user']
            
        except Exception as e:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Invalid authentication credentials",
                headers={"WWW-Authenticate": "Bearer"},
            )
    
    def get_current_active_user(self,
                               current_user = None,
                               db: Session = None):
        """Ensure user is active"""
        if current_user is None:
            current_user = self.get_current_user(db=db)
        
        if not current_user.is_active:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Inactive user"
            )
        
        return current_user
    
    def require_admin(self,
                     current_user = None,
                     db: Session = None):
        """Require admin privileges"""
        if current_user is None:
            current_user = self.get_current_active_user(db=db)
        
        # Check admin status (implementation differs between vulnerable/secure)
        if hasattr(current_user, 'can_perform_admin_action'):
            # Secure version
            if not current_user.can_perform_admin_action():
                raise HTTPException(
                    status_code=status.HTTP_403_FORBIDDEN,
                    detail="Admin privileges required"
                )
        else:
            # Vulnerable version
            if not (current_user.is_admin or current_user.role == "admin"):
                raise HTTPException(
                    status_code=status.HTTP_403_FORBIDDEN,
                    detail="Admin privileges required"
                )
        
        return current_user
    
    def optional_auth(self,
                     credentials: Optional[HTTPAuthorizationCredentials] = Depends(security),
                     db: Session = None):
        """Optional authentication - returns None if no token provided"""
        if not credentials:
            return None
        
        try:
            return self.get_current_user(credentials, db)
        except HTTPException:
            return None


def create_auth_dependency(auth_service_class, get_db_func):
    """Factory function to create auth dependencies for specific implementations"""
    middleware = AuthMiddleware(auth_service_class, get_db_func)
    
    def get_current_user(credentials: HTTPAuthorizationCredentials = Depends(security),
                        db: Session = Depends(get_db_func)):
        return middleware.get_current_user(credentials, db)
    
    def get_current_active_user(current_user = Depends(get_current_user)):
        return middleware.get_current_active_user(current_user)
    
    def require_admin(current_user = Depends(get_current_active_user)):
        return middleware.require_admin(current_user)
    
    def optional_auth(credentials: Optional[HTTPAuthorizationCredentials] = Depends(security),
                     db: Session = Depends(get_db_func)):
        return middleware.optional_auth(credentials, db)
    
    return {
        'get_current_user': get_current_user,
        'get_current_active_user': get_current_active_user,
        'require_admin': require_admin,
        'optional_auth': optional_auth
    }


# Decorators for route protection
def require_auth(auth_dependency):
    """Decorator to require authentication"""
    def decorator(func):
        @wraps(func)
        async def wrapper(*args, **kwargs):
            # The auth dependency will be injected by FastAPI
            return await func(*args, **kwargs)
        return wrapper
    return decorator


def require_admin_auth(admin_dependency):
    """Decorator to require admin authentication"""
    def decorator(func):
        @wraps(func)
        async def wrapper(*args, **kwargs):
            # The admin dependency will be injected by FastAPI
            return await func(*args, **kwargs)
        return wrapper
    return decorator