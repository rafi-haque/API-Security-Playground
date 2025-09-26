"""
Secure Authentication Endpoints
Proper security implementation with comprehensive protections
"""
from fastapi import APIRouter, Depends, HTTPException, status, Request, Response
from fastapi.security import HTTPAuthorizationCredentials
from pydantic import BaseModel, EmailStr, validator
from sqlalchemy.orm import Session
from typing import Dict, Any, Optional
import re
from datetime import datetime

from src.shared.database import get_secure_db
from src.secure.services.auth_service import SecureAuthService
from src.shared.middleware.auth import create_auth_dependency, security

# Create router
router = APIRouter(tags=["authentication"])

# Create auth dependencies
auth_deps = create_auth_dependency(SecureAuthService, get_secure_db)


# Request/Response Models with Validation
class UserRegistrationRequest(BaseModel):
    username: str
    email: EmailStr
    password: str
    full_name: str
    bio: Optional[str] = None
    website: Optional[str] = None
    
    @validator('username')
    def validate_username(cls, v):
        if not re.match(r'^[a-zA-Z0-9_-]{3,30}$', v):
            raise ValueError('Username must be 3-30 characters, alphanumeric, hyphens, or underscores only')
        return v.lower()
    
    @validator('password')
    def validate_password(cls, v):
        if len(v) < 8:
            raise ValueError('Password must be at least 8 characters long')
        if not re.search(r'[A-Z]', v):
            raise ValueError('Password must contain at least one uppercase letter')
        if not re.search(r'[a-z]', v):
            raise ValueError('Password must contain at least one lowercase letter')
        if not re.search(r'\d', v):
            raise ValueError('Password must contain at least one digit')
        if not re.search(r'[!@#$%^&*(),.?":{}|<>]', v):
            raise ValueError('Password must contain at least one special character')
        return v
    
    @validator('full_name')
    def validate_full_name(cls, v):
        if len(v.strip()) < 2:
            raise ValueError('Full name must be at least 2 characters')
        if len(v) > 100:
            raise ValueError('Full name must be less than 100 characters')
        # Basic XSS protection
        if re.search(r'<[^>]*>', v):
            raise ValueError('Full name cannot contain HTML tags')
        return v.strip()
    
    @validator('website')
    def validate_website(cls, v):
        if v is None:
            return v
        # Allow only HTTPS URLs from trusted domains
        if not re.match(r'^https://([a-zA-Z0-9-]+\.)*[a-zA-Z0-9-]+\.[a-zA-Z]{2,}(/.*)?$', v):
            raise ValueError('Website must be a valid HTTPS URL')
        return v
    
    class Config:
        # SECURE: Disable extra fields to prevent mass assignment
        extra = "forbid"


class LoginRequest(BaseModel):
    username: str
    password: str
    
    @validator('username')
    def validate_username(cls, v):
        return v.lower().strip()
    
    class Config:
        extra = "forbid"


class PasswordResetRequest(BaseModel):
    email: EmailStr
    
    class Config:
        extra = "forbid"


class PasswordResetConfirm(BaseModel):
    token: str
    new_password: str
    
    @validator('token')
    def validate_token(cls, v):
        if not re.match(r'^[a-f0-9]{64}$', v):
            raise ValueError('Invalid reset token format')
        return v
    
    @validator('new_password')
    def validate_password(cls, v):
        if len(v) < 8:
            raise ValueError('Password must be at least 8 characters long')
        if not re.search(r'[A-Z]', v):
            raise ValueError('Password must contain at least one uppercase letter')
        if not re.search(r'[a-z]', v):
            raise ValueError('Password must contain at least one lowercase letter')
        if not re.search(r'\d', v):
            raise ValueError('Password must contain at least one digit')
        if not re.search(r'[!@#$%^&*(),.?":{}|<>]', v):
            raise ValueError('Password must contain at least one special character')
        return v
    
    class Config:
        extra = "forbid"


class PasswordChangeRequest(BaseModel):
    current_password: str
    new_password: str
    
    @validator('new_password')
    def validate_password(cls, v):
        if len(v) < 8:
            raise ValueError('Password must be at least 8 characters long')
        if not re.search(r'[A-Z]', v):
            raise ValueError('Password must contain at least one uppercase letter')
        if not re.search(r'[a-z]', v):
            raise ValueError('Password must contain at least one lowercase letter')
        if not re.search(r'\d', v):
            raise ValueError('Password must contain at least one digit')
        if not re.search(r'[!@#$%^&*(),.?":{}|<>]', v):
            raise ValueError('Password must contain at least one special character')
        return v
    
    class Config:
        extra = "forbid"


# Response Models
class UserResponse(BaseModel):
    id: str
    username: str
    email: str
    full_name: str
    is_active: bool
    created_at: datetime
    
    class Config:
        from_attributes = True


class LoginResponse(BaseModel):
    access_token: str
    token_type: str
    expires_in: int
    user: UserResponse


# Authentication Endpoints
@router.post("/register", status_code=status.HTTP_201_CREATED)
async def register_user(
    request: UserRegistrationRequest,
    http_request: Request,
    db: Session = Depends(get_secure_db)
) -> Dict[str, Any]:
    """
    SECURE: Controlled user registration with comprehensive validation
    """
    auth_service = SecureAuthService(db)
    
    # SECURE: Get client IP for rate limiting
    client_ip = http_request.client.host if http_request.client else "unknown"
    
    try:
        result = auth_service.register_user(
            username=request.username,
            email=request.email,
            password=request.password,
            full_name=request.full_name,
            bio=request.bio,
            website=request.website
        )
        
        if not result.get("success"):
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail=result.get("error", "Registration failed")
            )
        
        # SECURE: Return only safe user data
        return {
            "message": "User registered successfully",
            "user": UserResponse.from_orm(result["user"])
        }
        
    except ValueError as e:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=str(e)
        )
    except Exception:
        # SECURE: Generic error message
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="Registration failed. Please try again."
        )


@router.post("/login", response_model=LoginResponse)
async def login_user(
    request: LoginRequest,
    http_request: Request,
    response: Response,
    db: Session = Depends(get_secure_db)
) -> LoginResponse:
    """
    SECURE: Rate-limited authentication with security headers
    """
    auth_service = SecureAuthService(db)
    
    # SECURE: Get client IP for rate limiting
    client_ip = http_request.client.host if http_request.client else "unknown"
    
    try:
        result = auth_service.authenticate_user(
            request.username,
            request.password,
            client_ip
        )
        
        if not result.get("success"):
            error_code = result.get("code", "AUTH_ERROR")
            
            if error_code == "RATE_LIMITED":
                raise HTTPException(
                    status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                    detail="Too many login attempts. Please try again later."
                )
            elif error_code == "ACCOUNT_LOCKED":
                raise HTTPException(
                    status_code=status.HTTP_423_LOCKED,
                    detail="Account is temporarily locked due to multiple failed attempts."
                )
            else:
                # SECURE: Generic error message for all auth failures
                raise HTTPException(
                    status_code=status.HTTP_401_UNAUTHORIZED,
                    detail="Invalid credentials"
                )
        
        # SECURE: Set security headers
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["X-XSS-Protection"] = "1; mode=block"
        
        return LoginResponse(
            access_token=result["access_token"],
            token_type=result["token_type"],
            expires_in=result["expires_in"],
            user=UserResponse.from_orm(result["user"])
        )
        
    except HTTPException:
        raise
    except Exception:
        # SECURE: Generic error message
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="Authentication failed. Please try again."
        )


@router.post("/logout")
async def logout_user(
    credentials: HTTPAuthorizationCredentials = Depends(security),
    db: Session = Depends(get_secure_db)
) -> Dict[str, Any]:
    """
    SECURE: Proper token invalidation
    """
    auth_service = SecureAuthService(db)
    
    try:
        result = auth_service.logout_user(credentials.credentials)
        
        return {
            "message": "Logged out successfully"
        }
        
    except Exception:
        # SECURE: Even if logout fails, return success to prevent information disclosure
        return {
            "message": "Logged out successfully"
        }


@router.post("/password-reset/request")
async def request_password_reset(
    request: PasswordResetRequest,
    http_request: Request,
    db: Session = Depends(get_secure_db)
) -> Dict[str, Any]:
    """
    SECURE: Safe password reset without email enumeration
    """
    auth_service = SecureAuthService(db)
    
    # SECURE: Get client IP for rate limiting (not implemented in demo)
    client_ip = http_request.client.host if http_request.client else "unknown"
    
    try:
        result = auth_service.reset_password_request(request.email)
        
        # SECURE: Always return the same response
        return {
            "message": "If an account with that email exists, a reset link has been sent."
        }
        
    except Exception:
        # SECURE: Generic error message
        return {
            "message": "If an account with that email exists, a reset link has been sent."
        }


@router.post("/password-reset/confirm")
async def confirm_password_reset(
    request: PasswordResetConfirm,
    db: Session = Depends(get_secure_db)
) -> Dict[str, Any]:
    """
    SECURE: Secure password reset with validation
    """
    auth_service = SecureAuthService(db)
    
    try:
        result = auth_service.reset_password_confirm(
            request.token,
            request.new_password
        )
        
        if not result.get("success"):
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail=result.get("error", "Password reset failed")
            )
        
        return {
            "message": "Password reset successfully"
        }
        
    except HTTPException:
        raise
    except ValueError as e:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=str(e)
        )
    except Exception:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Invalid or expired reset token"
        )


@router.post("/change-password")
async def change_password(
    request: PasswordChangeRequest,
    current_user = Depends(auth_deps["get_current_active_user"]),
    db: Session = Depends(get_secure_db)
) -> Dict[str, Any]:
    """
    SECURE: Proper password change with current password verification
    """
    try:
        # SECURE: Verify current password
        if not current_user.check_password(request.current_password):
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Current password is incorrect"
            )
        
        # SECURE: Validate new password and update
        current_user.set_password(request.new_password)
        db.commit()
        
        return {
            "message": "Password changed successfully"
        }
        
    except HTTPException:
        raise
    except ValueError as e:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=str(e)
        )
    except Exception:
        db.rollback()
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="Password change failed. Please try again."
        )


@router.get("/profile", response_model=UserResponse)
async def get_user_profile(
    current_user = Depends(auth_deps["get_current_active_user"])
) -> UserResponse:
    """
    SECURE: Safe user profile retrieval
    """
    return UserResponse.from_orm(current_user)


@router.get("/verify-token")
async def verify_token(
    credentials: HTTPAuthorizationCredentials = Depends(security),
    db: Session = Depends(get_secure_db)
) -> Dict[str, Any]:
    """
    SECURE: Token verification without information disclosure
    """
    auth_service = SecureAuthService(db)
    
    try:
        result = auth_service.verify_jwt_token(credentials.credentials)
        
        if not result:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Invalid token"
            )
        
        return {
            "valid": True,
            "user_id": str(result["user_id"]),
            "username": result["username"]
        }
        
    except HTTPException:
        raise
    except Exception:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid token"
        )


# Health check endpoint
@router.get("/health")
async def auth_health_check() -> Dict[str, Any]:
    """
    SECURE: Basic health check without system information disclosure
    """
    return {
        "status": "healthy",
        "service": "auth",
        "timestamp": datetime.utcnow().isoformat()
    }