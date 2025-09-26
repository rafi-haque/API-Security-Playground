"""
Vulnerable Authentication Endpoints
Intentionally insecure implementation for educational purposes
"""
from fastapi import APIRouter, Depends, HTTPException, status, Request, Response
from fastapi.security import HTTPAuthorizationCredentials
from pydantic import BaseModel
from sqlalchemy.orm import Session
from typing import Dict, Any

from src.shared.database import get_vulnerable_db
from src.vulnerable.services.auth_service import VulnerableAuthService
from src.shared.middleware.auth import create_auth_dependency, security

# Create router
router = APIRouter(tags=["authentication"])

# Create auth dependencies
auth_deps = create_auth_dependency(VulnerableAuthService, get_vulnerable_db)


# Request/Response Models
class UserRegistrationRequest(BaseModel):
    username: str
    email: str
    password: str
    full_name: str
    # VULNERABILITY: No field validation - accepts any additional fields
    
    class Config:
        extra = "allow"  # VULNERABILITY: Allows extra fields (mass assignment)


class LoginRequest(BaseModel):
    username: str
    password: str


class PasswordResetRequest(BaseModel):
    email: str


class PasswordResetConfirm(BaseModel):
    token: str
    new_password: str


class PasswordChangeRequest(BaseModel):
    current_password: str
    new_password: str


# Authentication Endpoints
@router.post("/register", status_code=status.HTTP_201_CREATED)
async def register_user(
    request: UserRegistrationRequest,
    db: Session = Depends(get_vulnerable_db)
) -> Dict[str, Any]:
    """
    VULNERABILITY: Mass assignment, no input validation, information disclosure
    """
    auth_service = VulnerableAuthService(db)
    
    # VULNERABILITY: Pass all request data including extra fields
    user_data = dict(request)
    
    result = auth_service.register_user(user_data)
    
    if not result.get("success"):
        # VULNERABILITY: Return detailed error information
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=result
        )
    
    return {
        "message": "User registered successfully",
        "user": result["user"],  # VULNERABILITY: Exposes sensitive user data
        "access_token": None  # Could auto-login (another vulnerability)
    }


@router.post("/login")
async def login_user(
    request: LoginRequest,
    http_request: Request,
    db: Session = Depends(get_vulnerable_db)
) -> Dict[str, Any]:
    """
    VULNERABILITY: No rate limiting, timing attacks, information disclosure
    """
    auth_service = VulnerableAuthService(db)
    
    # VULNERABILITY: No IP-based rate limiting
    client_ip = http_request.client.host if http_request.client else "unknown"
    
    result = auth_service.authenticate_user(
        request.username,
        request.password
    )
    
    if not result.get("success"):
        # VULNERABILITY: Detailed error responses
        if result.get("code") == "USER_NOT_FOUND":
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail=f"User '{request.username}' not found"
            )
        elif result.get("code") == "INVALID_PASSWORD":
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail={
                    "message": "Invalid password",
                    "failed_attempts": result.get("failed_attempts"),
                    "hint": "Account will be locked after 10 attempts"
                }
            )
        else:
            raise HTTPException(
                status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
                detail=result
            )
    
    return {
        "access_token": result["access_token"],
        "token_type": result["token_type"],
        "expires_in": result["expires_in"],
        "user": result["user"],  # VULNERABILITY: Exposes sensitive user data
        "session_token": result.get("session_token"),  # VULNERABILITY: Exposes session token
        "login_time": "2023-09-26T10:00:00Z"  # VULNERABILITY: Timing information
    }


@router.post("/logout")
async def logout_user(
    credentials: HTTPAuthorizationCredentials = Depends(security),
    db: Session = Depends(get_vulnerable_db)
) -> Dict[str, Any]:
    """
    VULNERABILITY: Doesn't actually invalidate tokens
    """
    auth_service = VulnerableAuthService(db)
    
    result = auth_service.logout_user(credentials.credentials)
    
    return {
        "message": result["message"],
        "note": result.get("note"),  # VULNERABILITY: Discloses that tokens remain valid
        "logged_out_at": "2023-09-26T10:05:00Z"
    }


@router.post("/password-reset/request")
async def request_password_reset(
    request: PasswordResetRequest,
    db: Session = Depends(get_vulnerable_db)
) -> Dict[str, Any]:
    """
    VULNERABILITY: Email enumeration, exposes reset tokens
    """
    auth_service = VulnerableAuthService(db)
    
    result = auth_service.reset_password_request(request.email)
    
    if not result.get("success"):
        # VULNERABILITY: Different responses reveal email existence
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=result["error"]
        )
    
    return {
        "message": result["message"],
        "reset_token": result.get("reset_token"),  # VULNERABILITY: Exposes reset token
        "expires_at": result.get("expires_at"),
        "email": request.email  # VULNERABILITY: Confirms email exists
    }


@router.post("/password-reset/confirm")
async def confirm_password_reset(
    request: PasswordResetConfirm,
    db: Session = Depends(get_vulnerable_db)
) -> Dict[str, Any]:
    """
    VULNERABILITY: No password validation, timing attacks
    """
    auth_service = VulnerableAuthService(db)
    
    result = auth_service.reset_password_confirm(
        request.token,
        request.new_password
    )
    
    if not result.get("success"):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=result["error"]
        )
    
    return {
        "message": result["message"],
        "reset_at": "2023-09-26T10:10:00Z"
    }


@router.post("/change-password")
async def change_password(
    request: PasswordChangeRequest,
    current_user = Depends(auth_deps["get_current_user"]),
    db: Session = Depends(get_vulnerable_db)
) -> Dict[str, Any]:
    """
    VULNERABILITY: No current password verification, weak validation
    """
    auth_service = VulnerableAuthService(db)
    
    # VULNERABILITY: Doesn't verify current password
    # In a real vulnerable app, this would just change the password
    
    if not current_user.check_password(request.current_password):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail={
                "error": "Current password is incorrect",
                "user_id": current_user.id,  # VULNERABILITY: Exposes user ID
                "failed_attempts": current_user.failed_login_attempts
            }
        )
    
    # VULNERABILITY: No password strength validation
    current_user.set_password(request.new_password)
    db.commit()
    
    return {
        "message": "Password changed successfully",
        "user": current_user.to_dict(),  # VULNERABILITY: Exposes user data
        "changed_at": "2023-09-26T10:15:00Z"
    }


@router.get("/profile")
async def get_user_profile(
    current_user = Depends(auth_deps["get_current_user"])
) -> Dict[str, Any]:
    """
    VULNERABILITY: Exposes sensitive user information
    """
    return {
        "user": current_user.to_dict(),  # VULNERABILITY: Exposes all user fields
        "session_info": {
            "last_login": current_user.last_login.isoformat() if current_user.last_login else None,
            "failed_attempts": current_user.failed_login_attempts,
            "account_locked": current_user.failed_login_attempts >= 10,
            "session_token": current_user.session_token  # VULNERABILITY: Exposes session token
        }
    }


@router.get("/verify-token")
async def verify_token(
    credentials: HTTPAuthorizationCredentials = Depends(security),
    db: Session = Depends(get_vulnerable_db)
) -> Dict[str, Any]:
    """
    VULNERABILITY: Exposes token validation details
    """
    auth_service = VulnerableAuthService(db)
    
    result = auth_service.verify_jwt_token(credentials.credentials)
    
    if not result or ("error" in result):
        # VULNERABILITY: Exposes detailed token errors
        return {
            "valid": False,
            "error": result.get("error") if result else "Invalid token",
            "expired": result.get("expired", False) if result else False,
            "token_details": str(credentials.credentials)[:20] + "..."  # Partial token exposure
        }
    
    return {
        "valid": True,
        "user_id": result["user_id"],
        "username": result["username"],
        "is_admin": result.get("is_admin", False),
        "role": result.get("role", "user"),
        "token_info": {
            "type": "JWT",
            "algorithm": "HS256",  # VULNERABILITY: Exposes algorithm
            "secret_hint": "weak-*****-123"  # VULNERABILITY: Hints at secret
        }
    }


@router.post("/elevate-privileges")
async def elevate_user_privileges(
    target_user_id: int,
    new_role: str,
    current_user = Depends(auth_deps["get_current_user"]),
    db: Session = Depends(get_vulnerable_db)
) -> Dict[str, Any]:
    """
    VULNERABILITY: No authorization check for privilege elevation
    """
    auth_service = VulnerableAuthService(db)
    
    # VULNERABILITY: Any authenticated user can elevate privileges
    result = auth_service.elevate_user_privileges(
        current_user.id,
        target_user_id,
        new_role
    )
    
    if not result.get("success"):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=result["error"]
        )
    
    return {
        "message": result["message"],
        "elevated_user": result["user"],
        "elevated_by": current_user.to_dict(),  # VULNERABILITY: Exposes who did the elevation
        "timestamp": "2023-09-26T10:20:00Z"
    }


# Debug endpoints (should never exist in production)
@router.get("/debug/users")
async def debug_list_users(
    db: Session = Depends(get_vulnerable_db)
) -> Dict[str, Any]:
    """
    VULNERABILITY: Debug endpoint exposes all users
    """
    from src.vulnerable.models.user import VulnerableUser as User
    
    users = db.query(User).all()
    
    return {
        "message": "Debug: All users",
        "total_users": len(users),
        "users": [user.to_dict() for user in users]  # VULNERABILITY: Exposes all user data
    }


@router.get("/debug/sessions")
async def debug_list_sessions(
    db: Session = Depends(get_vulnerable_db)
) -> Dict[str, Any]:
    """
    VULNERABILITY: Debug endpoint exposes active sessions
    """
    from src.vulnerable.models.user import VulnerableUser as User
    
    users_with_sessions = db.query(User).filter(User.session_token.isnot(None)).all()
    
    return {
        "message": "Debug: Active sessions",
        "active_sessions": len(users_with_sessions),
        "sessions": [
            {
                "user_id": user.id,
                "username": user.username,
                "session_token": user.session_token,  # VULNERABILITY: Exposes session tokens
                "last_login": user.last_login.isoformat() if user.last_login else None
            }
            for user in users_with_sessions
        ]
    }