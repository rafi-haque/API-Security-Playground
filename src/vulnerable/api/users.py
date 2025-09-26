"""
Vulnerable User Endpoints
Intentionally insecure implementation for educational purposes
"""
import requests
from fastapi import APIRouter, Depends, HTTPException, status, UploadFile, File
from pydantic import BaseModel
from sqlalchemy.orm import Session
from typing import Dict, Any, Optional, List
import json
import os

from src.shared.database import get_vulnerable_db
from src.vulnerable.services.auth_service import VulnerableAuthService
from src.vulnerable.models.user import VulnerableUser as User
from src.shared.middleware.auth import create_auth_dependency

# Create router
router = APIRouter(tags=["users"])

# Create auth dependencies
auth_deps = create_auth_dependency(VulnerableAuthService, get_vulnerable_db)


# Request/Response Models
class UserUpdateRequest(BaseModel):
    # VULNERABILITY: No field validation - accepts any fields
    class Config:
        extra = "allow"  # VULNERABILITY: Mass assignment


class AvatarImportRequest(BaseModel):
    avatar_url: str  # VULNERABILITY: No URL validation (SSRF)


class UserSearchRequest(BaseModel):
    query: str
    limit: Optional[int] = 10


# User Profile Endpoints
@router.get("/profile")
async def get_current_user_profile(
    current_user = Depends(auth_deps["get_current_user"])
) -> Dict[str, Any]:
    """
    VULNERABILITY: Exposes sensitive user information
    """
    return {
        "user": current_user.to_dict(),  # VULNERABILITY: Exposes all fields including sensitive ones
        "profile_complete": bool(current_user.full_name and current_user.bio),
        "account_status": {
            "is_active": current_user.is_active,
            "is_admin": current_user.is_admin,
            "role": current_user.role,
            "failed_login_attempts": current_user.failed_login_attempts,  # VULNERABILITY
            "session_token": current_user.session_token  # VULNERABILITY: Exposes session token
        }
    }


@router.put("/profile")
async def update_current_user_profile(
    request: UserUpdateRequest,
    current_user = Depends(auth_deps["get_current_user"]),
    db: Session = Depends(get_vulnerable_db)
) -> Dict[str, Any]:
    """
    VULNERABILITY: Mass assignment allows updating any field
    """
    try:
        # VULNERABILITY: Mass assignment - accepts any fields from request
        update_data = dict(request)
        
        # Update all provided fields without validation
        for field, value in update_data.items():
            if hasattr(current_user, field):
                # VULNERABILITY: No validation of what fields can be updated
                setattr(current_user, field, value)
        
        db.commit()
        
        return {
            "message": "Profile updated successfully",
            "user": current_user.to_dict(),  # VULNERABILITY: Exposes all fields
            "updated_fields": list(update_data.keys())  # VULNERABILITY: Shows what was updated
        }
        
    except Exception as e:
        db.rollback()
        # VULNERABILITY: Exposes internal error details
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail={
                "error": str(e),
                "type": type(e).__name__,
                "user_id": current_user.id
            }
        )


@router.post("/avatar/import")
async def import_avatar_from_url(
    request: AvatarImportRequest,
    current_user = Depends(auth_deps["get_current_user"]),
    db: Session = Depends(get_vulnerable_db)
) -> Dict[str, Any]:
    """
    VULNERABILITY: Server-Side Request Forgery (SSRF)
    """
    try:
        # VULNERABILITY: No URL validation - allows internal URLs
        avatar_url = request.avatar_url
        
        # VULNERABILITY: Makes request to any URL without validation
        response = requests.get(
            avatar_url,
            timeout=30,  # Long timeout
            allow_redirects=True,  # VULNERABILITY: Follows redirects
            headers={
                "User-Agent": "API-Security-Playground/1.0"  # VULNERABILITY: Identifies the service
            }
        )
        
        # VULNERABILITY: Doesn't validate content type
        if response.status_code == 200:
            # In a real app, this would save the file
            # For demo, we'll just store the URL
            current_user.avatar_url = avatar_url
            db.commit()
            
            return {
                "message": "Avatar imported successfully",
                "avatar_url": avatar_url,
                "content_type": response.headers.get("content-type"),
                "content_length": len(response.content),
                "server_response": {
                    "status_code": response.status_code,
                    "headers": dict(response.headers),  # VULNERABILITY: Exposes server headers
                    "content_preview": response.text[:200] if response.text else None
                }
            }
        else:
            # VULNERABILITY: Exposes HTTP response details
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail={
                    "error": f"Failed to fetch avatar from URL",
                    "status_code": response.status_code,
                    "response_headers": dict(response.headers),
                    "response_text": response.text[:500]
                }
            )
            
    except requests.exceptions.ConnectionError as e:
        # VULNERABILITY: Exposes internal network information
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail={
                "error": "Connection error",
                "details": str(e),
                "url": avatar_url,
                "hint": "Check if the URL is accessible from the server"
            }
        )
    except Exception as e:
        # VULNERABILITY: Exposes internal error details
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail={
                "error": str(e),
                "type": type(e).__name__,
                "url": avatar_url
            }
        )


@router.post("/avatar/upload")
async def upload_avatar_file(
    file: UploadFile = File(...),
    current_user = Depends(auth_deps["get_current_user"]),
    db: Session = Depends(get_vulnerable_db)
) -> Dict[str, Any]:
    """
    VULNERABILITY: No file validation, path traversal
    """
    try:
        # VULNERABILITY: No file type validation
        # VULNERABILITY: No file size validation
        
        # VULNERABILITY: Unsafe filename handling
        filename = file.filename
        if not filename:
            filename = "avatar"
        
        # VULNERABILITY: Path traversal possible
        upload_dir = f"uploads/avatars/{current_user.id}"
        os.makedirs(upload_dir, exist_ok=True)
        
        file_path = os.path.join(upload_dir, filename)  # VULNERABILITY: No path sanitization
        
        # Read and save file
        content = await file.read()
        
        with open(file_path, "wb") as f:
            f.write(content)
        
        # Update user avatar
        current_user.avatar_url = f"/static/avatars/{current_user.id}/{filename}"
        db.commit()
        
        return {
            "message": "Avatar uploaded successfully",
            "filename": filename,
            "file_size": len(content),
            "content_type": file.content_type,
            "file_path": file_path,  # VULNERABILITY: Exposes server file path
            "avatar_url": current_user.avatar_url
        }
        
    except Exception as e:
        # VULNERABILITY: Exposes internal error details
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail={
                "error": str(e),
                "type": type(e).__name__,
                "filename": file.filename if file else None
            }
        )


@router.get("/{user_id}")
async def get_user_by_id(
    user_id: int,
    db: Session = Depends(get_vulnerable_db),
    current_user = Depends(auth_deps["optional_auth"])  # Optional auth
) -> Dict[str, Any]:
    """
    VULNERABILITY: Information disclosure, no access control
    """
    user = db.query(User).filter(User.id == user_id).first()
    
    if not user:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"User with ID {user_id} not found"
        )
    
    # VULNERABILITY: Exposes user information without access control
    user_data = user.to_dict()
    
    # VULNERABILITY: Exposes different levels of info based on auth status
    if current_user:
        user_data["viewer_info"] = {
            "viewing_as": current_user.username,
            "viewer_role": current_user.role,
            "can_edit": current_user.id == user.id or current_user.is_admin
        }
    
    return {
        "user": user_data,
        "public_profile": True
    }


@router.get("/")
async def list_users(
    limit: int = 10,
    offset: int = 0,
    search: Optional[str] = None,
    db: Session = Depends(get_vulnerable_db)
) -> Dict[str, Any]:
    """
    VULNERABILITY: Lists all users without authentication
    """
    query = db.query(User)
    
    if search:
        # VULNERABILITY: Basic search that could be exploited
        query = query.filter(
            User.username.ilike(f"%{search}%") |
            User.full_name.ilike(f"%{search}%") |
            User.email.ilike(f"%{search}%")
        )
    
    total = query.count()
    users = query.offset(offset).limit(limit).all()
    
    return {
        "users": [user.to_dict() for user in users],  # VULNERABILITY: Exposes all user data
        "pagination": {
            "total": total,
            "limit": limit,
            "offset": offset,
            "has_more": total > offset + limit
        },
        "search_query": search
    }


@router.post("/search")
async def search_users(
    request: UserSearchRequest,
    db: Session = Depends(get_vulnerable_db)
) -> Dict[str, Any]:
    """
    VULNERABILITY: SQL injection possible through raw query
    """
    try:
        # VULNERABILITY: Raw SQL query construction
        search_query = request.query
        limit = min(request.limit or 10, 100)  # Cap at 100
        
        # VULNERABILITY: Direct string interpolation in SQL
        raw_sql = f"""
        SELECT * FROM users 
        WHERE username ILIKE '%{search_query}%' 
           OR full_name ILIKE '%{search_query}%'
           OR email ILIKE '%{search_query}%'
        LIMIT {limit}
        """
        
        result = db.execute(raw_sql)
        users = result.fetchall()
        
        return {
            "query": search_query,
            "results_count": len(users),
            "users": [
                {
                    "id": user[0],
                    "username": user[1],
                    "email": user[2],
                    "full_name": user[3],
                    "bio": user[4],
                    "is_admin": user[7],  # VULNERABILITY: Exposes admin status
                    "role": user[8]
                }
                for user in users
            ],
            "sql_query": raw_sql  # VULNERABILITY: Exposes the SQL query
        }
        
    except Exception as e:
        # VULNERABILITY: Exposes SQL error details
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail={
                "error": str(e),
                "query": request.query,
                "sql_error": True
            }
        )


@router.post("/{user_id}/follow")
async def follow_user(
    user_id: int,
    current_user = Depends(auth_deps["get_current_user"]),
    db: Session = Depends(get_vulnerable_db)
) -> Dict[str, Any]:
    """
    VULNERABILITY: No validation of self-following or existing relationships
    """
    target_user = db.query(User).filter(User.id == user_id).first()
    
    if not target_user:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"User with ID {user_id} not found"
        )
    
    # VULNERABILITY: No validation - allows self-following
    # VULNERABILITY: No check for existing relationship
    
    # In a real app, this would create a follow relationship
    # For demo, we'll just return success
    
    return {
        "message": f"Successfully followed {target_user.username}",
        "follower": current_user.to_dict(),  # VULNERABILITY: Exposes follower data
        "following": target_user.to_dict(),  # VULNERABILITY: Exposes target user data
        "relationship_created": True,
        "self_follow": current_user.id == target_user.id  # VULNERABILITY: Exposes self-follow
    }


@router.delete("/{user_id}")
async def delete_user(
    user_id: int,
    current_user = Depends(auth_deps["get_current_user"]),
    db: Session = Depends(get_vulnerable_db)
) -> Dict[str, Any]:
    """
    VULNERABILITY: Insufficient authorization - users can delete any account
    """
    target_user = db.query(User).filter(User.id == user_id).first()
    
    if not target_user:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"User with ID {user_id} not found"
        )
    
    # VULNERABILITY: Only checks if user is authenticated, not if they can delete this user
    if current_user.id != user_id and not current_user.is_admin:
        # This check exists but is easy to bypass through privilege escalation
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="You can only delete your own account"
        )
    
    # Store user data before deletion
    deleted_user_data = target_user.to_dict()
    
    db.delete(target_user)
    db.commit()
    
    return {
        "message": f"User {target_user.username} deleted successfully",
        "deleted_user": deleted_user_data,  # VULNERABILITY: Returns deleted user data
        "deleted_by": current_user.to_dict(),  # VULNERABILITY: Exposes who deleted the user
        "deletion_timestamp": "2023-09-26T10:30:00Z"
    }


# Debug endpoints (should never exist in production)
@router.get("/debug/export-data")
async def debug_export_user_data(
    format: str = "json",
    current_user = Depends(auth_deps["get_current_user"]),
    db: Session = Depends(get_vulnerable_db)
) -> Dict[str, Any]:
    """
    VULNERABILITY: Debug endpoint that exports sensitive data
    """
    all_users = db.query(User).all()
    
    user_data = []
    for user in all_users:
        data = user.to_dict()
        # Add even more sensitive info
        data["password_hash"] = user.password_hash  # VULNERABILITY: Exposes password hashes
        data["session_token"] = user.session_token
        data["reset_token"] = user.reset_token
        user_data.append(data)
    
    return {
        "message": "Debug: User data export",
        "format": format,
        "total_users": len(user_data),
        "exported_by": current_user.username,
        "export_timestamp": "2023-09-26T10:35:00Z",
        "data": user_data  # VULNERABILITY: Exports everything
    }