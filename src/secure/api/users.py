"""
Secure User Endpoints
Proper security implementation with comprehensive protections
"""
import validators
from fastapi import APIRouter, Depends, HTTPException, status, UploadFile, File, Query
from pydantic import BaseModel, EmailStr, validator, HttpUrl
from sqlalchemy.orm import Session
from typing import Dict, Any, Optional, List
import re
import os
import uuid
from datetime import datetime
import mimetypes

from src.shared.database.connection import get_db
from src.secure.services.auth_service import SecureAuthService
from src.secure.models.user import User
from src.shared.middleware.auth import create_auth_dependency

# Create router
router = APIRouter(prefix="/users", tags=["users"])

# Create auth dependencies
auth_deps = create_auth_dependency(SecureAuthService, get_db)


# Request/Response Models with Validation
class UserUpdateRequest(BaseModel):
    full_name: Optional[str] = None
    bio: Optional[str] = None
    website: Optional[str] = None
    
    @validator('full_name')
    def validate_full_name(cls, v):
        if v is None:
            return v
        if len(v.strip()) < 2:
            raise ValueError('Full name must be at least 2 characters')
        if len(v) > 100:
            raise ValueError('Full name must be less than 100 characters')
        # XSS protection
        if re.search(r'<[^>]*>', v):
            raise ValueError('Full name cannot contain HTML tags')
        return v.strip()
    
    @validator('bio')
    def validate_bio(cls, v):
        if v is None:
            return v
        if len(v) > 500:
            raise ValueError('Bio must be less than 500 characters')
        # XSS protection
        if re.search(r'<[^>]*>', v):
            raise ValueError('Bio cannot contain HTML tags')
        return v.strip()
    
    @validator('website')
    def validate_website(cls, v):
        if v is None:
            return v
        # SECURE: Only allow HTTPS URLs
        if not validators.url(v) or not v.startswith('https://'):
            raise ValueError('Website must be a valid HTTPS URL')
        # Additional domain validation (optional whitelist)
        allowed_domains = ['github.com', 'linkedin.com', 'twitter.com', 'personal-domain.com']
        # For demo purposes, we'll be more permissive but validate format
        return v
    
    class Config:
        extra = "forbid"  # SECURE: Prevent mass assignment


class UserSearchRequest(BaseModel):
    query: str
    limit: Optional[int] = 10
    
    @validator('query')
    def validate_query(cls, v):
        if len(v.strip()) < 2:
            raise ValueError('Search query must be at least 2 characters')
        if len(v) > 100:
            raise ValueError('Search query must be less than 100 characters')
        # SECURE: Basic injection protection
        if re.search(r'[<>"\';]', v):
            raise ValueError('Search query contains invalid characters')
        return v.strip()
    
    @validator('limit')
    def validate_limit(cls, v):
        if v is None:
            return 10
        if v < 1 or v > 50:
            raise ValueError('Limit must be between 1 and 50')
        return v
    
    class Config:
        extra = "forbid"


class UserResponse(BaseModel):
    id: str
    username: str
    email: str
    full_name: str
    bio: Optional[str]
    website: Optional[str]
    is_active: bool
    created_at: datetime
    
    class Config:
        from_attributes = True


class PublicUserResponse(BaseModel):
    id: str
    username: str
    full_name: str
    bio: Optional[str]
    website: Optional[str]
    created_at: datetime
    
    class Config:
        from_attributes = True


# SECURE: Allowed file types and sizes
ALLOWED_EXTENSIONS = {'.jpg', '.jpeg', '.png', '.gif'}
MAX_FILE_SIZE = 5 * 1024 * 1024  # 5MB
UPLOAD_DIR = "uploads/avatars"


def is_safe_filename(filename: str) -> bool:
    """SECURE: Validate filename for path traversal and other attacks"""
    if not filename:
        return False
    
    # Check for path traversal
    if '..' in filename or '/' in filename or '\\' in filename:
        return False
    
    # Check for null bytes
    if '\x00' in filename:
        return False
    
    # Check length
    if len(filename) > 255:
        return False
    
    # Only alphanumeric, dots, hyphens, underscores
    if not re.match(r'^[a-zA-Z0-9._-]+$', filename):
        return False
    
    return True


def get_safe_file_extension(filename: str) -> str:
    """SECURE: Get file extension safely"""
    if not filename or '.' not in filename:
        return ''
    return os.path.splitext(filename)[1].lower()


# User Profile Endpoints
@router.get("/profile", response_model=UserResponse)
async def get_current_user_profile(
    current_user = Depends(auth_deps["get_current_active_user"])
) -> UserResponse:
    """
    SECURE: Safe user profile retrieval with controlled data exposure
    """
    return UserResponse.from_orm(current_user)


@router.put("/profile", response_model=UserResponse)
async def update_current_user_profile(
    request: UserUpdateRequest,
    current_user = Depends(auth_deps["get_current_active_user"]),
    db: Session = Depends(get_db)
) -> UserResponse:
    """
    SECURE: Controlled profile update with field whitelisting
    """
    try:
        # SECURE: Only update allowed fields
        if request.full_name is not None:
            current_user.full_name = request.full_name
        
        if request.bio is not None:
            current_user.bio = request.bio
        
        if request.website is not None:
            current_user.website = request.website
        
        db.commit()
        
        return UserResponse.from_orm(current_user)
        
    except Exception:
        db.rollback()
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="Profile update failed. Please try again."
        )


@router.post("/avatar/upload")
async def upload_avatar_file(
    file: UploadFile = File(...),
    current_user = Depends(auth_deps["get_current_active_user"]),
    db: Session = Depends(get_db)
) -> Dict[str, Any]:
    """
    SECURE: Safe file upload with comprehensive validation
    """
    try:
        # SECURE: Validate file presence
        if not file.filename:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="No file provided"
            )
        
        # SECURE: Validate filename
        if not is_safe_filename(file.filename):
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Invalid filename"
            )
        
        # SECURE: Validate file extension
        file_extension = get_safe_file_extension(file.filename)
        if file_extension not in ALLOWED_EXTENSIONS:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail=f"File type not allowed. Allowed types: {', '.join(ALLOWED_EXTENSIONS)}"
            )
        
        # SECURE: Validate MIME type
        mime_type = file.content_type
        if not mime_type or not mime_type.startswith('image/'):
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="File must be an image"
            )
        
        # Read file content
        content = await file.read()
        
        # SECURE: Validate file size
        if len(content) > MAX_FILE_SIZE:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail=f"File too large. Maximum size: {MAX_FILE_SIZE // (1024*1024)}MB"
            )
        
        # SECURE: Validate file content (basic check)
        if len(content) < 100:  # Too small to be a valid image
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Invalid file content"
            )
        
        # SECURE: Generate safe filename
        file_id = str(uuid.uuid4())\n        safe_filename = f\"{file_id}{file_extension}\"\n        \n        # SECURE: Create user-specific directory\n        user_upload_dir = os.path.join(UPLOAD_DIR, str(current_user.id))\n        os.makedirs(user_upload_dir, exist_ok=True)\n        \n        file_path = os.path.join(user_upload_dir, safe_filename)\n        \n        # Save file\n        with open(file_path, \"wb\") as f:\n            f.write(content)\n        \n        # Update user avatar URL\n        current_user.avatar_url = f\"/static/avatars/{current_user.id}/{safe_filename}\"\n        db.commit()\n        \n        return {\n            \"message\": \"Avatar uploaded successfully\",\n            \"avatar_url\": current_user.avatar_url\n        }\n        \n    except HTTPException:\n        raise\n    except Exception:\n        raise HTTPException(\n            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,\n            detail=\"File upload failed. Please try again.\"\n        )\n\n\n@router.get(\"/{user_id}\", response_model=PublicUserResponse)\nasync def get_user_by_id(\n    user_id: str,\n    current_user = Depends(auth_deps[\"optional_auth\"]),\n    db: Session = Depends(get_db)\n) -> PublicUserResponse:\n    \"\"\"\n    SECURE: Public user profile with controlled data exposure\n    \"\"\"\n    try:\n        # SECURE: Validate UUID format\n        uuid.UUID(user_id)\n    except ValueError:\n        raise HTTPException(\n            status_code=status.HTTP_400_BAD_REQUEST,\n            detail=\"Invalid user ID format\"\n        )\n    \n    user = db.query(User).filter(User.id == user_id).first()\n    \n    if not user:\n        raise HTTPException(\n            status_code=status.HTTP_404_NOT_FOUND,\n            detail=\"User not found\"\n        )\n    \n    # SECURE: Only show active users publicly\n    if not user.is_active:\n        raise HTTPException(\n            status_code=status.HTTP_404_NOT_FOUND,\n            detail=\"User not found\"\n        )\n    \n    return PublicUserResponse.from_orm(user)\n\n\n@router.get(\"/\", response_model=List[PublicUserResponse])\nasync def list_users(\n    limit: int = Query(10, ge=1, le=50),  # SECURE: Strict limits\n    offset: int = Query(0, ge=0),\n    current_user = Depends(auth_deps[\"get_current_active_user\"]),  # SECURE: Require auth\n    db: Session = Depends(get_db)\n) -> List[PublicUserResponse]:\n    \"\"\"\n    SECURE: Paginated user listing with authentication required\n    \"\"\"\n    # SECURE: Only return active users\n    query = db.query(User).filter(User.is_active == True)\n    users = query.offset(offset).limit(limit).all()\n    \n    return [PublicUserResponse.from_orm(user) for user in users]\n\n\n@router.post(\"/search\", response_model=List[PublicUserResponse])\nasync def search_users(\n    request: UserSearchRequest,\n    current_user = Depends(auth_deps[\"get_current_active_user\"]),  # SECURE: Require auth\n    db: Session = Depends(get_db)\n) -> List[PublicUserResponse]:\n    \"\"\"\n    SECURE: Safe user search with parameterized queries\n    \"\"\"\n    try:\n        # SECURE: Use SQLAlchemy ORM with parameterized queries\n        search_term = f\"%{request.query}%\"\n        \n        query = db.query(User).filter(\n            User.is_active == True\n        ).filter(\n            # SECURE: Parameterized search across allowed fields only\n            (User.username.ilike(search_term)) |\n            (User.full_name.ilike(search_term))\n        )\n        \n        users = query.limit(request.limit).all()\n        \n        return [PublicUserResponse.from_orm(user) for user in users]\n        \n    except Exception:\n        raise HTTPException(\n            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,\n            detail=\"Search failed. Please try again.\"\n        )\n\n\n@router.post(\"/{user_id}/follow\")\nasync def follow_user(\n    user_id: str,\n    current_user = Depends(auth_deps[\"get_current_active_user\"]),\n    db: Session = Depends(get_db)\n) -> Dict[str, Any]:\n    \"\"\"\n    SECURE: User following with proper validation\n    \"\"\"\n    try:\n        # SECURE: Validate UUID format\n        target_uuid = uuid.UUID(user_id)\n    except ValueError:\n        raise HTTPException(\n            status_code=status.HTTP_400_BAD_REQUEST,\n            detail=\"Invalid user ID format\"\n        )\n    \n    # SECURE: Prevent self-following\n    if str(current_user.id) == user_id:\n        raise HTTPException(\n            status_code=status.HTTP_400_BAD_REQUEST,\n            detail=\"Cannot follow yourself\"\n        )\n    \n    target_user = db.query(User).filter(User.id == target_uuid).first()\n    \n    if not target_user or not target_user.is_active:\n        raise HTTPException(\n            status_code=status.HTTP_404_NOT_FOUND,\n            detail=\"User not found\"\n        )\n    \n    # In a real implementation, this would create a follow relationship in the database\n    # For demo purposes, we'll just return success\n    \n    return {\n        \"message\": f\"Successfully followed {target_user.username}\",\n        \"following\": PublicUserResponse.from_orm(target_user)\n    }\n\n\n@router.delete(\"/{user_id}\")\nasync def delete_user(\n    user_id: str,\n    current_user = Depends(auth_deps[\"get_current_active_user\"]),\n    db: Session = Depends(get_db)\n) -> Dict[str, Any]:\n    \"\"\"\n    SECURE: User deletion with proper authorization\n    \"\"\"\n    try:\n        # SECURE: Validate UUID format\n        target_uuid = uuid.UUID(user_id)\n    except ValueError:\n        raise HTTPException(\n            status_code=status.HTTP_400_BAD_REQUEST,\n            detail=\"Invalid user ID format\"\n        )\n    \n    # SECURE: Only allow users to delete their own account\n    if str(current_user.id) != user_id:\n        raise HTTPException(\n            status_code=status.HTTP_403_FORBIDDEN,\n            detail=\"You can only delete your own account\"\n        )\n    \n    try:\n        # SECURE: Soft delete (deactivate) instead of hard delete\n        current_user.is_active = False\n        current_user.email = f\"deleted_{current_user.id}@deleted.local\"  # Prevent email conflicts\n        current_user.username = f\"deleted_{current_user.id}\"\n        \n        db.commit()\n        \n        return {\n            \"message\": \"Account deactivated successfully\"\n        }\n        \n    except Exception:\n        db.rollback()\n        raise HTTPException(\n            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,\n            detail=\"Account deletion failed. Please try again.\"\n        )\n\n\n# Health check endpoint\n@router.get(\"/health\")\nasync def users_health_check() -> Dict[str, Any]:\n    \"\"\"\n    SECURE: Basic health check without system information disclosure\n    \"\"\"\n    return {\n        \"status\": \"healthy\",\n        \"service\": \"users\",\n        \"timestamp\": datetime.utcnow().isoformat()\n    }\n\n\n# No debug endpoints in secure version - they would violate security principles"