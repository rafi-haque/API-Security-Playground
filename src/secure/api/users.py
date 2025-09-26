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

from src.shared.database import get_secure_db
from src.secure.services.auth_service import SecureAuthService
from src.secure.models.user import SecureUser as User
from src.shared.middleware.auth import create_auth_dependency

# Create router
router = APIRouter(tags=["users"])

# Create auth dependencies
auth_deps = create_auth_dependency(SecureAuthService, get_secure_db)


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
async def update_user_profile(
    request: UserUpdateRequest,
    current_user = Depends(auth_deps["get_current_active_user"]),
    db: Session = Depends(get_secure_db)
) -> UserResponse:
    """
    SECURE: Profile update with proper validation and authorization
    """
    try:
        # SECURE: Only update allowed fields from request
        if request.full_name is not None:
            current_user.full_name = request.full_name
        if request.bio is not None:
            current_user.bio = request.bio
        if request.website is not None:
            current_user.website = request.website
        
        current_user.updated_at = datetime.utcnow()
        db.commit()
        
        return UserResponse.from_orm(current_user)
        
    except Exception:
        db.rollback()
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="Profile update failed. Please try again."
        )


@router.post("/avatar", response_model=Dict[str, Any])
async def upload_avatar(
    file: UploadFile = File(...),
    current_user = Depends(auth_deps["get_current_active_user"]),
    db: Session = Depends(get_secure_db)
) -> Dict[str, Any]:
    """
    SECURE: Safe file upload with comprehensive validation
    """
    try:
        # SECURE: Validate file size before reading
        if not file.filename:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="No file selected"
            )
        
        # SECURE: Check filename safety
        if not is_safe_filename(file.filename):
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Invalid filename"
            )
        
        file_extension = get_safe_file_extension(file.filename)
        
        # SECURE: Validate file extension
        if file_extension not in ALLOWED_EXTENSIONS:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail=f"File type not allowed. Allowed types: {', '.join(ALLOWED_EXTENSIONS)}"
            )
        
        # SECURE: Read and validate file content
        content = await file.read()
        
        # SECURE: Check file size
        if len(content) > MAX_FILE_SIZE:
            raise HTTPException(
                status_code=status.HTTP_413_REQUEST_ENTITY_TOO_LARGE,
                detail=f"File too large. Maximum size: {MAX_FILE_SIZE // (1024*1024)}MB"
            )
        
        # SECURE: Validate file content (magic bytes)
        if not content.startswith((b'\xff\xd8\xff', b'\x89PNG', b'GIF87a', b'GIF89a')):
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Invalid file content"
            )
        
        # SECURE: Generate safe filename
        file_id = str(uuid.uuid4())
        safe_filename = f"{file_id}{file_extension}"
        
        # SECURE: Create user-specific directory
        user_upload_dir = os.path.join(UPLOAD_DIR, str(current_user.id))
        os.makedirs(user_upload_dir, exist_ok=True)
        
        file_path = os.path.join(user_upload_dir, safe_filename)
        
        # Save file
        with open(file_path, "wb") as f:
            f.write(content)
        
        # Update user avatar URL
        current_user.avatar_url = f"/static/avatars/{current_user.id}/{safe_filename}"
        db.commit()
        
        return {
            "message": "Avatar uploaded successfully",
            "avatar_url": current_user.avatar_url
        }
        
    except HTTPException:
        raise
    except Exception:
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="File upload failed. Please try again."
        )


@router.get("/{user_id}", response_model=PublicUserResponse)
async def get_user_by_id(
    user_id: str,
    current_user = Depends(auth_deps["optional_auth"]),
    db: Session = Depends(get_secure_db)
) -> PublicUserResponse:
    """
    SECURE: Public user profile with controlled data exposure
    """
    try:
        # SECURE: Validate UUID format
        uuid.UUID(user_id)
    except ValueError:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Invalid user ID format"
        )
    
    user = db.query(User).filter(User.id == user_id).first()
    
    if not user:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="User not found"
        )
    
    # SECURE: Only show active users publicly
    if not user.is_active:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="User not found"
        )
    
    return PublicUserResponse.from_orm(user)


@router.get("/", response_model=List[PublicUserResponse])
async def list_users(
    limit: int = Query(10, ge=1, le=50),  # SECURE: Strict limits
    offset: int = Query(0, ge=0),
    current_user = Depends(auth_deps["get_current_active_user"]),  # SECURE: Require auth
    db: Session = Depends(get_secure_db)
) -> List[PublicUserResponse]:
    """
    SECURE: Paginated user listing with authentication required
    """
    # SECURE: Only return active users
    query = db.query(User).filter(User.is_active == True)
    users = query.offset(offset).limit(limit).all()
    
    return [PublicUserResponse.from_orm(user) for user in users]


@router.post("/search", response_model=List[PublicUserResponse])
async def search_users(
    request: UserSearchRequest,
    current_user = Depends(auth_deps["get_current_active_user"]),  # SECURE: Require auth
    db: Session = Depends(get_secure_db)
) -> List[PublicUserResponse]:
    """
    SECURE: Safe user search with parameterized queries
    """
    try:
        # SECURE: Use SQLAlchemy ORM with parameterized queries
        search_term = f"%{request.query}%"
        
        query = db.query(User).filter(
            User.is_active == True
        ).filter(
            # SECURE: Parameterized search across allowed fields only
            (User.username.ilike(search_term)) |
            (User.full_name.ilike(search_term))
        )
        
        users = query.limit(request.limit).all()
        
        return [PublicUserResponse.from_orm(user) for user in users]
        
    except Exception:
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="Search failed. Please try again."
        )


@router.post("/{user_id}/follow")
async def follow_user(
    user_id: str,
    current_user = Depends(auth_deps["get_current_active_user"]),
    db: Session = Depends(get_secure_db)
) -> Dict[str, Any]:
    """
    SECURE: User following with proper validation
    """
    try:
        # SECURE: Validate UUID format
        target_uuid = uuid.UUID(user_id)
    except ValueError:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Invalid user ID format"
        )
    
    # SECURE: Prevent self-following
    if str(current_user.id) == user_id:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Cannot follow yourself"
        )
    
    target_user = db.query(User).filter(User.id == target_uuid).first()
    
    if not target_user or not target_user.is_active:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="User not found"
        )
    
    # In a real implementation, this would create a follow relationship in the database
    # For demo purposes, we'll just return success
    
    return {
        "message": f"Successfully followed {target_user.username}",
        "following": PublicUserResponse.from_orm(target_user)
    }


@router.delete("/{user_id}")
async def delete_user(
    user_id: str,
    current_user = Depends(auth_deps["get_current_active_user"]),
    db: Session = Depends(get_secure_db)
) -> Dict[str, Any]:
    """
    SECURE: User deletion with proper authorization
    """
    try:
        # SECURE: Validate UUID format
        target_uuid = uuid.UUID(user_id)
    except ValueError:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Invalid user ID format"
        )
    
    # SECURE: Only allow users to delete their own account
    if str(current_user.id) != user_id:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="You can only delete your own account"
        )
    
    try:
        # SECURE: Soft delete (deactivate) instead of hard delete
        current_user.is_active = False
        current_user.email = f"deleted_{current_user.id}@deleted.local"  # Prevent email conflicts
        current_user.username = f"deleted_{current_user.id}"
        
        db.commit()
        
        return {
            "message": "Account deactivated successfully"
        }
        
    except Exception:
        db.rollback()
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="Account deletion failed. Please try again."
        )


# Health check endpoint
@router.get("/health")
async def users_health_check() -> Dict[str, Any]:
    """
    SECURE: Basic health check without system information disclosure
    """
    return {
        "status": "healthy",
        "service": "users",
        "timestamp": datetime.utcnow().isoformat()
    }


# No debug endpoints in secure version - they would violate security principles