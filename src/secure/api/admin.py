"""
Secure Admin Endpoints
Proper security implementation with RBAC enforcement and audit logging
"""
from fastapi import APIRouter, Depends, HTTPException, status, Query
from pydantic import BaseModel, validator
from sqlalchemy.orm import Session
from typing import Dict, Any, Optional, List
import uuid
from datetime import datetime
import re

from src.shared.database.connection import get_db
from src.secure.services.auth_service import SecureAuthService
from src.secure.models.user import User
from src.secure.models.task import Task
from src.shared.middleware.auth import create_auth_dependency

# Create router
router = APIRouter(prefix="/admin", tags=["admin"])

# Create auth dependencies
auth_deps = create_auth_dependency(SecureAuthService, get_db)


# Request/Response Models with Validation
class UserRoleUpdateRequest(BaseModel):
    user_id: str
    new_role: str
    justification: str
    
    @validator('user_id')
    def validate_user_id(cls, v):
        try:
            uuid.UUID(v)
        except ValueError:
            raise ValueError('Invalid user ID format')
        return v
    
    @validator('new_role')
    def validate_role(cls, v):
        if v not in ['user', 'admin']:
            raise ValueError('Role must be either "user" or "admin"')
        return v
    
    @validator('justification')
    def validate_justification(cls, v):
        if len(v.strip()) < 10:
            raise ValueError('Justification must be at least 10 characters')
        if len(v) > 500:
            raise ValueError('Justification must be less than 500 characters')
        return v.strip()
    
    class Config:
        extra = "forbid"


class AdminUserResponse(BaseModel):
    id: str
    username: str
    email: str
    full_name: str
    role: str
    is_active: bool
    created_at: datetime
    last_login: Optional[datetime]
    failed_login_attempts: int
    
    class Config:
        from_attributes = True


class AdminTaskResponse(BaseModel):
    id: str
    title: str
    status: str
    priority: str
    owner_id: str
    owner_username: str
    created_at: datetime
    updated_at: Optional[datetime]
    
    class Config:
        from_attributes = True


class AuditLogEntry(BaseModel):
    timestamp: datetime
    admin_id: str
    admin_username: str
    action: str
    target_type: str
    target_id: Optional[str]
    details: str
    ip_address: Optional[str]


# Audit logging helper
def log_admin_action(
    db: Session,
    admin_user: User,
    action: str,
    target_type: str,
    target_id: Optional[str],
    details: str,
    ip_address: Optional[str] = None
):
    """
    SECURE: Comprehensive audit logging for admin actions
    In a real implementation, this would write to a dedicated audit log table
    """
    # For demo purposes, we'll simulate audit logging
    # In production, this would write to an immutable audit log
    audit_entry = {
        "timestamp": datetime.utcnow(),
        "admin_id": str(admin_user.id),
        "admin_username": admin_user.username,
        "action": action,
        "target_type": target_type,
        "target_id": target_id,
        "details": details,
        "ip_address": ip_address
    }
    
    # In real implementation: write to audit log table
    print(f"AUDIT LOG: {audit_entry}")  # Placeholder for demo


# Admin User Management
@router.get("/users", response_model=List[AdminUserResponse])
async def admin_list_users(
    limit: int = Query(20, ge=1, le=100),  # SECURE: Reasonable limits
    offset: int = Query(0, ge=0),
    role_filter: Optional[str] = Query(None, alias="role"),
    status_filter: Optional[str] = Query(None, alias="status"),
    current_admin = Depends(auth_deps["require_admin"]),  # SECURE: Admin required
    db: Session = Depends(get_db)
) -> List[AdminUserResponse]:
    """
    SECURE: Admin-only user listing with controlled data exposure
    """
    try:
        # SECURE: Validate filters
        if role_filter and role_filter not in ['user', 'admin']:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Invalid role filter"
            )
        
        if status_filter and status_filter not in ['active', 'inactive']:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Invalid status filter"
            )
        
        query = db.query(User)
        
        if role_filter:
            query = query.filter(User.role == role_filter)
        
        if status_filter:
            is_active = status_filter == 'active'
            query = query.filter(User.is_active == is_active)
        
        users = query.offset(offset).limit(limit).all()
        
        # Log admin action
        log_admin_action(
            db, current_admin, "LIST_USERS", "USER", None,
            f"Listed users with filters: role={role_filter}, status={status_filter}"
        )
        
        return [AdminUserResponse.from_orm(user) for user in users]
        
    except HTTPException:
        raise
    except Exception:
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="Failed to retrieve users. Please try again."
        )


@router.put("/users/{user_id}/role")
async def admin_update_user_role(
    user_id: str,
    request: UserRoleUpdateRequest,
    current_admin = Depends(auth_deps["require_admin"]),  # SECURE: Admin required
    db: Session = Depends(get_db)
) -> Dict[str, Any]:
    """
    SECURE: Admin-only role updates with audit logging
    """
    try:
        # SECURE: Validate UUID format
        target_uuid = uuid.UUID(user_id)
    except ValueError:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Invalid user ID format"
        )
    
    # Validate that the user_id in the path matches the request
    if user_id != request.user_id:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="User ID mismatch"
        )
    
    target_user = db.query(User).filter(User.id == target_uuid).first()
    
    if not target_user:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="User not found"
        )
    
    # SECURE: Prevent self-modification
    if target_user.id == current_admin.id:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Cannot modify your own role"
        )
    
    # SECURE: Store old values for audit
    old_role = target_user.role
    old_admin_status = target_user.is_admin
    
    try:
        # Update role
        target_user.role = request.new_role
        target_user.is_admin = (request.new_role == "admin")
        
        db.commit()
        
        # SECURE: Comprehensive audit logging
        log_admin_action(
            db, current_admin, "UPDATE_USER_ROLE", "USER", str(target_user.id),
            f"Changed role from {old_role} to {request.new_role}. Justification: {request.justification}"
        )
        
        return {
            "message": f"User {target_user.username} role updated successfully",
            "user": AdminUserResponse.from_orm(target_user),
            "changes": {
                "old_role": old_role,
                "new_role": target_user.role,
                "old_admin_status": old_admin_status,
                "new_admin_status": target_user.is_admin
            }
        }
        
    except Exception:
        db.rollback()
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="Role update failed. Please try again."
        )


@router.post("/users/{user_id}/activate")
async def admin_activate_user(
    user_id: str,
    current_admin = Depends(auth_deps["require_admin"]),  # SECURE: Admin required
    db: Session = Depends(get_db)
) -> Dict[str, Any]:
    """
    SECURE: Admin-only user activation
    """
    try:
        # SECURE: Validate UUID format
        target_uuid = uuid.UUID(user_id)
    except ValueError:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Invalid user ID format"
        )
    
    target_user = db.query(User).filter(User.id == target_uuid).first()
    
    if not target_user:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="User not found"
        )
    
    if target_user.is_active:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="User is already active"
        )
    
    try:
        target_user.is_active = True
        target_user.failed_login_attempts = 0  # Reset failed attempts
        
        db.commit()
        
        # SECURE: Audit logging
        log_admin_action(
            db, current_admin, "ACTIVATE_USER", "USER", str(target_user.id),
            f"Activated user {target_user.username}"
        )
        
        return {
            "message": f"User {target_user.username} activated successfully"
        }
        
    except Exception:
        db.rollback()
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="User activation failed. Please try again."
        )


@router.post("/users/{user_id}/deactivate")
async def admin_deactivate_user(
    user_id: str,
    justification: str = Query(..., min_length=10, max_length=500),
    current_admin = Depends(auth_deps["require_admin"]),  # SECURE: Admin required
    db: Session = Depends(get_db)
) -> Dict[str, Any]:
    """
    SECURE: Admin-only user deactivation with justification
    """
    try:
        # SECURE: Validate UUID format
        target_uuid = uuid.UUID(user_id)
    except ValueError:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Invalid user ID format"
        )
    
    target_user = db.query(User).filter(User.id == target_uuid).first()
    
    if not target_user:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="User not found"
        )
    
    # SECURE: Prevent self-deactivation
    if target_user.id == current_admin.id:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Cannot deactivate your own account"
        )
    
    if not target_user.is_active:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="User is already inactive"
        )
    
    try:
        target_user.is_active = False
        
        db.commit()
        
        # SECURE: Audit logging with justification
        log_admin_action(
            db, current_admin, "DEACTIVATE_USER", "USER", str(target_user.id),
            f"Deactivated user {target_user.username}. Justification: {justification}"
        )
        
        return {
            "message": f"User {target_user.username} deactivated successfully"
        }
        
    except Exception:
        db.rollback()
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="User deactivation failed. Please try again."
        )


# Admin Task Management
@router.get("/tasks", response_model=List[AdminTaskResponse])
async def admin_list_all_tasks(
    limit: int = Query(50, ge=1, le=200),  # SECURE: Reasonable limits
    offset: int = Query(0, ge=0),
    owner_id: Optional[str] = Query(None),
    status_filter: Optional[str] = Query(None, alias="status"),
    priority_filter: Optional[str] = Query(None, alias="priority"),
    current_admin = Depends(auth_deps["require_admin"]),  # SECURE: Admin required
    db: Session = Depends(get_db)
) -> List[AdminTaskResponse]:
    """
    SECURE: Admin-only task listing with controlled access
    """
    try:
        # SECURE: Validate filters
        if owner_id:
            try:
                uuid.UUID(owner_id)
            except ValueError:
                raise HTTPException(
                    status_code=status.HTTP_400_BAD_REQUEST,
                    detail="Invalid owner ID format"
                )
        
        if status_filter and status_filter not in ['pending', 'in_progress', 'completed', 'cancelled']:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Invalid status filter"
            )
        
        if priority_filter and priority_filter not in ['low', 'medium', 'high']:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Invalid priority filter"
            )
        
        # SECURE: Join with users to get owner information
        query = db.query(Task).join(User, Task.owner_id == User.id)\n        \n        if owner_id:\n            query = query.filter(Task.owner_id == uuid.UUID(owner_id))\n        \n        if status_filter:\n            query = query.filter(Task.status == status_filter)\n        \n        if priority_filter:\n            query = query.filter(Task.priority == priority_filter)\n        \n        tasks = query.offset(offset).limit(limit).all()\n        \n        # SECURE: Create response with owner information\n        task_responses = []\n        for task in tasks:\n            owner = db.query(User).filter(User.id == task.owner_id).first()\n            task_data = AdminTaskResponse.from_orm(task)\n            task_data.owner_username = owner.username if owner else \"Unknown\"\n            task_responses.append(task_data)\n        \n        # Log admin action\n        log_admin_action(\n            db, current_admin, \"LIST_ALL_TASKS\", \"TASK\", None,\n            f\"Listed tasks with filters: owner={owner_id}, status={status_filter}, priority={priority_filter}\"\n        )\n        \n        return task_responses\n        \n    except HTTPException:\n        raise\n    except Exception:\n        raise HTTPException(\n            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,\n            detail=\"Failed to retrieve tasks. Please try again.\"\n        )\n\n\n@router.delete(\"/tasks/{task_id}\")\nasync def admin_delete_task(\n    task_id: str,\n    justification: str = Query(..., min_length=10, max_length=500),\n    current_admin = Depends(auth_deps[\"require_admin\"]),  # SECURE: Admin required\n    db: Session = Depends(get_db)\n) -> Dict[str, Any]:\n    \"\"\"\n    SECURE: Admin-only task deletion with justification\n    \"\"\"\n    try:\n        # SECURE: Validate UUID format\n        task_uuid = uuid.UUID(task_id)\n    except ValueError:\n        raise HTTPException(\n            status_code=status.HTTP_400_BAD_REQUEST,\n            detail=\"Invalid task ID format\"\n        )\n    \n    task = db.query(Task).filter(Task.id == task_uuid).first()\n    \n    if not task:\n        raise HTTPException(\n            status_code=status.HTTP_404_NOT_FOUND,\n            detail=\"Task not found\"\n        )\n    \n    # Get task owner for audit log\n    owner = db.query(User).filter(User.id == task.owner_id).first()\n    owner_username = owner.username if owner else \"Unknown\"\n    \n    try:\n        # Store task info for audit log\n        task_title = task.title\n        \n        db.delete(task)\n        db.commit()\n        \n        # SECURE: Comprehensive audit logging\n        log_admin_action(\n            db, current_admin, \"DELETE_TASK\", \"TASK\", str(task_uuid),\n            f\"Deleted task '{task_title}' owned by {owner_username}. Justification: {justification}\"\n        )\n        \n        return {\n            \"message\": \"Task deleted successfully\"\n        }\n        \n    except Exception:\n        db.rollback()\n        raise HTTPException(\n            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,\n            detail=\"Task deletion failed. Please try again.\"\n        )\n\n\n# System Statistics (Safe)\n@router.get(\"/stats/summary\")\nasync def admin_get_system_stats(\n    current_admin = Depends(auth_deps[\"require_admin\"]),  # SECURE: Admin required\n    db: Session = Depends(get_db)\n) -> Dict[str, Any]:\n    \"\"\"\n    SECURE: Basic system statistics without sensitive information\n    \"\"\"\n    try:\n        user_stats = {\n            \"total_users\": db.query(User).count(),\n            \"active_users\": db.query(User).filter(User.is_active == True).count(),\n            \"admin_users\": db.query(User).filter(User.role == \"admin\").count()\n        }\n        \n        task_stats = {\n            \"total_tasks\": db.query(Task).count(),\n            \"pending_tasks\": db.query(Task).filter(Task.status == \"pending\").count(),\n            \"completed_tasks\": db.query(Task).filter(Task.status == \"completed\").count(),\n            \"high_priority_tasks\": db.query(Task).filter(Task.priority == \"high\").count()\n        }\n        \n        # Log admin action\n        log_admin_action(\n            db, current_admin, \"VIEW_SYSTEM_STATS\", \"SYSTEM\", None,\n            \"Viewed system statistics\"\n        )\n        \n        return {\n            \"user_statistics\": user_stats,\n            \"task_statistics\": task_stats,\n            \"generated_at\": datetime.utcnow().isoformat()\n        }\n        \n    except Exception:\n        raise HTTPException(\n            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,\n            detail=\"Failed to retrieve statistics. Please try again.\"\n        )\n\n\n# Security: No system configuration endpoints\n# Security: No system reset endpoints\n# Security: No log exposure endpoints\n# Security: No debug endpoints\n\n\n# Health check endpoint\n@router.get(\"/health\")\nasync def admin_health_check(\n    current_admin = Depends(auth_deps[\"require_admin\"])  # SECURE: Admin required\n) -> Dict[str, Any]:\n    \"\"\"\n    SECURE: Admin health check\n    \"\"\"\n    return {\n        \"status\": \"healthy\",\n        \"service\": \"admin\",\n        \"timestamp\": datetime.utcnow().isoformat()\n    }"