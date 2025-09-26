"""
Vulnerable Admin Endpoints
Intentionally insecure implementation for educational purposes
"""
from fastapi import APIRouter, Depends, HTTPException, status, Query
from pydantic import BaseModel
from sqlalchemy.orm import Session
from typing import Dict, Any, Optional, List
import json
from datetime import datetime

from src.shared.database import get_vulnerable_db
from src.vulnerable.services.auth_service import VulnerableAuthService
from src.vulnerable.models.user import VulnerableUser as User
from src.vulnerable.models.task import VulnerableTask as Task
from src.shared.middleware.auth import create_auth_dependency

# Create router
router = APIRouter(tags=["admin"])

# Create auth dependencies
auth_deps = create_auth_dependency(VulnerableAuthService, get_vulnerable_db)


# Request/Response Models
class UserRoleUpdateRequest(BaseModel):
    user_id: int
    new_role: str
    is_admin: Optional[bool] = None


class BulkUserActionRequest(BaseModel):
    user_ids: List[int]
    action: str  # activate, deactivate, delete, promote
    
    class Config:
        extra = "allow"  # VULNERABILITY: Mass assignment


class SystemConfigUpdateRequest(BaseModel):
    class Config:
        extra = "allow"  # VULNERABILITY: Mass assignment


# Admin User Management
@router.get("/users")
async def admin_list_users(
    limit: int = Query(50, le=1000),  # VULNERABILITY: Large limit allowed
    offset: int = Query(0, ge=0),
    include_deleted: bool = False,
    current_user = Depends(auth_deps["get_current_user"]),  # VULNERABILITY: No admin check
    db: Session = Depends(get_vulnerable_db)
) -> Dict[str, Any]:
    """
    VULNERABILITY: No admin authorization check, exposes all user data
    """
    # VULNERABILITY: No admin check - any authenticated user can access
    
    query = db.query(User)
    
    # VULNERABILITY: Exposes deleted users
    if include_deleted:
        # In real apps with soft deletes, this would include deleted users
        pass
    
    total = query.count()
    users = query.offset(offset).limit(limit).all()
    
    # VULNERABILITY: Exposes sensitive user information
    user_data = []
    for user in users:
        data = user.to_dict()
        # Add even more sensitive admin-only info
        data["password_hash"] = user.password_hash  # VULNERABILITY: Exposes password hashes
        data["session_token"] = user.session_token
        data["reset_token"] = user.reset_token
        data["failed_login_attempts"] = user.failed_login_attempts
        user_data.append(data)
    
    return {
        "users": user_data,
        "pagination": {
            "total": total,
            "limit": limit,
            "offset": offset,
            "has_more": total > offset + limit
        },
        "include_deleted": include_deleted,
        "accessed_by": current_user.to_dict()  # VULNERABILITY: Logs who accessed
    }


@router.put("/users/{user_id}/role")
async def admin_update_user_role(
    user_id: int,
    request: UserRoleUpdateRequest,
    current_user = Depends(auth_deps["get_current_user"]),  # VULNERABILITY: No admin check
    db: Session = Depends(get_vulnerable_db)
) -> Dict[str, Any]:
    """
    VULNERABILITY: No admin authorization, allows privilege escalation
    """
    target_user = db.query(User).filter(User.id == user_id).first()
    
    if not target_user:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"User with ID {user_id} not found"
        )
    
    # VULNERABILITY: No admin check - any user can elevate privileges
    # VULNERABILITY: No validation of role values
    
    old_role = target_user.role
    old_admin_status = target_user.is_admin
    
    target_user.role = request.new_role
    if request.is_admin is not None:
        target_user.is_admin = request.is_admin
    
    # Automatically make admin if role is admin
    if request.new_role == "admin":
        target_user.is_admin = True
    
    db.commit()
    
    return {
        "message": f"User {target_user.username} role updated",
        "user": target_user.to_dict(),  # VULNERABILITY: Exposes all user data
        "changes": {
            "old_role": old_role,
            "new_role": target_user.role,
            "old_admin_status": old_admin_status,
            "new_admin_status": target_user.is_admin
        },
        "updated_by": current_user.to_dict(),  # VULNERABILITY: Exposes who made the change
        "timestamp": datetime.utcnow().isoformat()
    }


@router.post("/users/bulk-action")
async def admin_bulk_user_action(
    request: BulkUserActionRequest,
    current_user = Depends(auth_deps["get_current_user"]),  # VULNERABILITY: No admin check
    db: Session = Depends(get_vulnerable_db)
) -> Dict[str, Any]:
    """
    VULNERABILITY: No admin authorization, dangerous bulk operations
    """
    # VULNERABILITY: No admin check
    # VULNERABILITY: No validation of action parameter
    
    users = db.query(User).filter(User.id.in_(request.user_ids)).all()
    
    if not users:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="No users found with provided IDs"
        )
    
    results = []
    
    for user in users:
        try:
            if request.action == "activate":
                user.is_active = True
            elif request.action == "deactivate":
                user.is_active = False
            elif request.action == "delete":
                # VULNERABILITY: Hard delete without confirmation
                db.delete(user)
                results.append({
                    "user_id": user.id,
                    "username": user.username,
                    "action": "deleted",
                    "success": True
                })
                continue
            elif request.action == "promote":
                # VULNERABILITY: Bulk promotion to admin
                user.is_admin = True
                user.role = "admin"
            else:
                # VULNERABILITY: Mass assignment for unknown actions
                action_data = dict(request.dict(), **{k: v for k, v in request.dict().items() if k not in ['user_ids', 'action']})
                for field, value in action_data.items():
                    if hasattr(user, field):
                        setattr(user, field, value)
            
            results.append({
                "user_id": user.id,
                "username": user.username,
                "action": request.action,
                "success": True,
                "user_data": user.to_dict()  # VULNERABILITY: Exposes user data
            })
            
        except Exception as e:
            results.append({
                "user_id": user.id,
                "username": user.username if hasattr(user, 'username') else 'unknown',
                "action": request.action,
                "success": False,
                "error": str(e)  # VULNERABILITY: Exposes error details
            })
    
    db.commit()
    
    return {
        "message": f"Bulk action '{request.action}' completed",
        "total_users": len(request.user_ids),
        "results": results,
        "performed_by": current_user.to_dict(),  # VULNERABILITY: Exposes who performed the action
        "timestamp": datetime.utcnow().isoformat()
    }


@router.delete("/users/{user_id}")
async def admin_delete_user(
    user_id: int,
    force: bool = Query(False),  # VULNERABILITY: Force delete option
    current_user = Depends(auth_deps["get_current_user"]),  # VULNERABILITY: No admin check
    db: Session = Depends(get_vulnerable_db)
) -> Dict[str, Any]:
    """
    VULNERABILITY: No admin authorization, can delete any user including admins
    """
    target_user = db.query(User).filter(User.id == user_id).first()
    
    if not target_user:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"User with ID {user_id} not found"
        )
    
    # VULNERABILITY: No admin check
    # VULNERABILITY: Can delete other admins
    # VULNERABILITY: Can delete self
    
    # Store user data before deletion
    deleted_user_data = target_user.to_dict()
    
    # VULNERABILITY: No cascade handling - could leave orphaned data
    if force:
        # Force delete - remove user and all associated tasks
        user_tasks = db.query(Task).filter(Task.owner_id == user_id).all()
        for task in user_tasks:
            db.delete(task)
    
    db.delete(target_user)
    db.commit()
    
    return {
        "message": f"User {target_user.username} deleted successfully",
        "deleted_user": deleted_user_data,  # VULNERABILITY: Returns all deleted user data
        "force_delete": force,
        "deleted_by": current_user.to_dict(),  # VULNERABILITY: Exposes who deleted the user
        "timestamp": datetime.utcnow().isoformat()
    }


# Admin Task Management
@router.get("/tasks")
async def admin_list_all_tasks(
    limit: int = Query(100, le=10000),  # VULNERABILITY: Very large limit
    offset: int = Query(0, ge=0),
    owner_id: Optional[int] = None,
    status: Optional[str] = None,
    current_user = Depends(auth_deps["get_current_user"]),  # VULNERABILITY: No admin check
    db: Session = Depends(get_vulnerable_db)
) -> Dict[str, Any]:
    """
    VULNERABILITY: No admin authorization, exposes all tasks with owner data
    """
    query = db.query(Task).join(User, Task.owner_id == User.id)
    
    if owner_id:
        query = query.filter(Task.owner_id == owner_id)
    
    if status:
        query = query.filter(Task.status == status)
    
    total = query.count()
    tasks = query.offset(offset).limit(limit).all()
    
    # VULNERABILITY: Exposes tasks with full owner information
    task_data = []
    for task in tasks:
        data = task.to_dict()
        owner = db.query(User).filter(User.id == task.owner_id).first()
        if owner:
            data["owner"] = owner.to_dict()  # VULNERABILITY: Exposes full owner data
        task_data.append(data)
    
    return {
        "tasks": task_data,
        "pagination": {
            "total": total,
            "limit": limit,
            "offset": offset,
            "has_more": total > offset + limit
        },
        "filters": {
            "owner_id": owner_id,
            "status": status
        },
        "accessed_by": current_user.to_dict()  # VULNERABILITY: Logs who accessed
    }


@router.post("/tasks/{task_id}/assign")
async def admin_force_assign_task(
    task_id: int,
    assignee_id: int,
    current_user = Depends(auth_deps["get_current_user"]),  # VULNERABILITY: No admin check
    db: Session = Depends(get_vulnerable_db)
) -> Dict[str, Any]:
    """
    VULNERABILITY: No admin authorization, can assign any task to anyone
    """
    task = db.query(Task).filter(Task.id == task_id).first()
    
    if not task:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Task with ID {task_id} not found"
        )
    
    assignee = db.query(User).filter(User.id == assignee_id).first()
    
    if not assignee:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"User with ID {assignee_id} not found"
        )
    
    # VULNERABILITY: No admin check - anyone can force assign tasks
    old_assignee_id = task.assignee_id
    task.assignee_id = assignee_id
    
    db.commit()
    
    return {
        "message": f"Task force-assigned to {assignee.username}",
        "task": task.to_dict(),
        "assignee": assignee.to_dict(),  # VULNERABILITY: Exposes assignee data
        "old_assignee_id": old_assignee_id,
        "assigned_by": current_user.to_dict(),  # VULNERABILITY: Exposes who assigned
        "timestamp": datetime.utcnow().isoformat()
    }


# System Configuration
@router.get("/system/config")
async def admin_get_system_config(
    current_user = Depends(auth_deps["get_current_user"]),  # VULNERABILITY: No admin check
    db: Session = Depends(get_vulnerable_db)
) -> Dict[str, Any]:
    """
    VULNERABILITY: Exposes system configuration to any authenticated user
    """
    # VULNERABILITY: No admin check
    
    # Fake system configuration (in real app, this would be sensitive)
    config = {
        "database": {
            "host": "localhost",
            "port": 5432,
            "name": "api_security_playground",
            "user": "app_user"  # VULNERABILITY: Exposes DB user
        },
        "jwt": {
            "secret": "weak-secret-123",  # VULNERABILITY: Exposes JWT secret
            "algorithm": "HS256",
            "expiration_hours": 168
        },
        "features": {
            "user_registration": True,
            "password_reset": True,
            "file_upload": True,
            "debug_endpoints": True  # VULNERABILITY: Reveals debug endpoints are enabled
        },
        "security": {
            "rate_limiting": False,  # VULNERABILITY: Shows security is disabled
            "account_lockout": False,
            "password_strength_check": False,
            "admin_approval_required": False
        },
        "environment": "development",  # VULNERABILITY: Exposes environment
        "version": "1.0.0",
        "deployment": {
            "server": "ubuntu-20.04",
            "python_version": "3.11.5",
            "last_deployed": "2023-09-26T08:00:00Z",
            "deployed_by": "admin@company.com"  # VULNERABILITY: Exposes deployment info
        }
    }
    
    return {
        "config": config,
        "accessed_by": current_user.to_dict(),  # VULNERABILITY: Logs who accessed
        "timestamp": datetime.utcnow().isoformat()
    }


@router.put("/system/config")
async def admin_update_system_config(
    request: SystemConfigUpdateRequest,
    current_user = Depends(auth_deps["get_current_user"]),  # VULNERABILITY: No admin check
    db: Session = Depends(get_vulnerable_db)
) -> Dict[str, Any]:
    """
    VULNERABILITY: Allows any user to update system configuration
    """
    # VULNERABILITY: No admin check
    # VULNERABILITY: Mass assignment allows updating any config
    
    config_updates = dict(request)
    
    # In a real app, this would update actual system configuration
    # For demo, we'll just log the changes
    
    return {
        "message": "System configuration updated",
        "updates": config_updates,  # VULNERABILITY: Shows what was updated
        "updated_by": current_user.to_dict(),  # VULNERABILITY: Exposes who updated
        "timestamp": datetime.utcnow().isoformat(),
        "warning": "Configuration changes require system restart"  # VULNERABILITY: System info
    }


# System Statistics
@router.get("/system/stats")
async def admin_get_system_stats(
    current_user = Depends(auth_deps["get_current_user"]),  # VULNERABILITY: No admin check
    db: Session = Depends(get_vulnerable_db)
) -> Dict[str, Any]:
    """
    VULNERABILITY: Exposes system statistics to any authenticated user
    """
    # VULNERABILITY: No admin check
    
    user_stats = {
        "total_users": db.query(User).count(),
        "active_users": db.query(User).filter(User.is_active == True).count(),
        "admin_users": db.query(User).filter(User.is_admin == True).count(),
        "users_with_failed_logins": db.query(User).filter(User.failed_login_attempts > 0).count()
    }
    
    task_stats = {
        "total_tasks": db.query(Task).count(),
        "pending_tasks": db.query(Task).filter(Task.status == "pending").count(),
        "completed_tasks": db.query(Task).filter(Task.status == "completed").count()
    }
    
    # VULNERABILITY: Exposes sensitive system information
    system_stats = {
        "database_size": "145.7 MB",  # In real app, would query actual size
        "active_sessions": 23,  # Fake data
        "failed_login_attempts_today": 156,
        "api_requests_today": 8743,
        "average_response_time": "245ms",
        "error_rate": "2.3%",
        "uptime": "7 days, 14 hours, 32 minutes"
    }
    
    return {
        "user_statistics": user_stats,
        "task_statistics": task_stats,
        "system_statistics": system_stats,
        "accessed_by": current_user.to_dict(),  # VULNERABILITY: Logs who accessed
        "timestamp": datetime.utcnow().isoformat()
    }


# Debug and Maintenance
@router.post("/system/reset")
async def admin_reset_system(
    confirm: bool = False,
    current_user = Depends(auth_deps["get_current_user"]),  # VULNERABILITY: No admin check
    db: Session = Depends(get_vulnerable_db)
) -> Dict[str, Any]:
    """
    VULNERABILITY: Dangerous system reset without proper authorization
    """
    # VULNERABILITY: No admin check
    # VULNERABILITY: Dangerous operation with minimal confirmation
    
    if not confirm:
        return {
            "message": "System reset requires confirmation",
            "warning": "This will delete ALL data including users and tasks",
            "to_confirm": "Set confirm=true to proceed"
        }
    
    # VULNERABILITY: Actually performs dangerous operations
    try:
        # Delete all tasks
        db.query(Task).delete()
        
        # Delete all non-admin users
        db.query(User).filter(User.is_admin == False).delete()
        
        # Reset admin users
        admin_users = db.query(User).filter(User.is_admin == True).all()
        for admin in admin_users:
            admin.failed_login_attempts = 0
            admin.session_token = None
            admin.reset_token = None
        
        db.commit()
        
        return {
            "message": "System reset completed",
            "actions_performed": [
                "Deleted all tasks",
                "Deleted all non-admin users",
                "Reset admin user sessions"
            ],
            "performed_by": current_user.to_dict(),  # VULNERABILITY: Logs who performed reset
            "timestamp": datetime.utcnow().isoformat(),
            "warning": "This action cannot be undone"
        }
        
    except Exception as e:
        db.rollback()
        # VULNERABILITY: Exposes error details
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail={
                "error": "System reset failed",
                "details": str(e),
                "type": type(e).__name__
            }
        )


@router.get("/logs")
async def admin_get_system_logs(
    log_type: str = Query("all"),  # error, access, debug, all
    limit: int = Query(100, le=10000),
    current_user = Depends(auth_deps["get_current_user"]),  # VULNERABILITY: No admin check
    db: Session = Depends(get_vulnerable_db)
) -> Dict[str, Any]:
    """
    VULNERABILITY: Exposes system logs without authorization
    """
    # VULNERABILITY: No admin check
    
    # Fake log entries (in real app, would query actual logs)
    fake_logs = [
        {
            "timestamp": "2023-09-26T10:00:00Z",
            "level": "ERROR",
            "message": "Database connection failed",
            "details": "Connection to postgresql://localhost:5432/db failed",
            "user_id": None
        },
        {
            "timestamp": "2023-09-26T10:05:00Z",
            "level": "INFO",
            "message": "User login successful",
            "details": "User 'admin' logged in from IP 192.168.1.100",
            "user_id": 1
        },
        {
            "timestamp": "2023-09-26T10:10:00Z",
            "level": "WARNING",
            "message": "Multiple failed login attempts",
            "details": "5 failed attempts for user 'test' from IP 192.168.1.50",
            "user_id": 2
        },
        {
            "timestamp": "2023-09-26T10:15:00Z",
            "level": "DEBUG",
            "message": "SQL query executed",
            "details": "SELECT * FROM users WHERE username = 'admin'",
            "user_id": 1
        }
    ]
    
    # Filter by log type
    if log_type != "all":
        fake_logs = [log for log in fake_logs if log["level"].lower() == log_type.lower()]
    
    return {
        "logs": fake_logs[:limit],  # VULNERABILITY: Exposes sensitive log information
        "log_type": log_type,
        "total_entries": len(fake_logs),
        "accessed_by": current_user.to_dict(),  # VULNERABILITY: Logs who accessed logs
        "timestamp": datetime.utcnow().isoformat()
    }