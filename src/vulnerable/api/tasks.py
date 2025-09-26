"""
Vulnerable Task Endpoints
Intentionally insecure implementation for educational purposes
"""
from fastapi import APIRouter, Depends, HTTPException, status, Query
from pydantic import BaseModel
from sqlalchemy.orm import Session
from typing import Dict, Any, Optional, List
import json

from src.shared.database import get_vulnerable_db
from src.vulnerable.services.auth_service import VulnerableAuthService
from src.vulnerable.models.task import VulnerableTask as Task
from src.vulnerable.models.user import VulnerableUser as User
from src.shared.middleware.auth import create_auth_dependency

# Create router
router = APIRouter(tags=["tasks"])

# Create auth dependencies
auth_deps = create_auth_dependency(VulnerableAuthService, get_vulnerable_db)


# Request/Response Models
class TaskCreateRequest(BaseModel):
    title: str
    description: Optional[str] = None
    priority: Optional[str] = "medium"
    metadata: Optional[Dict[str, Any]] = None
    
    class Config:
        extra = "allow"  # VULNERABILITY: Mass assignment


class TaskUpdateRequest(BaseModel):
    class Config:
        extra = "allow"  # VULNERABILITY: Mass assignment


class TaskSearchRequest(BaseModel):
    query: str
    search_fields: Optional[List[str]] = ["title", "description"]


# Task CRUD Endpoints
@router.post("/", status_code=status.HTTP_201_CREATED)
async def create_task(
    request: TaskCreateRequest,
    current_user = Depends(auth_deps["get_current_user"]),
    db: Session = Depends(get_vulnerable_db)
) -> Dict[str, Any]:
    """
    VULNERABILITY: Mass assignment allows setting any field
    """
    try:
        # VULNERABILITY: Mass assignment - accepts all fields from request
        task_data = dict(request)
        task_data["owner_id"] = current_user.id
        
        # VULNERABILITY: Allows setting any field through mass assignment
        task = Task(**task_data)
        
        db.add(task)
        db.commit()
        
        return {
            "message": "Task created successfully",
            "task": task.to_dict(),
            "created_by": current_user.to_dict()  # VULNERABILITY: Exposes user data
        }
        
    except Exception as e:
        db.rollback()
        # VULNERABILITY: Exposes internal error details
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail={
                "error": str(e),
                "type": type(e).__name__,
                "task_data": dict(request)
            }
        )


@router.get("/")
async def list_tasks(
    limit: int = Query(10, le=100),
    offset: int = Query(0, ge=0),
    owner_id: Optional[int] = None,  # VULNERABILITY: Allows querying any user's tasks
    current_user = Depends(auth_deps["optional_auth"]),  # Optional auth
    db: Session = Depends(get_vulnerable_db)
) -> Dict[str, Any]:
    """
    VULNERABILITY: BOLA - can access any user's tasks, no authentication required
    """
    query = db.query(Task)
    
    # VULNERABILITY: No access control - can specify any owner_id
    if owner_id is not None:
        query = query.filter(Task.owner_id == owner_id)
    
    total = query.count()
    tasks = query.offset(offset).limit(limit).all()
    
    return {
        "tasks": [task.to_dict() for task in tasks],  # VULNERABILITY: Exposes all task data
        "pagination": {
            "total": total,
            "limit": limit,
            "offset": offset,
            "has_more": total > offset + limit
        },
        "filter": {
            "owner_id": owner_id
        },
        "viewer": current_user.to_dict() if current_user else None  # May expose user data
    }


@router.get("/{task_id}")
async def get_task(
    task_id: int,
    current_user = Depends(auth_deps["optional_auth"]),  # Optional auth
    db: Session = Depends(get_vulnerable_db)
) -> Dict[str, Any]:
    """
    VULNERABILITY: BOLA - no ownership check, anyone can access any task
    """
    task = db.query(Task).filter(Task.id == task_id).first()
    
    if not task:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Task with ID {task_id} not found"
        )
    
    # VULNERABILITY: No ownership validation - uses the vulnerable method
    can_access = task.can_be_accessed_by(current_user.id if current_user else None)
    
    if not can_access and current_user:
        # Even this check is flawed because can_be_accessed_by always returns True
        pass
    
    # Load owner information
    owner = db.query(User).filter(User.id == task.owner_id).first()
    
    return {
        "task": task.to_dict(),  # VULNERABILITY: Exposes all task data
        "owner": owner.to_dict() if owner else None,  # VULNERABILITY: Exposes owner data
        "access_info": {
            "can_access": can_access,
            "viewer_id": current_user.id if current_user else None,
            "is_owner": current_user.id == task.owner_id if current_user else False
        }
    }


@router.put("/{task_id}")
async def update_task(
    task_id: int,
    request: TaskUpdateRequest,
    current_user = Depends(auth_deps["get_current_user"]),
    db: Session = Depends(get_vulnerable_db)
) -> Dict[str, Any]:
    """
    VULNERABILITY: BOLA - no ownership check, mass assignment
    """
    task = db.query(Task).filter(Task.id == task_id).first()
    
    if not task:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Task with ID {task_id} not found"
        )
    
    # VULNERABILITY: No ownership check (using vulnerable method)
    if not task.can_be_accessed_by(current_user.id):
        # This will never trigger because can_be_accessed_by always returns True
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Access denied"
        )
    
    try:
        # VULNERABILITY: Mass assignment - updates any field
        update_data = dict(request)
        
        for field, value in update_data.items():
            if hasattr(task, field):
                setattr(task, field, value)
        
        db.commit()
        
        return {
            "message": "Task updated successfully",
            "task": task.to_dict(),
            "updated_fields": list(update_data.keys()),  # VULNERABILITY: Shows what was updated
            "updated_by": current_user.to_dict()  # VULNERABILITY: Exposes who updated it
        }
        
    except Exception as e:
        db.rollback()
        # VULNERABILITY: Exposes internal error details
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail={
                "error": str(e),
                "type": type(e).__name__,
                "task_id": task_id,
                "update_data": dict(request)
            }
        )


@router.delete("/{task_id}")
async def delete_task(
    task_id: int,
    current_user = Depends(auth_deps["get_current_user"]),
    db: Session = Depends(get_vulnerable_db)
) -> Dict[str, Any]:
    """
    VULNERABILITY: BOLA - no ownership check for deletion
    """
    task = db.query(Task).filter(Task.id == task_id).first()
    
    if not task:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Task with ID {task_id} not found"
        )
    
    # VULNERABILITY: No ownership check (using vulnerable method)
    if not task.can_be_accessed_by(current_user.id):
        # This will never trigger because can_be_accessed_by always returns True
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Access denied"
        )
    
    # Store task data before deletion
    deleted_task_data = task.to_dict()
    
    db.delete(task)
    db.commit()
    
    return {
        "message": "Task deleted successfully",
        "deleted_task": deleted_task_data,  # VULNERABILITY: Returns deleted task data
        "deleted_by": current_user.to_dict(),  # VULNERABILITY: Exposes who deleted it
        "deletion_timestamp": "2023-09-26T11:00:00Z"
    }


@router.post("/search")
async def search_tasks(
    request: TaskSearchRequest,
    current_user = Depends(auth_deps["optional_auth"]),
    db: Session = Depends(get_vulnerable_db)
) -> Dict[str, Any]:
    """
    VULNERABILITY: SQL injection through raw query construction
    """
    try:
        search_query = request.query
        search_fields = request.search_fields or ["title", "description"]
        
        # VULNERABILITY: Raw SQL query construction with user input
        where_conditions = []
        for field in search_fields:
            # VULNERABILITY: Direct string interpolation
            where_conditions.append(f"{field} ILIKE '%{search_query}%'")
        
        where_clause = " OR ".join(where_conditions)
        
        # VULNERABILITY: Raw SQL with user input
        raw_sql = f"""
        SELECT t.*, u.username as owner_username, u.email as owner_email
        FROM tasks t
        LEFT JOIN users u ON t.owner_id = u.id
        WHERE {where_clause}
        ORDER BY t.created_at DESC
        LIMIT 50
        """
        
        result = db.execute(raw_sql)
        tasks = result.fetchall()
        
        return {
            "query": search_query,
            "search_fields": search_fields,
            "results_count": len(tasks),
            "tasks": [
                {
                    "id": task[0],
                    "title": task[1],
                    "description": task[2],
                    "status": task[3],
                    "priority": task[4],
                    "owner_id": task[5],
                    "owner_username": task[11],  # VULNERABILITY: Exposes owner info
                    "owner_email": task[12],     # VULNERABILITY: Exposes owner email
                    "metadata": json.loads(task[6]) if task[6] else None,
                    "created_at": task[7].isoformat() if task[7] else None,
                    "updated_at": task[8].isoformat() if task[8] else None,
                }
                for task in tasks
            ],
            "sql_query": raw_sql,  # VULNERABILITY: Exposes the SQL query
            "searched_by": current_user.to_dict() if current_user else None
        }
        
    except Exception as e:
        # VULNERABILITY: Exposes SQL error details
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail={
                "error": str(e),
                "query": request.query,
                "search_fields": request.search_fields,
                "sql_error": True,
                "error_type": type(e).__name__
            }
        )


@router.post("/{task_id}/assign")
async def assign_task(
    task_id: int,
    assignee_id: int,
    current_user = Depends(auth_deps["get_current_user"]),
    db: Session = Depends(get_vulnerable_db)
) -> Dict[str, Any]:
    """
    VULNERABILITY: No ownership check, can assign any task to anyone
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
    
    # VULNERABILITY: No ownership check - anyone can assign any task
    task.assignee_id = assignee_id
    db.commit()
    
    return {
        "message": f"Task assigned to {assignee.username}",
        "task": task.to_dict(),
        "assignee": assignee.to_dict(),  # VULNERABILITY: Exposes assignee data
        "assigned_by": current_user.to_dict(),  # VULNERABILITY: Exposes assigner data
        "assignment_timestamp": "2023-09-26T11:05:00Z"
    }


@router.post("/{task_id}/share")
async def share_task(
    task_id: int,
    share_with_user_id: int,
    current_user = Depends(auth_deps["get_current_user"]),
    db: Session = Depends(get_vulnerable_db)
) -> Dict[str, Any]:
    """
    VULNERABILITY: No ownership check, information disclosure
    """
    task = db.query(Task).filter(Task.id == task_id).first()
    
    if not task:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Task with ID {task_id} not found"
        )
    
    share_with_user = db.query(User).filter(User.id == share_with_user_id).first()
    
    if not share_with_user:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"User with ID {share_with_user_id} not found"
        )
    
    # VULNERABILITY: No ownership check - anyone can share any task
    # In a real app, this would create sharing permissions
    
    return {
        "message": f"Task shared with {share_with_user.username}",
        "task": task.to_dict(),  # VULNERABILITY: Exposes full task data
        "shared_with": share_with_user.to_dict(),  # VULNERABILITY: Exposes target user data
        "shared_by": current_user.to_dict(),  # VULNERABILITY: Exposes sharer data
        "share_timestamp": "2023-09-26T11:10:00Z",
        "share_url": f"/tasks/{task_id}?shared_by={current_user.id}"  # VULNERABILITY: Exposes internal URLs
    }


@router.get("/{task_id}/history")
async def get_task_history(
    task_id: int,
    current_user = Depends(auth_deps["optional_auth"]),
    db: Session = Depends(get_vulnerable_db)
) -> Dict[str, Any]:
    """
    VULNERABILITY: No access control, exposes task history to anyone
    """
    task = db.query(Task).filter(Task.id == task_id).first()
    
    if not task:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Task with ID {task_id} not found"
        )
    
    # VULNERABILITY: No ownership or access control check
    # In a real app, this would query an audit log
    
    fake_history = [
        {
            "timestamp": "2023-09-25T10:00:00Z",
            "action": "created",
            "user_id": task.owner_id,
            "changes": {"title": task.title, "status": "pending"}
        },
        {
            "timestamp": "2023-09-25T14:30:00Z",
            "action": "updated",
            "user_id": task.owner_id,
            "changes": {"status": "in_progress"}
        },
        {
            "timestamp": "2023-09-26T09:15:00Z",
            "action": "viewed",
            "user_id": current_user.id if current_user else None,
            "changes": {}
        }
    ]
    
    return {
        "task_id": task_id,
        "task": task.to_dict(),  # VULNERABILITY: Exposes full task data
        "history": fake_history,  # VULNERABILITY: Exposes full history to anyone
        "viewed_by": current_user.to_dict() if current_user else None
    }


# Debug endpoints (should never exist in production)
@router.get("/debug/all-tasks")
async def debug_list_all_tasks(
    include_deleted: bool = False,
    db: Session = Depends(get_vulnerable_db)
) -> Dict[str, Any]:
    """
    VULNERABILITY: Debug endpoint exposes all tasks without authentication
    """
    # In a real app with soft deletes, this could expose deleted tasks too
    all_tasks = db.query(Task).all()
    
    task_data = []
    for task in all_tasks:
        data = task.to_dict()
        # Add owner information
        owner = db.query(User).filter(User.id == task.owner_id).first()
        if owner:
            data["owner_info"] = owner.to_dict()  # VULNERABILITY: Exposes owner data
        task_data.append(data)
    
    return {
        "message": "Debug: All tasks dump",
        "total_tasks": len(task_data),
        "include_deleted": include_deleted,
        "tasks": task_data  # VULNERABILITY: Exposes everything
    }


@router.get("/debug/stats")
async def debug_task_statistics(
    db: Session = Depends(get_vulnerable_db)
) -> Dict[str, Any]:
    """
    VULNERABILITY: Debug endpoint exposes internal statistics
    """
    total_tasks = db.query(Task).count()
    
    # Get tasks by status
    status_counts = {}
    for status in ["pending", "in_progress", "completed", "cancelled"]:
        count = db.query(Task).filter(Task.status == status).count()
        status_counts[status] = count
    
    # Get top task creators
    raw_sql = """
    SELECT u.username, u.email, COUNT(t.id) as task_count
    FROM users u
    LEFT JOIN tasks t ON u.id = t.owner_id
    GROUP BY u.id, u.username, u.email
    ORDER BY task_count DESC
    LIMIT 10
    """
    
    result = db.execute(raw_sql)
    top_creators = [
        {
            "username": row[0],
            "email": row[1],  # VULNERABILITY: Exposes email addresses
            "task_count": row[2]
        }
        for row in result.fetchall()
    ]
    
    return {
        "message": "Debug: Task statistics",
        "total_tasks": total_tasks,
        "status_distribution": status_counts,
        "top_task_creators": top_creators,  # VULNERABILITY: Exposes user information
        "generated_at": "2023-09-26T11:15:00Z"
    }