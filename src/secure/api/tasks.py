"""
Secure Task Endpoints
Proper security implementation with comprehensive protections
"""
from fastapi import APIRouter, Depends, HTTPException, status, Query
from pydantic import BaseModel, validator
from sqlalchemy.orm import Session
from typing import Dict, Any, Optional, List
import uuid
import json
from datetime import datetime
import re

from src.shared.database.connection import get_db
from src.secure.services.auth_service import SecureAuthService
from src.secure.models.task import Task
from src.secure.models.user import User
from src.shared.middleware.auth import create_auth_dependency

# Create router
router = APIRouter(prefix="/tasks", tags=["tasks"])

# Create auth dependencies
auth_deps = create_auth_dependency(SecureAuthService, get_db)


# Request/Response Models with Validation
class TaskCreateRequest(BaseModel):
    title: str
    description: Optional[str] = None
    priority: Optional[str] = "medium"
    due_date: Optional[datetime] = None
    tags: Optional[List[str]] = []
    
    @validator('title')
    def validate_title(cls, v):
        if not v or len(v.strip()) < 1:
            raise ValueError('Title is required')
        if len(v) > 200:
            raise ValueError('Title must be less than 200 characters')
        # XSS protection
        if re.search(r'<[^>]*>', v):
            raise ValueError('Title cannot contain HTML tags')
        return v.strip()
    
    @validator('description')
    def validate_description(cls, v):
        if v is None:
            return v
        if len(v) > 2000:
            raise ValueError('Description must be less than 2000 characters')
        # XSS protection
        if re.search(r'<[^>]*>', v):
            raise ValueError('Description cannot contain HTML tags')
        return v.strip()
    
    @validator('priority')
    def validate_priority(cls, v):
        if v not in ['low', 'medium', 'high']:
            raise ValueError('Priority must be one of: low, medium, high')
        return v
    
    @validator('tags')
    def validate_tags(cls, v):
        if v is None:
            return []
        if len(v) > 10:
            raise ValueError('Maximum 10 tags allowed')
        
        validated_tags = []
        for tag in v:
            if not isinstance(tag, str):
                raise ValueError('Tags must be strings')
            tag = tag.strip().lower()
            if len(tag) < 1 or len(tag) > 50:
                raise ValueError('Each tag must be 1-50 characters')
            if not re.match(r'^[a-zA-Z0-9_-]+$', tag):
                raise ValueError('Tags can only contain letters, numbers, hyphens, and underscores')
            validated_tags.append(tag)
        
        return list(set(validated_tags))  # Remove duplicates
    
    class Config:
        extra = "forbid"  # SECURE: Prevent mass assignment


class TaskUpdateRequest(BaseModel):
    title: Optional[str] = None
    description: Optional[str] = None
    priority: Optional[str] = None
    status: Optional[str] = None
    due_date: Optional[datetime] = None
    tags: Optional[List[str]] = None
    
    @validator('title')
    def validate_title(cls, v):
        if v is None:
            return v
        if len(v.strip()) < 1:
            raise ValueError('Title cannot be empty')
        if len(v) > 200:
            raise ValueError('Title must be less than 200 characters')
        # XSS protection
        if re.search(r'<[^>]*>', v):
            raise ValueError('Title cannot contain HTML tags')
        return v.strip()
    
    @validator('description')
    def validate_description(cls, v):
        if v is None:
            return v
        if len(v) > 2000:
            raise ValueError('Description must be less than 2000 characters')
        # XSS protection
        if re.search(r'<[^>]*>', v):
            raise ValueError('Description cannot contain HTML tags')
        return v.strip()
    
    @validator('priority')
    def validate_priority(cls, v):
        if v is None:
            return v
        if v not in ['low', 'medium', 'high']:
            raise ValueError('Priority must be one of: low, medium, high')
        return v
    
    @validator('status')
    def validate_status(cls, v):
        if v is None:
            return v
        if v not in ['pending', 'in_progress', 'completed', 'cancelled']:
            raise ValueError('Status must be one of: pending, in_progress, completed, cancelled')
        return v
    
    @validator('tags')
    def validate_tags(cls, v):
        if v is None:
            return v
        if len(v) > 10:
            raise ValueError('Maximum 10 tags allowed')
        
        validated_tags = []
        for tag in v:
            if not isinstance(tag, str):
                raise ValueError('Tags must be strings')
            tag = tag.strip().lower()
            if len(tag) < 1 or len(tag) > 50:
                raise ValueError('Each tag must be 1-50 characters')
            if not re.match(r'^[a-zA-Z0-9_-]+$', tag):
                raise ValueError('Tags can only contain letters, numbers, hyphens, and underscores')
            validated_tags.append(tag)
        
        return list(set(validated_tags))  # Remove duplicates
    
    class Config:
        extra = "forbid"


class TaskSearchRequest(BaseModel):
    query: str
    search_fields: Optional[List[str]] = ["title", "description"]
    
    @validator('query')
    def validate_query(cls, v):
        if len(v.strip()) < 2:
            raise ValueError('Search query must be at least 2 characters')
        if len(v) > 100:
            raise ValueError('Search query must be less than 100 characters')
        # SECURE: Prevent injection attempts
        if re.search(r'[<>"\';]', v):
            raise ValueError('Search query contains invalid characters')
        return v.strip()
    
    @validator('search_fields')
    def validate_search_fields(cls, v):
        if v is None:
            return ["title", "description"]
        
        allowed_fields = ["title", "description"]
        for field in v:
            if field not in allowed_fields:
                raise ValueError(f'Invalid search field: {field}. Allowed: {", ".join(allowed_fields)}')
        
        return v
    
    class Config:
        extra = "forbid"


class TaskResponse(BaseModel):
    id: str
    title: str
    description: Optional[str]
    status: str
    priority: str
    due_date: Optional[datetime]
    tags: List[str]
    owner_id: str
    created_at: datetime
    updated_at: Optional[datetime]
    
    class Config:
        from_attributes = True


class TaskWithOwnerResponse(BaseModel):
    id: str
    title: str
    description: Optional[str]
    status: str
    priority: str
    due_date: Optional[datetime]
    tags: List[str]
    owner_id: str
    owner_username: str
    created_at: datetime
    updated_at: Optional[datetime]
    
    class Config:
        from_attributes = True


# Task CRUD Endpoints
@router.post("/", status_code=status.HTTP_201_CREATED, response_model=TaskResponse)
async def create_task(
    request: TaskCreateRequest,
    current_user = Depends(auth_deps["get_current_active_user"]),
    db: Session = Depends(get_db)
) -> TaskResponse:
    """
    SECURE: Controlled task creation with validation and ownership
    """
    try:
        # SECURE: Create task with validated data and automatic ownership
        task = Task(
            title=request.title,
            description=request.description,
            priority=request.priority,
            due_date=request.due_date,
            tags=request.tags,
            owner_id=current_user.id
        )\n        \n        db.add(task)\n        db.commit()\n        \n        return TaskResponse.from_orm(task)\n        \n    except Exception:\n        db.rollback()\n        raise HTTPException(\n            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,\n            detail=\"Task creation failed. Please try again.\"\n        )\n\n\n@router.get(\"/\", response_model=List[TaskResponse])\nasync def list_tasks(\n    limit: int = Query(10, ge=1, le=100),  # SECURE: Strict limits\n    offset: int = Query(0, ge=0),\n    status_filter: Optional[str] = Query(None, alias=\"status\"),\n    priority_filter: Optional[str] = Query(None, alias=\"priority\"),\n    current_user = Depends(auth_deps[\"get_current_active_user\"]),\n    db: Session = Depends(get_db)\n) -> List[TaskResponse]:\n    \"\"\"\n    SECURE: List only user's own tasks with proper filtering\n    \"\"\"\n    try:\n        # SECURE: Only return current user's tasks\n        query = db.query(Task).filter(Task.owner_id == current_user.id)\n        \n        # SECURE: Validate and apply filters\n        if status_filter:\n            if status_filter not in ['pending', 'in_progress', 'completed', 'cancelled']:\n                raise HTTPException(\n                    status_code=status.HTTP_400_BAD_REQUEST,\n                    detail=\"Invalid status filter\"\n                )\n            query = query.filter(Task.status == status_filter)\n        \n        if priority_filter:\n            if priority_filter not in ['low', 'medium', 'high']:\n                raise HTTPException(\n                    status_code=status.HTTP_400_BAD_REQUEST,\n                    detail=\"Invalid priority filter\"\n                )\n            query = query.filter(Task.priority == priority_filter)\n        \n        tasks = query.offset(offset).limit(limit).all()\n        \n        return [TaskResponse.from_orm(task) for task in tasks]\n        \n    except HTTPException:\n        raise\n    except Exception:\n        raise HTTPException(\n            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,\n            detail=\"Failed to retrieve tasks. Please try again.\"\n        )\n\n\n@router.get(\"/{task_id}\", response_model=TaskResponse)\nasync def get_task(\n    task_id: str,\n    current_user = Depends(auth_deps[\"get_current_active_user\"]),\n    db: Session = Depends(get_db)\n) -> TaskResponse:\n    \"\"\"\n    SECURE: Get task with ownership validation\n    \"\"\"\n    try:\n        # SECURE: Validate UUID format\n        task_uuid = uuid.UUID(task_id)\n    except ValueError:\n        raise HTTPException(\n            status_code=status.HTTP_400_BAD_REQUEST,\n            detail=\"Invalid task ID format\"\n        )\n    \n    task = db.query(Task).filter(Task.id == task_uuid).first()\n    \n    if not task:\n        raise HTTPException(\n            status_code=status.HTTP_404_NOT_FOUND,\n            detail=\"Task not found\"\n        )\n    \n    # SECURE: Ownership validation\n    if not task.can_be_accessed_by(current_user.id):\n        raise HTTPException(\n            status_code=status.HTTP_403_FORBIDDEN,\n            detail=\"Access denied\"\n        )\n    \n    return TaskResponse.from_orm(task)\n\n\n@router.put(\"/{task_id}\", response_model=TaskResponse)\nasync def update_task(\n    task_id: str,\n    request: TaskUpdateRequest,\n    current_user = Depends(auth_deps[\"get_current_active_user\"]),\n    db: Session = Depends(get_db)\n) -> TaskResponse:\n    \"\"\"\n    SECURE: Update task with ownership validation and field control\n    \"\"\"\n    try:\n        # SECURE: Validate UUID format\n        task_uuid = uuid.UUID(task_id)\n    except ValueError:\n        raise HTTPException(\n            status_code=status.HTTP_400_BAD_REQUEST,\n            detail=\"Invalid task ID format\"\n        )\n    \n    task = db.query(Task).filter(Task.id == task_uuid).first()\n    \n    if not task:\n        raise HTTPException(\n            status_code=status.HTTP_404_NOT_FOUND,\n            detail=\"Task not found\"\n        )\n    \n    # SECURE: Ownership validation\n    if not task.can_be_accessed_by(current_user.id):\n        raise HTTPException(\n            status_code=status.HTTP_403_FORBIDDEN,\n            detail=\"Access denied\"\n        )\n    \n    try:\n        # SECURE: Only update provided fields\n        if request.title is not None:\n            task.title = request.title\n        \n        if request.description is not None:\n            task.description = request.description\n        \n        if request.priority is not None:\n            task.priority = request.priority\n        \n        if request.status is not None:\n            task.status = request.status\n        \n        if request.due_date is not None:\n            task.due_date = request.due_date\n        \n        if request.tags is not None:\n            task.tags = request.tags\n        \n        task.updated_at = datetime.utcnow()\n        \n        db.commit()\n        \n        return TaskResponse.from_orm(task)\n        \n    except Exception:\n        db.rollback()\n        raise HTTPException(\n            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,\n            detail=\"Task update failed. Please try again.\"\n        )\n\n\n@router.delete(\"/{task_id}\")\nasync def delete_task(\n    task_id: str,\n    current_user = Depends(auth_deps[\"get_current_active_user\"]),\n    db: Session = Depends(get_db)\n) -> Dict[str, Any]:\n    \"\"\"\n    SECURE: Delete task with ownership validation\n    \"\"\"\n    try:\n        # SECURE: Validate UUID format\n        task_uuid = uuid.UUID(task_id)\n    except ValueError:\n        raise HTTPException(\n            status_code=status.HTTP_400_BAD_REQUEST,\n            detail=\"Invalid task ID format\"\n        )\n    \n    task = db.query(Task).filter(Task.id == task_uuid).first()\n    \n    if not task:\n        raise HTTPException(\n            status_code=status.HTTP_404_NOT_FOUND,\n            detail=\"Task not found\"\n        )\n    \n    # SECURE: Ownership validation\n    if not task.can_be_accessed_by(current_user.id):\n        raise HTTPException(\n            status_code=status.HTTP_403_FORBIDDEN,\n            detail=\"Access denied\"\n        )\n    \n    try:\n        db.delete(task)\n        db.commit()\n        \n        return {\n            \"message\": \"Task deleted successfully\"\n        }\n        \n    except Exception:\n        db.rollback()\n        raise HTTPException(\n            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,\n            detail=\"Task deletion failed. Please try again.\"\n        )\n\n\n@router.post(\"/search\", response_model=List[TaskResponse])\nasync def search_tasks(\n    request: TaskSearchRequest,\n    current_user = Depends(auth_deps[\"get_current_active_user\"]),\n    db: Session = Depends(get_db)\n) -> List[TaskResponse]:\n    \"\"\"\n    SECURE: Safe task search with parameterized queries and ownership\n    \"\"\"\n    try:\n        # SECURE: Only search current user's tasks\n        query = db.query(Task).filter(Task.owner_id == current_user.id)\n        \n        # SECURE: Parameterized search\n        search_term = f\"%{request.query}%\"\n        \n        conditions = []\n        if \"title\" in request.search_fields:\n            conditions.append(Task.title.ilike(search_term))\n        \n        if \"description\" in request.search_fields:\n            conditions.append(Task.description.ilike(search_term))\n        \n        if conditions:\n            # Use OR condition for multiple fields\n            from sqlalchemy import or_\n            query = query.filter(or_(*conditions))\n        \n        # SECURE: Limit results\n        tasks = query.limit(50).all()\n        \n        return [TaskResponse.from_orm(task) for task in tasks]\n        \n    except Exception:\n        raise HTTPException(\n            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,\n            detail=\"Search failed. Please try again.\"\n        )\n\n\n@router.post(\"/{task_id}/assign\")\nasync def assign_task(\n    task_id: str,\n    assignee_id: str,\n    current_user = Depends(auth_deps[\"get_current_active_user\"]),\n    db: Session = Depends(get_db)\n) -> Dict[str, Any]:\n    \"\"\"\n    SECURE: Task assignment with ownership validation\n    \"\"\"\n    try:\n        # SECURE: Validate UUID formats\n        task_uuid = uuid.UUID(task_id)\n        assignee_uuid = uuid.UUID(assignee_id)\n    except ValueError:\n        raise HTTPException(\n            status_code=status.HTTP_400_BAD_REQUEST,\n            detail=\"Invalid ID format\"\n        )\n    \n    task = db.query(Task).filter(Task.id == task_uuid).first()\n    \n    if not task:\n        raise HTTPException(\n            status_code=status.HTTP_404_NOT_FOUND,\n            detail=\"Task not found\"\n        )\n    \n    # SECURE: Only task owner can assign tasks\n    if task.owner_id != current_user.id:\n        raise HTTPException(\n            status_code=status.HTTP_403_FORBIDDEN,\n            detail=\"Only task owner can assign tasks\"\n        )\n    \n    assignee = db.query(User).filter(User.id == assignee_uuid).first()\n    \n    if not assignee or not assignee.is_active:\n        raise HTTPException(\n            status_code=status.HTTP_404_NOT_FOUND,\n            detail=\"Assignee not found or inactive\"\n        )\n    \n    try:\n        task.assignee_id = assignee_uuid\n        task.updated_at = datetime.utcnow()\n        db.commit()\n        \n        return {\n            \"message\": f\"Task assigned to {assignee.username}\",\n            \"assignee\": {\n                \"id\": str(assignee.id),\n                \"username\": assignee.username,\n                \"full_name\": assignee.full_name\n            }\n        }\n        \n    except Exception:\n        db.rollback()\n        raise HTTPException(\n            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,\n            detail=\"Task assignment failed. Please try again.\"\n        )\n\n\n@router.get(\"/stats/summary\")\nasync def get_task_stats(\n    current_user = Depends(auth_deps[\"get_current_active_user\"]),\n    db: Session = Depends(get_db)\n) -> Dict[str, Any]:\n    \"\"\"\n    SECURE: User's own task statistics\n    \"\"\"\n    try:\n        # SECURE: Only current user's tasks\n        base_query = db.query(Task).filter(Task.owner_id == current_user.id)\n        \n        stats = {\n            \"total_tasks\": base_query.count(),\n            \"pending\": base_query.filter(Task.status == \"pending\").count(),\n            \"in_progress\": base_query.filter(Task.status == \"in_progress\").count(),\n            \"completed\": base_query.filter(Task.status == \"completed\").count(),\n            \"cancelled\": base_query.filter(Task.status == \"cancelled\").count(),\n            \"high_priority\": base_query.filter(Task.priority == \"high\").count(),\n            \"overdue\": base_query.filter(\n                Task.due_date < datetime.utcnow(),\n                Task.status.in_([\"pending\", \"in_progress\"])\n            ).count()\n        }\n        \n        return stats\n        \n    except Exception:\n        raise HTTPException(\n            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,\n            detail=\"Failed to retrieve statistics. Please try again.\"\n        )\n\n\n# Health check endpoint\n@router.get(\"/health\")\nasync def tasks_health_check() -> Dict[str, Any]:\n    \"\"\"\n    SECURE: Basic health check without system information disclosure\n    \"\"\"\n    return {\n        \"status\": \"healthy\",\n        \"service\": \"tasks\",\n        \"timestamp\": datetime.utcnow().isoformat()\n    }\n\n\n# No debug endpoints in secure version - they would violate security principles"