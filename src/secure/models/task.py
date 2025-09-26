"""
Secure Task Model
Proper security implementation with input validation and access control
"""
import uuid
import html
import re
from datetime import datetime
from typing import Optional, Dict, Any, List

from sqlalchemy import Column, String, Text, DateTime, ForeignKey, JSON
from sqlalchemy.dialects.postgresql import UUID
from sqlalchemy.orm import relationship, validates
from sqlalchemy.ext.hybrid import hybrid_property

from src.shared.database import Base


class SecureTask(Base):
    """Secure Task model with proper security controls"""
    __tablename__ = "secure_tasks"
    
    # SECURE: UUID primary key (unpredictable, non-enumerable)
    id = Column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4, index=True)
    
    # SECURE: Length-limited and validated fields
    title = Column(String(200), nullable=False)
    description = Column(Text)  # Will be validated and sanitized
    priority = Column(String(10), default="medium", nullable=False)
    status = Column(String(20), default="pending", nullable=False)
    
    # SECURE: Proper foreign key relationship
    owner_id = Column(UUID(as_uuid=True), ForeignKey("secure_users.id"), nullable=False, index=True)
    
    # SECURE: Validated JSON storage
    _metadata = Column("metadata", JSON)  # Protected with validation
    _tags = Column("tags", JSON)          # Protected with validation
    
    # SECURE: Audit fields
    created_at = Column(DateTime, default=datetime.utcnow, nullable=False)
    updated_at = Column(DateTime, default=datetime.utcnow, onupdate=datetime.utcnow, nullable=False)
    completed_at = Column(DateTime)
    
    # SECURE: Proper relationship with back reference
    owner = relationship("SecureUser", back_populates="tasks")
    
    def __init__(self, title: str, owner_id: uuid.UUID, description: str = None, 
                 priority: str = "medium", **kwargs):
        """SECURE: Controlled initialization with required fields"""
        self.title = title
        self.owner_id = owner_id
        self.description = description
        self.priority = priority
        
        # Only allow safe optional fields
        safe_fields = {'status'}
        for key, value in kwargs.items():
            if key in safe_fields:
                setattr(self, key, value)
    
    @validates('title')
    def validate_title(self, key, title):
        """SECURE: Title validation and XSS prevention"""
        if not title or len(title.strip()) == 0:
            raise ValueError("Title is required")
        
        if len(title) > 200:
            raise ValueError("Title is too long (max 200 characters)")
        
        # XSS prevention
        title = html.escape(title.strip())
        
        # Additional XSS patterns
        dangerous_patterns = [
            r'<script.*?>.*?</script>',
            r'javascript:',
            r'on\w+\s*=',
        ]
        
        for pattern in dangerous_patterns:
            if re.search(pattern, title, re.IGNORECASE):
                raise ValueError("Title contains potentially dangerous content")
        
        return title
    
    @validates('description')
    def validate_description(self, key, description):
        """SECURE: Description validation and XSS prevention"""
        if description is None:
            return description
        
        if len(description) > 5000:
            raise ValueError("Description is too long (max 5000 characters)")
        
        # XSS prevention
        description = html.escape(description)
        
        # Check for dangerous patterns
        dangerous_patterns = [
            r'<script.*?>.*?</script>',
            r'javascript:',
            r'on\w+\s*=',
            r'<iframe.*?>.*?</iframe>',
        ]
        
        for pattern in dangerous_patterns:
            if re.search(pattern, description, re.IGNORECASE):
                raise ValueError("Description contains potentially dangerous content")
        
        return description
    
    @validates('priority')
    def validate_priority(self, key, priority):
        """SECURE: Priority validation with whitelist"""
        valid_priorities = ['low', 'medium', 'high', 'urgent']
        
        if priority not in valid_priorities:
            raise ValueError(f"Priority must be one of: {', '.join(valid_priorities)}")
        
        return priority
    
    @validates('status')
    def validate_status(self, key, status):
        """SECURE: Status validation with whitelist"""
        valid_statuses = ['pending', 'in_progress', 'completed', 'cancelled']
        
        if status not in valid_statuses:
            raise ValueError(f"Status must be one of: {', '.join(valid_statuses)}")
        
        return status
    
    def get_metadata(self):
        """SECURE: Protected metadata access"""
        return self._metadata or {}
    
    @hybrid_property
    def tags(self):
        """SECURE: Protected tags access"""
        return self._tags or []
    
    def can_be_accessed_by(self, user_id: uuid.UUID) -> bool:
        """SECURE: Proper ownership validation"""
        return self.owner_id == user_id
    
    def can_be_modified_by(self, user_id: uuid.UUID) -> bool:
        """SECURE: Proper ownership validation for modifications"""
        return self.owner_id == user_id
    
    def add_tag(self, tag: str, user_id: uuid.UUID):
        """SECURE: Validated tag addition with ownership check"""
        if not self.can_be_modified_by(user_id):
            raise PermissionError("You don't have permission to modify this task")
        
        if not tag or len(tag.strip()) == 0:
            raise ValueError("Tag cannot be empty")
        
        if len(tag) > 50:
            raise ValueError("Tag is too long (max 50 characters)")
        
        # Sanitize tag
        tag = html.escape(tag.strip())
        
        # Initialize tags if None
        if self._tags is None:
            self._tags = []
        
        # Check for duplicates
        if tag in self._tags:
            return  # Tag already exists
        
        # Limit number of tags
        if len(self._tags) >= 10:
            raise ValueError("Maximum of 10 tags allowed per task")
        
        self._tags.append(tag)
        self.updated_at = datetime.utcnow()
    
    def remove_tag(self, tag: str, user_id: uuid.UUID):
        """SECURE: Tag removal with ownership check"""
        if not self.can_be_modified_by(user_id):
            raise PermissionError("You don't have permission to modify this task")
        
        if self._tags and tag in self._tags:
            self._tags.remove(tag)
            self.updated_at = datetime.utcnow()
    
    def set_metadata(self, key: str, value: Any, user_id: uuid.UUID):
        """SECURE: Validated metadata storage with ownership check"""
        if not self.can_be_modified_by(user_id):
            raise PermissionError("You don't have permission to modify this task")
        
        if not key or len(key.strip()) == 0:
            raise ValueError("Metadata key cannot be empty")
        
        if len(key) > 50:
            raise ValueError("Metadata key is too long (max 50 characters)")
        
        # Validate key contains only safe characters
        if not re.match(r'^[a-zA-Z0-9_-]+$', key):
            raise ValueError("Metadata key can only contain letters, numbers, hyphens, and underscores")
        
        # Initialize metadata if None
        if self._metadata is None:
            self._metadata = {}
        
        # Limit metadata size
        if len(self._metadata) >= 20:
            raise ValueError("Maximum of 20 metadata entries allowed per task")
        
        # Validate value
        if isinstance(value, str):
            if len(value) > 500:
                raise ValueError("Metadata value is too long (max 500 characters)")
            value = html.escape(value)
        elif not isinstance(value, (int, float, bool, type(None))):
            raise ValueError("Metadata value must be string, number, boolean, or null")
        
        self._metadata[key] = value
        self.updated_at = datetime.utcnow()
    
    def update_status(self, new_status: str, user_id: uuid.UUID):
        """SECURE: Status update with ownership validation"""
        if not self.can_be_modified_by(user_id):
            raise PermissionError("You don't have permission to modify this task")
        
        old_status = self.status
        self.status = new_status  # Will trigger validator
        
        # Set completion timestamp
        if new_status == "completed" and old_status != "completed":
            self.completed_at = datetime.utcnow()
        elif new_status != "completed":
            self.completed_at = None
        
        self.updated_at = datetime.utcnow()
    
    def update_profile(self, data: Dict[str, Any], user_id: uuid.UUID):
        """SECURE: Controlled task updates with ownership validation"""
        if not self.can_be_modified_by(user_id):
            raise PermissionError("You don't have permission to modify this task")
        
        # Only allow safe fields to be updated
        allowed_fields = {'title', 'description', 'priority', 'status'}
        
        for key, value in data.items():
            if key in allowed_fields:
                # Use validator by setting attribute
                setattr(self, key, value)
        
        self.updated_at = datetime.utcnow()
    
    def to_dict(self, include_metadata: bool = False) -> Dict[str, Any]:
        """SECURE: Controlled data serialization"""
        data = {
            "id": str(self.id),  # Convert UUID to string
            "title": self.title,
            "description": self.description,
            "priority": self.priority,
            "status": self.status,
            "owner_id": str(self.owner_id),
            "created_at": self.created_at.isoformat(),
            "updated_at": self.updated_at.isoformat(),
            "completed_at": self.completed_at.isoformat() if self.completed_at else None,
        }
        
        # Include metadata and tags only if requested
        if include_metadata:
            data.update({
                "metadata": self.get_metadata(),
                "tags": self.tags,
            })
        
        return data
    
    @classmethod
    def search_for_user(cls, query: str, user_id: uuid.UUID, db_session):
        """SECURE: Safe search with parameterized queries and ownership filter"""
        if not query or len(query.strip()) == 0:
            return []
        
        # Limit query length to prevent DoS
        if len(query) > 100:
            raise ValueError("Search query is too long")
        
        # Sanitize query
        query = query.strip()
        
        # Use parameterized query (safe from SQL injection)
        return db_session.query(cls).filter(
            cls.owner_id == user_id,  # Only search user's own tasks
            (cls.title.ilike(f"%{query}%") | cls.description.ilike(f"%{query}%"))
        ).limit(100).all()  # Limit results to prevent DoS
    
    def __repr__(self):
        return f"<SecureTask(id={self.id}, title={self.title[:30]}..., owner_id={self.owner_id})>"