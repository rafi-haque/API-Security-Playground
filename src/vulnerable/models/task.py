"""
Vulnerable Task Model
Intentionally insecure implementation for educational purposes
"""
from datetime import datetime
from typing import Optional, Dict, Any

from sqlalchemy import Column, Integer, String, Text, DateTime, ForeignKey, JSON
from sqlalchemy.orm import relationship

from src.shared.database import Base


class VulnerableTask(Base):
    """Vulnerable Task model with security flaws"""
    __tablename__ = "vulnerable_tasks"
    
    # VULNERABILITY: Sequential integer IDs (predictable, enumerable)
    id = Column(Integer, primary_key=True, index=True, autoincrement=True)
    
    # VULNERABILITY: No length limits or validation
    title = Column(String)      # No length limit, XSS storage
    description = Column(Text)  # No length limit, XSS storage
    priority = Column(String)   # No validation
    status = Column(String, default="pending")  # No validation
    
    # VULNERABILITY: Foreign key without proper validation
    owner_id = Column(Integer, ForeignKey("vulnerable_users.id"))  # No ownership validation
    
    # VULNERABILITY: Unvalidated JSON storage
    task_metadata = Column(JSON)     # Can store malicious data
    tags = Column(JSON)         # Can store XSS payloads
    
    # VULNERABILITY: Exposed internal fields
    created_at = Column(DateTime, default=datetime.utcnow)
    updated_at = Column(DateTime, default=datetime.utcnow, onupdate=datetime.utcnow)
    completed_at = Column(DateTime)
    
    # VULNERABILITY: No access control on relationships
    owner = relationship("VulnerableUser", back_populates="tasks")
    
    def __init__(self, **kwargs):
        """VULNERABILITY: Mass assignment - accepts any keyword arguments"""
        for key, value in kwargs.items():
            if hasattr(self, key):
                setattr(self, key, value)
    
    def to_dict(self):
        """VULNERABILITY: Exposes all fields including potentially sensitive ones"""
        return {
            "id": self.id,
            "title": self.title,                       # XSS risk
            "description": self.description,           # XSS risk
            "priority": self.priority,
            "status": self.status,
            "owner_id": self.owner_id,                 # Exposes owner info
            "metadata": self.task_metadata,                 # May contain sensitive data
            "tags": self.tags,                         # XSS risk
            "created_at": self.created_at.isoformat() if self.created_at else None,
            "updated_at": self.updated_at.isoformat() if self.updated_at else None,
            "completed_at": self.completed_at.isoformat() if self.completed_at else None,
        }
    
    def update_from_dict(self, data: dict):
        """VULNERABILITY: Mass assignment - updates any provided field"""
        for key, value in data.items():
            if hasattr(self, key):
                # No validation or ownership checks
                setattr(self, key, value)
        self.updated_at = datetime.utcnow()
    
    def can_be_accessed_by(self, user_id: int) -> bool:
        """VULNERABILITY: Broken object level authorization - always returns True"""
        # This is the vulnerability - no actual ownership check
        return True  # Any user can access any task
    
    def can_be_modified_by(self, user_id: int) -> bool:
        """VULNERABILITY: Broken object level authorization - always returns True"""
        # This is the vulnerability - no actual ownership check
        return True  # Any user can modify any task
    
    def add_tag(self, tag: str):
        """VULNERABILITY: No validation on tags (XSS storage)"""
        if self.tags is None:
            self.tags = []
        
        # No validation - stores raw tag (XSS vulnerability)
        self.tags.append(tag)
    
    def set_metadata(self, key: str, value: Any):
        """VULNERABILITY: Unvalidated metadata storage"""
        if self.task_metadata is None:
            self.task_metadata = {}
        
        # No validation - can store any data including malicious content
        self.task_metadata[key] = value
    
    def mark_completed(self):
        """VULNERABILITY: No authorization check for status changes"""
        self.status = "completed"
        self.completed_at = datetime.utcnow()
        self.updated_at = datetime.utcnow()
    
    def assign_to_user(self, user_id: int):
        """VULNERABILITY: No validation on user assignment"""
        # No check if user exists or if current user can reassign
        self.owner_id = user_id
        self.updated_at = datetime.utcnow()
    
    @classmethod
    def search(cls, query: str, db_session):
        """VULNERABILITY: SQL injection in search functionality"""
        # This is a placeholder - actual implementation would use raw SQL
        # and be vulnerable to SQL injection
        
        # VULNERABILITY: Direct string formatting (SQL injection)
        # In real implementation, this would use raw SQL like:
        # sql = f"SELECT * FROM vulnerable_tasks WHERE title LIKE '%{query}%' OR description LIKE '%{query}%'"
        # return db_session.execute(sql).fetchall()
        
        # For now, return ORM query (will be replaced with vulnerable raw SQL)
        return db_session.query(cls).filter(
            cls.title.contains(query) | cls.description.contains(query)
        ).all()
    
    def __repr__(self):
        return f"<VulnerableTask(id={self.id}, title={self.title[:30]}..., owner_id={self.owner_id})>"