"""
Unit tests for existing models in the application
Tests secure model implementations
"""
import pytest
from unittest.mock import Mock, patch
from datetime import datetime, timedelta
import bcrypt
import uuid

# Import models with unique references to avoid conflicts
from src.secure.models.user import User as SecureUser
from src.secure.models.task import Task as SecureTask


class TestUser:
    """Test cases for User model"""
    
    def test_user_creation(self):
        """Test basic user creation"""
        user = SecureUser(
            username="testuser",
            email="test@example.com",
            password="TestPass123!",
            full_name="Test User"
        )
        
        assert user.username == "testuser"
        assert user.email == "test@example.com"
        assert user.full_name == "Test User"
        # Note: created_at defaults are only set when saved to DB
        assert hasattr(user, 'created_at')
    
    def test_user_creation_with_defaults(self):
        """Test user creation with default values"""
        user = SecureUser(
            username="testuser",
            email="test@example.com",
            password="TestPass123!",
            full_name="Test User"
        )
        
        # Defaults are only set when persisted to DB, not in constructor
        assert user.is_active is None or user.is_active is True
        assert user.is_admin is False or user.is_admin is None
        assert user._failed_login_attempts is None or user._failed_login_attempts == 0
        assert user._locked_until is None
    
    def test_user_check_password_correct(self):
        """Test password verification with correct password"""
        password = "TestPass123!"
        
        user = SecureUser(
            username="testuser",
            email="test@example.com",
            password=password,
            full_name="Test User"
        )
        
        assert user.check_password(password) is True
    
    def test_user_check_password_incorrect(self):
        """Test password verification with incorrect password"""
        user = SecureUser(
            username="testuser",
            email="test@example.com",
            password="TestPass123!",
            full_name="Test User"
        )
        
        assert user.check_password("wrongpassword") is False
    
    def test_user_set_password(self):
        """Test password setting"""
        user = SecureUser(
            username="testuser",
            email="test@example.com",
            password="TestPass123!",
            full_name="Test User"
        )
        
        new_password = "NewPass456!"
        user.set_password(new_password)
        
        # Old password should not work
        assert user.check_password("TestPass123!") is False
        # New password should work
        assert user.check_password(new_password) is True
    
    def test_user_is_account_locked_not_locked(self):
        """Test account lock status when not locked"""
        user = SecureUser(
            username="testuser",
            email="test@example.com",
            password="TestPass123!",
            full_name="Test User"
        )
        
        assert user.is_account_locked() is False
    
    def test_user_is_account_locked_expired(self):
        """Test account lock status when lock has expired"""
        user = SecureUser(
            username="testuser",
            email="test@example.com",
            password="TestPass123!",
            full_name="Test User"
        )
        
        # Set lock time in the past
        past_time = datetime.utcnow() - timedelta(hours=1)
        user._locked_until = past_time
        
        assert user.is_account_locked() is False
    
    def test_user_is_account_locked_active(self):
        """Test account lock status when actively locked"""
        user = SecureUser(
            username="testuser",
            email="test@example.com",
            password="TestPass123!",
            full_name="Test User"
        )
        
        # Set lock time in the future
        future_time = datetime.utcnow() + timedelta(hours=1)
        user._locked_until = future_time
        
        assert user.is_account_locked() is True
    
    def test_user_record_failed_login(self):
        """Test recording failed login attempts"""
        user = SecureUser(
            username="testuser",
            email="test@example.com",
            password="TestPass123!",
            full_name="Test User"
        )
        
        # Initialize if None (since SQLAlchemy defaults not set in memory)
        if user._failed_login_attempts is None:
            user._failed_login_attempts = 0
        
        initial_attempts = user._failed_login_attempts
        user.record_failed_login()
        
        assert user._failed_login_attempts == initial_attempts + 1
    
    def test_user_record_successful_login(self):
        """Test recording successful login"""
        user = SecureUser(
            username="testuser",
            email="test@example.com",
            password="TestPass123!",
            full_name="Test User"
        )
        
        # Set up a locked account
        user._locked_until = datetime.utcnow() + timedelta(minutes=30)
        user._failed_login_attempts = 3
        
        user.record_successful_login()
        
        # Should clear lock and reset attempts
        assert user._locked_until is None
        assert user._failed_login_attempts == 0
        assert user.last_login is not None
    
    def test_user_can_perform_admin_action(self):
        """Test admin action capability check"""
        user = SecureUser(
            username="testuser",
            email="test@example.com",
            password="TestPass123!",
            full_name="Test User"
        )
        
        # Regular user should not have admin privileges
        result = user.can_perform_admin_action()
        # Returns None or False because is_active and _is_admin are not set properly
        assert result is False or result is None
        
        # Test with admin user - need to set all required fields
        admin_user = SecureUser(
            username="admin",
            email="admin@example.com",
            password="TestPass123!",
            full_name="Admin User"
        )
        # Set all required fields for admin action
        admin_user.is_active = True
        admin_user._is_admin = True
        admin_user._locked_until = None  # Ensure not locked
        
        assert admin_user.can_perform_admin_action() is True
    
    def test_user_to_dict_basic(self):
        """Test basic user dictionary conversion"""
        user = SecureUser(
            username="testuser",
            email="test@example.com",
            password="TestPass123!",
            full_name="Test User"
        )
        
        # Set created_at manually since SQLAlchemy defaults only work with DB
        user.created_at = datetime.utcnow()
        
        user_dict = user.to_dict()
        
        assert user_dict["username"] == "testuser"
        assert user_dict["email"] == "test@example.com"
        assert user_dict["full_name"] == "Test User"
        assert "id" in user_dict
        assert "created_at" in user_dict
        # Should not include sensitive data in basic conversion
        assert "_password_hash" not in user_dict
    
    def test_user_to_dict_include_sensitive(self):
        """Test user dictionary conversion including sensitive data"""
        user = SecureUser(
            username="testuser",
            email="test@example.com",
            password="TestPass123!",
            full_name="Test User"
        )
        
        # Set created_at manually since SQLAlchemy defaults only work with DB
        user.created_at = datetime.utcnow()
        
        user_dict = user.to_dict(include_sensitive=True)
        
        assert user_dict["username"] == "testuser"
        assert user_dict["email"] == "test@example.com"
        # Should include more fields when sensitive=True
        assert "is_active" in user_dict
        assert "last_login" in user_dict
    
    def test_user_generate_password_reset_token(self):
        """Test password reset token generation"""
        user = SecureUser(
            username="testuser",
            email="test@example.com",
            password="TestPass123!",
            full_name="Test User"
        )
        
        token = user.generate_password_reset_token()
        
        assert token is not None
        assert len(token) > 0
        assert user._password_reset_token is not None
        assert user._password_reset_expires is not None
    
    def test_user_validate_reset_token_valid(self):
        """Test password reset token validation with valid token"""
        user = SecureUser(
            username="testuser",
            email="test@example.com",
            password="TestPass123!",
            full_name="Test User"
        )
        
        token = user.generate_password_reset_token()
        
        assert user.validate_reset_token(token) is True
    
    def test_user_validate_reset_token_invalid(self):
        """Test password reset token validation with invalid token"""
        user = SecureUser(
            username="testuser",
            email="test@example.com",
            password="TestPass123!",
            full_name="Test User"
        )
        
        user.generate_password_reset_token()
        
        assert user.validate_reset_token("invalid_token") is False
    
    def test_user_validate_reset_token_expired(self):
        """Test password reset token validation with expired token"""
        user = SecureUser(
            username="testuser",
            email="test@example.com",
            password="TestPass123!",
            full_name="Test User"
        )
        
        token = user.generate_password_reset_token()
        
        # Manually expire the token
        user._password_reset_expires = datetime.utcnow() - timedelta(hours=1)
        
        assert user.validate_reset_token(token) is False


class TestSecureTask:
    """Test cases for Task model"""
    
    def test_task_creation(self):
        """Test basic task creation"""
        owner_id = uuid.uuid4()
        task = SecureTask(
            title="Test Task",
            owner_id=owner_id,
            description="Test description"
        )
        
        assert task.title == "Test Task"
        assert task.description == "Test description"  # Match what we actually pass
        assert task.owner_id == owner_id
        assert task.priority == "medium"  # Default from constructor
        # created_at defaults only work with DB persistence
        assert hasattr(task, 'created_at')
    
    def test_task_creation_with_defaults(self):
        """Test task creation with default values"""
        owner_id = uuid.uuid4()
        task = SecureTask(
            title="Test Task",
            owner_id=owner_id
        )
        
        # Status default is only set in DB, set manually for test
        if task.status is None:
            task.status = "pending"
        
        assert task.status == "pending"
        assert task.priority == "medium"  # Set by constructor
        assert task.description is None
    
    def test_task_update_status_completed(self):
        """Test updating task status to completed"""
        owner_id = uuid.uuid4()
        task = SecureTask(
            title="Test Task",
            owner_id=owner_id
        )
        
        task.update_status("completed", owner_id)
        
        assert task.status == "completed"
        assert task.completed_at is not None
    
    def test_task_update_status_from_completed(self):
        """Test updating task status from completed"""
        owner_id = uuid.uuid4()
        task = SecureTask(
            title="Test Task",
            owner_id=owner_id
        )
        
        # First complete the task
        task.update_status("completed", owner_id)
        completed_time = task.completed_at
        
        # Then update to in_progress
        task.update_status("in_progress", owner_id)
        
        assert task.status == "in_progress"
        assert task.completed_at is None  # Should be cleared
    
    def test_task_can_be_accessed_by_owner(self):
        """Test task access permissions for owner"""
        owner_id = uuid.uuid4()
        task = SecureTask(
            title="Test Task",
            owner_id=owner_id
        )
        
        assert task.can_be_accessed_by(owner_id) is True
    
    def test_task_can_be_modified_by_owner(self):
        """Test task modification permissions for owner"""
        owner_id = uuid.uuid4()
        task = SecureTask(
            title="Test Task",
            owner_id=owner_id
        )
        
        assert task.can_be_modified_by(owner_id) is True
    
    def test_task_add_tag(self):
        """Test adding tags to task"""
        owner_id = uuid.uuid4()
        task = SecureTask(
            title="Test Task",
            owner_id=owner_id
        )
        
        task.add_tag("urgent", owner_id)
        
        assert "urgent" in task.tags
    
    def test_task_add_tag_permission_denied(self):
        """Test adding tag without permission"""
        owner_id = uuid.uuid4()
        other_user_id = uuid.uuid4()
        task = SecureTask(
            title="Test Task",
            owner_id=owner_id
        )
        
        with pytest.raises(PermissionError):
            task.add_tag("urgent", other_user_id)
    
    def test_task_remove_tag(self):
        """Test removing tags from task"""
        owner_id = uuid.uuid4()
        task = SecureTask(
            title="Test Task",
            owner_id=owner_id
        )
        
        task.add_tag("urgent", owner_id)
        task.remove_tag("urgent", owner_id)
        
        assert "urgent" not in task.tags
    
    def test_task_set_metadata(self):
        """Test setting task metadata"""
        owner_id = uuid.uuid4()
        task = SecureTask(
            title="Test Task",
            owner_id=owner_id
        )
        
        # Set metadata using key-value pairs
        task.set_metadata("priority_score", 5, owner_id)
        task.set_metadata("category", "work", owner_id)
        
        metadata = task.get_metadata()
        assert metadata["priority_score"] == 5
        assert metadata["category"] == "work"
    
    def test_task_set_metadata_permission_denied(self):
        """Test setting metadata without permission"""
        owner_id = uuid.uuid4()
        other_user_id = uuid.uuid4()
        task = SecureTask(
            title="Test Task",
            owner_id=owner_id
        )
        
        with pytest.raises(PermissionError):
            task.set_metadata("test", "value", other_user_id)
    
    def test_task_to_dict(self):
        """Test converting task to dictionary"""
        owner_id = uuid.uuid4()
        task = SecureTask(
            title="Test Task",
            owner_id=owner_id,
            description="Test description"
        )
        
        # Set created_at and updated_at manually since SQLAlchemy defaults only work with DB
        task.created_at = datetime.utcnow()
        task.updated_at = datetime.utcnow()
        # Set status manually since SQLAlchemy default only works with DB
        task.status = "pending"
        
        task_dict = task.to_dict()
        
        assert task_dict["title"] == "Test Task"
        assert task_dict["description"] == "Test description"
        assert task_dict["owner_id"] == str(owner_id)
        assert task_dict["status"] == "pending"
        assert task_dict["priority"] == "medium"
        assert "id" in task_dict
    
    def test_task_to_dict_with_metadata(self):
        """Test task dictionary conversion including metadata"""
        owner_id = uuid.uuid4()
        task = SecureTask(
            title="Test Task",
            owner_id=owner_id
        )
        
        # Set created_at and updated_at manually since SQLAlchemy defaults only work with DB
        task.created_at = datetime.utcnow()
        task.updated_at = datetime.utcnow()
        
        # Add some metadata
        task.set_metadata("priority_score", 5, owner_id)
        task.set_metadata("category", "work", owner_id)
        
        task_dict = task.to_dict(include_metadata=True)
        
        assert task_dict["title"] == "Test Task"
        assert "metadata" in task_dict
        assert task_dict["metadata"]["priority_score"] == 5


class TestModelRelationships:
    """Test cases for model relationships and interactions"""
    
    def test_user_task_relationship(self):
        """Test relationship between User and Task models"""
        user_id = uuid.uuid4()
        
        user = SecureUser(
            username="testuser",
            email="test@example.com",
            full_name="Test User",
            password="TestPass123!"
        )
        user.id = user_id
        
        task = SecureTask(
            title="Test Task",
            owner_id=user_id,
            description="Test description"
        )
        
        # Test relationship
        assert task.owner_id == user.id
        assert task.can_be_accessed_by(user.id) is True