"""
Secure Models Package
Proper security implementations with validation and protection
"""

from .user import SecureUser as User
from .task import SecureTask as Task

__all__ = ["User", "Task"]