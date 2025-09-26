"""
Vulnerable Models Package
Intentionally insecure implementations for educational purposes
"""

from .user import VulnerableUser as User
from .task import VulnerableTask as Task

__all__ = ["User", "Task"]