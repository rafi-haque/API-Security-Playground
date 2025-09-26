# GitHub Copilot Instructions: API Security Playground

## Project Context
You are working on the **API Security Playground**, an educational cybersecurity project that demonstrates OWASP API Security Top 10 vulnerabilities. This project requires implementing both **intentionally vulnerable** and **secure** versions of the same API endpoints.

## Critical Guidelines

### 🔴 Security Context Awareness
- **DUAL IMPLEMENTATION REQUIRED**: Every endpoint needs both vulnerable and secure versions
- **EDUCATIONAL PURPOSE**: Vulnerabilities are intentional for learning, not accidents
- **CLEAR LABELING**: All vulnerable code must be clearly marked and documented
- **ETHICAL USE**: Only for controlled educational environments

### 🎯 Code Generation Priorities

1. **Constitution Compliance**
   - P1: Educational Integrity - Always provide both vulnerable and secure examples
   - P2: Safety & Isolation - Include deployment warnings and access controls
   - P3: Toolchain Compliance - Suggest JetBrains IDE and Postman Pro integration
   - P4: Complete Documentation - Generate comprehensive docstrings and comments

2. **Vulnerability Implementation**
   - When implementing vulnerabilities, include clear comments explaining the security flaw
   - Always provide the corresponding secure implementation immediately after
   - Use TODO comments to link vulnerable patterns to their fixes

3. **Security-First Suggestions**
   - When suggesting code, default to secure patterns unless explicitly asked for vulnerable versions
   - Highlight security implications of code choices
   - Suggest security testing approaches

## Technology Stack Specifics

### Backend Framework: FastAPI (Python 3.11+)
```python
# Preferred imports and setup
from fastapi import FastAPI, Depends, HTTPException, status
from fastapi.security import HTTPBearer, HTTPAuthorizationCredentials
from sqlalchemy.orm import Session
from pydantic import BaseModel, EmailStr
import bcrypt
import jwt
from datetime import datetime, timedelta
```

### Database: PostgreSQL with SQLAlchemy
```python
# Preferred ORM patterns
from sqlalchemy import Column, Integer, String, Boolean, DateTime, ForeignKey
from sqlalchemy.ext.declarative import declarative_base
from sqlalchemy.orm import relationship
```

### Security Libraries
```python
# For secure implementations
import secrets
from argon2 import PasswordHasher
from slowapi import Limiter, _rate_limit_exceeded_handler
from slowapi.util import get_remote_address
```

## Code Pattern Examples

### ❌ Vulnerable Pattern Example
```python
# VULNERABLE: BOLA - No ownership validation
@app.get("/api/v1/tasks/{task_id}")
async def get_task_vulnerable(task_id: int, db: Session = Depends(get_db)):
    """
    VULNERABILITY: Broken Object Level Authorization (BOLA)
    This endpoint allows users to access any task by ID without 
    checking if they own the task.
    
    SECURITY RISK: Users can access other users' private tasks
    FIX: See get_task_secure() for proper ownership validation
    """
    task = db.query(Task).filter(Task.id == task_id).first()
    if not task:
        raise HTTPException(status_code=404, detail="Task not found")
    return task
```

### ✅ Secure Pattern Example
```python
# SECURE: Proper ownership validation
@app.get("/api/v2/tasks/{task_id}")
async def get_task_secure(
    task_id: int, 
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db)
):
    """
    SECURE: Proper Object Level Authorization
    This endpoint validates that the requesting user owns the task
    before returning task data.
    
    SECURITY FEATURES:
    - Ownership validation (task.owner_id == current_user.id)
    - Consistent error responses
    - Audit logging for access attempts
    """
    task = db.query(Task).filter(
        Task.id == task_id,
        Task.owner_id == current_user.id  # Ownership validation
    ).first()
    
    if not task:
        # Log unauthorized access attempt
        log_security_event(
            user_id=current_user.id,
            event_type="unauthorized_task_access",
            details={"attempted_task_id": task_id}
        )
        raise HTTPException(status_code=404, detail="Task not found")
    
    return task
```

## Specific Vulnerability Implementation Guidance

### BOLA (Broken Object Level Authorization)
```python
# When implementing BOLA vulnerabilities:
# - Remove ownership checks in database queries
# - Use direct object references (integer IDs)
# - Don't validate user context

# When implementing BOLA fixes:
# - Always include ownership validation
# - Use UUIDs instead of sequential IDs
# - Log unauthorized access attempts
```

### SQL Injection
```python
# Vulnerable: String concatenation
query = f"SELECT * FROM users WHERE username = '{username}'"

# Secure: Parameterized queries
query = "SELECT * FROM users WHERE username = %s"
```

### Mass Assignment
```python
# Vulnerable: Accept all fields
def update_user(user_id: int, **data):
    # Allows role escalation via data['role']
    
# Secure: Field whitelisting
def update_user(user_id: int, data: UserUpdateModel):
    # Only allows specific fields via Pydantic model
```

## Testing Integration Suggestions

### Postman Collection Generation
```python
# Include Postman test scripts in docstrings
"""
Postman Test Script:
```javascript
pm.test("BOLA vulnerability exists", function () {
    pm.response.to.have.status(200);
    pm.expect(pm.response.json()).to.have.property('id');
});
```
"""
```

### Security Test Cases
```python
# Suggest pytest security test patterns
def test_bola_vulnerability():
    """Test that BOLA vulnerability exists in vulnerable version"""
    
def test_bola_fixed():
    """Test that BOLA is properly fixed in secure version"""
```

## Code Review Checklist Integration

When generating code, always include:

```python
"""
SECURITY REVIEW CHECKLIST:
□ Input validation implemented
□ Authentication required
□ Authorization validated  
□ Rate limiting applied
□ Audit logging included
□ Error handling secure
□ Documentation complete

VULNERABILITY DEMO (if applicable):
□ Clear vulnerability explanation
□ Exploitation method documented
□ Secure fix implemented
□ Postman tests provided
"""
```

## Common Anti-Patterns to Avoid

### ❌ Don't Do This
```python
# Don't mix vulnerable and secure code in same endpoint
# Don't implement vulnerabilities without clear documentation
# Don't forget to implement the secure version
# Don't expose sensitive data in error messages (unless intentionally vulnerable)
```

### ✅ Do This Instead
```python
# Separate vulnerable and secure endpoints clearly
# Always document security implications
# Provide both versions with clear labeling
# Include educational value in all security decisions
```

## IDE Integration Suggestions

### JetBrains PyCharm Features to Leverage
- **Database Integration**: Connect to PostgreSQL for query testing
- **HTTP Client**: Test API endpoints directly from IDE
- **Security Inspections**: Enable security-focused code analysis
- **Breakpoint Debugging**: Debug both vulnerable and secure flows

### Suggested File Structure
```
src/
├── vulnerable/          # Vulnerable implementations
│   ├── auth.py
│   ├── tasks.py
│   └── users.py
├── secure/             # Secure implementations  
│   ├── auth.py
│   ├── tasks.py
│   └── users.py
├── models/             # Shared data models
├── utils/              # Shared utilities
└── tests/              # Security tests
```

## Documentation Standards

Every function should include:
1. **Purpose**: What the endpoint does
2. **Security Context**: Vulnerable or secure version
3. **Risk/Mitigation**: Security implications
4. **Testing**: How to verify behavior
5. **References**: OWASP mapping where applicable

Remember: The goal is education through practical demonstration of both vulnerable and secure coding patterns. Always prioritize learning value and ethical use.