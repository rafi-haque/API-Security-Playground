# Changelog

All notable changes to the API Security Playground project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [2.0.0] - 2025-09-26

### 🎉 Major Fixes & Improvements

This release contains comprehensive fixes that restore full functionality to the API Security Playground.

### Added
- ✅ Complete integration test suite with end-to-end user flow testing
- ✅ Comprehensive security logging with structured event tracking
- ✅ Automatic database table creation on startup
- ✅ Health check endpoints for both API versions
- ✅ Proper FastAPI middleware integration patterns
- ✅ Version-specific API route prefixes (`/vulnerable/*` and `/secure/*`)

### Fixed
- 🔧 **Critical**: Fixed FastAPI middleware constructor patterns for SecurityHeadersMiddleware and RateLimitMiddleware
- 🔧 **Critical**: Resolved SQLAlchemy model registry conflicts by renaming classes:
  - `User` → `VulnerableUser` / `SecureUser`  
  - `Task` → `VulnerableTask` / `SecureTask`
- 🔧 **Critical**: Fixed JWT authentication system with proper token generation and validation
- 🔧 **Critical**: Fixed password verification in user models (MD5 for vulnerable, bcrypt for secure)
- 🔧 **Authentication**: Fixed SecurityEvent construction in application startup
- 🔧 **Database**: Fixed SQLAlchemy model relationships and foreign key references
- 🔧 **Routing**: Fixed FastAPI route registration with proper version prefixes
- 🔧 **Testing**: Fixed integration test endpoints to use correct API paths
- 🔧 **Import**: Resolved all import conflicts between vulnerable and secure modules

### Changed
- 🔄 **Breaking**: API endpoints now use version prefixes:
  - Secure endpoints: `/secure/auth/*`, `/secure/users/*`, `/secure/tasks/*`
  - Vulnerable endpoints: `/vulnerable/auth/*`, `/vulnerable/users/*`, `/vulnerable/tasks/*`
- 🔄 **Database**: Model classes renamed to avoid conflicts (backward compatible via imports)
- 🔄 **Security**: Enhanced security logging with detailed event tracking
- 🔄 **Testing**: Updated integration tests to work with new endpoint structure

### Technical Details

#### Middleware Fixes
```python
# Before (broken)
class SecurityHeadersMiddleware:
    def __init__(self, app, config=None):  # Missing app usage

# After (working)  
class SecurityHeadersMiddleware:
    def __init__(self, app: ASGIApp, config: SecurityConfig = None):
        self.app = app  # Properly store app reference
```

#### Model Conflict Resolution
```python
# Before (conflicting)
class User(Base):  # Same name in both modules
    __tablename__ = 'users'

# After (resolved)
class VulnerableUser(Base):
    __tablename__ = 'vulnerable_users'

class SecureUser(Base):  
    __tablename__ = 'secure_users'
```

#### Authentication System
```python
# Before (broken password check)
def check_password(self, password: str) -> bool:
    return self.password_hash == password  # Plain comparison

# After (working)
def check_password(self, password: str) -> bool:
    password_hash = hashlib.md5(password.encode()).hexdigest()
    return self.password_hash == password_hash
```

#### Route Registration
```python
# Before (no prefixes)
app.include_router(auth_router, prefix="/auth")

# After (with version prefixes)
app.include_router(vulnerable_auth_router, prefix="/vulnerable/auth")
app.include_router(secure_auth_router, prefix="/secure/auth")
```

### Testing Coverage
- ✅ Integration tests: User registration → Login → Profile access → Profile update → Logout
- ✅ Authentication middleware tests
- ✅ Database operation tests  
- ✅ Security header validation tests
- ✅ Rate limiting functionality tests
- ✅ End-to-end API workflow tests

### Validation Results
- ✅ FastAPI applications start successfully without errors
- ✅ Database tables created automatically on startup
- ✅ JWT authentication working correctly
- ✅ All API endpoints accessible with proper routing
- ✅ Security middleware applied correctly
- ✅ Integration tests passing completely
- ✅ API documentation accessible at `/docs` endpoints

### Performance
- 🚀 Improved application startup time with optimized middleware loading
- 🚀 Enhanced database query performance with proper ORM relationships
- 🚀 Reduced memory usage through fixed model conflicts

### Documentation
- 📚 Updated README with comprehensive setup and usage instructions
- 📚 Added troubleshooting guide for common issues
- 📚 Enhanced API endpoint documentation with examples
- 📚 Added testing guide with specific commands

## [1.0.0] - Previous Release

### Initial Release
- Initial implementation of vulnerable and secure API versions
- Basic OWASP API Security Top 10 coverage
- Docker support
- Postman collections
- Basic test suite

---

## Migration Guide

### From 1.x to 2.0

#### API Endpoint Changes
Update your API calls to include version prefixes:

```bash
# Old (1.x)
POST /auth/login

# New (2.0)  
POST /vulnerable/auth/login  # or /secure/auth/login
```

#### Import Changes (for developers)
Model imports now use specific class names:

```python
# Old
from src.vulnerable.models.user import User
from src.secure.models.user import User  # Conflict!

# New  
from src.vulnerable.models.user import VulnerableUser
from src.secure.models.user import SecureUser
```

#### Testing Updates
Update test endpoints:

```python
# Old
client.get("/users/profile")

# New
client.get("/vulnerable/users/profile")  
```

All changes are backward compatible through import aliases where possible.