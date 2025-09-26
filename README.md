# API Security Playground

[![Python](https://img.shields.io/badge/python-3.11+-blue.svg)](https://www.python.org/downloads/)
[![FastAPI](https://img.shields.io/badge/FastAPI-0.100+-green.svg)](https://fastapi.tiangolo.com)
[![License](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)
[![Security](https://img.shields.io/badge/security-educational-orange.svg)](#security-notice)

An educational API security playground demonstrating the **OWASP API Security Top 10** vulnerabilities and their secure implementations. This project provides both vulnerable and secure versions of the same API to help developers understand security risks and best practices.

## 🎯 Purpose

This playground is designed for:
- **Security Education**: Learn about API vulnerabilities in a safe environment
- **Developer Training**: Understand secure coding practices
- **Security Testing**: Practice identifying and exploiting API vulnerabilities
- **Research & Analysis**: Study real-world security implementation patterns

## ⚠️ Security Notice

**IMPORTANT**: This project intentionally contains security vulnerabilities for educational purposes. The vulnerable version should **NEVER** be deployed in a production environment or exposed to untrusted networks.

## 🏗️ Architecture

### Dual Implementation Approach
- **Vulnerable Version** (`/vulnerable`): Demonstrates common API security flaws
- **Secure Version** (`/secure`): Shows proper security implementations
- **Shared Components** (`/shared`): Common infrastructure and utilities

### Technology Stack
- **Framework**: FastAPI (Python 3.11+)
- **Database**: PostgreSQL with SQLAlchemy ORM
- **Authentication**: JWT with bcrypt password hashing
- **Caching/Rate Limiting**: Redis (optional)
- **Testing**: pytest with comprehensive security test suite
- **Documentation**: Automatic OpenAPI/Swagger documentation

## 🔓 OWASP API Security Top 10 Coverage

| Vulnerability | Vulnerable Implementation | Secure Implementation |
|---------------|--------------------------|----------------------|
| **API1: Broken Object Level Authorization** | ❌ No ownership validation | ✅ Strict ownership checks |
| **API2: Broken User Authentication** | ❌ SQL injection in auth | ✅ Parameterized queries + validation |
| **API3: Excessive Data Exposure** | ❌ Full user data exposure | ✅ Field whitelisting |
| **API4: Lack of Resources & Rate Limiting** | ❌ No rate limits | ✅ Configurable rate limiting |
| **API5: Broken Function Level Authorization** | ❌ Missing admin checks | ✅ RBAC enforcement |
| **API6: Mass Assignment** | ❌ Direct model updates | ✅ Input validation & filtering |
| **API7: Security Misconfiguration** | ❌ Weak security headers | ✅ Comprehensive security config |
| **API8: Injection** | ❌ Raw SQL queries | ✅ ORM with parameterized queries |
| **API9: Improper Assets Management** | ❌ Debug info exposure | ✅ Proper error handling |
| **API10: Insufficient Logging & Monitoring** | ❌ Minimal logging | ✅ Comprehensive security logging |

## 🚀 Quick Start

### Prerequisites
- Python 3.11 or higher
- SQLite (default) or PostgreSQL 12+ (for production)
- Redis (optional, for advanced rate limiting)
- Git

### Installation

1. **Clone the repository**
   ```bash
   git clone https://github.com/yourusername/API_Security_Playground.git
   cd API_Security_Playground
   ```

2. **Create virtual environment**
   ```bash
   python -m venv venv
   source venv/bin/activate  # On Windows: venv\Scripts\activate
   ```

3. **Install dependencies**
   ```bash
   pip install -r requirements.txt
   ```

4. **Setup environment variables (optional)**
   ```bash
   cp .env.example .env
   # Edit .env to customize database and Redis configurations
   # Default configuration uses SQLite and works out of the box
   ```

5. **Initialize database**
   ```bash
   # Database tables are created automatically on first run
   # No manual migration needed for SQLite setup
   
   # For PostgreSQL (optional):
   # docker-compose up -d postgres redis
   # python -m src.shared.database.init_db
   ```

### Running the Applications

#### Option 1: Using the Application Factory (Recommended)
```bash
# Run secure version (recommended for learning)
python -m src.shared.app_factory secure 8000

# Run vulnerable version (for security testing)
python -m src.shared.app_factory vulnerable 8001
```

#### Option 2: Using uvicorn directly
```bash
# Secure version with hot reload
uvicorn src.secure.main:app --host 0.0.0.0 --port 8000 --reload

# Vulnerable version with hot reload  
uvicorn src.vulnerable.main:app --host 0.0.0.0 --port 8001 --reload
```

#### Option 3: Using Docker (Advanced Setup)
```bash
# Start all services (PostgreSQL, Redis, both API versions)
docker-compose up

# Access APIs:
# Secure API: http://localhost:8000
# Vulnerable API: http://localhost:8001
```

### Verify Installation
```bash
# Check secure API
curl http://localhost:8000/health

# Check vulnerable API
curl http://localhost:8001/health

# View API documentation
# Secure: http://localhost:8000/docs
# Vulnerable: http://localhost:8001/docs
```

## 📚 Usage Guide

### 1. Explore API Documentation
- **Secure API**: http://localhost:8000/docs
- **Vulnerable API**: http://localhost:8001/docs

Both versions provide interactive Swagger UI documentation.

### 2. Authentication
Both APIs use JWT authentication with different security levels:

```bash
# Register a user (same endpoint for both versions)
curl -X POST "http://localhost:8000/secure/auth/register" \
  -H "Content-Type: application/json" \
  -d '{
    "username": "testuser",
    "email": "test@example.com", 
    "password": "SecurePass123!",
    "full_name": "Test User"
  }'

# Login to get JWT token
curl -X POST "http://localhost:8000/secure/auth/login" \
  -H "Content-Type: application/json" \
  -d '{
    "username": "testuser",
    "password": "SecurePass123!"
  }'

# Use token in subsequent requests
curl -X GET "http://localhost:8000/secure/users/profile" \
  -H "Authorization: Bearer YOUR_JWT_TOKEN"
```

**Note**: Replace `/secure/` with `/vulnerable/` in URLs to test the vulnerable version.

### 3. Testing Vulnerabilities

#### SQL Injection (Vulnerable Version)
```bash
# This works in vulnerable version but fails in secure version
curl -X POST "http://localhost:8001/vulnerable/auth/login" \
  -H "Content-Type: application/json" \
  -d '{
    "username": "admin'\'' OR '\''1'\''='\''1'\'' --",
    "password": "anything"
  }'
```

#### BOLA (Broken Object Level Authorization)
```bash
# Try accessing other users' data (works in vulnerable, blocked in secure)
curl -X GET "http://localhost:8001/vulnerable/users/999" \
  -H "Authorization: Bearer YOUR_TOKEN"
```

#### Mass Assignment
```bash
# Try to escalate privileges (works in vulnerable, filtered in secure)
curl -X PUT "http://localhost:8001/vulnerable/users/profile" \
  -H "Authorization: Bearer YOUR_TOKEN" \
  -H "Content-Type: application/json" \
  -d '{
    "full_name": "Updated Name",
    "is_admin": true,
    "role": "admin"
  }'
```

#### Excessive Data Exposure
```bash
# Vulnerable version exposes sensitive data, secure version filters it
curl -X GET "http://localhost:8001/vulnerable/users/profile" \
  -H "Authorization: Bearer YOUR_TOKEN"
```
  -H "Content-Type: application/json" \
  -d '{
    "full_name": "Updated",
    "is_admin": true,
    "role": "admin"
  }'
```

### 4. Using Postman Collections
Import the provided Postman collections from the `postman/` directory:
- `vulnerable-api-collection.json` - Vulnerability demonstrations
- `secure-api-collection.json` - Security testing
- `environment-template.json` - Environment variables

See [postman/README.md](postman/README.md) for detailed instructions.

## 🔧 Recent Updates & Fixes

### What's Fixed (September 2025)
✅ **Middleware Architecture**: Fixed FastAPI middleware integration for security headers and rate limiting  
✅ **SQLAlchemy Models**: Resolved model conflicts between vulnerable and secure versions  
✅ **Authentication System**: Fixed JWT token generation and validation  
✅ **Password Security**: Implemented proper MD5 (vulnerable) vs bcrypt (secure) handling  
✅ **Integration Tests**: Complete end-to-end user flow testing working  
✅ **Route Registration**: Fixed API endpoint routing with proper version prefixes  
✅ **Database Operations**: All CRUD operations working correctly  
✅ **Security Logging**: Comprehensive security event logging implemented  

### System Requirements Met
- ✅ FastAPI applications start successfully
- ✅ Database tables created automatically  
- ✅ Authentication middleware properly integrated
- ✅ Security headers applied correctly
- ✅ Rate limiting functional
- ✅ Integration tests passing
- ✅ API documentation accessible

## 🧪 Testing

### Run Test Suite
```bash
# Run all tests
pytest

# Run with coverage reporting
pytest --cov=src --cov-report=html --cov-report=term

# Run integration tests specifically
pytest tests/integration/ -v

# Run specific test categories
pytest tests/test_vulnerabilities.py -v
pytest tests/test_security.py -v

# Test both vulnerable and secure endpoints
pytest tests/integration/test_user_flow.py::TestUserFlowIntegration::test_complete_user_registration_flow_vulnerable -v
pytest tests/integration/test_user_flow.py::TestUserFlowIntegration::test_complete_user_registration_flow_secure -v
```

### Manual Testing
```bash
# Test application startup
python -m src.shared.app_factory secure 8000 &
python -m src.shared.app_factory vulnerable 8001 &

# Verify health endpoints
curl http://localhost:8000/health
curl http://localhost:8001/health

# Check API documentation
open http://localhost:8000/docs
open http://localhost:8001/docs
```

### Security Testing Scripts
```bash
# Run automated security tests
python scripts/security_test.py

# Test rate limiting
python scripts/test_rate_limiting.py

# SQL injection tests
python scripts/test_sql_injection.py
```

## 🐳 Docker Deployment

### Development Environment
```bash
# Start all services
docker-compose up -d

# View logs
docker-compose logs -f

# Stop services
docker-compose down
```

### Production-like Environment
```bash
# Use production configuration
docker-compose -f docker-compose.prod.yml up -d
```

### Custom Configuration
```yaml
# docker-compose.override.yml
version: '3.8'
services:
  secure-api:
    environment:
      - DATABASE_URL=postgresql://user:pass@postgres:5432/playground
      - REDIS_URL=redis://redis:6379
      - JWT_SECRET_KEY=your-secure-secret
```

## 🔧 Configuration

### Environment Variables
```bash
# Database
DATABASE_URL=postgresql://user:password@localhost:5432/api_security_playground

# Redis (optional)
REDIS_URL=redis://localhost:6379
USE_REDIS=true

# Security
JWT_SECRET_KEY=your-super-secret-jwt-key
JWT_ALGORITHM=HS256
JWT_EXPIRE_MINUTES=30

# Application
DEBUG=false
LOG_LEVEL=INFO
CORS_ORIGINS=["http://localhost:3000"]

# Rate Limiting
RATE_LIMIT_DEFAULT=100
RATE_LIMIT_LOGIN=5
RATE_LIMIT_REGISTER=3
```

### Security Configuration

#### Secure Version Features
- ✅ Strong JWT secrets with HS256 algorithm
- ✅ Bcrypt password hashing (cost factor 12)
- ✅ Input validation with Pydantic models
- ✅ Parameterized database queries
- ✅ Rate limiting (5 login attempts/minute)
- ✅ CORS with specific allowed origins
- ✅ Security headers (HSTS, CSP, X-Frame-Options)
- ✅ Object-level authorization checks
- ✅ Function-level authorization (RBAC)
- ✅ Audit logging with structured JSON
- ✅ Secure error handling (no info disclosure)

#### Vulnerable Version "Features"
- ❌ Weak JWT secrets ("secret")
- ❌ Raw SQL queries vulnerable to injection
- ❌ No input validation
- ❌ Missing authorization checks
- ❌ High rate limits (effectively disabled)
- ❌ Permissive CORS (allows all origins)
- ❌ Missing security headers
- ❌ Information disclosure in errors
- ❌ Mass assignment vulnerabilities
- ❌ Minimal logging

## 📊 Monitoring & Logging

### Security Event Logging
The secure version includes comprehensive security logging:

```json
{
  "timestamp": "2024-01-01T12:00:00Z",
  "event_type": "failed_login",
  "user_id": null,
  "endpoint": "/auth/login",
  "method": "POST",
  "ip_address": "192.168.1.100",
  "user_agent": "Mozilla/5.0...",
  "details": {
    "username": "admin",
    "reason": "invalid_credentials"
  }
}
```

### Log Files
- `logs/security.log` - Security events
- `logs/audit.log` - Admin actions and sensitive operations
- `logs/application.log` - General application logs

### Monitoring Endpoints
```bash
# Health check
GET /health

# Version and feature info
GET /version

# Admin statistics (admin only)
GET /admin/stats
```

## 🔍 Security Analysis

### Vulnerability Scanning
```bash
# Run security linting
bandit -r src/

# Check for known vulnerabilities
safety check

# Code quality analysis
ruff check src/
```

### Manual Security Testing
1. **Authentication Bypass**: Test SQL injection in login
2. **Authorization**: Test BOLA by accessing other users' resources
3. **Input Validation**: Test XSS, injection, file upload bypasses
4. **Rate Limiting**: Test brute force protection
5. **Information Disclosure**: Check error messages and headers
6. **Session Management**: Test JWT handling and expiration

### Automated Security Testing
Use the provided test scripts:
```bash
# Comprehensive security test suite
python scripts/run_security_tests.py

# Specific vulnerability tests
python scripts/test_bola.py
python scripts/test_injection.py
python scripts/test_mass_assignment.py
```

## 📖 Learning Resources

### Understanding the Vulnerabilities

#### API1: Broken Object Level Authorization (BOLA)
- **Vulnerable**: Users can access any user's profile by changing the ID
- **Secure**: Users can only access their own resources
- **Learn**: Object-level authorization patterns

#### API2: Broken User Authentication  
- **Vulnerable**: SQL injection in login allows authentication bypass
- **Secure**: Parameterized queries and input validation
- **Learn**: Secure authentication implementation

#### API3: Excessive Data Exposure
- **Vulnerable**: Returns all user fields including sensitive data
- **Secure**: Whitelisted response fields
- **Learn**: Data minimization principles

#### API4: Lack of Resources & Rate Limiting
- **Vulnerable**: No rate limiting allows brute force attacks
- **Secure**: Configurable rate limits per endpoint
- **Learn**: Abuse prevention strategies

#### API5: Broken Function Level Authorization
- **Vulnerable**: Admin endpoints accessible to regular users
- **Secure**: Role-based access control (RBAC)
- **Learn**: Function-level authorization

#### API6: Mass Assignment
- **Vulnerable**: Direct assignment of user input to database models
- **Secure**: Input validation and field filtering
- **Learn**: Input handling best practices

#### API7: Security Misconfiguration
- **Vulnerable**: Missing security headers, permissive CORS
- **Secure**: Comprehensive security configuration
- **Learn**: Security hardening techniques

#### API8: Injection
- **Vulnerable**: Raw SQL queries with user input
- **Secure**: ORM with parameterized queries
- **Learn**: Injection prevention techniques

#### API9: Improper Assets Management
- **Vulnerable**: Debug information and server details exposed
- **Secure**: Proper error handling and information hiding
- **Learn**: Asset management and information disclosure

#### API10: Insufficient Logging & Monitoring
- **Vulnerable**: Minimal logging of security events
- **Secure**: Comprehensive security event logging
- **Learn**: Security monitoring and incident response

### Recommended Reading
- [OWASP API Security Top 10](https://owasp.org/www-project-api-security/)
- [OWASP Application Security Verification Standard](https://owasp.org/www-project-application-security-verification-standard/)
- [FastAPI Security Documentation](https://fastapi.tiangolo.com/tutorial/security/)

## 🤝 Contributing

### Development Setup
1. Fork the repository
2. Create a feature branch (`git checkout -b feature/amazing-feature`)
3. Install development dependencies (`pip install -r requirements-dev.txt`)
4. Make your changes
5. Run tests (`pytest`)
6. Run security checks (`bandit -r src/`)
7. Commit your changes (`git commit -m 'Add amazing feature'`)
8. Push to the branch (`git push origin feature/amazing-feature`)
9. Open a Pull Request

### Adding New Vulnerabilities
1. Create vulnerable implementation in `src/vulnerable/`
2. Create secure implementation in `src/secure/`
3. Add comprehensive tests in `tests/`
4. Update documentation
5. Add Postman collection requests

### Code Style
- Follow PEP 8 for Python code
- Use type hints where appropriate
- Add docstrings for all functions and classes
- Run `ruff format` before committing

## 📝 License

This project is licensed under the MIT License - see the [LICENSE](LICENSE) file for details.

## ⚠️ Disclaimer

This software is provided for educational purposes only. The authors are not responsible for any misuse of this software. The vulnerable implementations should never be used in production environments.

## 🆘 Support

### Getting Help
- Check the [Issues](https://github.com/yourusername/API_Security_Playground/issues) page
- Review the [Documentation](docs/)
- Check the [Troubleshooting Guide](docs/troubleshooting.md)

### Common Issues

**Database Connection Issues:**
```bash
# Check if PostgreSQL is running
pg_isready -h localhost -p 5432

# Check connection string in .env
echo $DATABASE_URL
```

**Authentication Issues:**
```bash
# Verify JWT token format
python -c "import jwt; print(jwt.decode('YOUR_TOKEN', options={'verify_signature': False}))"
```

**Rate Limiting Issues:**
```bash
# Check Redis connection
redis-cli ping

# Check rate limit headers
curl -I http://localhost:8000/health
```

### Reporting Security Issues
If you discover a security vulnerability in the secure implementation (not intentional vulnerabilities in the vulnerable version), please report it responsibly:

1. **Do not** create a public GitHub issue
2. Email the details to [security@example.com]
3. Include steps to reproduce
4. Allow time for the issue to be fixed before public disclosure

## 🚀 Roadmap

### Planned Features
- [ ] GraphQL API with similar vulnerabilities
- [ ] WebSocket security testing
- [ ] OAuth 2.0 / OpenID Connect implementations
- [ ] API versioning security considerations
- [ ] Microservices security patterns
- [ ] Container security best practices
- [ ] CI/CD security pipeline integration

### Version History
- **v1.0.0** - Initial release with OWASP API Top 10 coverage
- **v1.1.0** - Added Postman collections and Docker support
- **v1.2.0** - Enhanced logging and monitoring
- **v2.0.0** - Complete refactor with application factory pattern

---

**Made with ❤️ for the security community**

*Remember: The best way to learn security is to understand both how to break things and how to build them securely.*