# Research: API Security Playground

## Technology Stack Analysis

### Backend Framework Decision
**Chosen**: Python 3.11 with FastAPI
**Rationale**: 
- FastAPI provides excellent automatic API documentation (OpenAPI/Swagger)
- Built-in data validation makes it easy to create both vulnerable and secure versions
- Async support for handling multiple security test scenarios
- Excellent IDE support in JetBrains PyCharm Professional
- Easy deployment to Heroku/Azure

### Database Selection
**Chosen**: PostgreSQL with SQLAlchemy ORM
**Rationale**:
- Supports both raw SQL (for injection demos) and ORM (for secure implementation)
- Excellent support for demonstrating SQL injection vulnerabilities
- Professional-grade database suitable for portfolio demonstration
- Strong ecosystem support on cloud platforms

### Authentication & Security
**JWT Library**: PyJWT
**Password Hashing**: bcrypt (Argon2 for secure version)
**Session Management**: Custom middleware for both vulnerable and secure patterns

## OWASP API Security Top 10 Research

### A01:2023 – Broken Object Level Authorization (BOLA)
**Implementation**: Direct object reference without ownership validation
**Demo Endpoint**: `GET /api/v1/tasks/{task_id}` - users can access any task by ID
**Secure Fix**: Validate task ownership before returning data

### A02:2023 – Broken Authentication
**Implementation**: 
- Weak password requirements (minimum 3 characters)
- No rate limiting on login attempts
- JWT without signature verification in vulnerable version
**Demo Endpoints**: `POST /api/v1/auth/login`, `POST /api/v1/auth/register`
**Secure Fix**: Strong password policy, rate limiting, proper JWT validation

### A03:2023 – Broken Object Property Level Authorization
**Implementation**: Mass assignment allowing role escalation
**Demo Endpoint**: `PUT /api/v1/users/profile` - accepts `role` field in request body
**Secure Fix**: Whitelist allowed fields, use Data Transfer Objects (DTOs)

### A04:2023 – Unrestricted Resource Consumption
**Implementation**: 
- No pagination limits on list endpoints
- No rate limiting on expensive operations
**Demo Endpoint**: `GET /api/v1/tasks?limit=100000`
**Secure Fix**: Server-side pagination limits, request rate limiting

### A05:2023 – Broken Function Level Authorization
**Implementation**: Admin endpoints accessible without role checks
**Demo Endpoints**: `DELETE /api/v1/admin/users/{id}`, `GET /api/v1/admin/users`
**Secure Fix**: Role-based access control (RBAC) middleware

### A06:2023 – Unrestricted Access to Sensitive Business Flows
**Implementation**: No rate limiting on critical operations
**Demo Endpoint**: `POST /api/v1/auth/password-reset` - unlimited reset requests
**Secure Fix**: Rate limiting and CAPTCHA on sensitive flows

### A07:2023 – Server Side Request Forgery (SSRF)
**Implementation**: Profile image import from user-supplied URL
**Demo Endpoint**: `POST /api/v1/users/import-avatar` - accepts arbitrary URLs
**Secure Fix**: URL whitelist validation, internal network blocking

### A08:2023 – Security Misconfiguration
**Implementation**: 
- Verbose error messages exposing stack traces
- Debug mode enabled in production
- Unnecessary HTTP methods (TRACE, OPTIONS)
**Secure Fix**: Generic error responses, production configuration

### A09:2023 – Improper Inventory Management
**Implementation**: Deprecated `/api/v1/` endpoints left accessible alongside `/api/v2/`
**Demo**: Both versions running simultaneously with v1 containing additional vulnerabilities
**Secure Fix**: Proper API versioning and deprecation policy

### A10:2023 – Unsafe Consumption of APIs
**Implementation**: Consuming external APIs without proper validation
**Demo Endpoint**: `POST /api/v1/integrations/webhook` - processes external data unsafely
**Secure Fix**: Input validation, timeout limits, secure parsing

## Additional Vulnerabilities (5+)

### 1. SQL Injection
**Implementation**: Raw SQL queries with string concatenation
**Demo Endpoint**: `GET /api/v1/search?q=` - search functionality with SQL injection
**Secure Fix**: Parameterized queries, input sanitization

### 2. Cross-Site Scripting (XSS)
**Implementation**: Stored XSS in user profile descriptions
**Demo Endpoint**: `POST /api/v1/users/profile` - description field stored without encoding
**Secure Fix**: Input sanitization, output encoding

### 3. Insecure Direct Object References
**Implementation**: Predictable resource IDs (sequential integers)
**Demo**: Users can enumerate all tasks/users by incrementing IDs
**Secure Fix**: UUIDs or authorized resource access only

### 4. XML External Entity (XXE)
**Implementation**: File upload endpoint accepting XML with external entity processing
**Demo Endpoint**: `POST /api/v1/import/xml` - processes XML files unsafely
**Secure Fix**: Disable external entity processing, input validation

### 5. Insecure Deserialization
**Implementation**: Unsafe pickle/JSON deserialization of user input
**Demo Endpoint**: `POST /api/v1/data/restore` - deserializes user-supplied data
**Secure Fix**: Safe serialization formats, input validation

### 6. Insufficient Logging & Monitoring
**Implementation**: No security event logging, no intrusion detection
**Demo**: Security events go unlogged and undetected
**Secure Fix**: Comprehensive security logging, monitoring alerts

## Deployment Strategy

### Phase 1: Vulnerable Version
- Deploy to Heroku with private access
- Environment variables for database connection
- Basic monitoring for educational tracking

### Phase 2: Secure Version
- Separate Heroku app or branch-based deployment
- Production-grade security configuration
- Enhanced monitoring and logging

## Development Tools Integration

### JetBrains PyCharm Professional
- Project setup with virtual environment
- Database integration for query testing
- Built-in HTTP client for API testing
- Code analysis for security vulnerability detection

### Postman Pro
- Comprehensive collection for vulnerable endpoints
- Separate collection for secure endpoint testing
- Environment variables for different deployments
- Automated testing scripts for vulnerability validation
- Public workspace for portfolio sharing

## Testing Strategy

### Vulnerability Testing
- Automated scripts to verify each vulnerability exists
- Postman Newman for CI/CD integration
- Security scanning tools for validation

### Security Testing
- Automated scripts to verify fixes work correctly
- Regression testing to ensure vulnerabilities are properly addressed
- Performance testing for rate limiting and resource consumption fixes

## Documentation Requirements

### README.md Structure
1. Project Overview and Educational Purpose
2. Security Warnings and Ethical Use Guidelines
3. Technology Stack and Tool Usage
4. Vulnerability Catalog with Explanations
5. Setup and Deployment Instructions
6. Postman Collection Links
7. Security Fixes Documentation
8. Portfolio and Learning Resources

### Code Documentation
- Inline comments explaining vulnerable patterns
- Docstrings documenting security fixes
- Architecture diagrams showing vulnerable vs secure patterns