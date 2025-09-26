# Data Model: API Security Playground

## Entity Relationship Overview

```
User (1) ──────< (M) Task
  │
  └─ has role: admin | user
  └─ has profile data (vulnerable to XSS)
  └─ has authentication credentials
  
Task (M) ──────> (1) User (owner)
  │
  └─ has CRUD operations (vulnerable to BOLA)
  └─ has priority levels
  └─ has completion status
  
APIVersion
  │
  └─ v1/ (vulnerable endpoints)
  └─ v2/ (secure endpoints)
  └─ demonstrates inventory management issues
```

## Core Entities

### User Entity
**Purpose**: Represents system users with authentication and authorization data

**Attributes**:
- `id`: Integer (sequential - vulnerable to enumeration) / UUID (secure version)
- `username`: String, unique, 3-255 characters
- `email`: String, unique, email format
- `password_hash`: String (bcrypt hash)
- `role`: Enum('user', 'admin') - vulnerable to mass assignment
- `profile_description`: Text - vulnerable to XSS storage
- `avatar_url`: String - vulnerable to SSRF via import feature
- `created_at`: DateTime
- `updated_at`: DateTime
- `is_active`: Boolean
- `failed_login_attempts`: Integer (for rate limiting)
- `last_login`: DateTime

**Vulnerable Patterns**:
- Sequential integer IDs enable user enumeration
- Role field accessible in update requests (mass assignment)
- Profile description stored without XSS protection
- Avatar URL can be set via external fetch (SSRF)

**Secure Patterns**:
- UUID primary keys prevent enumeration
- Role updates restricted to admin-only endpoints
- XSS protection on profile data storage/retrieval
- Avatar URL validation with domain whitelist

### Task Entity
**Purpose**: Represents user-owned tasks/to-do items for CRUD operations

**Attributes**:
- `id`: Integer (sequential) / UUID (secure version)
- `owner_id`: Foreign key to User
- `title`: String, 1-200 characters
- `description`: Text - vulnerable to XSS
- `priority`: Enum('low', 'medium', 'high')
- `due_date`: DateTime, nullable
- `completed`: Boolean, default False
- `created_at`: DateTime
- `updated_at`: DateTime
- `tags`: JSON array - vulnerable to injection

**Vulnerable Patterns**:
- No ownership validation in API endpoints (BOLA)
- Sequential IDs enable task enumeration
- Description field vulnerable to stored XSS
- Tags field processed without JSON injection protection

**Secure Patterns**:
- Ownership validation on all CRUD operations
- UUID primary keys
- XSS protection on description field
- Safe JSON processing for tags

### Admin Entity (Extension of User)
**Purpose**: Represents elevated privileges for administrative functions

**Additional Attributes**:
- `admin_notes`: Text - internal notes about users
- `permissions`: JSON array of specific admin permissions
- `last_admin_action`: DateTime

**Vulnerable Patterns**:
- Admin endpoints accessible without proper role validation
- Admin notes visible to non-admin users
- Permissions not properly validated

**Secure Patterns**:
- Strict RBAC enforcement on all admin endpoints
- Admin data isolated from regular user access
- Granular permission validation

## Database Schema (Vulnerable Version)

### Users Table
```sql
CREATE TABLE users (
    id SERIAL PRIMARY KEY,
    username VARCHAR(255) UNIQUE NOT NULL,
    email VARCHAR(255) UNIQUE NOT NULL,
    password_hash VARCHAR(255) NOT NULL,
    role VARCHAR(20) DEFAULT 'user',
    profile_description TEXT,
    avatar_url VARCHAR(500),
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    is_active BOOLEAN DEFAULT TRUE,
    failed_login_attempts INTEGER DEFAULT 0,
    last_login TIMESTAMP
);
```

### Tasks Table
```sql
CREATE TABLE tasks (
    id SERIAL PRIMARY KEY,
    owner_id INTEGER REFERENCES users(id),
    title VARCHAR(200) NOT NULL,
    description TEXT,
    priority VARCHAR(20) DEFAULT 'medium',
    due_date TIMESTAMP,
    completed BOOLEAN DEFAULT FALSE,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    tags JSON
);
```

### API Versions Table (for inventory management demo)
```sql
CREATE TABLE api_versions (
    id SERIAL PRIMARY KEY,
    version VARCHAR(10) NOT NULL,
    is_active BOOLEAN DEFAULT TRUE,
    deprecated_date TIMESTAMP,
    endpoints JSON
);
```

## Database Schema (Secure Version)

### Users Table (Secure)
```sql
CREATE TABLE users (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    username VARCHAR(255) UNIQUE NOT NULL,
    email VARCHAR(255) UNIQUE NOT NULL,
    password_hash VARCHAR(255) NOT NULL,
    role VARCHAR(20) DEFAULT 'user' CHECK (role IN ('user', 'admin')),
    profile_description TEXT,
    avatar_url VARCHAR(500),
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    is_active BOOLEAN DEFAULT TRUE,
    failed_login_attempts INTEGER DEFAULT 0,
    last_login TIMESTAMP,
    account_locked_until TIMESTAMP
);

-- Add indexes for performance
CREATE INDEX idx_users_email ON users(email);
CREATE INDEX idx_users_username ON users(username);
CREATE INDEX idx_users_role ON users(role);
```

### Tasks Table (Secure)
```sql
CREATE TABLE tasks (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    owner_id UUID REFERENCES users(id) ON DELETE CASCADE,
    title VARCHAR(200) NOT NULL,
    description TEXT,
    priority VARCHAR(20) DEFAULT 'medium' CHECK (priority IN ('low', 'medium', 'high')),
    due_date TIMESTAMP,
    completed BOOLEAN DEFAULT FALSE,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    tags JSONB
);

-- Add indexes for performance and security
CREATE INDEX idx_tasks_owner ON tasks(owner_id);
CREATE INDEX idx_tasks_created ON tasks(created_at);
CREATE INDEX idx_tasks_priority ON tasks(priority);
```

## Data Validation Rules

### Input Validation (Vulnerable Version)
- Minimal validation to allow vulnerability exploitation
- Password minimum 3 characters
- No input sanitization for XSS demos
- No SQL injection protection
- No rate limiting on data operations

### Input Validation (Secure Version)
- Strong password requirements (8+ chars, mixed case, numbers, symbols)
- Comprehensive input sanitization
- Parameterized queries only
- Rate limiting on all endpoints
- CSRF protection where applicable

## Data Access Patterns

### Vulnerable Patterns
```python
# BOLA vulnerability - no ownership check
def get_task(task_id):
    return db.query(f"SELECT * FROM tasks WHERE id = {task_id}")

# SQL Injection vulnerability
def search_tasks(query):
    return db.query(f"SELECT * FROM tasks WHERE title LIKE '%{query}%'")

# Mass assignment vulnerability
def update_user(user_id, data):
    # Allows role escalation via data['role']
    return db.update_user(user_id, **data)
```

### Secure Patterns
```python
# Proper ownership validation
def get_task(task_id, current_user_id):
    return db.query(
        "SELECT * FROM tasks WHERE id = %s AND owner_id = %s",
        (task_id, current_user_id)
    )

# Parameterized query
def search_tasks(query, user_id):
    return db.query(
        "SELECT * FROM tasks WHERE title ILIKE %s AND owner_id = %s",
        (f"%{query}%", user_id)
    )

# Controlled field updates
def update_user(user_id, data):
    allowed_fields = ['username', 'email', 'profile_description']
    filtered_data = {k: v for k, v in data.items() if k in allowed_fields}
    return db.update_user(user_id, **filtered_data)
```

## Performance Considerations

### Vulnerable Version
- No pagination limits (DoS vulnerability)
- No query optimization
- No connection pooling limits

### Secure Version
- Maximum page size limits (50 items)
- Database connection pooling
- Query timeout limits
- Resource consumption monitoring

## Security Event Logging

### Log Structure
```json
{
    "timestamp": "2025-09-26T10:00:00Z",
    "event_type": "security_event",
    "user_id": "uuid-here",
    "endpoint": "/api/v1/tasks/123",
    "action": "unauthorized_access_attempt",
    "ip_address": "192.168.1.1",
    "user_agent": "curl/7.68.0",
    "success": false,
    "details": {
        "attempted_resource": "task_123",
        "actual_owner": "different-user-uuid"
    }
}
```

### Security Events to Log
- Failed authentication attempts
- Unauthorized resource access attempts (BOLA)
- Mass assignment attempts
- SQL injection attempts
- XSS payload submissions
- Admin endpoint access attempts
- Rate limit violations
- SSRF attempts