# Task Management Endpoints Contract

## GET /api/v1/tasks
Get list of tasks for current user

### Request Headers
```
Authorization: Bearer <jwt-token>
```

### Query Parameters
- `limit`: integer (default: 10, max: 10000 vulnerable / 50 secure)
- `offset`: integer (default: 0)
- `priority`: string (low, medium, high)
- `completed`: boolean

### Response (Success - 200)
```json
{
    "tasks": [
        {
            "id": "integer|uuid",
            "title": "string",
            "description": "string",
            "priority": "low|medium|high",
            "due_date": "ISO datetime",
            "completed": false,
            "created_at": "ISO datetime",
            "updated_at": "ISO datetime",
            "tags": ["string"]
        }
    ],
    "total": "integer",
    "limit": "integer",
    "offset": "integer"
}
```

### Vulnerabilities Demonstrated (Vulnerable Version)
- **Unrestricted Resource Consumption**: No limit on page size (can request 100,000 records)
- **BOLA**: Returns tasks from all users if ownership validation is bypassed
- No rate limiting on expensive queries

### Security Fixes (Secure Version)
- Maximum page size limit (50 records)
- Proper ownership validation (only return current user's tasks)
- Rate limiting on list endpoints
- Query optimization and timeout limits

---

## POST /api/v1/tasks
Create a new task

### Request Headers
```
Authorization: Bearer <jwt-token>
```

### Request
```json
{
    "title": "string (1-200 chars)",
    "description": "string",
    "priority": "low|medium|high",
    "due_date": "ISO datetime",
    "tags": ["string"]
}
```

### Response (Success - 201)
```json
{
    "id": "integer|uuid",
    "title": "string",
    "description": "string",
    "priority": "low|medium|high",
    "due_date": "ISO datetime",
    "completed": false,
    "created_at": "ISO datetime",
    "updated_at": "ISO datetime",
    "tags": ["string"],
    "owner_id": "integer|uuid"
}
```

### Vulnerabilities Demonstrated (Vulnerable Version)
- **XSS**: Description and title stored without sanitization
- **JSON Injection**: Tags field processed unsafely
- No rate limiting on task creation

### Security Fixes (Secure Version)
- Input sanitization on all text fields
- Safe JSON processing for tags
- Rate limiting (10 tasks per minute per user)
- Proper data validation

---

## GET /api/v1/tasks/{task_id}
Get specific task details

### Request Headers
```
Authorization: Bearer <jwt-token>
```

### Path Parameters
- `task_id`: integer|uuid - Target task ID

### Response (Success - 200)
```json
{
    "id": "integer|uuid",
    "title": "string",
    "description": "string",
    "priority": "low|medium|high",
    "due_date": "ISO datetime",
    "completed": false,
    "created_at": "ISO datetime",
    "updated_at": "ISO datetime",
    "tags": ["string"],
    "owner_id": "integer|uuid"
}
```

### Response (Error - 404)
```json
{
    "error": "Task not found"
}
```

### Vulnerabilities Demonstrated (Vulnerable Version)
- **BOLA**: Can access any task by ID without ownership validation
- **Insecure Direct Object Reference**: Sequential IDs enable task enumeration
- Information disclosure in error messages

### Security Fixes (Secure Version)
- Strict ownership validation (task.owner_id must match current user)
- UUID-based task IDs prevent enumeration
- Consistent error responses

---

## PUT /api/v1/tasks/{task_id}
Update existing task

### Request Headers
```
Authorization: Bearer <jwt-token>
```

### Path Parameters
- `task_id`: integer|uuid - Target task ID

### Request
```json
{
    "title": "string (1-200 chars)",
    "description": "string",
    "priority": "low|medium|high",
    "due_date": "ISO datetime",
    "completed": false,
    "tags": ["string"]
}
```

### Response (Success - 200)
```json
{
    "id": "integer|uuid",
    "title": "string",
    "description": "string",
    "priority": "low|medium|high",
    "due_date": "ISO datetime",
    "completed": false,
    "updated_at": "ISO datetime",
    "tags": ["string"]
}
```

### Vulnerabilities Demonstrated (Vulnerable Version)
- **BOLA**: Can update any task by ID without ownership validation
- **XSS**: Updated content stored without sanitization
- **Mass Assignment**: May accept owner_id changes

### Security Fixes (Secure Version)
- Ownership validation before updates
- Input sanitization on all fields
- Field whitelisting (prevent owner_id manipulation)

---

## DELETE /api/v1/tasks/{task_id}
Delete specific task

### Request Headers
```
Authorization: Bearer <jwt-token>
```

### Path Parameters
- `task_id`: integer|uuid - Target task ID

### Response (Success - 200)
```json
{
    "message": "Task deleted successfully"
}
```

### Response (Error - 404)
```json
{
    "error": "Task not found"
}
```

### Vulnerabilities Demonstrated (Vulnerable Version)
- **BOLA**: Can delete any task by ID without ownership validation
- No audit logging for deletions

### Security Fixes (Secure Version)
- Strict ownership validation before deletion
- Audit logging for all task deletions
- Soft delete option for data recovery

---

## GET /api/v1/search
Search tasks by title or description

### Request Headers
```
Authorization: Bearer <jwt-token>
```

### Query Parameters
- `q`: string - Search query
- `limit`: integer (default: 10)
- `offset`: integer (default: 0)

### Response (Success - 200)
```json
{
    "tasks": [
        {
            "id": "integer|uuid",
            "title": "string",
            "description": "string",
            "priority": "low|medium|high",
            "completed": false,
            "created_at": "ISO datetime"
        }
    ],
    "total": "integer",
    "query": "string"
}
```

### Vulnerabilities Demonstrated (Vulnerable Version)
- **SQL Injection**: Search query used in raw SQL without parameterization
- **Information Disclosure**: May return tasks from other users
- No input validation on search terms

### Security Fixes (Secure Version)
- Parameterized queries only
- Proper ownership filtering in search results
- Input validation and sanitization on search terms
- Rate limiting on search endpoint