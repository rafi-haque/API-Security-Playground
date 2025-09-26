# Admin Endpoints Contract

## GET /api/v1/admin/users
Get list of all users (admin only)

### Request Headers
```
Authorization: Bearer <jwt-token>
```

### Query Parameters
- `limit`: integer (default: 10, max: 100)
- `offset`: integer (default: 0)
- `role`: string (user, admin)

### Response (Success - 200)
```json
{
    "users": [
        {
            "id": "integer|uuid",
            "username": "string",
            "email": "string",
            "role": "user|admin",
            "created_at": "ISO datetime",
            "last_login": "ISO datetime",
            "is_active": true,
            "failed_login_attempts": 0
        }
    ],
    "total": "integer",
    "limit": "integer",
    "offset": "integer"
}
```

### Response (Error - 403)
```json
{
    "error": "Insufficient permissions"
}
```

### Vulnerabilities Demonstrated (Vulnerable Version)
- **Broken Function Level Authorization**: Accessible without proper admin role validation
- Regular users can access and view all user data
- No audit logging for admin access

### Security Fixes (Secure Version)
- Strict RBAC enforcement - only admin role can access
- Audit logging for all admin data access
- Rate limiting on admin endpoints

---

## PUT /api/v1/admin/users/{user_id}/role
Update user role (admin only)

### Request Headers
```
Authorization: Bearer <jwt-token>
```

### Path Parameters
- `user_id`: integer|uuid - Target user ID

### Request
```json
{
    "role": "user|admin"
}
```

### Response (Success - 200)
```json
{
    "id": "integer|uuid",
    "username": "string",
    "role": "user|admin",
    "updated_at": "ISO datetime"
}
```

### Vulnerabilities Demonstrated (Vulnerable Version)
- **Broken Function Level Authorization**: Non-admin users can promote themselves or others
- No validation of role changes
- No audit trail

### Security Fixes (Secure Version)
- Admin-only access with proper role validation
- Comprehensive audit logging for role changes
- Cannot demote the last admin user

---

## DELETE /api/v1/admin/users/{user_id}
Delete user account (admin only)

### Request Headers
```
Authorization: Bearer <jwt-token>
```

### Path Parameters
- `user_id`: integer|uuid - Target user ID

### Response (Success - 200)
```json
{
    "message": "User deleted successfully",
    "deleted_user": {
        "id": "integer|uuid",
        "username": "string",
        "email": "string"
    }
}
```

### Vulnerabilities Demonstrated (Vulnerable Version)
- **Broken Function Level Authorization**: Any user can delete other users
- No protection against self-deletion
- No confirmation required

### Security Fixes (Secure Version)
- Admin-only access with proper validation
- Protection against admin self-deletion
- Audit logging for user deletions
- Optional soft delete with recovery period

---

## GET /api/v1/admin/tasks
Get all tasks across all users (admin only)

### Request Headers
```
Authorization: Bearer <jwt-token>
```

### Query Parameters
- `limit`: integer (default: 10, max: 100)
- `offset`: integer (default: 0)
- `user_id`: integer|uuid (filter by specific user)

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
            "created_at": "ISO datetime",
            "owner": {
                "id": "integer|uuid",
                "username": "string"
            }
        }
    ],
    "total": "integer"
}
```

### Vulnerabilities Demonstrated (Vulnerable Version)
- **Broken Function Level Authorization**: Regular users can view all tasks
- No access control validation
- Sensitive data exposure

### Security Fixes (Secure Version)
- Admin-only access with role validation
- Audit logging for admin task access
- Rate limiting and query optimization

---

## GET /api/v1/admin/security-logs
View security event logs (admin only)

### Request Headers
```
Authorization: Bearer <jwt-token>
```

### Query Parameters
- `limit`: integer (default: 50, max: 100)
- `offset`: integer (default: 0)
- `event_type`: string (auth_failure, unauthorized_access, etc.)
- `start_date`: ISO datetime
- `end_date`: ISO datetime

### Response (Success - 200)
```json
{
    "logs": [
        {
            "id": "uuid",
            "timestamp": "ISO datetime",
            "event_type": "string",
            "user_id": "integer|uuid",
            "ip_address": "string",
            "endpoint": "string",
            "details": "object",
            "severity": "low|medium|high"
        }
    ],
    "total": "integer"
}
```

### Vulnerabilities Demonstrated (Vulnerable Version)
- **Insufficient Logging**: No security events logged
- **Broken Function Level Authorization**: Regular users can access logs
- No log integrity protection

### Security Fixes (Secure Version)
- Comprehensive security event logging
- Admin-only access to security logs
- Log integrity protection and rotation
- Real-time security alerts for critical events