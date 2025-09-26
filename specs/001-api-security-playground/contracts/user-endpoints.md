# User Management Endpoints Contract

## GET /api/v1/users/profile
Get current user's profile information

### Request Headers
```
Authorization: Bearer <jwt-token>
```

### Response (Success - 200)
```json
{
    "id": "integer|uuid",
    "username": "string",
    "email": "string",
    "role": "user|admin",
    "profile_description": "string",
    "avatar_url": "string",
    "created_at": "ISO datetime",
    "last_login": "ISO datetime"
}
```

### Vulnerabilities Demonstrated (Vulnerable Version)
- No access control validation (can access any user's profile by modifying request)

### Security Fixes (Secure Version)
- Proper user context validation
- Only return current user's data

---

## PUT /api/v1/users/profile
Update current user's profile

### Request Headers
```
Authorization: Bearer <jwt-token>
```

### Request
```json
{
    "username": "string",
    "email": "string", 
    "profile_description": "string",
    "role": "admin"
}
```

### Response (Success - 200)
```json
{
    "id": "integer|uuid",
    "username": "string",
    "email": "string",
    "role": "user|admin",
    "profile_description": "string",
    "updated_at": "ISO datetime"
}
```

### Vulnerabilities Demonstrated (Vulnerable Version)
- **Mass Assignment**: Role field accepted in request, allowing privilege escalation
- **XSS**: Profile description stored without sanitization
- No field whitelisting

### Security Fixes (Secure Version)
- Whitelist allowed fields (username, email, profile_description only)
- Role updates restricted to admin-only endpoints
- XSS protection on profile description field

---

## GET /api/v1/users/{user_id}
Get specific user's public profile

### Request Headers
```
Authorization: Bearer <jwt-token>
```

### Path Parameters
- `user_id`: integer|uuid - Target user ID

### Response (Success - 200)
```json
{
    "id": "integer|uuid",
    "username": "string",
    "profile_description": "string",
    "created_at": "ISO datetime"
}
```

### Response (Error - 404)
```json
{
    "error": "User not found"
}
```

### Vulnerabilities Demonstrated (Vulnerable Version)
- **User Enumeration**: Sequential integer IDs allow user discovery
- **BOLA**: Can access any user's profile information
- Different error responses reveal user existence

### Security Fixes (Secure Version)
- UUID-based user IDs prevent enumeration
- Consistent error responses
- Rate limiting on user profile requests

---

## POST /api/v1/users/import-avatar
Import avatar from external URL

### Request Headers
```
Authorization: Bearer <jwt-token>
```

### Request
```json
{
    "avatar_url": "string"
}
```

### Response (Success - 200)
```json
{
    "avatar_url": "string",
    "message": "Avatar imported successfully"
}
```

### Vulnerabilities Demonstrated (Vulnerable Version)
- **SSRF**: Server makes request to user-supplied URL without validation
- Can target internal network services
- No timeout or size limits on external requests

### Security Fixes (Secure Version)
- URL whitelist validation (only allow trusted domains)
- Block requests to internal network ranges
- Request timeout and size limits
- Proper error handling without information disclosure

---

## DELETE /api/v1/users/{user_id}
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
    "message": "User deleted successfully"
}
```

### Response (Error - 403)
```json
{
    "error": "Insufficient permissions"
}
```

### Vulnerabilities Demonstrated (Vulnerable Version)
- **Broken Function Level Authorization**: Endpoint accessible without proper admin role validation
- Any authenticated user can delete other users

### Security Fixes (Secure Version)
- Strict RBAC enforcement - only admin role can access
- Additional confirmation required for user deletion
- Audit logging for admin actions