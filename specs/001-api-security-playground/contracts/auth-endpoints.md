# Authentication Endpoints Contract

## POST /api/v1/auth/register
Register a new user account

### Request
```json
{
    "username": "string (3-255 chars)",
    "email": "string (valid email)",
    "password": "string (min 3 chars - vulnerable, min 8 chars - secure)"
}
```

### Response (Success - 201)
```json
{
    "id": "integer|uuid",
    "username": "string",
    "email": "string",
    "role": "user",
    "created_at": "ISO datetime"
}
```

### Response (Error - 400)
```json
{
    "error": "Validation failed",
    "details": {
        "field": "error message"
    }
}
```

### Vulnerabilities Demonstrated (Vulnerable Version)
- Weak password requirements (3 characters minimum)
- User enumeration via different error messages
- No rate limiting on registration attempts

### Security Fixes (Secure Version)
- Strong password requirements (8+ chars, complexity)
- Consistent error messages
- Rate limiting (5 attempts per IP per minute)

---

## POST /api/v1/auth/login
Authenticate user and receive JWT token

### Request
```json
{
    "username": "string",
    "password": "string"
}
```

### Response (Success - 200)
```json
{
    "access_token": "JWT token string",
    "token_type": "bearer",
    "expires_in": 3600,
    "user": {
        "id": "integer|uuid",
        "username": "string",
        "role": "user|admin"
    }
}
```

### Response (Error - 401)
```json
{
    "error": "Invalid credentials"
}
```

### Vulnerabilities Demonstrated (Vulnerable Version)
- No rate limiting on login attempts (brute force)
- JWT tokens without proper signature verification
- Verbose error messages revealing user existence
- Weak password hashing (MD5/SHA1)

### Security Fixes (Secure Version)
- Rate limiting (5 attempts per IP per minute)
- Account lockout after failed attempts
- Proper JWT signature verification
- Strong password hashing (bcrypt/Argon2)
- Generic error messages

---

## POST /api/v1/auth/logout
Invalidate current user session

### Request Headers
```
Authorization: Bearer <jwt-token>
```

### Response (Success - 200)
```json
{
    "message": "Successfully logged out"
}
```

### Vulnerabilities Demonstrated (Vulnerable Version)
- JWT tokens not properly invalidated server-side
- No token blacklisting

### Security Fixes (Secure Version)
- Server-side token blacklisting
- Proper session invalidation

---

## POST /api/v1/auth/password-reset
Request password reset for account

### Request
```json
{
    "email": "string"
}
```

### Response (Success - 200)
```json
{
    "message": "If the email exists, a reset link has been sent"
}
```

### Vulnerabilities Demonstrated (Vulnerable Version)
- No rate limiting (can spam reset requests)
- Different responses reveal if email exists
- Reset tokens predictable or long-lived

### Security Fixes (Secure Version)
- Rate limiting (1 request per 5 minutes per email)
- Consistent responses regardless of email existence
- Cryptographically secure reset tokens with short expiration