# Postman Collections for API Security Playground

This directory contains comprehensive Postman collections for testing both vulnerable and secure versions of the API Security Playground.

## Collections

### 1. Vulnerable API Collection (`vulnerable-api-collection.json`)
- **Purpose**: Demonstrates various API security vulnerabilities
- **Base URL**: http://localhost:8001 (by default)
- **⚠️ WARNING**: Contains intentionally vulnerable endpoints for educational purposes

**Vulnerabilities Demonstrated:**
- SQL Injection attacks
- Broken Object Level Authorization (BOLA)
- Mass Assignment vulnerabilities
- Rate limiting bypass
- Information disclosure
- Broken Function Level Authorization
- File upload vulnerabilities
- And more...

### 2. Secure API Collection (`secure-api-collection.json`)
- **Purpose**: Shows secure API implementations with proper security controls
- **Base URL**: http://localhost:8000 (by default)
- **✅ Features**: Comprehensive security testing and validation

**Security Features Tested:**
- Input validation and sanitization
- Proper authentication and authorization
- Rate limiting enforcement
- Security headers validation
- CORS policy compliance
- Mass assignment protection
- Secure error handling
- And more...

### 3. Environment Template (`environment-template.json`)
- **Purpose**: Provides environment variables for both collections
- **Usage**: Import as environment in Postman

## Quick Start

### 1. Import Collections
1. Open Postman
2. Click "Import" button
3. Select all three JSON files from this directory
4. Collections and environment will be imported

### 2. Setup Environment
1. Select "API Security Playground - Environment Template" environment
2. Update base URLs if needed (default: localhost:8000 for secure, localhost:8001 for vulnerable)
3. Test credentials are pre-configured

### 3. Start API Servers
```bash
# Terminal 1: Start secure version
python -m src.shared.app_factory secure 8000

# Terminal 2: Start vulnerable version  
python -m src.shared.app_factory vulnerable 8001
```

### 4. Run Tests

#### For Vulnerable Version:
1. Select "API Security Playground - Vulnerable Version" collection
2. Update baseUrl variable to http://localhost:8001
3. Run "Authentication" → "Register User" first
4. Run "Authentication" → "Login - Normal" to get auth token
5. Explore vulnerability demonstrations

#### For Secure Version:
1. Select "API Security Playground - Secure Version" collection  
2. Update baseUrl variable to http://localhost:8000
3. Run "Authentication" → "Register User" first
4. Run "Authentication" → "Login - Valid Credentials" to get auth token
5. Test security controls and protections

## Test Scenarios

### Authentication Testing
- **Vulnerable**: SQL injection in login, no rate limiting, weak password requirements
- **Secure**: Strong validation, rate limiting, secure password requirements

### Authorization Testing  
- **Vulnerable**: BOLA attacks succeed, no access controls
- **Secure**: Proper object-level and function-level authorization

### Input Validation
- **Vulnerable**: SQL injection, mass assignment, file upload bypass
- **Secure**: Parameterized queries, input sanitization, file type validation

### Rate Limiting
- **Vulnerable**: High limits allow brute force attacks
- **Secure**: Strict limits with proper headers and responses

### Information Disclosure
- **Vulnerable**: Detailed error messages, server info exposure
- **Secure**: Minimal error information, no sensitive data exposure

## Environment Variables

The environment template includes:

| Variable | Description | Vulnerable Default | Secure Default |
|----------|-------------|-------------------|----------------|
| `baseUrl` | API base URL | http://localhost:8001 | http://localhost:8000 |
| `authToken` | JWT authentication token | (auto-set from login) | (auto-set from login) |
| `userId` | Current user ID | (auto-set from login) | (auto-set from login) |
| `taskId` | Created task ID | (auto-set from creation) | (auto-set from creation) |

## Automated Testing

### Collection Runner
1. Select a collection
2. Click "Run" to open Collection Runner
3. Configure iterations and delays
4. Run automated test suite

### Newman (CLI)
```bash
# Install Newman
npm install -g newman

# Run vulnerable API tests
newman run vulnerable-api-collection.json -e environment-template.json

# Run secure API tests  
newman run secure-api-collection.json -e environment-template.json
```

### CI/CD Integration
These collections can be integrated into CI/CD pipelines for automated security testing:

```bash
# Example GitHub Actions / Jenkins script
newman run postman/secure-api-collection.json \
  -e postman/environment-template.json \
  --reporters cli,json \
  --reporter-json-export results.json
```

## Test Assertions

Each collection includes comprehensive test assertions:

### Vulnerable Version Assertions
- Verify vulnerabilities exist and can be exploited
- Check for missing security controls
- Validate information disclosure
- Test rate limiting bypass

### Secure Version Assertions
- Verify security controls are working
- Check proper error handling
- Validate security headers
- Test rate limiting enforcement
- Confirm authorization checks

## Security Learning

### Educational Use
1. **Compare Responses**: Run the same requests against both versions
2. **Analyze Differences**: See how security controls change behavior
3. **Understand Impact**: Learn real-world implications of vulnerabilities
4. **Practice Testing**: Use as a security testing playground

### Vulnerability Research
- Study OWASP API Security Top 10 in practice
- Learn to identify security weaknesses
- Practice security testing techniques
- Understand defense mechanisms

## Troubleshooting

### Common Issues

**Authentication Failures:**
- Ensure correct credentials are used
- Check if auth token is properly set
- Verify server is running on correct port

**Rate Limiting:**
- Wait for rate limit window to reset
- Check X-RateLimit-* headers
- Use different IP/session if needed

**CORS Issues:**
- Disable CORS in Postman if needed
- Check Origin headers
- Verify server CORS configuration

**File Upload Issues:**
- Use actual files for upload tests
- Check file size and type restrictions
- Verify multipart/form-data content type

### Support
- Check server logs for detailed error information
- Verify environment variables are correctly set
- Ensure both API servers are running on different ports
- Review collection documentation for specific test requirements

## Contributing

To add new test cases:

1. Create new requests in appropriate folders
2. Add proper test assertions
3. Update environment variables if needed
4. Document new test scenarios
5. Test against both vulnerable and secure versions

## Security Note

⚠️ **IMPORTANT**: The vulnerable collection demonstrates real security flaws. Never use vulnerable patterns in production code. Always implement proper security controls as shown in the secure collection.