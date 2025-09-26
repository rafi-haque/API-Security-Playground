# Quick Start Guide: API Security Playground

## Overview
The API Security Playground is an educational cybersecurity project that demonstrates OWASP API Security Top 10 vulnerabilities in a controlled environment. This guide will help you set up, deploy, and use both the vulnerable and secure versions of the API.

## Prerequisites

### Development Tools (Required)
- **JetBrains PyCharm Professional** (from GitHub Student Developer Pack)
- **Postman Pro** (from GitHub Student Developer Pack)
- **Python 3.11+** with pip
- **PostgreSQL** (local development)
- **Git** for version control

### Cloud Services (Required)
- **Heroku** or **Azure** account for deployment
- **GitHub** repository for code management

### Security Testing Tools (Recommended)
- **OWASP ZAP** for automated security testing
- **Burp Suite Community** for manual testing
- **sqlmap** for SQL injection testing

## Project Setup

### 1. Local Development Environment

```bash
# Clone the project
git clone https://github.com/your-username/API_Security_Playground.git
cd API_Security_Playground

# Create virtual environment
python -m venv venv
source venv/bin/activate  # On Windows: venv\Scripts\activate

# Install dependencies
pip install -r requirements.txt

# Set up environment variables
cp .env.example .env
# Edit .env with your database and configuration settings
```

### 2. Database Setup

```bash
# Install PostgreSQL (Ubuntu/Debian)
sudo apt-get install postgresql postgresql-contrib

# Create database and user
sudo -u postgres psql
CREATE DATABASE api_security_playground;
CREATE USER playground_user WITH PASSWORD 'secure_password';
GRANT ALL PRIVILEGES ON DATABASE api_security_playground TO playground_user;
\q

# Run database migrations
python manage.py migrate
```

### 3. JetBrains PyCharm Configuration

1. **Open Project in PyCharm Professional**
   - File → Open → Select project directory
   - Configure Python interpreter to use virtual environment

2. **Database Integration**
   - View → Tool Windows → Database
   - Add PostgreSQL data source
   - Configure connection to local database

3. **HTTP Client Setup**
   - Tools → HTTP Client → Create HTTP request files
   - Use for testing API endpoints during development

## Running the Application

### Vulnerable Version (Red Team Target)

```bash
# Set environment for vulnerable version
export API_VERSION=vulnerable
export DEBUG=True
export JWT_VERIFY_SIGNATURE=False

# Run development server
python app.py

# API will be available at: http://localhost:5000/api/v1/
```

### Secure Version (Blue Team Solution)

```bash
# Set environment for secure version
export API_VERSION=secure
export DEBUG=False
export JWT_VERIFY_SIGNATURE=True

# Run development server
python app.py

# API will be available at: http://localhost:5000/api/v2/
```

## Postman Pro Setup

### 1. Import Collections

1. **Open Postman Pro**
2. **Import the collections:**
   - `postman/API_Security_Playground_Vulnerable.json`
   - `postman/API_Security_Playground_Secure.json`

### 2. Environment Configuration

Create environments for different deployment stages:

**Local Development Environment:**
```json
{
    "base_url": "http://localhost:5000",
    "admin_token": "{{admin_jwt_token}}",
    "user_token": "{{user_jwt_token}}"
}
```

**Heroku/Azure Environment:**
```json
{
    "base_url": "https://your-app.herokuapp.com",
    "admin_token": "{{admin_jwt_token}}",
    "user_token": "{{user_jwt_token}}"
}
```

### 3. Automated Testing

Set up test scripts in Postman for:
- Vulnerability verification
- Security fix validation
- Regression testing

## Deployment Guide

### Heroku Deployment

```bash
# Install Heroku CLI
curl https://cli-assets.heroku.com/install.sh | sh

# Login and create apps
heroku login
heroku create your-vulnerable-api
heroku create your-secure-api

# Deploy vulnerable version
git checkout vulnerable-branch
git push heroku vulnerable-branch:main

# Deploy secure version
git checkout secure-branch  
git push heroku secure-branch:main

# Configure environment variables
heroku config:set API_VERSION=vulnerable --app your-vulnerable-api
heroku config:set API_VERSION=secure --app your-secure-api
```

### Azure Deployment

```bash
# Install Azure CLI
curl -sL https://aka.ms/InstallAzureCLIDeb | sudo bash

# Login and create resources
az login
az group create --name api-security-rg --location eastus
az webapp create --resource-group api-security-rg --plan api-security-plan --name your-vulnerable-api --runtime "PYTHON|3.11"

# Deploy using Git integration or container deployment
```

## Security Testing Workflow

### Phase 1: Vulnerability Exploitation

1. **Start with Vulnerable Version**
   ```bash
   curl -X GET "http://localhost:5000/api/v1/tasks/1" \
        -H "Authorization: Bearer invalid_token"
   ```

2. **Use Postman Vulnerable Collection**
   - Run collection against vulnerable endpoints
   - Verify each vulnerability can be exploited
   - Document successful attacks

3. **Automated Security Scanning**
   ```bash
   # OWASP ZAP baseline scan
   zap-baseline.py -t http://localhost:5000/api/v1/

   # SQLMap testing
   sqlmap -u "http://localhost:5000/api/v1/search?q=test" --cookie="session=token"
   ```

### Phase 2: Security Validation

1. **Switch to Secure Version**
   ```bash
   export API_VERSION=secure
   python app.py
   ```

2. **Run Postman Secure Collection**
   - Verify attacks now fail appropriately
   - Check proper error responses (401, 403, etc.)
   - Validate security fixes work correctly

3. **Regression Testing**
   - Ensure legitimate functionality still works
   - Performance testing for rate limiting
   - Documentation accuracy validation

## Vulnerability Catalog

### Quick Reference

| Vulnerability | Endpoint | Exploitation Method | Fix Validation |
|---------------|----------|-------------------|----------------|
| BOLA | `GET /api/v1/tasks/{id}` | Change ID to access others' tasks | Returns 403 in secure version |
| Broken Auth | `POST /api/v1/auth/login` | Brute force, weak JWT | Rate limiting + strong validation |
| Mass Assignment | `PUT /api/v1/users/profile` | Include `role: admin` in request | Field whitelisting blocks role changes |
| Resource Consumption | `GET /api/v1/tasks?limit=100000` | Request large page sizes | Max limit enforced (50 items) |
| Function Authorization | `DELETE /api/v1/admin/users/{id}` | Access admin endpoint as regular user | RBAC enforcement blocks access |
| SSRF | `POST /api/v1/users/import-avatar` | Supply internal network URL | URL whitelist blocks internal requests |
| SQL Injection | `GET /api/v1/search?q='OR 1=1--` | SQL injection in search | Parameterized queries prevent injection |
| XSS | `POST /api/v1/tasks` (description field) | Store XSS payload | Input sanitization + output encoding |

## Educational Resources

### Learning Objectives

By using this playground, you will learn to:
1. **Identify** common API security vulnerabilities
2. **Exploit** vulnerabilities in a controlled environment
3. **Implement** proper security fixes and mitigations
4. **Test** and validate security improvements
5. **Document** security findings and remediation

### Portfolio Integration

This project demonstrates:
- **Red Team Skills**: Vulnerability identification and exploitation
- **Blue Team Skills**: Security hardening and monitoring
- **Professional Tools**: JetBrains IDE, Postman Pro, Cloud deployment
- **Best Practices**: Secure coding, testing, documentation

### Next Steps

1. **Extend the API**: Add more endpoints and vulnerabilities
2. **Automation**: Set up CI/CD with security testing
3. **Monitoring**: Implement security event dashboards
4. **Documentation**: Create detailed exploitation guides
5. **Sharing**: Publish Postman workspace publicly

## Troubleshooting

### Common Issues

**Database Connection Errors:**
```bash
# Check PostgreSQL service
sudo systemctl status postgresql
sudo systemctl start postgresql
```

**JWT Token Issues:**
```bash
# Verify token format and expiration
python -c "import jwt; print(jwt.decode('your_token', verify=False))"
```

**Deployment Failures:**
```bash
# Check Heroku logs
heroku logs --tail --app your-app-name

# Check Azure logs
az webapp log tail --name your-app --resource-group your-rg
```

### Support Resources

- **Documentation**: See `/docs` directory for detailed guides
- **Issues**: Report problems in GitHub Issues
- **Security Questions**: Contact via secure channels only
- **Educational Use**: Ensure compliance with ethical hacking principles

## Security Warnings

⚠️ **CRITICAL SECURITY REMINDERS**

1. **Never deploy vulnerable version to public internet without access controls**
2. **Only test against your own systems or with explicit permission**
3. **Use isolated environments for all vulnerability demonstrations**
4. **Rotate all credentials and tokens after testing**
5. **Follow responsible disclosure practices**

This playground is for educational purposes only. Use responsibly and ethically.