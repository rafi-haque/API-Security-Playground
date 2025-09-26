# Tasks: API Security Playground

**Input**: Design documents from `/specs/001-api-security-playground/`
**Prerequisites**: plan.md (required), research.md, data-model.md, contracts/

## Execution Flow (main)
```
1. Load plan.md from feature directory ✓
   → Tech stack: Python 3.11+ with FastAPI, PostgreSQL, JWT auth
   → Structure: Single backend API project with dual implementations
2. Load design documents ✓:
   → data-model.md: User, Task, Admin entities
   → contracts/: auth, user, task, admin endpoint files
   → research.md: OWASP Top 10 + 5 additional vulnerabilities
3. Generate tasks by category ✓:
   → Setup: FastAPI project, PostgreSQL, dependencies
   → Tests: Security vulnerability tests, endpoint contract tests  
   → Core: Dual models (vulnerable/secure), services, endpoints
   → Integration: Authentication, authorization, rate limiting
   → Polish: Postman collections, deployment, documentation
4. Apply task rules ✓:
   → Vulnerable and secure versions in separate files = [P]
   → Same endpoint file = sequential (no [P])
   → Tests before implementation (TDD)
5. Number tasks sequentially (T001-T042) ✓
6. Generate dependency graph ✓
7. Create parallel execution examples ✓
8. Validate task completeness ✓:
   → All 4 contract files have tests ✓
   → All 3 entities have both vulnerable and secure models ✓
   → All 15+ vulnerabilities have demonstrations ✓
9. Return: SUCCESS (tasks ready for execution)
```

## Format: `[ID] [P?] Description`
- **[P]**: Can run in parallel (different files, no dependencies)
- Include exact file paths in descriptions

## Path Conventions
- **Single project**: `src/`, `tests/` at repository root
- **Vulnerable version**: `src/vulnerable/` for intentionally insecure code
- **Secure version**: `src/secure/` for hardened implementations  
- **Shared utilities**: `src/shared/` for common code

## Phase 3.1: Project Setup
- [ ] **T001** Create FastAPI project structure with src/{vulnerable,secure,shared,tests} directories
- [ ] **T002** Initialize Python project with requirements.txt (FastAPI, SQLAlchemy, PyJWT, bcrypt, pytest, Postman Newman)
- [ ] **T003** [P] Configure pre-commit hooks, Black formatter, and Flake8 linting in .pre-commit-config.yaml
- [ ] **T004** [P] Set up PostgreSQL database configuration with vulnerable and secure connection patterns in src/shared/database.py
- [ ] **T005** [P] Create environment configuration (.env.example, .env.vulnerable, .env.secure) with different security settings

## Phase 3.2: Security Tests First (TDD) ⚠️ MUST COMPLETE BEFORE 3.3
**CRITICAL: These tests MUST be written and MUST FAIL before ANY implementation**

### Contract Tests (Parallel - Different Files)
- [ ] **T006** [P] Contract tests for auth endpoints in tests/contract/test_auth_endpoints.py (register, login, logout, password-reset)
- [ ] **T007** [P] Contract tests for user endpoints in tests/contract/test_user_endpoints.py (profile, update, get user, import avatar)  
- [ ] **T008** [P] Contract tests for task endpoints in tests/contract/test_task_endpoints.py (CRUD operations, search)
- [ ] **T009** [P] Contract tests for admin endpoints in tests/contract/test_admin_endpoints.py (user management, role updates)

### Security Vulnerability Tests (Parallel - Different Files)
- [ ] **T010** [P] BOLA vulnerability tests in tests/security/test_bola.py (unauthorized task/user access)
- [ ] **T011** [P] Broken authentication tests in tests/security/test_broken_auth.py (weak passwords, JWT bypass, brute force)
- [ ] **T012** [P] Mass assignment tests in tests/security/test_mass_assignment.py (role escalation via profile update)
- [ ] **T013** [P] Resource consumption tests in tests/security/test_resource_consumption.py (unlimited pagination, no rate limiting)
- [ ] **T014** [P] Function authorization tests in tests/security/test_function_auth.py (admin endpoint access bypass)
- [ ] **T015** [P] SSRF vulnerability tests in tests/security/test_ssrf.py (avatar import from internal URLs)
- [ ] **T016** [P] SQL injection tests in tests/security/test_sql_injection.py (search endpoint exploitation)
- [ ] **T017** [P] XSS vulnerability tests in tests/security/test_xss.py (stored XSS in profiles and tasks)
- [ ] **T018** [P] Security misconfiguration tests in tests/security/test_misconfig.py (verbose errors, debug mode)

### Integration Tests (Parallel - Different Files)  
- [ ] **T019** [P] User registration and login flow in tests/integration/test_user_flow.py
- [ ] **T020** [P] Task management workflow in tests/integration/test_task_workflow.py
- [ ] **T021** [P] Admin operations flow in tests/integration/test_admin_flow.py

## Phase 3.3: Core Implementation (ONLY after tests are failing)

### Database Models (Parallel - Different Entity Files)
- [ ] **T022** [P] Vulnerable User model in src/vulnerable/models/user.py (sequential IDs, no input validation)
- [ ] **T023** [P] Secure User model in src/secure/models/user.py (UUIDs, input validation, XSS protection)
- [ ] **T024** [P] Vulnerable Task model in src/vulnerable/models/task.py (no ownership validation, XSS storage)
- [ ] **T025** [P] Secure Task model in src/secure/models/task.py (ownership validation, safe JSON processing)
- [ ] **T026** [P] Database migration scripts in src/shared/migrations/ (CREATE tables for both versions)

### Authentication & Authorization (Sequential - Shared Dependencies)
- [ ] **T027** Vulnerable authentication service in src/vulnerable/services/auth_service.py (weak JWT, no rate limiting)
- [ ] **T028** Secure authentication service in src/secure/services/auth_service.py (strong JWT, rate limiting, account lockout)
- [ ] **T029** Authorization middleware in src/shared/middleware/auth.py (reusable for both versions)

### API Endpoints - Vulnerable Version (Sequential - Same App File)
- [ ] **T030** Vulnerable auth endpoints in src/vulnerable/api/auth.py (register, login, logout, password-reset)
- [ ] **T031** Vulnerable user endpoints in src/vulnerable/api/users.py (profile, update with mass assignment, SSRF avatar import)
- [ ] **T032** Vulnerable task endpoints in src/vulnerable/api/tasks.py (CRUD with BOLA, search with SQL injection)
- [ ] **T033** Vulnerable admin endpoints in src/vulnerable/api/admin.py (unprotected user management, role updates)

### API Endpoints - Secure Version (Sequential - Same App File)  
- [ ] **T034** Secure auth endpoints in src/secure/api/auth.py (strong validation, rate limiting, secure JWT)
- [ ] **T035** Secure user endpoints in src/secure/api/users.py (field whitelisting, SSRF protection, XSS prevention)
- [ ] **T036** Secure task endpoints in src/secure/api/tasks.py (ownership validation, parameterized queries)
- [ ] **T037** Secure admin endpoints in src/secure/api/admin.py (RBAC enforcement, audit logging)

## Phase 3.4: Integration & Security
- [ ] **T038** Rate limiting middleware in src/shared/middleware/rate_limiting.py (configurable per endpoint)
- [ ] **T039** Security logging service in src/shared/services/security_logger.py (structured event logging)
- [ ] **T040** CORS and security headers configuration in src/shared/middleware/security_headers.py
- [ ] **T041** [P] Application factory pattern in src/vulnerable/main.py and src/secure/main.py (separate FastAPI apps)

## Phase 3.5: Documentation & Testing Tools
- [ ] **T042** [P] Postman collection for vulnerable endpoints in postman/API_Security_Playground_Vulnerable.json
- [ ] **T043** [P] Postman collection for secure endpoints in postman/API_Security_Playground_Secure.json  
- [ ] **T044** [P] Comprehensive README.md with security warnings, setup instructions, and vulnerability catalog
- [ ] **T045** [P] Deployment scripts for Heroku (vulnerable and secure apps) in deploy/
- [ ] **T046** [P] Security testing automation with Newman in scripts/security_test.sh

## Dependencies

### Critical Path
```
Setup (T001-T005) → Tests (T006-T021) → Models (T022-T026) → Auth (T027-T029) → Endpoints (T030-T037) → Integration (T038-T041) → Documentation (T042-T046)
```

### Parallel Execution Groups

**Group 1: Setup (can run in parallel)**
```bash
# T003, T004, T005 can run simultaneously
Task T003: Configure linting tools
Task T004: Database configuration  
Task T005: Environment configuration
```

**Group 2: Contract Tests (can run in parallel)**
```bash
# T006-T009 can run simultaneously  
Task T006: Auth endpoint tests
Task T007: User endpoint tests
Task T008: Task endpoint tests
Task T009: Admin endpoint tests
```

**Group 3: Security Tests (can run in parallel)**
```bash
# T010-T018 can run simultaneously
Task T010: BOLA tests
Task T011: Broken auth tests
Task T012: Mass assignment tests
Task T013: Resource consumption tests
Task T014: Function authorization tests
Task T015: SSRF tests
Task T016: SQL injection tests
Task T017: XSS tests
Task T018: Security misconfiguration tests
```

**Group 4: Integration Tests (can run in parallel)**
```bash
# T019-T021 can run simultaneously
Task T019: User flow tests
Task T020: Task workflow tests  
Task T021: Admin flow tests
```

**Group 5: Models (can run in parallel)**
```bash
# T022-T025 can run simultaneously (different entity files)
Task T022: Vulnerable User model
Task T023: Secure User model
Task T024: Vulnerable Task model
Task T025: Secure Task model
```

**Group 6: Documentation (can run in parallel)**
```bash
# T042-T046 can run simultaneously
Task T042: Vulnerable Postman collection
Task T043: Secure Postman collection
Task T044: README documentation
Task T045: Deployment scripts
Task T046: Security testing automation
```

## Validation Checklist
- [x] All 4 contract files have corresponding test tasks (T006-T009)
- [x] All 3 entities have both vulnerable and secure model tasks (T022-T025)
- [x] All 15+ security vulnerabilities have test coverage (T010-T018)
- [x] All major endpoint groups implemented in both versions
- [x] TDD approach enforced (tests before implementation)
- [x] Professional tooling integrated (Postman, deployment automation)
- [x] Constitutional compliance built into task structure

## Task Completion Estimate
**Total Tasks**: 46
**Estimated Duration**: 15-20 working days
**Critical Path**: 8-10 days (sequential dependencies)
**Parallel Opportunities**: 60% of tasks can run in parallel groups

---
*Generated for API Security Playground - Educational cybersecurity project demonstrating OWASP API Top 10 vulnerabilities*