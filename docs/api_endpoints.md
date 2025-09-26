# API Endpoints Documentation

## Secure API (`/secure`)
- `/secure/auth/login` (POST): User login, returns JWT
- `/secure/users/me` (GET): Get current user profile
- `/secure/tasks/` (CRUD): Task management endpoints
- ...

## Vulnerable API (`/vulnerable`)
- `/vulnerable/auth/login` (POST): Vulnerable login (SQLi possible)
- `/vulnerable/users/me` (GET): Exposes all user data
- `/vulnerable/tasks/` (CRUD): No auth, mass assignment possible
- ...

See OpenAPI docs at `/docs` for each API when running locally.
