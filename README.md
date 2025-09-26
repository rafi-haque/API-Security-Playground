# API Security Playground

[![Python](https://img.shields.io/badge/python-3.11+-blue.svg)](https://www.python.org/downloads/)
[![FastAPI](https://img.shields.io/badge/FastAPI-0.100+-green.svg)](https://fastapi.tiangolo.com)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)
[![Security](https://img.shields.io/badge/security-educational-orange.svg)](#security-notice)

**An educational playground for learning and demonstrating API security vulnerabilities and best practices.**

---

## 🚩 About

This project provides both vulnerable and secure implementations of a RESTful API, covering the [OWASP API Security Top 10](https://owasp.org/www-project-api-security/). It is designed for:
- Security education and training
- Developer awareness
- Safe hands-on practice with real vulnerabilities

**Do not deploy the vulnerable API in production!**

---

## 📦 Features
- Dual FastAPI apps: `/secure` (best practices) and `/vulnerable` (intentionally insecure)
- JWT authentication, RBAC, and secure password storage (secure API)
- Raw SQL, mass assignment, and other flaws (vulnerable API)
- Interactive frontend for demoing attacks and defenses
- Automated CLI script for vulnerability testing
- Docker and scripts for easy setup

---

## 🚀 Quick Start

```bash
# Clone the repo
https://github.com/rafi-haque/API-Security-Playground.git
cd API-Security-Playground

# (Recommended) Use the launcher script
python run_playground.py

# Or start services individually (see docs/)
```

- Frontend: http://localhost:3000
- Secure API: http://localhost:8000/docs
- Vulnerable API: http://localhost:8001/docs

---

## 📚 Documentation
- [docs/README.md](docs/README.md) — Project documentation index
- [docs/api_endpoints.md](docs/api_endpoints.md) — API endpoints
- [docs/vulnerabilities.md](docs/vulnerabilities.md) — Vulnerability details
- [docs/testing.md](docs/testing.md) — Testing and CLI usage
- [docs/architecture.md](docs/architecture.md) — System architecture

---

## 📝 License

MIT License. See [LICENSE](LICENSE).

---

## 🤝 Contributing

Pull requests and suggestions welcome! See [CONTRIBUTING.md](CONTRIBUTING.md) if available, or open an issue.

---

## ⚠️ Security Notice

This project is for educational use only. The vulnerable API is intentionally insecure and must never be exposed to the public internet or used in production.

---

## 👤 Author

Rafi Haque — [github.com/rafi-haque](https://github.com/rafi-haque)

---