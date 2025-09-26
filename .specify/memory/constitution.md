<!--
Sync Impact Report:
- Version change: N/A → 1.0.0 (Initial constitution)
- Modified principles: N/A (New constitution)
- Added sections: Core Principles (P1-P4), Security Requirements, Development Workflow, Governance
- Removed sections: N/A
- Templates requiring updates: 
  ✅ plan-template.md (constitution check section ready)
  ✅ spec-template.md (educational focus alignment verified)
  ✅ tasks-template.md (security and documentation tasks compatible)
- Follow-up TODOs: None
-->

# API Security Playground Constitution

## Core Principles

### P1. Educational Integrity
The primary goal is to demonstrate and document vulnerabilities from the OWASP API Security Top 10 list. All intentionally vulnerable code MUST be clearly labeled and accompanied by a corresponding secure patch (or repository/branch).

**Rationale**: This ensures the project delivers its core educational and portfolio value, demonstrating both offensive (Red Team) and defensive (Blue Team) skills.

### P2. Safety & Isolation
The vulnerable API MUST be deployed to a secure, isolated, and self-contained environment (e.g., a specific instance on Heroku/Azure). Access MUST be restricted to the developer (you) and authorized testers only.

**Rationale**: NEVER expose an intentionally vulnerable system to the public internet without robust access controls. This prevents misuse and ensures ethical practice.

### P3. Toolchain Compliance
All development work MUST leverage the professional tools provided by the GitHub Student Developer Pack (e.g., JetBrains IDEs for code, Postman Pro for testing/documentation).

**Rationale**: This is a portfolio project; demonstrating the use of industry-standard professional tools is a non-negotiable showcase requirement.

### P4. Complete Documentation
Every endpoint and every vulnerability MUST have a corresponding, detailed Postman request in the public collection (vulnerable test) and an explanation of the fix (secure test). All project repositories MUST include a comprehensive README.md.

**Rationale**: The quality of documentation is as important as the code itself for a professional portfolio.

## Security Requirements

All development activities MUST adhere to ethical hacking principles:
- Vulnerable code is for educational demonstration only
- No exploitation of third-party systems or services
- Clear separation between vulnerable and secure implementations
- Proper access controls and environment isolation
- Documentation of security fixes and best practices

## Development Workflow

All features and vulnerability demonstrations MUST follow this workflow:
1. **Specification**: Define the vulnerability or feature in `/specs/` directory
2. **Planning**: Create implementation plan following constitution principles
3. **Implementation**: Develop both vulnerable and secure versions
4. **Documentation**: Create comprehensive Postman collections and README updates
5. **Testing**: Verify both vulnerable behavior and secure fixes
6. **Review**: Ensure compliance with all four core principles

## Governance

This constitution supersedes all other development practices. All implementation plans, specifications, and code reviews MUST verify compliance with the four core principles.

Amendments to this constitution require:
- Documentation of the proposed change and rationale
- Version increment following semantic versioning
- Migration plan for affected templates and documentation
- Validation that changes align with the project's educational and portfolio objectives

**Version**: 1.0.0 | **Ratified**: 2025-09-26 | **Last Amended**: 2025-09-26