# SecureRoot VAPT360

### Integrated Vulnerability Assessment and Penetration Testing Management Platform

SecureRoot VAPT360 is a centralized security assessment platform designed to integrate multiple open-source security scanning tools into a unified environment.

The platform enables security analysts to manage clients, projects, assets, scan activities, vulnerability findings, evidence and security assessment reports from a single dashboard.

## Project Objectives

* Centralize multiple security assessment tools.
* Automate authorized security scanning workflows.
* Maintain unified vulnerability findings.
* Provide centralized evidence and scan history.
* Generate structured security assessment reports.
* Improve visibility into organizational security posture.

## Technology Stack

| Component                 | Technology              |
| ------------------------- | ----------------------- |
| Frontend                  | React, Vite, TypeScript |
| Styling                   | Tailwind CSS            |
| Backend                   | Python, FastAPI         |
| Validation                | Pydantic                |
| ORM                       | SQLAlchemy              |
| Database                  | PostgreSQL              |
| Migrations                | Alembic                 |
| Background Jobs           | Redis, RQ               |
| Containerization          | Docker Compose          |
| Reporting                 | Jinja2, WeasyPrint      |
| AI Integration (Optional) | Anthropic Claude API    |

## Security Assessment Modules

### 1. Web Application Security

* OWASP ZAP baseline scanning.
* Restricted Nuclei template scanning.

### 2. API Security

* OpenAPI specification import.
* API endpoint inventory.
* Approved endpoint baseline checks.

### 3. Mobile Application Security

* MobSF integration.
* Static APK security analysis.

### 4. Network Security

* Nmap network inventory.
* Greenbone results integration where available.

### 5. Public Cloud Security

* Prowler AWS security assessment.
* Read-only cloud access.

### 6. Private Cloud Security

* Kubernetes security posture assessment.
* VMware integration or imported assessment results.

## Core Platform Features

* Authentication and authorization.
* Client and project management.
* Asset inventory.
* Scan authorization and scope management.
* Background scan execution.
* Unified vulnerability management.
* Evidence management.
* Analyst review and comments.
* Scan history.
* PDF security reports.

## Project Architecture

The initial release follows a modular monolithic architecture.

The frontend communicates with the FastAPI backend. Background workers execute scanner integrations independently. Scanner outputs are normalized into a common vulnerability data structure and stored in PostgreSQL.

## Development Roadmap

| Phase    | Focus                                        |
| -------- | -------------------------------------------- |
| Phase 1  | Foundation and architecture                  |
| Phase 2  | Authentication, clients, projects and assets |
| Phase 3  | Scan orchestration and worker architecture   |
| Phase 4  | Web and network scanner integrations         |
| Phase 5  | API security integration                     |
| Phase 6  | Mobile security integration                  |
| Phase 7  | Public cloud integration                     |
| Phase 8  | Private cloud integration                    |
| Phase 9  | Findings, evidence and reporting             |
| Phase 10 | Testing, deployment and handover             |

## MVP Scope

Version 0.1.0 focuses on integrating existing open-source tools rather than developing new scanning engines.

Advanced authenticated scanning, complex business-logic testing, dynamic mobile testing, enterprise multi-tenancy and high-availability deployment are outside the initial MVP scope.

All active scanning must be performed against explicitly authorized targets and within approved assessment scopes.

## Version

**Current Release:** 0.1.0 (Development)

**Project:** SecureRoot VAPT360

**Organization:** SecureRoot Risk Advisory LLP
