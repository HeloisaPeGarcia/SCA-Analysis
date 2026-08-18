# Security Policy

## Supported Versions

We actively support and provide security fixes for the following versions of the **Enterprise SCA Analysis** action:

| Version | Supported          |
| ------- | ------------------ |
| `v1.x`  | :white_check_mark: |
| `< 1.0` | :x:                |

---

## Reporting a Vulnerability

We take the security of our tools and the software supply chain of our users very seriously. If you discover a vulnerability or security flaw in this GitHub Action, please follow responsible disclosure practices.

### How to Report
1. **GitHub Private Vulnerability Reporting (Preferred):**
   - Navigate to the **Security** tab of this repository.
   - Click on **Advisories** and select **Report a vulnerability**.
2. **Email (Alternative):**
   - If private vulnerability reporting is unavailable, please email the maintainers directly at:  
     `security@heloisapegarcia.dev` *(or repository owner's contact)*.

> [!IMPORTANT]
> **Please do not open public GitHub issues for security vulnerabilities or potential exploits.**

---

## Response & Disclosure Timeline

- **Initial Acknowledgment:** Within **24 to 48 hours**.
- **Assessment & Triage:** Within **5 business days**.
- **Fix & Advisory Release:** Critical issues will be patched with a minor/patch version bump as rapidly as possible, followed by a coordinated GitHub Security Advisory (GHSA).

---

## Security Architecture & Guarantees

This action is designed with a **Zero-Exfiltration** threat model:
- **Local Runner Containment:** Source code, abstract syntax trees (AST), and repository dependency graphs are never transmitted to external clouds or proprietary servers.
- **Strict Telemetry Opt-Out:** All telemetry and automatic update phone-home calls are disabled by default (`DO_NOT_TRACK=1`, `DISABLE_TELEMETRY=1`).
- **Minimal Threat Intelligence Queries:** Only standardized public CVE identifiers (e.g., `CVE-2023-4863`) are sent to public threat intelligence APIs (FIRST.org and CISA.gov) via TLS 1.2+.
