# Contributing to Enterprise SCA Analysis

Thank you for your interest in contributing! We welcome contributions that improve security accuracy, policy flexibility, and developer experience.

---

## 🔒 Security Vulnerability Disclosures

If you discover a security vulnerability or supply chain weakness in this repository, please do **NOT** open a public issue. Follow our [Security Policy](SECURITY.md) and report via GitHub Private Vulnerability Reporting.

---

## 🛠️ Development & Guidelines

### Prerequisites
- Bash / POSIX shell
- Python 3.10+
- Syft (`>= 1.0.0`)
- Grype (`>= 0.80.0`)
- Open Policy Agent (OPA `>= 0.70.0`)

### Code Style
- **No telemetry:** All tools and scripts must adhere to strict zero-exfiltration guarantees.
- **Fail-closed:** Security decisions and gates must default to closed/blocked if an unhandled error occurs.
- **Python:** Use standard library functions (`urllib`, `json`, `os`, `sys`, `re`) to keep runner overhead minimal without external pip dependencies.

---

## 🚀 Pull Request Process

1. Fork the repository and create your feature branch: `git checkout -b feature/my-enhancement`.
2. Commit your changes with conventional commit messages (e.g. `feat: add new license policy`).
3. Ensure the CI validation passes locally or in your fork.
4. Open a Pull Request against the `main` branch with a clear summary of your changes.
