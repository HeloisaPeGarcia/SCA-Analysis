# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [1.0.0] - 2026-08-18

### Added
- Comprehensive Software Composition Analysis (SCA) pipeline for GitHub Actions.
- Automated dual SBOM generation supporting **CycloneDX v1.5+** and **SPDX v2.3** with full PURL identifiers.
- Real-time threat intelligence enrichment integrating **CISA KEV** (Known Exploited Vulnerabilities) and **FIRST.org EPSS**.
- Granular Policy-as-Code engine powered by **Open Policy Agent (OPA)** with Rego rule definitions.
- Strong Copyleft and restricted license governance with exact token boundary matching (AGPL-3.0, GPL, SSPL).
- Native **SARIF v2.1.0** export and integration with GitHub Code Scanning alerts.
- Automated OpenVEX v0.2.0 statement generation for machine-readable vulnerability exploitability.
- Cryptographic keyless SBOM signing via **Sigstore / Cosign** generating attestation bundles.
- Auto-Fix Pull Request Engine for automated remediation of patched vulnerabilities.
- Interactive, deduplicated Markdown reports for Pull Request comments and GitHub Step Summaries.
- Supply chain hardening: all action dependencies pinned by full Git commit SHAs.
