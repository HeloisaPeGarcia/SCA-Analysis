# Enterprise Software Composition Analysis (SCA) Action

[![GitHub Marketplace](https://img.shields.io/badge/Marketplace-Enterprise%20SCA-blue?logo=github&style=flat-square)](https://github.com/marketplace/actions/enterprise-sca-analysis)
[![License: Apache 2.0](https://img.shields.io/badge/License-Apache%202.0-blue.svg?style=flat-square)](LICENSE)
[![Security Policy](https://img.shields.io/badge/Policy--as--Code-OPA%20Rego-green?style=flat-square)](policies/enterprise-policy.rego)
[![SBOM Standard](https://img.shields.io/badge/SBOM-CycloneDX%20%7C%20SPDX-blueviolet?style=flat-square)](https://cyclonedx.org)
[![OpenVEX Standard](https://img.shields.io/badge/VEX-OpenVEX%20v0.2.0-orange?style=flat-square)](https://openvex.dev)
[![SARIF Standard](https://img.shields.io/badge/SARIF-v2.1.0-orange?style=flat-square)](https://sarifweb.azurewebsites.net/)
[![Cosign Signing](https://img.shields.io/badge/Sigstore-Cosign%20Keyless-blue?style=flat-square)](https://sigstore.dev)

An enterprise-grade, zero-data-exfiltration Software Composition Analysis (SCA), SBOM, OpenVEX, SARIF, and Auto-Remediation GitHub Action built on an auditable open-source foundation (**Syft** + **Grype** + **Open Policy Agent** + **Sigstore Cosign**).

Designed by Senior AppSec and DevSecOps engineers for high-velocity CI/CD pipelines.

---

## 🖥️ Runner & Platform Support

| Operating System | Architecture | Support Status |
| :--- | :---: | :---: |
| **Linux (Ubuntu 22.04 / 24.04)** | `x86_64` (amd64) | ✅ **Fully Supported (Standard)** |
| **Linux (Ubuntu 22.04 / 24.04)** | `aarch64` (arm64) | ✅ **Fully Supported** |
| **macOS / Windows Runners** | `amd64` / `arm64` | ⚠️ *Experimental (Linux runner recommended)* |

---

## 🔐 Minimum Required GITHUB_TOKEN Permissions

Depending on which features you enable, configure the following `permissions` in your job or workflow:

| Feature Enabled | Required Permission | Description |
| :--- | :--- | :--- |
| **Basic SCA Scanning & SBOM** | `contents: read` | Minimal permission to checkout and inspect code. |
| **PR Summary Comments** | `pull-requests: write` | Required if `comment-on-pr: 'true'`. |
| **GitHub Code Scanning (SARIF)** | `security-events: write` | Required if `upload-sarif: 'true'` to populate Security tab. |
| **Cosign Keyless SBOM Signing** | `id-token: write` | Required if `sign-sbom: 'true'` for GitHub OIDC attestation. |
| **Auto-Fix Remediation PRs** | `contents: write` + `pull-requests: write` | Required if `create-fix-pr: 'true'` to create branches and PRs. |

---

## 🚀 Key Differentiators & Architecture

Most commercial SCA tools introduce pipeline latency, suffer from CVSS alert fatigue, or transmit proprietary source code and dependency graphs to third-party vendor clouds. 

This GitHub Action implements the **Enterprise SCA Evaluation Matrix**:

| Requirement | Implementation | Enterprise Benefit |
| :--- | :--- | :--- |
| **Zero Data Exfiltration** | 100% runner-contained analysis. No source code or AST leaves your infrastructure. | Eliminates DLP and intellectual property leakage risks. |
| **Active Exploit Detection** | Direct integration with **CISA KEV** (Known Exploited Vulnerabilities). | Hard-blocks active zero-days and in-the-wild exploitation. |
| **Realistic Risk Prioritization** | Real-time **FIRST.org EPSS** scoring to de-prioritize theoretical risks. | Drastically reduces alert fatigue and eliminates non-actionable PR blocks. |
| **Security Webhooks (Slack/Teams)**| Rich notifications dispatched to Slack, Microsoft Teams, or SIEM/SOC webhooks. | Instant incident response alerting on active exploits. |
| **Automated Remediation PRs** | Auto-Fix PR Engine bumps package manifests (`package.json`, `requirements.txt`, etc.). | Reduces Mean Time to Remediate (MTTR) automatically. |
| **Cryptographic SBOM Signing** | Keyless OIDC signing via **Sigstore / Cosign** generating attestation bundles. | Meets US EO 14028, EU CRA, and **SLSA Level 3+** compliance. |
| **OpenVEX Status Documents** | Machine-readable **OpenVEX v0.2.0** justification statements. | Streamlines security audits and automated VEX ingestion. |
| **GitHub Code Scanning (SARIF)** | Native **SARIF v2.1.0** generation and integration with the GitHub Security tab. | Findings appear directly in GitHub's native Code Scanning UI. |
| **Policy-as-Code (OPA)** | Granular **Rego** policy engine with compound condition support. | Move beyond primitive threshold sliders to version-controlled governance. |
| **Legal & Copyleft Defense** | Automated detection of **AGPL-3.0**, GPL, SSPL, and license conflicts. | Prevents open-source contamination of proprietary SaaS applications. |
| **Regulatory SBOM Standards** | Produces **CycloneDX v1.5+** and **SPDX v2.3** with full Package URLs (PURL). | Complete multi-standard SBOM generation out of the box. |
| **Supply Chain Hardened** | All internal action dependencies are pinned by immutable commit SHA. | Prevents upstream supply chain hijacking. |
| **Automated Semantic Tagging** | Automatically bumps version tags (`v1.x.y` and `v1`) and publishes GitHub Releases on merge. | Zero manual effort to maintain marketplace versions. |

---

## 📋 Quick Start

Add the following step to your `.github/workflows/security.yml`:

```yaml
name: Security Scan

on:
  pull_request:
    branches: [ main ]
  push:
    branches: [ main ]

jobs:
  sca:
    name: 'Software Composition Analysis'
    runs-on: ubuntu-latest
    permissions:
      contents: write            # Required for Auto-Fix PRs
      pull-requests: write       # Required for PR comments & Fix PRs
      security-events: write     # Required for SARIF upload to Code Scanning
      id-token: write            # Required for Cosign keyless SBOM signing

    steps:
      - name: Checkout Code
        uses: actions/checkout@v4

      - name: Run Enterprise SCA Analysis
        uses: HeloisaPeGarcia/SCA-Analysis@v1
        with:
          fail-on-severity: 'high'
          only-fixed: 'true'         # Only block if a remediation patch exists
          fail-on-kev: 'true'          # Always block active CISA KEV exploits
          fail-on-license-violation: 'true'
          upload-sarif: 'true'        # Upload findings to GitHub Security Tab
          generate-vex: 'true'        # Generate OpenVEX v0.2.0 document
          sign-sbom: 'true'           # Sign SBOM with Cosign/Sigstore
          create-fix-pr: 'true'       # Open auto-remediation PRs on main branch
          webhook-url: ${{ secrets.SLACK_WEBHOOK_URL }} # Slack / Teams alert
          webhook-on: 'failure'       # Alert on policy violations or KEV
          comment-on-pr: 'true'
```

---

## ⚙️ Configuration Reference

### Inputs

| Input | Type | Default | Description |
| :--- | :---: | :---: | :--- |
| `path` | String | `.` | Directory or lockfile path to scan. Auto-detects npm, pip, go, maven, gradle, cargo, etc. |
| `fail-on-severity` | String | `high` | Minimum effective severity to fail the build: `critical`, `high`, `medium`, `low`, or `none`. |
| `only-fixed` | Boolean | `false` | When `true`, only fails on vulnerabilities that have a published patch available. |
| `fail-on-kev` | Boolean | `true` | When `true`, **always blocks** if any CVE is in CISA KEV, regardless of CVSS score. |
| `epss-threshold` | Float | `0.7` | Findings with an EPSS score ≥ this threshold are escalated to HIGH severity. |
| `blocked-licenses` | String | *AGPL/GPL list* | Comma-separated list of prohibited SPDX license identifiers (e.g. `AGPL-3.0,GPL-3.0`). |
| `warn-licenses` | String | *LGPL/MPL list* | Comma-separated list of licenses to flag as warnings without failing the build. |
| `fail-on-license-violation`| Boolean | `true` | Whether blocked license findings fail the pipeline. |
| `sbom-format` | String | `both` | SBOM formats to generate: `cyclonedx`, `spdx`, or `both`. |
| `sign-sbom` | Boolean | `false` | Cryptographically sign SBOMs using Sigstore / Cosign keyless OIDC. |
| `generate-vex` | Boolean | `true` | Generate standardized OpenVEX v0.2.0 document. |
| `create-fix-pr` | Boolean | `false` | Open automated Pull Requests to bump fixable vulnerabilities. |
| `upload-sarif` | Boolean | `true` | Upload SARIF results to GitHub Code Scanning alerts. |
| `webhook-url` | String | `""` | Slack, Microsoft Teams, or generic webhook endpoint URL (e.g. `${{ secrets.SLACK_WEBHOOK_URL }}`). |
| `webhook-on` | String | `failure` | Condition to trigger webhook: `failure` (blocked policy), `always`, or `kev-only`. |
| `policy-file` | String | `""` | Path to a custom OPA `.rego` file to override default policies. |
| `ignore-file` | String | `""` | Path to a Grype `.yaml` ignore list with audit rationales and expiry dates. |
| `comment-on-pr` | Boolean | `true` | Post an interactive, deduplicated summary table on Pull Requests. |
| `cache-db` | Boolean | `true` | Cache Grype vulnerability database across workflow runs. |
| `github-token` | String | `${{ github.token }}` | GitHub API token for posting PR comments and opening fix PRs. |

### Outputs

| Output | Description |
| :--- | :--- |
| `vulnerabilities-found` | Total number of unique vulnerabilities breaching policy. |
| `critical-count` | Count of critical effective-severity findings. |
| `kev-count` | Count of CVEs actively listed in CISA KEV. |
| `kev-found` | Boolean (`"true"`/`"false"`) indicating active KEV exploitation. |
| `license-violations` | Count of prohibited copyleft licenses detected. |
| `policy-passed` | Boolean (`"true"`/`"false"`) indicating overall policy decision. |
| `sbom-cyclonedx-path` | Absolute path to the generated CycloneDX JSON SBOM. |
| `sbom-spdx-path` | Absolute path to the generated SPDX JSON SBOM. |
| `vex-path` | Path to the generated OpenVEX JSON document. |
| `sarif-path` | Path to the generated SARIF v2.1.0 report. |
| `report-path` | Path to the generated Markdown report. |

---

## 🏷️ Automated Releases & Semantic Tagging

This repository features fully automated semantic versioning and release management on merge:
- Every merge to `main` automatically calculates the next version (`patch`, `minor` via `feat:`, or `major` via `BREAKING CHANGE:`).
- Automatically creates the semver tag (e.g. `v1.0.1`), updates the major floating tag (`v1`), and publishes a full **GitHub Release** with auto-generated release notes.

---

## 📄 License

Distributed under the [Apache 2.0 License](LICENSE).
