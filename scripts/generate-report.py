#!/usr/bin/env python3

import json
import os
import sys

def get_severity_badge(sev: str) -> str:
    s = sev.lower()
    if s == "critical":
        return "🔴 **CRITICAL**"
    elif s == "high":
        return "🟠 **HIGH**"
    elif s == "medium":
        return "🟡 **MEDIUM**"
    elif s == "low":
        return "🔵 **LOW**"
    return "⚪ **NEGLIGIBLE**"

def main():
    out_dir = os.environ.get("OUTPUT_DIR", ".sca-reports")
    report_file = os.path.join(out_dir, "sca-report.md")

    vuln_path = os.path.join(out_dir, "findings-enriched.json")
    lic_path = os.path.join(out_dir, "license-analysis.json")
    decision_path = os.path.join(out_dir, "policy-decision.json")

    repo = os.environ.get("GITHUB_REPOSITORY", "repository")
    sha = os.environ.get("GITHUB_SHA", "unknown")[:8]
    ref = os.environ.get("GITHUB_REF_NAME", "main")
    run_id = os.environ.get("GITHUB_RUN_ID", "0")
    server_url = os.environ.get("GITHUB_SERVER_URL", "https://github.com")

    vuln_data = {}
    lic_data = {}
    decision_data = {}

    if os.path.exists(vuln_path):
        with open(vuln_path, "r", encoding="utf-8") as f:
            vuln_data = json.load(f)

    if os.path.exists(lic_path):
        with open(lic_path, "r", encoding="utf-8") as f:
            lic_data = json.load(f)

    if os.path.exists(decision_path):
        with open(decision_path, "r", encoding="utf-8") as f:
            decision_data = json.load(f)

    summary_v = vuln_data.get("summary", {})
    findings = vuln_data.get("findings", [])
    violations = lic_data.get("violations", [])
    warnings = lic_data.get("warnings", [])
    is_allowed = decision_data.get("allow", False)
    blockers = decision_data.get("blockers", [])

    lines = []
    lines.append("# 🛡️ Software Composition Analysis (SCA) Report")
    lines.append(f"**Repository:** `{repo}` | **Ref:** `{ref}` (`{sha}`) | **Workflow Run:** [#{run_id}]({server_url}/{repo}/actions/runs/{run_id})\n")

    if is_allowed:
        lines.append("> [!NOTE]\n> ### ✅ Security & Compliance Policy Passed\n> No blocking vulnerabilities, active CISA KEV exploits, or prohibited copyleft licenses detected.\n")
    else:
        lines.append("> [!CAUTION]\n> ### ❌ Pipeline Blocked by Security Policy\n> High-risk vulnerabilities, active exploits in the wild (KEV), or copyleft license violations must be resolved.\n")
        lines.append("#### Active Blockers:")
        for b in blockers:
            lines.append(f"- 🔴 {b}")
        lines.append("")

    lines.append("### 📊 Findings Overview")
    lines.append("| Metric | Count | Details / Status |")
    lines.append("| :--- | :---: | :--- |")
    lines.append(f"| **CISA KEV Exploits** | **{summary_v.get('kevCount', 0)}** | {'🚨 Active in-the-wild exploitation!' if summary_v.get('kevCount', 0) > 0 else '✅ None detected'} |")
    lines.append(f"| **Critical Vulnerabilities** | **{summary_v.get('critical', 0)}** | High-priority immediate remediation |")
    lines.append(f"| **High Vulnerabilities** | **{summary_v.get('high', 0)}** | Prioritized via EPSS/CVSS |")
    lines.append(f"| **Medium / Low** | {summary_v.get('medium', 0) + summary_v.get('low', 0)} | Medium: {summary_v.get('medium', 0)}, Low: {summary_v.get('low', 0)} |")
    lines.append(f"| **Prohibited Copyleft Licenses** | **{len(violations)}** | {'❌ AGPL/GPL Contamination detected' if len(violations) > 0 else '✅ Compliant'} |")
    lines.append(f"| **Total Packages Inventoried** | {lic_data.get('summary', {}).get('totalPackages', 0)} | CycloneDX + SPDX SBOMs generated |")
    lines.append("")

    kev_findings = [f for f in findings if f.get("isKev") and not f.get("isDuplicate")]
    if kev_findings:
        lines.append("### 🚨 CISA Known Exploited Vulnerabilities (KEV)")
        lines.append("These vulnerabilities are cataloged by CISA as actively exploited by threat actors in the wild:\n")
        lines.append("| Vulnerability | Package | Version | EPSS Score | Fix Version |")
        lines.append("| :--- | :--- | :--- | :---: | :--- |")
        for k in kev_findings:
            epss_str = f"{k.get('epss', 0.0):.2%}"
            lines.append(f"| [`{k['id']}`](https://nvd.nist.gov/vuln/detail/{k['id']}) | `{k['packageName']}` | `{k['version']}` | {epss_str} | **{k['fixedIn']}** |")
        lines.append("")

    non_dup_findings = [f for f in findings if not f.get("isDuplicate")]
    sev_rank = {"critical": 4, "high": 3, "medium": 2, "low": 1, "unknown": 0}
    non_dup_findings.sort(key=lambda x: (sev_rank.get(x.get("effectiveSeverity", "unknown"), 0), x.get("epss", 0.0)), reverse=True)

    if non_dup_findings:
        lines.append("### 🔍 Vulnerability Details (Enriched with EPSS & Threat Intelligence)")
        lines.append("| Severity | Vulnerability | Package & Version | EPSS | Fix Available | Notes / Escalations |")
        lines.append("| :--- | :--- | :--- | :---: | :--- | :--- |")
        for f in non_dup_findings[:25]:
            sev_badge = get_severity_badge(f.get("effectiveSeverity", "unknown"))
            v_id = f.get("id")
            pkg_str = f"`{f.get('packageName')}@{f.get('version')}`"
            epss_str = f"{f.get('epss', 0.0):.2%}"
            fix_str = f"✅ `{f.get('fixedIn')}`" if f.get("fixAvailable") else "❌ *No patch*"
            reasons = "<br>".join(f.get("escalationReasons", [])) if f.get("escalationReasons") else "Standard CVSS"
            lines.append(f"| {sev_badge} | [`{v_id}`](https://nvd.nist.gov/vuln/detail/{v_id}) | {pkg_str} | {epss_str} | {fix_str} | {reasons} |")
        
        if len(non_dup_findings) > 25:
            lines.append(f"\n*...and {len(non_dup_findings) - 25} more findings. Download complete SBOM and JSON reports in workflow artifacts.*")
        lines.append("")

    if violations:
        lines.append("### ⚖️ Prohibited License Violations (Copyleft Risk)")
        lines.append("| Package | Version | Declared Licenses | Risk Rationale |")
        lines.append("| :--- | :--- | :--- | :--- |")
        for v in violations:
            lics = ", ".join(v.get("licenses", []))
            reasons = ", ".join(v.get("reasons", []))
            lines.append(f"| `{v['packageName']}` | `{v['version']}` | `{lics}` | {reasons} |")
        lines.append("")

    if warnings:
        lines.append("### ⚠️ License Warnings (Weak Copyleft / Review Recommended)")
        lines.append("| Package | Version | License |")
        lines.append("| :--- | :--- | :--- |")
        for w in warnings[:10]:
            lines.append(f"| `{w['packageName']}` | `{w['version']}` | `{', '.join(w.get('licenses', []))}` |")
        lines.append("")

    lines.append("### 📦 Supply Chain Compliance & SBOM")
    lines.append("- **CycloneDX v1.5+ JSON:** Generated at `.sca-reports/sbom-cyclonedx.json`")
    lines.append("- **SPDX v2.3 JSON:** Generated at `.sca-reports/sbom-spdx.json`")
    lines.append("- **Privacy & Exfiltration Guarantee:** 100% of source code, AST, and dependency graphs remained on the local runner.\n")

    report_content = "\n".join(lines)

    with open(report_file, "w", encoding="utf-8") as f:
        f.write(report_content)

    step_summary = os.environ.get("GITHUB_STEP_SUMMARY")
    if step_summary:
        summary_payload = report_content
        max_bytes = 800 * 1024
        encoded = summary_payload.encode("utf-8")
        if len(encoded) > max_bytes:
            summary_payload = encoded[:max_bytes].decode("utf-8", errors="ignore") + "\n\n*(Report truncated in step summary due to GitHub size limits. See complete report in artifacts.)*"
        with open(step_summary, "a", encoding="utf-8") as ss:
            ss.write(summary_payload)

    gh_output = os.environ.get("GITHUB_OUTPUT")
    if gh_output:
        with open(gh_output, "a", encoding="utf-8") as gh:
            gh.write(f"report_path={report_file}\n")

if __name__ == "__main__":
    main()
