#!/usr/bin/env python3

import json
import os
import sys
from typing import Dict, Any, List

def map_severity_to_sarif_level(effective_severity: str) -> str:
    sev = effective_severity.lower()
    if sev in ["critical", "high"]:
        return "error"
    elif sev == "medium":
        return "warning"
    else:
        return "note"

def map_severity_to_security_severity(effective_severity: str, epss: float) -> str:
    sev = effective_severity.lower()
    base_score = 1.0
    if sev == "critical":
        base_score = 9.5
    elif sev == "high":
        base_score = 8.0
    elif sev == "medium":
        base_score = 5.5
    elif sev == "low":
        base_score = 2.5
    
    if epss >= 0.7:
        base_score = min(10.0, base_score + 0.5)
        
    return f"{base_score:.1f}"

def main():
    out_dir = os.environ.get("OUTPUT_DIR", ".sca-reports")
    enriched_path = os.path.join(out_dir, "findings-enriched.json")
    sarif_out_path = os.path.join(out_dir, "results.sarif")

    if not os.path.exists(enriched_path):
        print(f"::error::Enriched findings ({enriched_path}) not found.")
        sys.exit(1)

    with open(enriched_path, "r", encoding="utf-8") as f:
        data = json.load(f)

    findings: List[Dict[str, Any]] = data.get("findings", [])

    rules_dict: Dict[str, Any] = {}
    results_list: List[Dict[str, Any]] = []

    for f in findings:
        vuln_id = f.get("id", "UNKNOWN")
        pkg_name = f.get("packageName", "unknown")
        pkg_ver = f.get("version", "unknown")
        eff_sev = f.get("effectiveSeverity", "medium")
        is_kev = f.get("isKev", False)
        epss = f.get("epss", 0.0)
        fix_avail = f.get("fixAvailable", False)
        fixed_in = f.get("fixedIn", "No patch available")
        description = f.get("description") or f"Vulnerability {vuln_id} in {pkg_name}@{pkg_ver}"
        
        rule_id = f"{vuln_id}-{pkg_name}"
        if rule_id not in rules_dict:
            kev_badge = "🚨 **Active Exploit (CISA KEV)**" if is_kev else ""
            fix_msg = f"Upgrade to `{fixed_in}`" if fix_avail else "No patch published"
            
            help_md = f"""### {vuln_id} in {pkg_name}@{pkg_ver}

{kev_badge}

- **Package:** `{pkg_name}`
- **Installed Version:** `{pkg_ver}`
- **Effective Severity:** `{eff_sev.upper()}`
- **EPSS Exploitation Score:** `{epss:.2%}`
- **Fix Remediation:** {fix_msg}

{description}
"""
            rules_dict[rule_id] = {
                "id": rule_id,
                "name": f"SoftwareCompositionAnalysis_{vuln_id.replace('-', '_')}",
                "shortDescription": {
                    "text": f"{vuln_id} ({eff_sev.upper()}) in {pkg_name}@{pkg_ver}"
                },
                "fullDescription": {
                    "text": description
                },
                "help": {
                    "text": description,
                    "markdown": help_md
                },
                "properties": {
                    "security-severity": map_severity_to_security_severity(eff_sev, epss),
                    "tags": [
                        "security",
                        "sca",
                        "dependency",
                        f"severity-{eff_sev.lower()}",
                        *(["cisa-kev"] if is_kev else [])
                    ]
                }
            }

        locations = f.get("locations", [])
        primary_location = locations[0] if locations else "package.json"
        
        if primary_location.startswith("/"):
            primary_location = primary_location.lstrip("/")

        result_item = {
            "ruleId": rule_id,
            "level": map_severity_to_sarif_level(eff_sev),
            "message": {
                "text": f"{vuln_id} [{eff_sev.upper()}] detected in dependency {pkg_name}@{pkg_ver}. EPSS: {epss:.2%}. Fix: {fixed_in}."
            },
            "locations": [
                {
                    "physicalLocation": {
                        "artifactLocation": {
                            "uri": primary_location
                        },
                        "region": {
                            "startLine": 1,
                            "startColumn": 1
                        }
                    }
                }
            ]
        }
        results_list.append(result_item)

    sarif_payload = {
        "$schema": "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/Schemata/sarif-schema-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "Enterprise SCA Analysis",
                        "organization": "AppSec Engineering",
                        "semanticVersion": "1.0.0",
                        "rules": list(rules_dict.values())
                    }
                },
                "results": results_list
            }
        ]
    }

    with open(sarif_out_path, "w", encoding="utf-8") as out:
        json.dump(sarif_payload, out, indent=2)

    gh_output = os.environ.get("GITHUB_OUTPUT")
    if gh_output:
        with open(gh_output, "a", encoding="utf-8") as gh:
            gh.write(f"sarif_path={sarif_out_path}\n")

if __name__ == "__main__":
    main()
