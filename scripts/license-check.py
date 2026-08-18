#!/usr/bin/env python3

import json
import os
import re
import sys
from typing import List, Dict, Any, Set

def normalize_license(lic: str) -> str:
    return lic.strip()

def match_license_in_expression(expression: str, target_license: str) -> bool:
    norm_expr = normalize_license(expression)
    norm_target = normalize_license(target_license)
    
    if not norm_expr or not norm_target:
        return False

    if norm_expr == norm_target:
        return True

    pattern = r'(?<![A-Za-z0-9\.\-])' + re.escape(norm_target) + r'(?![A-Za-z0-9\.\-])'
    return bool(re.search(pattern, norm_expr, re.IGNORECASE))

def main():
    output_dir = os.environ.get("OUTPUT_DIR", ".sca-reports")
    syft_path = os.path.join(output_dir, "syft-packages.json")
    license_out_path = os.path.join(output_dir, "license-analysis.json")

    blocked_env = os.environ.get("BLOCKED_LICENSES", "")
    warn_env = os.environ.get("WARN_LICENSES", "")
    fail_on_violation = os.environ.get("FAIL_ON_LICENSE_VIOLATION", "true").lower() == "true"

    blocked_list: List[str] = [l.strip() for l in blocked_env.split(",") if l.strip()]
    warn_list: List[str] = [l.strip() for l in warn_env.split(",") if l.strip()]

    if not os.path.exists(syft_path):
        print(f"::error::Syft packages inventory ({syft_path}) not found.")
        sys.exit(1)

    with open(syft_path, "r", encoding="utf-8") as f:
        syft_data = json.load(f)

    artifacts = syft_data.get("artifacts", [])
    
    violations: List[Dict[str, Any]] = []
    warnings: List[Dict[str, Any]] = []
    compliant: List[Dict[str, Any]] = []
    unrecognized: List[Dict[str, Any]] = []

    for item in artifacts:
        pkg_name = item.get("name", "unknown")
        pkg_version = item.get("version", "unknown")
        pkg_type = item.get("type", "unknown")
        purl = item.get("purl", "")
        raw_licenses = item.get("licenses", [])

        extracted_licenses = []
        if isinstance(raw_licenses, list):
            for lic_entry in raw_licenses:
                if isinstance(lic_entry, dict):
                    val = lic_entry.get("value") or lic_entry.get("spdxExpression")
                    if val:
                        extracted_licenses.append(str(val))
                elif isinstance(lic_entry, str):
                    extracted_licenses.append(lic_entry)
        
        if not extracted_licenses:
            extracted_licenses = ["NOASSERTION"]

        pkg_status = "compliant"
        reasons = []

        for lic in extracted_licenses:
            norm_lic = normalize_license(lic)
            
            is_blocked = False
            for b in blocked_list:
                if match_license_in_expression(norm_lic, b):
                    is_blocked = True
                    pkg_status = "blocked"
                    reasons.append(f"Restricted Copyleft License detected: '{lic}' (matches policy '{b}')")
                    break

            if is_blocked:
                break

            is_warn = False
            for w in warn_list:
                if match_license_in_expression(norm_lic, w):
                    is_warn = True
                    pkg_status = "warning"
                    reasons.append(f"Conditional/Weak Copyleft License: '{lic}' (matches policy '{w}')")
                    break

            if norm_lic in ["NOASSERTION", "UNKNOWN", "NONE", "UNLICENSED"] and pkg_status == "compliant":
                pkg_status = "unrecognized"
                reasons.append("Missing or unverified license declaration")

        record = {
            "packageName": pkg_name,
            "version": pkg_version,
            "type": pkg_type,
            "purl": purl,
            "licenses": extracted_licenses,
            "status": pkg_status,
            "reasons": reasons
        }

        if pkg_status == "blocked":
            violations.append(record)
        elif pkg_status == "warning":
            warnings.append(record)
        elif pkg_status == "unrecognized":
            unrecognized.append(record)
        else:
            compliant.append(record)

    results = {
        "summary": {
            "totalPackages": len(artifacts),
            "compliantCount": len(compliant),
            "violationCount": len(violations),
            "warningCount": len(warnings),
            "unrecognizedCount": len(unrecognized),
            "policyFailing": (len(violations) > 0 and fail_on_violation)
        },
        "violations": violations,
        "warnings": warnings,
        "unrecognized": unrecognized
    }

    with open(license_out_path, "w", encoding="utf-8") as f:
        json.dump(results, f, indent=2)

    gh_output = os.environ.get("GITHUB_OUTPUT")
    if gh_output:
        with open(gh_output, "a", encoding="utf-8") as gh:
            gh.write(f"violation_count={len(violations)}\n")

if __name__ == "__main__":
    main()
