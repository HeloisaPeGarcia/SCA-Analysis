#!/usr/bin/env python3

import datetime
import json
import os
import sys
from typing import Dict, Any, List

def main():
    out_dir = os.environ.get("OUTPUT_DIR", ".sca-reports")
    enriched_path = os.path.join(out_dir, "findings-enriched.json")
    vex_out_path = os.path.join(out_dir, "sbom-vex.json")
    repo = os.environ.get("GITHUB_REPOSITORY", "repository")

    if not os.path.exists(enriched_path):
        print(f"::error::Enriched findings ({enriched_path}) not found.")
        sys.exit(1)

    with open(enriched_path, "r", encoding="utf-8") as f:
        data = json.load(f)

    findings: List[Dict[str, Any]] = data.get("findings", [])
    now_iso = datetime.datetime.now(datetime.timezone.utc).isoformat()

    statements = []
    seen_statement_keys = set()

    for f in findings:
        vuln_id = f.get("id", "UNKNOWN")
        pkg_name = f.get("packageName", "unknown")
        pkg_ver = f.get("version", "unknown")
        pkg_purl = f.get("purl") or f"pkg:generic/{pkg_name}@{pkg_ver}"
        fix_avail = f.get("fixAvailable", False)
        fixed_in = f.get("fixedIn", "")
        
        statement_key = f"{vuln_id}::{pkg_purl}"
        if statement_key in seen_statement_keys:
            continue
        seen_statement_keys.add(statement_key)

        if fix_avail:
            stmt = {
                "vulnerability": {
                    "name": vuln_id
                },
                "products": [
                    {
                        "@id": pkg_purl
                    }
                ],
                "status": "affected",
                "action_statement": f"Remediation patch available. Upgrade {pkg_name} to {fixed_in}."
            }
        else:
            stmt = {
                "vulnerability": {
                    "name": vuln_id
                },
                "products": [
                    {
                        "@id": pkg_purl
                    }
                ],
                "status": "under_investigation",
                "action_statement": "No vendor patch published yet. Mitigating controls under evaluation."
            }
        statements.append(stmt)

    openvex_doc = {
        "@context": "https://openvex.dev/ns/v0.2.0",
        "@id": f"https://github.com/{repo}/vex/{datetime.datetime.now(datetime.timezone.utc).strftime('%Y%m%d%H%M%S')}",
        "author": "Enterprise SCA Analysis - Automated VEX Generator",
        "role": "Security Tooling",
        "timestamp": now_iso,
        "version": 1,
        "tooling": "Enterprise-SCA-Action/1.0",
        "statements": statements
    }

    with open(vex_out_path, "w", encoding="utf-8") as out:
        json.dump(openvex_doc, out, indent=2)

    gh_output = os.environ.get("GITHUB_OUTPUT")
    if gh_output:
        with open(gh_output, "a", encoding="utf-8") as gh:
            gh.write(f"vex_path={vex_out_path}\n")

if __name__ == "__main__":
    main()
