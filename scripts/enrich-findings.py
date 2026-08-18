#!/usr/bin/env python3

import json
import os
import sys
import urllib.request
import urllib.error
import urllib.parse
from typing import Dict, Any, List, Set

SEVERITY_ORDER = {
    "negligible": 0,
    "low": 1,
    "medium": 2,
    "high": 3,
    "critical": 4
}

def fetch_cisa_kev() -> Set[str]:
    kev_url = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
    try:
        req = urllib.request.Request(
            kev_url,
            headers={"User-Agent": "Enterprise-SCA-Action/1.0"}
        )
        with urllib.request.urlopen(req, timeout=10) as resp:
            data = json.loads(resp.read().decode("utf-8"))
            vulns = data.get("vulnerabilities", [])
            return {v.get("cveID") for v in vulns if v.get("cveID")}
    except Exception:
        return set()

def fetch_epss_scores(cves: List[str]) -> Dict[str, float]:
    if not cves:
        return {}
    
    epss_map: Dict[str, float] = {}
    chunk_size = 50
    
    for i in range(0, len(cves), chunk_size):
        chunk = cves[i:i + chunk_size]
        query_cves = ",".join(chunk)
        url = f"https://api.first.org/data/v1/epss?cve={urllib.parse.quote(query_cves)}"
        try:
            req = urllib.request.Request(
                url,
                headers={"User-Agent": "Enterprise-SCA-Action/1.0"}
            )
            with urllib.request.urlopen(req, timeout=10) as resp:
                data = json.loads(resp.read().decode("utf-8"))
                for entry in data.get("data", []):
                    cve_id = entry.get("cve")
                    score_str = entry.get("epss", "0.0")
                    try:
                        epss_map[cve_id] = float(score_str)
                    except ValueError:
                        epss_map[cve_id] = 0.0
        except Exception:
            pass
            
    return epss_map

def main():
    output_dir = os.environ.get("OUTPUT_DIR", ".sca-reports")
    raw_grype_path = os.path.join(output_dir, "grype-raw.json")
    enriched_path = os.path.join(output_dir, "findings-enriched.json")
    
    epss_threshold = float(os.environ.get("EPSS_THRESHOLD", "0.7"))
    fail_on_kev = os.environ.get("FAIL_ON_KEV", "true").lower() == "true"
    fail_on_severity = os.environ.get("FAIL_ON_SEVERITY", "high").lower()
    only_fixed = os.environ.get("ONLY_FIXED", "false").lower() == "true"

    if not os.path.exists(raw_grype_path):
        print(f"::error::Raw scan file {raw_grype_path} not found.")
        sys.exit(1)

    with open(raw_grype_path, "r", encoding="utf-8") as f:
        grype_data = json.load(f)

    raw_matches = grype_data.get("matches", [])
    
    cve_list = []
    for m in raw_matches:
        vuln = m.get("vulnerability", {})
        vuln_id = vuln.get("id", "")
        if vuln_id.startswith("CVE-") and vuln_id not in cve_list:
            cve_list.append(vuln_id)

    cisa_kev_cves = fetch_cisa_kev()
    epss_scores = fetch_epss_scores(cve_list)

    enriched_findings = []
    seen_dedup_keys = set()

    for m in raw_matches:
        vuln = m.get("vulnerability", {})
        pkg = m.get("artifact", {})
        
        vuln_id = vuln.get("id", "UNKNOWN")
        pkg_name = pkg.get("name", "unknown")
        pkg_version = pkg.get("version", "unknown")
        pkg_type = pkg.get("type", "unknown")
        pkg_purl = pkg.get("purl", "")
        
        dedup_key = f"{vuln_id}::{pkg_name}::{pkg_version}"
        is_duplicate = dedup_key in seen_dedup_keys
        seen_dedup_keys.add(dedup_key)

        base_severity = (vuln.get("severity") or "unknown").lower()
        if base_severity not in SEVERITY_ORDER:
            base_severity = "unknown"

        is_in_kev = vuln_id in cisa_kev_cves
        epss_val = epss_scores.get(vuln_id, 0.0)

        fix_info = vuln.get("fix", {})
        fix_state = fix_info.get("state", "unknown")
        fixed_versions = fix_info.get("versions", [])
        has_fix = (fix_state == "fixed") or len(fixed_versions) > 0
        fix_suggestion = ", ".join(fixed_versions) if fixed_versions else "No patch published"

        effective_severity = base_severity
        escalation_reasons = []

        if is_in_kev:
            effective_severity = "critical"
            escalation_reasons.append("Listed in CISA Known Exploited Vulnerabilities (KEV) catalog")
        elif epss_val >= epss_threshold:
            if SEVERITY_ORDER.get(effective_severity, 0) < SEVERITY_ORDER["high"]:
                effective_severity = "high"
            escalation_reasons.append(f"High exploitation probability (EPSS: {epss_val:.4f} >= {epss_threshold})")

        locations = pkg.get("locations", [])
        location_paths = [loc.get("path") for loc in locations if loc.get("path")]

        enriched_item = {
            "id": vuln_id,
            "packageName": pkg_name,
            "version": pkg_version,
            "type": pkg_type,
            "purl": pkg_purl,
            "locations": location_paths,
            "baseSeverity": base_severity,
            "effectiveSeverity": effective_severity,
            "isKev": is_in_kev,
            "epss": epss_val,
            "fixAvailable": has_fix,
            "fixedIn": fix_suggestion,
            "description": vuln.get("description", ""),
            "cvss": vuln.get("cvss", []),
            "escalationReasons": escalation_reasons,
            "isDuplicate": is_duplicate,
            "matchDetails": m.get("matchDetails", [])
        }
        enriched_findings.append(enriched_item)

    target_threshold_level = SEVERITY_ORDER.get(fail_on_severity, 3)
    
    crit_count = 0
    high_count = 0
    med_count = 0
    low_count = 0
    kev_count = 0
    blocked_count = 0

    for item in enriched_findings:
        if item["isDuplicate"]:
            continue
        
        eff_sev = item["effectiveSeverity"]
        if eff_sev == "critical":
            crit_count += 1
        elif eff_sev == "high":
            high_count += 1
        elif eff_sev == "medium":
            med_count += 1
        elif eff_sev == "low":
            low_count += 1

        if item["isKev"]:
            kev_count += 1

        sev_rank = SEVERITY_ORDER.get(eff_sev, 0)
        meets_sev = (sev_rank >= target_threshold_level)
        meets_fix = (not only_fixed) or item["fixAvailable"]
        
        if (meets_sev and meets_fix) or (fail_on_kev and item["isKev"]):
            blocked_count += 1

    summary_stats = {
        "totalFindings": len(enriched_findings),
        "uniqueFindings": len(seen_dedup_keys),
        "critical": crit_count,
        "high": high_count,
        "medium": med_count,
        "low": low_count,
        "kevCount": kev_count,
        "policyBreachingCount": blocked_count
    }

    result_payload = {
        "summary": summary_stats,
        "findings": enriched_findings
    }

    with open(enriched_path, "w", encoding="utf-8") as f:
        json.dump(result_payload, f, indent=2)

    gh_output = os.environ.get("GITHUB_OUTPUT")
    if gh_output:
        with open(gh_output, "a", encoding="utf-8") as gh:
            gh.write(f"vuln_count_above_threshold={blocked_count}\n")
            gh.write(f"critical_count={crit_count}\n")
            gh.write(f"kev_count={kev_count}\n")
            gh.write(f"kev_found={'true' if kev_count > 0 else 'false'}\n")

if __name__ == "__main__":
    main()
