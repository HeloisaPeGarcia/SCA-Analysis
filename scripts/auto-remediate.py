#!/usr/bin/env python3

import json
import os
import re
import subprocess
import sys
import urllib.error
import urllib.request
from typing import Dict, Any, List

def run_cmd(cmd: List[str]) -> str:
    res = subprocess.run(cmd, capture_output=True, text=True)
    return res.stdout.strip()

def main():
    out_dir = os.environ.get("OUTPUT_DIR", ".sca-reports")
    enriched_path = os.path.join(out_dir, "findings-enriched.json")
    token = os.environ.get("GITHUB_TOKEN", "")
    repo = os.environ.get("GITHUB_REPOSITORY", "")
    base_ref = os.environ.get("GITHUB_REF_NAME", "main")
    pr_prefix = os.environ.get("FIX_PR_PREFIX", "sca/fix-")

    if not token or not repo or not os.path.exists(enriched_path):
        sys.exit(0)

    with open(enriched_path, "r", encoding="utf-8") as f:
        data = json.load(f)

    findings: List[Dict[str, Any]] = data.get("findings", [])
    fixable = [f for f in findings if f.get("fixAvailable") and f.get("effectiveSeverity") in ["critical", "high"] and not f.get("isDuplicate")]

    if not fixable:
        sys.exit(0)

    pkg_fixes: Dict[str, Dict[str, Any]] = {}
    for f in fixable:
        p_name = f.get("packageName")
        if p_name and p_name not in pkg_fixes:
            pkg_fixes[p_name] = f

    headers = {
        "Authorization": f"Bearer {token}",
        "Accept": "application/vnd.github.v3+json",
        "Content-Type": "application/json",
        "User-Agent": "Enterprise-SCA-Action"
    }

    for pkg_name, finding in list(pkg_fixes.items())[:3]:
        fixed_ver = finding.get("fixedIn", "").split(",")[0].strip()
        current_ver = finding.get("version", "")
        vuln_id = finding.get("id", "")
        eff_sev = finding.get("effectiveSeverity", "high").upper()
        epss = finding.get("epss", 0.0)
        is_kev = finding.get("isKev", False)
        locations = finding.get("locations", [])

        if not fixed_ver or not locations:
            continue

        clean_pkg = re.sub(r'[^a-zA-Z0-9\-_]', '-', pkg_name)
        clean_ver = re.sub(r'[^a-zA-Z0-9\-_]', '-', fixed_ver)
        branch_name = f"{pr_prefix}{clean_pkg}-{clean_ver}"

        target_file = locations[0].lstrip("/")
        if not os.path.exists(target_file):
            continue

        with open(target_file, "r", encoding="utf-8") as tf:
            file_content = tf.read()

        updated_content = None
        if target_file.endswith(".json"):
            pattern = rf'("{re.escape(pkg_name)}"\s*:\s*")[^"]+(")'
            if re.search(pattern, file_content):
                updated_content = re.sub(pattern, rf'\g<1>^{fixed_ver}\g<2>', file_content)
        elif target_file.endswith((".txt", ".pip")):
            pattern = rf'({re.escape(pkg_name)}\s*==\s*)[^\s#]+'
            if re.search(pattern, file_content):
                updated_content = re.sub(pattern, rf'\g<1>{fixed_ver}', file_content)

        if not updated_content or updated_content == file_content:
            continue

        check_branch_url = f"https://api.github.com/repos/{repo}/branches/{branch_name}"
        try:
            req = urllib.request.Request(check_branch_url, headers=headers)
            with urllib.request.urlopen(req, timeout=5):
                continue
        except urllib.error.HTTPError as e:
            if e.code != 404:
                continue

        run_cmd(["git", "config", "user.name", "github-actions[bot]"])
        run_cmd(["git", "config", "user.email", "github-actions[bot]@users.noreply.github.com"])
        
        current_branch = run_cmd(["git", "rev-parse", "--abbrev-ref", "HEAD"])
        run_cmd(["git", "checkout", "-b", branch_name])

        with open(target_file, "w", encoding="utf-8") as tf:
            tf.write(updated_content)

        run_cmd(["git", "add", target_file])
        commit_msg = f"fix(deps): bump {pkg_name} from {current_ver} to {fixed_ver} ({vuln_id})"
        run_cmd(["git", "commit", "-m", commit_msg])

        push_url = f"https://x-access-token:{token}@github.com/{repo}.git"
        push_res = subprocess.run(["git", "push", push_url, branch_name], capture_output=True, text=True)
        
        run_cmd(["git", "checkout", current_branch])

        if push_res.returncode != 0:
            continue

        kev_alert = "> 🚨 **CISA KEV ALERT:** This vulnerability is actively exploited in the wild.\n" if is_kev else ""
        pr_title = f"fix(security): bump {pkg_name} to {fixed_ver} to resolve {vuln_id}"
        pr_body = f"""## 🛡️ Automated Security Remediation

{kev_alert}
Bumps `{pkg_name}` from version `{current_ver}` to `{fixed_ver}` to remediate **[{vuln_id}](https://nvd.nist.gov/vuln/detail/{vuln_id})**.

### 📊 Vulnerability Intelligence
- **Package:** `{pkg_name}`
- **Vulnerability ID:** [`{vuln_id}`](https://nvd.nist.gov/vuln/detail/{vuln_id})
- **Effective Severity:** `{eff_sev}`
- **EPSS Exploitation Score:** `{epss:.2%}`
- **Modified File:** `{target_file}`

---
*Generated automatically by Enterprise SCA Analysis.*
"""
        pr_payload = {
            "title": pr_title,
            "head": branch_name,
            "base": base_ref,
            "body": pr_body
        }

        pr_api_url = f"https://api.github.com/repos/{repo}/pulls"
        try:
            req = urllib.request.Request(
                pr_api_url,
                data=json.dumps(pr_payload).encode("utf-8"),
                headers=headers,
                method="POST"
            )
            with urllib.request.urlopen(req, timeout=10) as resp:
                pr_data = json.loads(resp.read().decode("utf-8"))
                print(f"Created Automated Fix PR #{pr_data.get('number')}: {pr_title}")
        except Exception:
            pass

if __name__ == "__main__":
    main()
