#!/usr/bin/env python3

import json
import os
import sys
import urllib.error
import urllib.request
from typing import Dict, Any, List

def main():
    webhook_url = os.environ.get("WEBHOOK_URL", "").strip()
    if not webhook_url:
        sys.exit(0)

    out_dir = os.environ.get("OUTPUT_DIR", ".sca-reports")
    decision_path = os.path.join(out_dir, "policy-decision.json")
    vuln_path = os.path.join(out_dir, "findings-enriched.json")
    lic_path = os.path.join(out_dir, "license-analysis.json")

    webhook_trigger = os.environ.get("WEBHOOK_ON", "failure").lower()
    repo = os.environ.get("GITHUB_REPOSITORY", "repository")
    ref = os.environ.get("GITHUB_REF_NAME", "main")
    sha = os.environ.get("GITHUB_SHA", "unknown")[:8]
    run_id = os.environ.get("GITHUB_RUN_ID", "0")
    server_url = os.environ.get("GITHUB_SERVER_URL", "https://github.com")
    run_url = f"{server_url}/{repo}/actions/runs/{run_id}"

    decision_data = {}
    vuln_data = {}
    lic_data = {}

    if os.path.exists(decision_path):
        with open(decision_path, "r", encoding="utf-8") as f:
            decision_data = json.load(f)

    if os.path.exists(vuln_path):
        with open(vuln_path, "r", encoding="utf-8") as f:
            vuln_data = json.load(f)

    if os.path.exists(lic_path):
        with open(lic_path, "r", encoding="utf-8") as f:
            lic_data = json.load(f)

    is_allowed = decision_data.get("allow", True)
    blockers = decision_data.get("blockers", [])
    summary_v = vuln_data.get("summary", {})
    kev_count = summary_v.get("kevCount", 0)
    crit_count = summary_v.get("critical", 0)
    high_count = summary_v.get("high", 0)
    lic_violations = lic_data.get("summary", {}).get("violationCount", 0)

    should_send = False
    if webhook_trigger == "always":
        should_send = True
    elif webhook_trigger == "kev-only" and kev_count > 0:
        should_send = True
    elif webhook_trigger == "failure" and not is_allowed:
        should_send = True

    if not should_send:
        sys.exit(0)

    status_emoji = "✅" if is_allowed else "🚨"
    status_title = "SCA Security Policy Passed" if is_allowed else "SCA Security Policy Violation"

    blocker_lines = "\n".join([f"• {b}" for b in blockers[:5]]) if blockers else "No blockers active."

    slack_blocks = [
        {
            "type": "header",
            "text": {
                "type": "plain_text",
                "text": f"{status_emoji} {status_title}: {repo}"
            }
        },
        {
            "type": "section",
            "fields": [
                {"type": "mrkdwn", "text": f"*Branch/Ref:*\n`{ref}` (`{sha}`)"},
                {"type": "mrkdwn", "text": f"*Workflow Run:*\n<{run_url}|#{run_id}>"},
                {"type": "mrkdwn", "text": f"*CISA KEV Exploits:*\n*{kev_count}*"},
                {"type": "mrkdwn", "text": f"*Critical / High:*\n*{crit_count}* Crit / *{high_count}* High"},
                {"type": "mrkdwn", "text": f"*License Violations:*\n*{lic_violations}*"}
            ]
        }
    ]

    if not is_allowed and blockers:
        slack_blocks.append({
            "type": "section",
            "text": {
                "type": "mrkdwn",
                "text": f"*Active Blockers:*\n```{blocker_lines}```"
            }
        })

    payload = {
        "text": f"{status_emoji} *{status_title}* on `{repo}` (`{ref}`)\nRun: {run_url}",
        "blocks": slack_blocks,
        "title": f"{status_title} - {repo}",
        "themeColor": "2EB886" if is_allowed else "E01E5A",
        "summary": f"{status_title} on {repo} ({ref})",
        "sections": [
            {
                "activityTitle": f"{status_emoji} {status_title}",
                "activitySubtitle": f"Repository: {repo} | Ref: {ref} ({sha})",
                "facts": [
                    {"name": "CISA KEV Exploits", "value": str(kev_count)},
                    {"name": "Critical Vulnerabilities", "value": str(crit_count)},
                    {"name": "High Vulnerabilities", "value": str(high_count)},
                    {"name": "License Violations", "value": str(lic_violations)},
                    {"name": "Policy Status", "value": "ALLOWED" if is_allowed else "BLOCKED"}
                ],
                "markdown": True
            }
        ],
        "potentialAction": [
            {
                "@type": "OpenUri",
                "name": "View Workflow Run",
                "targets": [{"os": "default", "uri": run_url}]
            }
        ]
    }

    try:
        req = urllib.request.Request(
            webhook_url,
            data=json.dumps(payload).encode("utf-8"),
            headers={
                "Content-Type": "application/json",
                "User-Agent": "Enterprise-SCA-Action"
            },
            method="POST"
        )
        with urllib.request.urlopen(req, timeout=10) as resp:
            print("Successfully sent webhook notification.")
    except Exception as e:
        print(f"Warning: Failed to deliver webhook notification: {e}")

if __name__ == "__main__":
    main()
