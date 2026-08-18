#!/usr/bin/env bash
set -euo pipefail

export PATH="${HOME}/.local/bin:/usr/local/bin:${PATH}"

OUT_DIR="${OUTPUT_DIR:-.sca-reports}"
REPORT_FILE="${OUT_DIR}/sca-report.md"

if [ -z "${GITHUB_TOKEN:-}" ] || [ -z "${PR_NUMBER:-}" ] || [ -z "${REPO:-}" ]; then
  exit 0
fi

if [ ! -f "${REPORT_FILE}" ]; then
  exit 0
fi

echo "::group::SCA | Posting PR Summary Comment"

export REPORT_FILE_PATH="${REPORT_FILE}"
export TARGET_PR_NUMBER="${PR_NUMBER}"
export TARGET_REPO="${REPO}"
export TARGET_TOKEN="${GITHUB_TOKEN}"

python3 - <<'PYEOF'
import json
import os
import sys
import urllib.error
import urllib.request

report_path = os.environ.get("REPORT_FILE_PATH", "")
token = os.environ.get("TARGET_TOKEN", "")
repo = os.environ.get("TARGET_REPO", "")
pr_number = os.environ.get("TARGET_PR_NUMBER", "")

if not os.path.exists(report_path) or not token or not repo or not pr_number:
    sys.exit(0)

with open(report_path, "r", encoding="utf-8") as f:
    report_content = f.read()

signature = "<!-- SCA-REPORT-COMMENT -->"
comment_body = f"{signature}\n{report_content}"

api_url = f"https://api.github.com/repos/{repo}/issues/{pr_number}/comments"
headers = {
    "Authorization": f"Bearer {token}",
    "Accept": "application/vnd.github.v3+json",
    "Content-Type": "application/json",
    "User-Agent": "Enterprise-SCA-Action"
}

existing_comment_id = None
try:
    req = urllib.request.Request(api_url, headers=headers)
    with urllib.request.urlopen(req, timeout=10) as resp:
        comments = json.loads(resp.read().decode("utf-8"))
        for c in comments:
            if signature in c.get("body", ""):
                existing_comment_id = c.get("id")
                break
except Exception:
    pass

payload = json.dumps({"body": comment_body}).encode("utf-8")

if existing_comment_id:
    update_url = f"https://api.github.com/repos/{repo}/issues/comments/{existing_comment_id}"
    try:
        req = urllib.request.Request(update_url, data=payload, headers=headers, method="PATCH")
        with urllib.request.urlopen(req, timeout=10) as resp:
            pass
    except Exception:
        pass
else:
    try:
        req = urllib.request.Request(api_url, data=payload, headers=headers, method="POST")
        with urllib.request.urlopen(req, timeout=10) as resp:
            pass
    except Exception:
        pass
PYEOF

echo "::endgroup::"
