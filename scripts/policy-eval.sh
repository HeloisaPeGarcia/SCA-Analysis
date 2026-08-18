#!/usr/bin/env bash
set -euo pipefail

export PATH="${HOME}/.local/bin:/usr/local/bin:${PATH}"

OUT_DIR="${OUTPUT_DIR:-.sca-reports}"
ACT_PATH="${ACTION_PATH:-.}"
CUSTOM_POL="${POLICY_FILE:-}"

DEFAULT_POL="${ACT_PATH}/policies/enterprise-policy.rego"
ACTIVE_POL="${DEFAULT_POL}"

if [ -n "${CUSTOM_POL}" ] && [ -f "${CUSTOM_POL}" ]; then
  ACTIVE_POL="${CUSTOM_POL}"
fi

OPA_INPUT="${OUT_DIR}/opa-input.json"
DECISION_FILE="${OUT_DIR}/policy-decision.json"
OPA_RAW="${OUT_DIR}/opa-raw-result.json"

echo "::group::SCA | Evaluating Policy-as-Code via OPA"

export OUT_DIR_ENV="${OUT_DIR}"
export OPA_INPUT_ENV="${OPA_INPUT}"
export DECISION_FILE_ENV="${DECISION_FILE}"
export FAIL_SEV_ENV="${FAIL_ON_SEVERITY:-high}"
export FAIL_KEV_ENV="${FAIL_ON_KEV:-true}"
export ONLY_FIXED_ENV="${ONLY_FIXED:-false}"
export FAIL_LIC_ENV="${FAIL_ON_LICENSE_VIOLATION:-true}"

python3 - <<'PYEOF'
import json
import os

out_dir = os.environ.get("OUT_DIR_ENV", ".sca-reports")
opa_input = os.environ.get("OPA_INPUT_ENV", os.path.join(out_dir, "opa-input.json"))

vuln_path = os.path.join(out_dir, "findings-enriched.json")
lic_path = os.path.join(out_dir, "license-analysis.json")

vuln_data = {}
lic_data = {}

if os.path.exists(vuln_path):
    with open(vuln_path, "r", encoding="utf-8") as f:
        vuln_data = json.load(f)

if os.path.exists(lic_path):
    with open(lic_path, "r", encoding="utf-8") as f:
        lic_data = json.load(f)

opa_payload = {
    "config": {
        "fail_on_severity": os.environ.get("FAIL_SEV_ENV", "high"),
        "fail_on_kev": (os.environ.get("FAIL_KEV_ENV", "true").lower() == "true"),
        "only_fixed": (os.environ.get("ONLY_FIXED_ENV", "false").lower() == "true"),
        "fail_on_license": (os.environ.get("FAIL_LIC_ENV", "true").lower() == "true")
    },
    "vulnerabilities": vuln_data,
    "licenses": lic_data
}

with open(opa_input, "w", encoding="utf-8") as f:
    json.dump(opa_payload, f, indent=2)
PYEOF

OPA_EVAL_SUCCESS=0
if command -v opa >/dev/null 2>&1 && [ -f "${ACTIVE_POL}" ]; then
  if opa eval --data "${ACTIVE_POL}" --input "${OPA_INPUT}" "data.sca.policy" --format json > "${OPA_RAW}" 2>/dev/null; then
    OPA_EVAL_SUCCESS=1
  fi
fi

export OPA_EVAL_SUCCESS_ENV="${OPA_EVAL_SUCCESS}"
export OPA_RAW_ENV="${OPA_RAW}"
export ACTIVE_POL_ENV="${ACTIVE_POL}"

python3 - <<'PYEOF'
import json
import os
import sys

opa_success = os.environ.get("OPA_EVAL_SUCCESS_ENV", "0") == "1"
raw_path = os.environ.get("OPA_RAW_ENV", "")
decision_path = os.environ.get("DECISION_FILE_ENV", "")
input_path = os.environ.get("OPA_INPUT_ENV", "")

allow = False
blockers = []

if opa_success and os.path.exists(raw_path):
    try:
        with open(raw_path, "r", encoding="utf-8") as f:
            raw = json.load(f)
        expr_val = raw.get("result", [{}])[0].get("expressions", [{}])[0].get("value", {})
        allow = expr_val.get("allow", False)
        blockers = expr_val.get("blockers", [])
    except Exception:
        opa_success = False

if not opa_success:
    with open(input_path, "r", encoding="utf-8") as f:
        payload = json.load(f)
    
    cfg = payload.get("config", {})
    vulns = payload.get("vulnerabilities", {}).get("findings", [])
    lic_violations = payload.get("licenses", {}).get("violations", [])
    
    sev_rank = {"critical": 4, "high": 3, "medium": 2, "low": 1, "negligible": 0, "unknown": 0}
    target_rank = sev_rank.get(cfg.get("fail_on_severity", "high").lower(), 3)
    fail_on_kev = cfg.get("fail_on_kev", True)
    only_fixed = cfg.get("only_fixed", False)
    fail_on_lic = cfg.get("fail_on_license", True)
    
    for f in vulns:
        if f.get("isDuplicate", False):
            continue
        
        if fail_on_kev and f.get("isKev", False):
            blockers.append(f"CISA KEV Exploit Active: {f.get('id')} in {f.get('packageName')}@{f.get('version')} (Actively exploited in the wild)")
            continue
            
        rank = sev_rank.get(f.get("effectiveSeverity", "").lower(), 0)
        if rank >= target_rank:
            if not only_fixed:
                blockers.append(f"High-Risk Vulnerability: {f.get('id')} [{f.get('effectiveSeverity')}] in {f.get('packageName')}@{f.get('version')} (EPSS: {f.get('epss')}, Fix: {f.get('fixedIn')})")
            elif f.get("fixAvailable", False):
                blockers.append(f"Fixable High-Risk Vulnerability: {f.get('id')} [{f.get('effectiveSeverity')}] in {f.get('packageName')}@{f.get('version')} (Upgrade to: {f.get('fixedIn')})")

    if fail_on_lic:
        for v in lic_violations:
            lics = ", ".join(v.get("licenses", []))
            blockers.append(f"Prohibited Copyleft/License: {v.get('packageName')}@{v.get('version')} is licensed under '{lics}'")

    allow = (len(blockers) == 0)

decision = {
    "allow": allow,
    "blockerCount": len(blockers),
    "blockers": blockers
}

with open(decision_path, "w", encoding="utf-8") as f:
    json.dump(decision, f, indent=2)

print(f"Policy Decision: {'PASSED (ALLOW)' if allow else 'BLOCKED (FAIL)'}")
if blockers:
    print(f"Active Blockers ({len(blockers)}):")
    for b in blockers:
        print(f"  - {b}")

gh_output = os.environ.get("GITHUB_OUTPUT")
if gh_output:
    with open(gh_output, "a", encoding="utf-8") as gh:
        gh.write(f"policy_passed={'true' if allow else 'false'}\n")
PYEOF

echo "::endgroup::"
