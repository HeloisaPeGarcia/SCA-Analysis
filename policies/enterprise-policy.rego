package sca.policy

import future.keywords.if
import future.keywords.in
import future.keywords.contains

default allow = false

severity_rank := {
    "critical": 4,
    "high": 3,
    "medium": 2,
    "low": 1,
    "negligible": 0,
    "unknown": 0
}

target_rank := object.get(severity_rank, lower(input.config.fail_on_severity), 3)

blockers contains msg if {
    input.config.fail_on_kev == true
    some finding in object.get(input.vulnerabilities, "findings", [])
    finding.isDuplicate == false
    finding.isKev == true
    msg := sprintf("CISA KEV Exploit Active: %v in %v@%v (Actively exploited in the wild)", [finding.id, finding.packageName, finding.version])
}

blockers contains msg if {
    some finding in object.get(input.vulnerabilities, "findings", [])
    finding.isDuplicate == false
    rank := object.get(severity_rank, lower(finding.effectiveSeverity), 0)
    rank >= target_rank
    input.config.only_fixed == false
    msg := sprintf("High-Risk Vulnerability: %v [%v] in %v@%v (EPSS: %v, Fix: %v)", [finding.id, finding.effectiveSeverity, finding.packageName, finding.version, finding.epss, finding.fixedIn])
}

blockers contains msg if {
    some finding in object.get(input.vulnerabilities, "findings", [])
    finding.isDuplicate == false
    rank := object.get(severity_rank, lower(finding.effectiveSeverity), 0)
    rank >= target_rank
    input.config.only_fixed == true
    finding.fixAvailable == true
    msg := sprintf("Fixable High-Risk Vulnerability: %v [%v] in %v@%v (Upgrade to: %v)", [finding.id, finding.effectiveSeverity, finding.packageName, finding.version, finding.fixedIn])
}

blockers contains msg if {
    input.config.fail_on_license == true
    some violation in object.get(input.licenses, "violations", [])
    msg := sprintf("Prohibited Copyleft/License: %v@%v is licensed under '%v'", [violation.packageName, violation.version, concat(", ", violation.licenses)])
}

allow if count(blockers) == 0
