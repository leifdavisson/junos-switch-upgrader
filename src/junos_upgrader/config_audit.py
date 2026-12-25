# SPDX-License-Identifier: AGPL-3.0-or-later
"""Virtual Chassis commit-sync detection and rule-driven major-version config jump auditor."""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import yaml

DEFAULT_CONFIG_JUMP_RULES: list[dict[str, str]] = [
    {
        "id": "deprecated_helpers_bootp",
        "pattern": r"^\s*set\s+forwarding-options\s+helpers\s+bootp\b",
        "severity": "warn",
        "message": "Legacy `forwarding-options helpers bootp` deprecated in newer Junos; migrate to `dhcp-relay`.",
    },
    {
        "id": "legacy_radius",
        "pattern": r"^\s*set\s+system\s+radius-server\b",
        "severity": "warn",
        "message": "Legacy `system radius-server` present; verify reachability and local super-user fallback before cutover.",
    },
    {
        "id": "jweb_enabled",
        "pattern": r"^\s*set\s+system\s+services\s+web-management\b",
        "severity": "warn",
        "message": "J-Web (`system services web-management`) enabled; consider disabling to shrink CVE/RAM/flash footprint.",
    },
    {
        "id": "dhcp_traceoptions",
        "pattern": r"^\s*set\s+system\s+processes\s+dhcp-service\s+traceoptions\b",
        "severity": "warn",
        "message": "Debug `dhcp-service traceoptions` enabled; remove to prevent flash churn and log wear.",
    },
    {
        "id": "phone_home",
        "pattern": r"^\s*set\s+system\s+phone-home\b",
        "severity": "info",
        "message": "Factory `system phone-home` stanza present; review or remove if unused.",
    },
]

_YAML_SAFE_LOADER = getattr(yaml, "CSafeLoader", yaml.SafeLoader)


@dataclass
class ConfigJumpFinding:
    """Single rule match discovered during a read-only config-jump audit."""

    rule_id: str
    severity: str
    line_number: int
    message: str
    line_preview: str


@dataclass
class ConfigJumpReport:
    """Structured result of auditing a Junos display-set configuration before a major jump."""

    commit_synchronize_enabled: bool = False
    findings: list[ConfigJumpFinding] = field(default_factory=list)
    clean_set_lines: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "commit_synchronize_enabled": self.commit_synchronize_enabled,
            "findings": [
                {
                    "rule_id": f.rule_id,
                    "severity": f.severity,
                    "line_number": f.line_number,
                    "message": f.message,
                    "line_preview": f.line_preview,
                }
                for f in self.findings
            ],
            "removed_line_count": max(0, len(self.findings)),
        }


def detect_commit_synchronize(config_set_text: str) -> bool:
    """Return True if active (non-deactivated) `system commit synchronize` is configured."""
    deactivated = bool(
        re.search(
            r"^\s*deactivate\s+system(?:\s+commit(?:\s+synchronize\b)?)?\s*$",
            config_set_text or "",
            re.IGNORECASE | re.MULTILINE,
        )
    )
    if deactivated:
        return False
    return bool(
        re.search(
            r"^\s*set\s+system\s+commit\s+synchronize\b",
            config_set_text or "",
            re.IGNORECASE | re.MULTILINE,
        )
    )


def load_config_jump_rules(rules_path: Path) -> list[dict[str, str]]:
    """Load custom YAML config-jump audit rules (list of mappings with id/pattern/severity/message)."""
    raw = yaml.load(rules_path.read_text(encoding="utf-8"), Loader=_YAML_SAFE_LOADER)  # nosec B506
    if not isinstance(raw, list):
        raise ValueError(f"Expected YAML list of rules in {rules_path}.")
    parsed: list[dict[str, str]] = []
    for idx, item in enumerate(raw):
        if not isinstance(item, dict) or not item.get("pattern"):
            raise ValueError(f"Rule #{idx} in {rules_path} must be a mapping with 'pattern'.")
        parsed.append(
            {
                "id": str(item.get("id") or f"custom_rule_{idx}"),
                "pattern": str(item["pattern"]),
                "severity": str(item.get("severity") or "warn"),
                "message": str(item.get("message") or "Matched custom audit rule."),
            }
        )
    return parsed


def audit_config_jump(
    config_set_text: str,
    rules: list[dict[str, str]] | None = None,
) -> ConfigJumpReport:
    """Audit a Junos display-set config against rule-driven major-version transition checks."""
    active_rules = rules if rules is not None else DEFAULT_CONFIG_JUMP_RULES
    compiled = [
        (r["id"], r.get("severity", "warn"), r.get("message", ""), re.compile(r["pattern"], re.I))
        for r in active_rules
    ]

    report = ConfigJumpReport(commit_synchronize_enabled=detect_commit_synchronize(config_set_text))
    iface_native: set[str] = set()
    iface_members_all: set[str] = set()

    for lineno, raw_line in enumerate((config_set_text or "").splitlines(), start=1):
        line = raw_line.strip()
        if not line:
            continue

        m_native = re.match(r"^set\s+interfaces\s+(\S+)\s+native-vlan-id\b", line, re.IGNORECASE)
        if m_native:
            iface_native.add(m_native.group(1))
        m_all = re.match(
            r"^set\s+interfaces\s+(\S+)\s+unit\s+\d+\s+family\s+ethernet-switching\s+vlan\s+members\s+all\b",
            line,
            re.IGNORECASE,
        )
        if m_all:
            iface_members_all.add(m_all.group(1))

        matched_any = False
        for rule_id, severity, msg, regex in compiled:
            if regex.search(line):
                report.findings.append(
                    ConfigJumpFinding(
                        rule_id=rule_id,
                        severity=severity,
                        line_number=lineno,
                        message=msg,
                        line_preview=line[:140],
                    )
                )
                matched_any = True
        if not matched_any:
            report.clean_set_lines.append(line)

    for iface in sorted(iface_native & iface_members_all):
        report.findings.append(
            ConfigJumpFinding(
                rule_id="els_native_vlan_all_overlap",
                severity="warn",
                line_number=0,
                message=(
                    f"Interface {iface} sets both `native-vlan-id` and `vlan members all`; "
                    "verify ELS trunk compatibility on newer Junos releases."
                ),
                line_preview=f"set interfaces {iface} ...",
            )
        )

    return report
