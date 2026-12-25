# SPDX-License-Identifier: AGPL-3.0-or-later
"""Unit and CLI tests for Wave 3 features (#24 config-jump audit & #31 opsec-scrub)."""

from __future__ import annotations

import json
import zipfile
from pathlib import Path

import yaml
from click.testing import CliRunner

from junos_upgrader.cli import main
from junos_upgrader.config_audit import (
    audit_config_jump,
    detect_commit_synchronize,
    load_config_jump_rules,
)
from junos_upgrader.opsec_scrub import run_opsec_scrub


def test_detect_commit_synchronize_respects_deactivate() -> None:
    assert detect_commit_synchronize("set system commit synchronize\n") is True
    assert (
        detect_commit_synchronize(
            "set system commit synchronize\ndeactivate system commit synchronize\n"
        )
        is False
    )
    assert detect_commit_synchronize("set system host-name sw-01\n") is False


def test_audit_config_jump_flags_deprecated_syntax_and_els_overlap(tmp_path: Path) -> None:
    cfg = (
        "set system host-name core-01\n"
        "set system commit synchronize\n"
        "set forwarding-options helpers bootp server 192.0.2.5\n"
        "set system radius-server 192.0.2.6\n"
        "set system services web-management https system-generated-certificate\n"
        "set system processes dhcp-service traceoptions file dhcp_log\n"
        "set interfaces xe-0/0/1 native-vlan-id 10\n"
        "set interfaces xe-0/0/1 unit 0 family ethernet-switching vlan members all\n"
    )
    report = audit_config_jump(cfg)
    rule_ids = {f.rule_id for f in report.findings}
    assert report.commit_synchronize_enabled is True
    assert "deprecated_helpers_bootp" in rule_ids
    assert "legacy_radius" in rule_ids
    assert "jweb_enabled" in rule_ids
    assert "dhcp_traceoptions" in rule_ids
    assert "els_native_vlan_all_overlap" in rule_ids
    assert "set system host-name core-01" in report.clean_set_lines

    # Custom YAML rule loading
    rules_path = tmp_path / "rules.yml"
    rules_path.write_text(
        yaml.safe_dump([{"id": "custom_telnet", "pattern": r"system\s+services\s+telnet"}]),
        encoding="utf-8",
    )
    custom = load_config_jump_rules(rules_path)
    r_custom = audit_config_jump("set system services telnet\n", rules=custom)
    assert [f.rule_id for f in r_custom.findings] == ["custom_telnet"]

    # CLI wiring check
    cfg_path = tmp_path / "cfg.set.txt"
    cfg_path.write_text(cfg, encoding="utf-8")
    out_clean = tmp_path / "clean.set.txt"
    out_json = tmp_path / "report.json"
    res = CliRunner().invoke(
        main,
        [
            "audit-config-jump",
            str(cfg_path),
            "--write-clean",
            str(out_clean),
            "--json-report",
            str(out_json),
        ],
    )
    assert res.exit_code == 0, res.output
    assert out_clean.is_file()
    data = json.loads(out_json.read_text(encoding="utf-8"))
    assert data["commit_synchronize_enabled"] is True


def test_opsec_scrub_dry_run_execute_and_archive_leak_scan(tmp_path: Path) -> None:
    ws = tmp_path / "workspace"
    ws.mkdir()
    cred_file = ws / "credentials.json"
    cred_file.write_text(
        '{"username": "netops", "password": "placeholder-value"}', encoding="utf-8"
    )

    # Build a deliverable zip containing a synthetic marker matching sha512_crypt_hash
    deliv = ws / "deliverables"
    deliv.mkdir()
    synth_hash = "$6$" + "a" * 16
    with zipfile.ZipFile(deliv / "handoff.zip", "w") as zf:
        zf.writestr("notes.md", f"leaked line: {synth_hash}\n")

    hist = tmp_path / "fake_history"
    synth_tok = "Authorization: Token " + "t" * 16
    hist.write_text(f"curl -H '{synth_tok}' https://api.example.com\n", encoding="utf-8")

    # Dry-run MUST NOT delete credentials.json and MUST NOT echo the matched secret value
    dry = run_opsec_scrub(
        ws,
        deliverables_dir=deliv,
        history_files=[hist],
        env={"MIST_API_TOKEN": "present-marker"},
        execute=False,
    )
    assert cred_file.is_file()
    assert len(dry.secret_files_found) == 1
    assert dry.secret_files_shredded == []
    assert dry.env_keys_set == ["MIST_API_TOKEN"]
    assert {f.rule_id for f in dry.findings} == {"sha512_crypt_hash", "mist_auth_header"}
    serialized = json.dumps(dry.to_dict())
    assert synth_hash not in serialized
    assert synth_tok not in serialized
    assert "present-marker" not in serialized

    # Execute mode shreds and unlinks credentials.json
    real = run_opsec_scrub(
        ws,
        deliverables_dir=deliv,
        history_files=[hist],
        env={},
        execute=True,
    )
    assert not cred_file.exists()
    assert str(cred_file.resolve()) in real.secret_files_shredded
