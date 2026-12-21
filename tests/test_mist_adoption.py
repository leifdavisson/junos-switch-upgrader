# SPDX-License-Identifier: AGPL-3.0-or-later
"""Unit tests for Phase E Juniper Mist brownfield switch adoption & safety guardrails."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest
from click.testing import CliRunner
from conftest import FakeJunosTransport

from junos_upgrader.cli import main
from junos_upgrader.mist import (
    MistAdoptionOptions,
    MistApiClient,
    apply_mist_adoption,
    extract_oc_term_endpoints,
    parse_and_validate_mist_commands,
    probe_switch_mist_reachability,
    redact_mist_commands,
    resolve_mist_site,
    validate_mist_api_host,
    verify_switches_monitoring_only_in_mist,
)

SAMPLE_ORG_ID = "11111111-2222-3333-4444-555555555555"
SAMPLE_SITE_ID = "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"

SAMPLE_MIST_CMD = """
delete chassis auto-image-upgrade
set system services ssh protocol-version v2
set system services netconf ssh
set system services netconf rfc-compliant
set system services netconf yang-compliant
set system login user mist class super-user
set system login user mist authentication encrypted-password "$6$rounds=5000$samplehashvalue"
set system services outbound-ssh client mist device-id 11111111-2222-3333-4444-555555555555
set system services outbound-ssh client mist secret "super-secret-mist-key"
set system services outbound-ssh client mist services netconf
set system services outbound-ssh client mist oc-term.ac2.mistsys.net port 2200
set system services outbound-ssh client mist oc-term.ac2.mistsys.net timeout 60
set system services outbound-ssh client mist oc-term.ac2.mistsys.net retry 1000
set system ntp server time.cloudflare.com
"""


def test_validate_mist_api_host_enforces_https_mist_domains() -> None:
    assert validate_mist_api_host("api.mist.com") == "api.mist.com"
    assert validate_mist_api_host("https://api.ac2.mist.com/") == "api.ac2.mist.com"
    assert validate_mist_api_host("API.GC1.MIST.COM") == "api.gc1.mist.com"

    with pytest.raises(ValueError, match="Plaintext HTTP is prohibited"):
        validate_mist_api_host("http://api.mist.com")
    with pytest.raises(ValueError, match="Invalid Mist API host"):
        validate_mist_api_host("api.example.org")


def test_resolve_mist_site_matches_exact_token_and_acronym() -> None:
    sites = [
        {"id": SAMPLE_SITE_ID, "name": "Alpha B. Cedar Elementary School"},
        {"id": "22222222-3333-4444-5555-666666666666", "name": "North Campus (NC1)"},
        {"id": "33333333-4444-5555-6666-777777777777", "name": "WEST_SITE"},
    ]

    # Exact case-insensitive match
    assert resolve_mist_site(sites, "west_site")[0] == "33333333-4444-5555-6666-777777777777"
    # Parenthesized campus code token match
    assert resolve_mist_site(sites, "NC1")[0] == "22222222-3333-4444-5555-666666666666"
    # Multi-word school acronym match (ignoring single middle initial "B." and trailing "School")
    assert resolve_mist_site(sites, "ACE")[0] == SAMPLE_SITE_ID
    # Explicit --mist-site override by name or UUID
    assert resolve_mist_site(sites, "ANY", explicit_mist_site=SAMPLE_SITE_ID)[0] == SAMPLE_SITE_ID

    with pytest.raises(ValueError, match="Could not uniquely map campus code"):
        resolve_mist_site(sites, "UNKNOWN_CODE")


def test_verify_switches_monitoring_only_blocks_mist_managed_wipe() -> None:
    targets = {"SN0001": "ACCESS_SW_1", "SN0002": "ACCESS_SW_2"}
    safe_inventory = [
        {"serial": "SN0001", "mist_configured": False, "disable_auto_config": True},
    ]
    notes = verify_switches_monitoring_only_in_mist(safe_inventory, targets)
    assert len(notes) == 1
    assert "monitoring-only" in notes[0]

    dangerous_inventory = [
        {"serial": "SN0002", "mist_configured": True},
    ]
    with pytest.raises(ValueError, match="Refusing brownfield Mist adoption"):
        verify_switches_monitoring_only_in_mist(dangerous_inventory, targets)

    override_notes = verify_switches_monitoring_only_in_mist(
        dangerous_inventory,
        targets,
        allow_mist_managed_config=True,
    )
    assert any("WARN:" in n for n in override_notes)


def test_parse_validate_redact_and_extract_endpoints() -> None:
    cmds = parse_and_validate_mist_commands(SAMPLE_MIST_CMD)
    assert len(cmds) == 14
    assert extract_oc_term_endpoints(cmds) == [("oc-term.ac2.mistsys.net", 2200)]

    redacted = "\n".join(redact_mist_commands(cmds))
    assert "super-secret-mist-key" not in redacted
    assert "samplehashvalue" not in redacted
    assert '"<REDACTED>"' in redacted

    # Block ssh root-login allow
    with pytest.raises(ValueError, match="root-login allow"):
        parse_and_validate_mist_commands(
            SAMPLE_MIST_CMD + "\nset system services ssh root-login allow\n"
        )

    # Block non-mist user tampering
    with pytest.raises(ValueError, match="Disallowed Junos hierarchy"):
        parse_and_validate_mist_commands(
            SAMPLE_MIST_CMD + "\nset system login user root class super-user\n"
        )

    # Block interface/VLAN tampering
    with pytest.raises(ValueError, match="Disallowed Junos hierarchy"):
        parse_and_validate_mist_commands(SAMPLE_MIST_CMD + "\ndelete interfaces ge-0/0/0\n")

    # Block shell metacharacters
    with pytest.raises(ValueError, match="Disallowed shell/control metacharacter"):
        parse_and_validate_mist_commands(
            SAMPLE_MIST_CMD + "\nset system services netconf ssh; reboot\n"
        )


def test_reachability_probe_and_netmiko_commit_lifecycle(tmp_path: Path) -> None:
    class _NetmikoConnDouble:
        def __init__(self, fail_check: bool = False) -> None:
            self.fail_check = fail_check
            self.sent: list[str] = []
            self.in_cfg = False

        def config_mode(self, config_command: str = "configure exclusive") -> str:
            self.in_cfg = True
            self.sent.append(config_command)
            return "#"

        def exit_config_mode(self) -> str:
            self.in_cfg = False
            self.sent.append("exit")
            return ">"

        def send_command(self, cmd: str, **_kwargs: Any) -> str:
            self.sent.append(cmd)
            if cmd == "commit check":
                if self.fail_check:
                    return "error: configuration check-out failed"
                return "configuration check succeeds"
            if cmd.startswith("commit "):
                return "commit complete"
            return ""

    class _MistSwitchTransport(FakeJunosTransport):
        def __init__(self, probe_reply: str, conn_double: _NetmikoConnDouble) -> None:
            super().__init__("ACCESS_SW_1", "ex3400-48p", "SN0001", "23.4R2-S8.13")
            self._probe_reply = probe_reply
            self._conn = conn_double
            self.config_set_extra = "set system services outbound-ssh client mist device-id old"

        def run_command(self, command: str, read_timeout: int = 60) -> str:
            if command.startswith('start shell command "nc -z'):
                return self._probe_reply
            if command == "show system connections | match 2200":
                return "tcp4  0  0  192.0.2.10.54112  198.51.100.20.2200  ESTABLISHED\n"
            return super().run_command(command, read_timeout=read_timeout)

    cmds = parse_and_validate_mist_commands(SAMPLE_MIST_CMD)
    endpoints = extract_oc_term_endpoints(cmds)

    # 1. DNS failure caught cleanly before config mode
    tr_dns_fail = _MistSwitchTransport(
        "nc: getaddrinfo: hostname nor servname provided, or not known",
        _NetmikoConnDouble(),
    )
    ok_dns, msg_dns = probe_switch_mist_reachability(tr_dns_fail, endpoints)
    assert ok_dns is False
    assert "DNS lookup failed" in msg_dns

    # 2. Firewall TCP/2200 block caught cleanly before config mode
    tr_fw_fail = _MistSwitchTransport("", _NetmikoConnDouble())
    ok_fw, msg_fw = apply_mist_adoption(
        tr_fw_fail,
        cmds,
        MistAdoptionOptions(verify_interval_s=0.0),
    )
    assert ok_fw is False
    assert "TCP/2200" in msg_fw
    assert tr_fw_fail._conn.sent == []

    # 3. `commit check` failure rolls back (`rollback 0`) cleanly
    tr_chk_fail = _MistSwitchTransport("MIST_TCP_OK\n", _NetmikoConnDouble(fail_check=True))
    ok_chk, msg_chk = apply_mist_adoption(
        tr_chk_fail,
        cmds,
        MistAdoptionOptions(verify_interval_s=0.0),
    )
    assert ok_chk is False
    assert "rolled back" in msg_chk
    assert "rollback 0" in tr_chk_fail._conn.sent

    # 4. Full live commit: deletes stale `outbound-ssh client mist`, backs up config, verifies ESTABLISHED
    conn_ok = _NetmikoConnDouble()
    tr_ok = _MistSwitchTransport("MIST_TCP_OK\n", conn_ok)
    cfg_root = tmp_path / "configs"
    ev_dir = tmp_path / "evidence"
    ok_live, msg_live = apply_mist_adoption(
        tr_ok,
        cmds,
        MistAdoptionOptions(verify_interval_s=0.0),
        site_name="CAMPUS_A",
        hostname="ACCESS_SW_1",
        config_root=cfg_root,
        evidence_dir=ev_dir,
    )
    assert ok_live is True
    assert "TCP/2200 session ESTABLISHED" in msg_live
    assert "delete system services outbound-ssh client mist" in conn_ok.sent
    assert (cfg_root / "CAMPUS_A" / "ACCESS_SW_1" / "pre_mist" / "config.set.txt").is_file()
    red_file = (ev_dir / "mist_adoption_commands.redacted.txt").read_text(encoding="utf-8")
    assert "super-secret-mist-key" not in red_file


def test_adopt_mist_cli_end_to_end(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    import junos_upgrader.cli as cli_mod

    manifest_path = tmp_path / "site-inventory.json"
    manifest_path.write_text(
        json.dumps(
            {
                "switches": [
                    {
                        "site": "ACE",
                        "hostname": "ACE_ACCESS_SW_1",
                        "management_ip": "192.0.2.11",
                        "model": "ex3400-48p",
                        "serial_number": "SN9001",
                        "current_version": "23.4R2-S8.13",
                        "role": "access",
                        "state": "completed",
                    }
                ]
            }
        ),
        encoding="utf-8",
    )

    def _fake_get_json(self: MistApiClient, path: str, query: dict[str, str] | None = None) -> Any:
        if path == "/api/v1/self":
            return {
                "privileges": [
                    {"scope": "org", "org_id": SAMPLE_ORG_ID, "name": "Example District Org"}
                ]
            }
        if path == f"/api/v1/orgs/{SAMPLE_ORG_ID}/inventory":
            return [{"serial": "SN9001", "mist_configured": False, "disable_auto_config": True}]
        if path == f"/api/v1/orgs/{SAMPLE_ORG_ID}/sites":
            return [{"id": SAMPLE_SITE_ID, "name": "Alpha Cedar Elementary"}]
        if path == f"/api/v1/orgs/{SAMPLE_ORG_ID}/ocdevices/outbound_ssh_cmd":
            assert query == {"site_id": SAMPLE_SITE_ID}
            return {"cmd": SAMPLE_MIST_CMD}
        raise AssertionError(f"Unexpected path {path}")

    fake_tr = FakeJunosTransport("ACE_ACCESS_SW_1", "ex3400-48p", "SN9001", "23.4R2-S8.13")
    monkeypatch.setattr(MistApiClient, "_get_json", _fake_get_json)
    monkeypatch.setattr(cli_mod, "_make_transport_factory", lambda _creds: lambda _sw: fake_tr)
    monkeypatch.setenv("JUNOS_PASSWORD", "placeholder-test-pw")

    runner = CliRunner()
    result = runner.invoke(
        main,
        [
            "adopt-mist",
            "--manifest",
            str(manifest_path),
            "--site",
            "ACE",
            "--username",
            "netops_local",
            "--mist-token-stdin",
            "--config-dir",
            str(tmp_path / "configs"),
            "--evidence-dir",
            str(tmp_path / "evidence"),
        ],
        input="mist-test-token-placeholder\n",
    )
    assert result.exit_code == 0, result.output
    assert "Alpha Cedar Elementary" in result.output
    assert "PASS ACE_ACCESS_SW_1" in result.output
    assert "super-secret-mist-key" not in result.output
