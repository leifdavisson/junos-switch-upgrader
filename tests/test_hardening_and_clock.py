# SPDX-License-Identifier: AGPL-3.0-or-later
"""Offline unit tests for clock-skew detection/remediation and post-upgrade baseline hardening."""

from __future__ import annotations

from datetime import datetime
from pathlib import Path

import pytest
from click.testing import CliRunner
from conftest import FakeJunosTransport

from junos_upgrader.checks import (
    check_system_clock_skew,
    parse_junos_current_time,
    remediate_precheck_issues,
)
from junos_upgrader.cli import main
from junos_upgrader.hardening import (
    BaselineHardeningOptions,
    apply_baseline_hardening,
    build_hardening_commands,
    validate_host_or_ip,
    validate_ip_address,
)
from junos_upgrader.inventory import save_inventory
from junos_upgrader.models import SwitchRecord, SwitchState
from junos_upgrader.planner import load_release_catalog, match_platform_policy

RELEASES_YML = Path(__file__).resolve().parents[1] / "manifests" / "approved-releases.yml"


def test_clock_skew_detection_and_sync_remediation(tmp_path: Path) -> None:
    ref = datetime(2026, 12, 14, 22, 30, 0)

    assert parse_junos_current_time("Current time: 2024-12-04 14:07:58 PST\n") == datetime(
        2024, 12, 4, 14, 7, 58
    )
    assert parse_junos_current_time("no clock here") is None

    stale = check_system_clock_skew("Current time: 2024-12-04 14:07:58 PST\n", now=ref)
    assert stale.passed is False
    assert stale.severity == "warn"
    assert "veriexec" in stale.message.lower()

    fresh = check_system_clock_skew("Current time: 2026-12-14 22:25:00 PST\n", now=ref)
    assert fresh.passed is True

    _, policies, _ = load_release_catalog(RELEASES_YML)
    pol = match_platform_policy("ex3400-48p", policies)
    assert pol is not None
    sw = SwitchRecord(
        site="LAB",
        hostname="CLK_SW",
        management_ip="192.0.2.10",
        model="ex3400-48p",
        serial_number="SN123",
        current_version="21.4R3-S10.13",
        role="Access",
        management_method="SSH",
        state=SwitchState.READY,
    )
    tr = FakeJunosTransport(sw.hostname, sw.model, sw.serial_number, sw.current_version)
    actions = remediate_precheck_issues(tr, sw, pol, pol.hops[0], tmp_path / "ev", sync_clock=True)
    assert any("Synced switch clock" in a for a in actions)
    assert any(cmd.startswith("set date ") for cmd in tr.commands_executed)


def test_hardening_command_validation_and_builder() -> None:
    assert validate_ip_address("192.0.2.40") == "192.0.2.40"
    assert validate_host_or_ip("time.cloudflare.com") == "time.cloudflare.com"

    with pytest.raises(ValueError, match="DNS server"):
        build_hardening_commands(BaselineHardeningOptions(dns_servers=["not-an-ip"]))
    with pytest.raises(ValueError, match="NTP server"):
        build_hardening_commands(BaselineHardeningOptions(ntp_servers=["1.1.1.1; reboot"]))

    cmds = build_hardening_commands(
        BaselineHardeningOptions(
            dns_servers=["192.0.2.40", "1.1.1.1"],
            ntp_servers=["192.0.2.39", "time.cloudflare.com"],
            harden_ssh=True,
            disable_jweb=True,
            clean_debug_traceoptions=True,
            syslog_archive=True,
            syslog_hosts=["192.0.2.99"],
            auto_snapshot=True,
            ignore_me0_alarm=True,
            enable_lldp=True,
        )
    )
    assert "set system name-server 192.0.2.40" in cmds
    assert "set system name-server 1.1.1.1" in cmds
    assert "set system ntp boot-server 192.0.2.39" in cmds
    assert "set system ntp server 192.0.2.39 prefer" in cmds
    assert "set system ntp server time.cloudflare.com" in cmds
    assert "set system services ssh root-login deny" in cmds
    assert "delete system services web-management" in cmds
    assert "delete system processes dhcp-service traceoptions" in cmds
    assert "set system syslog file messages archive size 1m files 5" in cmds
    assert "set system syslog host 192.0.2.99 any notice" in cmds
    assert "set system auto-snapshot" in cmds
    assert "set chassis alarm management-ethernet link-down ignore" in cmds
    assert "set protocols lldp interface all" in cmds


class _MockConfigConn:
    def __init__(self, *, commit_check_ok: bool = True) -> None:
        self.commit_check_ok = commit_check_ok
        self.cmds: list[str] = []
        self.exited = False

    def config_mode(self, config_command: str = "configure") -> str:
        self.cmds.append(config_command)
        return "[edit]\n"

    def exit_config_mode(self) -> str:
        self.exited = True
        return ""

    def send_command(self, cmd: str, **_kwargs) -> str:
        self.cmds.append(cmd)
        if cmd == "commit check":
            return "configuration check succeeds" if self.commit_check_ok else "error: bad config"
        if cmd.startswith("commit comment"):
            return "commit complete"
        return ""


class _MockHardenTransport:
    def __init__(self, conn: _MockConfigConn) -> None:
        self._conn = conn
        self.oper_cmds: list[str] = []

    def connect(self) -> None:
        pass

    def disconnect(self) -> None:
        pass

    def run_command(self, cmd: str, read_timeout: int = 60) -> str:
        self.oper_cmds.append(cmd)
        return "Rescue configuration saved"


def test_apply_baseline_hardening_commit_dry_run_and_rollback() -> None:
    opts = BaselineHardeningOptions(dns_servers=["192.0.2.40", "1.1.1.1"])

    # 1. Commit + rescue save
    c1 = _MockConfigConn(commit_check_ok=True)
    t1 = _MockHardenTransport(c1)
    ok1, msg1, _ = apply_baseline_hardening(t1, opts)
    assert ok1 is True
    assert "Committed" in msg1
    assert c1.exited is True
    assert "request system configuration rescue save" in t1.oper_cmds

    # 2. Dry-run rolls back without committing or saving rescue
    c2 = _MockConfigConn(commit_check_ok=True)
    t2 = _MockHardenTransport(c2)
    dry_opts = BaselineHardeningOptions(dns_servers=["192.0.2.40"], dry_run=True)
    ok2, msg2, _ = apply_baseline_hardening(t2, dry_opts)
    assert ok2 is True
    assert "DRY-RUN" in msg2
    assert "rollback 0" in c2.cmds
    assert not any(c.startswith("commit comment") for c in c2.cmds)
    assert t2.oper_cmds == []

    # 3. commit check failure rolls back
    c3 = _MockConfigConn(commit_check_ok=False)
    t3 = _MockHardenTransport(c3)
    ok3, msg3, _ = apply_baseline_hardening(t3, opts)
    assert ok3 is False
    assert "rolled back" in msg3
    assert "rollback 0" in c3.cmds


def test_cli_harden_command(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    import junos_upgrader.cli as cli_mod

    manifest = tmp_path / "inv.json"
    sw = SwitchRecord(
        site="LAB",
        hostname="HRD_SW",
        management_ip="192.0.2.10",
        model="ex3400-48p",
        serial_number="SN1",
        current_version="23.4R2-S8.13",
        role="Access",
        management_method="SSH",
        state=SwitchState.COMPLETED,
    )
    save_inventory([sw], manifest)

    conn = _MockConfigConn(commit_check_ok=True)
    tr = _MockHardenTransport(conn)
    monkeypatch.setattr(cli_mod, "_make_transport_factory", lambda _creds: lambda _sw: tr)

    runner = CliRunner()
    res = runner.invoke(
        main,
        [
            "harden",
            "--manifest",
            str(manifest),
            "--username",
            "admin",
            "--password",
            "TestPass!1",
            "--dns",
            "192.0.2.40",
            "--dns",
            "1.1.1.1",
            "--ntp",
            "192.0.2.39",
            "--ntp",
            "time.cloudflare.com",
            "--dry-run",
        ],
    )
    assert res.exit_code == 0, res.output
    assert "PASS HRD_SW" in res.output
    assert "DRY-RUN" in res.output

    # Error paths: invalid DNS IP, no matching hosts, and hardening failure
    res_bad_dns = runner.invoke(
        main,
        ["harden", "--manifest", str(manifest), "--dns", "bad-ip"],
    )
    assert res_bad_dns.exit_code != 0

    res_no_host = runner.invoke(
        main,
        ["harden", "--manifest", str(manifest), "--host", "NONEXISTENT"],
    )
    assert res_no_host.exit_code != 0

    fail_conn = _MockConfigConn(commit_check_ok=False)
    fail_tr = _MockHardenTransport(fail_conn)
    monkeypatch.setattr(cli_mod, "_make_transport_factory", lambda _creds: lambda _sw: fail_tr)
    res_fail = runner.invoke(
        main,
        [
            "harden",
            "--manifest",
            str(manifest),
            "--username",
            "admin",
            "--password",
            "TestPass!1",
            "--dns",
            "192.0.2.40",
        ],
    )
    assert res_fail.exit_code != 0
    assert "FAIL HRD_SW" in res_fail.output


def test_cli_recover_password_error_branches() -> None:
    runner = CliRunner()
    # Both --me0-dhcp and --me0-ip
    r1 = runner.invoke(
        main,
        ["recover-password", "--port", "/dev/ttyUSB0", "--me0-dhcp", "--me0-ip", "192.0.2.10/24"],
    )
    assert r1.exit_code != 0
    # Invalid admin user ('root')
    r2 = runner.invoke(
        main,
        ["recover-password", "--port", "/dev/ttyUSB0", "--admin-user", "root"],
    )
    assert r2.exit_code != 0
    # Invalid me0 CIDR
    r3 = runner.invoke(
        main,
        ["recover-password", "--port", "/dev/ttyUSB0", "--me0-ip", "192.0.2.10"],
    )
    assert r3.exit_code != 0
    # Empty password via stdin
    r4 = runner.invoke(
        main,
        ["recover-password", "--port", "/dev/ttyUSB0", "--password-stdin"],
        input="\n",
    )
    assert r4.exit_code != 0
