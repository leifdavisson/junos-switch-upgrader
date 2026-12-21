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
        if cmd.startswith("commit confirmed") or cmd.startswith("commit comment"):
            return "commit complete"
        return ""


_DEFAULT_SAFE_LOCAL_ADMIN_CFG = (
    "set system authentication-order [ radius password ]\n"
    'set system radius-server 192.0.2.40 secret "$9$secret"\n'
    "set system login user remote class super-user\n"
    "set system login user netops_local class super-user\n"
    'set system login user netops_local authentication encrypted-password "$6$rounds$hash"\n'
)


class _MockHardenTransport:
    def __init__(
        self,
        conn: _MockConfigConn,
        *,
        config_set: str = _DEFAULT_SAFE_LOCAL_ADMIN_CFG,
    ) -> None:
        self._conn = conn
        self.config_set = config_set
        self.oper_cmds: list[str] = []

    def connect(self) -> None:
        pass

    def disconnect(self) -> None:
        pass

    def run_command(self, cmd: str, read_timeout: int = 60) -> str:
        if cmd.startswith("show configuration"):
            return self.config_set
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


def test_hardening_lockout_guard_remove_radius_and_commit_confirmed_rollback(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    import junos_upgrader.cli as cli_mod

    # 1. Switch with ONLY `ssh root-login allow` + passwordless `user remote` MUST block
    #    both `harden_ssh=True` and `remove_radius=True` before touching config mode!
    root_only_cfg = (
        "set system authentication-order [ radius password ]\n"
        "set system login user remote class super-user\n"
        "set system services ssh root-login allow\n"
    )
    c_blk = _MockConfigConn(commit_check_ok=True)
    t_blk = _MockHardenTransport(c_blk, config_set=root_only_cfg)
    ok_blk, msg_blk, cmds_blk = apply_baseline_hardening(
        t_blk, BaselineHardeningOptions(harden_ssh=True)
    )
    assert ok_blk is False
    assert "no active non-root local" in msg_blk.lower()
    assert cmds_blk == []
    assert c_blk.cmds == []

    ok_rad_blk, msg_rad_blk, _ = apply_baseline_hardening(
        t_blk, BaselineHardeningOptions(harden_ssh=False, remove_radius=True)
    )
    assert ok_rad_blk is False
    assert "no active non-root local" in msg_rad_blk.lower()

    # 2. Switch WITH `netops_local` + uncredentialed `remote` deletes radius-server,
    #    sets authentication-order password, deletes `user remote`, uses `commit confirmed 3`,
    #    verifies fresh SSH login, and confirms final commit.
    c_ok = _MockConfigConn(commit_check_ok=True)
    t_ok = _MockHardenTransport(c_ok, config_set=_DEFAULT_SAFE_LOCAL_ADMIN_CFG)
    ok_rad, msg_rad, cmds_rad = apply_baseline_hardening(
        t_ok,
        BaselineHardeningOptions(
            harden_ssh=True,
            remove_radius=True,
            clean_debug_traceoptions=False,
            syslog_archive=False,
            auto_snapshot=False,
            enable_lldp=False,
        ),
        verify_login_fn=lambda: (True, "fresh SSH login verified"),
    )
    assert ok_rad is True
    assert "fresh SSH login verified" in msg_rad
    assert "delete system radius-server" in cmds_rad
    assert "set system authentication-order password" in cmds_rad
    assert "delete system login user remote" in cmds_rad
    assert any(c.startswith("commit confirmed 3 ") for c in c_ok.cmds)
    assert any("SSH verified" in c for c in c_ok.cmds)

    # 2b. If `user remote` actually has its own local password, `--remove-radius` preserves it
    cred_remote_cfg = (
        _DEFAULT_SAFE_LOCAL_ADMIN_CFG
        + 'set system login user remote authentication encrypted-password "$6$realpw"\n'
    )
    c_keep = _MockConfigConn(commit_check_ok=True)
    t_keep = _MockHardenTransport(c_keep, config_set=cred_remote_cfg)
    ok_keep, _, cmds_keep = apply_baseline_hardening(
        t_keep,
        BaselineHardeningOptions(harden_ssh=False, remove_radius=True),
    )
    assert ok_keep is True
    assert "delete system login user remote" not in cmds_keep

    # 3. If post-commit fresh SSH probe fails, `apply_baseline_hardening` executes `rollback 1` immediately!
    c_rb = _MockConfigConn(commit_check_ok=True)
    t_rb = _MockHardenTransport(c_rb, config_set=_DEFAULT_SAFE_LOCAL_ADMIN_CFG)
    ok_rb, msg_rb, _ = apply_baseline_hardening(
        t_rb,
        BaselineHardeningOptions(harden_ssh=True, remove_radius=True),
        verify_login_fn=lambda: (False, "Authentication failed"),
    )
    assert ok_rb is False
    assert "rolled back automatically" in msg_rb
    assert "rollback 1" in c_rb.cmds

    # 4. CLI `harden --remove-radius` with separate fresh-probe transport failing -> rolls back & exits non-zero
    manifest = tmp_path / "inv_rad.json"
    sw = SwitchRecord(
        site="CAMPUS_A",
        hostname="PORTABLES_SW",
        management_ip="192.0.2.154",
        model="ex3400-48p",
        serial_number="SN154",
        current_version="23.4R2-S8.13",
        role="Access",
        management_method="SSH",
        state=SwitchState.COMPLETED,
    )
    save_inventory([sw], manifest)

    calls = {"n": 0}
    primary_conn = _MockConfigConn(commit_check_ok=True)
    primary_tr = _MockHardenTransport(primary_conn, config_set=_DEFAULT_SAFE_LOCAL_ADMIN_CFG)

    class _FailingProbeTransport:
        def connect(self) -> None:
            raise RuntimeError("SSH Authentication failed on fresh session")

        def disconnect(self) -> None:
            pass

    def _two_session_factory(_sw: SwitchRecord):
        calls["n"] += 1
        return primary_tr if calls["n"] == 1 else _FailingProbeTransport()

    monkeypatch.setattr(cli_mod, "_make_transport_factory", lambda _creds: _two_session_factory)
    runner = CliRunner()
    res_probe_fail = runner.invoke(
        main,
        [
            "harden",
            "--manifest",
            str(manifest),
            "--site",
            "CAMPUS_A",
            "--username",
            "netops_local",
            "--password",
            "ValidPass!1",
            "--remove-radius",
        ],
    )
    assert res_probe_fail.exit_code != 0
    assert "rollback 1" in primary_conn.cmds


def test_precheck_fix_creates_fallback_user_even_when_root_login_allow_is_set(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """Switches like PORTABLES (`ssh root-login allow`, 0 local users) still get `netops_local`."""
    from conftest import TEST_ORIGIN, create_valid_tgz

    import junos_upgrader.cli as cli_mod
    from junos_upgrader.topology import build_topology_graph

    _, policies, _ = load_release_catalog(RELEASES_YML)
    pol = match_platform_policy("ex3400-48p", policies)
    assert pol is not None
    hop = pol.hops[-1]

    fw_dir = tmp_path / "fw"
    _, md5_hex, _ = create_valid_tgz(
        fw_dir / "juniper" / "ex3400" / hop.train / hop.package_filename, "arm-32"
    )
    rel_copy = tmp_path / "releases.yml"
    rel_copy.write_text(
        RELEASES_YML.read_text(encoding="utf-8").replace(hop.checksum, md5_hex),
        encoding="utf-8",
    )

    manifest = tmp_path / "inv_root_allow.json"
    sw = SwitchRecord(
        site="CAMPUS_A",
        hostname="PORTABLES_SW",
        management_ip="192.0.2.154",
        model="ex3400-48p",
        serial_number="SN154",
        current_version="21.4R3-S10.13",
        role="Access",
        management_method="SSH",
        state=SwitchState.READY,
    )
    save_inventory([sw], manifest)

    created_users: list[str] = []

    class _RootAllowTransport(FakeJunosTransport):
        def configure_local_fallback_user(
            self,
            username: str,
            *,
            password: str | None = None,
            ssh_public_key: str | None = None,
        ) -> tuple[bool, str]:
            created_users.append(username)
            self.config_set_extra += (
                f"\nset system login user {username} class super-user\n"
                f'set system login user {username} authentication encrypted-password "$6$hash"\n'
            )
            return True, f"Configured and committed local super-user fallback '{username}'."

    tr = _RootAllowTransport(
        sw.hostname,
        sw.model,
        sw.serial_number,
        sw.current_version,
        config_set_extra="set system services ssh root-login allow\n",
    )
    monkeypatch.setattr(cli_mod, "load_credentials", lambda *a, **k: [])
    monkeypatch.setattr(
        cli_mod,
        "build_topology_graph",
        lambda sws, origin=None: build_topology_graph(sws, origin=origin or TEST_ORIGIN),
    )
    monkeypatch.setattr(cli_mod, "_make_transport_factory", lambda _creds: lambda _sw: tr)

    runner = CliRunner()
    args = [
        "precheck",
        "--manifest",
        str(manifest),
        "--releases",
        str(rel_copy),
        "--firmware-dir",
        str(fw_dir),
        "--evidence-dir",
        str(tmp_path / "ev"),
        "--config-dir",
        str(tmp_path / "cfg"),
        "--site",
        "CAMPUS_A",
        "--fix",
        "--create-fallback-user",
        "netops_local",
        "--fallback-password-stdin",
        "--yes",
    ]
    res1 = runner.invoke(main, args, input="StrongLocalPw!9\n")
    assert res1.exit_code == 0, res1.output
    assert created_users == ["netops_local"]

    # Second run is idempotent: skips re-creating `netops_local` now that it exists
    res2 = runner.invoke(main, args, input="StrongLocalPw!9\n")
    assert res2.exit_code == 0, res2.output
    assert created_users == ["netops_local"]
    assert "Skipped fallback user 'netops_local'" in res2.output
