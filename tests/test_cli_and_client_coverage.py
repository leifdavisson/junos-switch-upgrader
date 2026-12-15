# SPDX-License-Identifier: AGPL-3.0-or-later
"""Targeted offline coverage tests for junos_client.py and cli.py."""

from __future__ import annotations

import socket
from pathlib import Path
from unittest.mock import MagicMock

import pytest
from click.testing import CliRunner

import junos_upgrader.cli as cli_mod
import junos_upgrader.junos_client as jc_mod
from junos_upgrader.inventory import save_inventory
from junos_upgrader.models import SwitchRecord, SwitchState
from junos_upgrader.topology import RunnerOrigin, build_topology_graph

RELEASES_YML = Path(__file__).resolve().parents[1] / "manifests" / "approved-releases.yml"
FIXED_ORIGIN = RunnerOrigin(
    hostname="test-runner",
    outbound_ip="192.0.2.5",
    outbound_iface="eth0",
    gateway_ip="192.0.2.1",
)


def test_junos_client_helpers_and_transport_paths(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    import netmiko
    from paramiko import SSHException

    # 1. parse_ssh_public_key error paths
    with pytest.raises(ValueError, match="exactly one"):
        jc_mod.parse_ssh_public_key("   ")
    with pytest.raises(ValueError, match="exactly one"):
        jc_mod.parse_ssh_public_key("ssh-ed25519 AAAA\nssh-ed25519 BBBB")
    with pytest.raises(ValueError, match="Unsupported"):
        jc_mod.parse_ssh_public_key("ssh-unknown AAAA")
    with pytest.raises(ValueError, match="metacharacters"):
        jc_mod.parse_ssh_public_key("ssh-ed25519 AAAA;rm")

    # 2. detect_outbound_ip edge cases (empty, loopback, DNS failure, socket OSError)
    assert jc_mod.detect_outbound_ip("127.0.0.1", allow_loopback_fallback=True) == "127.0.0.1"
    monkeypatch.setattr(
        socket, "getaddrinfo", lambda *_a, **_k: (_ for _ in ()).throw(socket.gaierror("fail"))
    )
    with pytest.raises(RuntimeError, match="Unable to resolve"):
        jc_mod.detect_outbound_ip("unresolvable.example.invalid", allow_loopback_fallback=False)
    assert (
        jc_mod.detect_outbound_ip("unresolvable.example.invalid", allow_loopback_fallback=True)
        == "127.0.0.1"
    )

    monkeypatch.setattr(
        socket,
        "getaddrinfo",
        lambda *_a, **_k: [(socket.AF_INET, socket.SOCK_DGRAM, 0, "", ("192.0.2.10", 0))],
    )

    class _FailSock:
        def __init__(self, *_a, **_k) -> None:
            pass

        def __enter__(self):
            return self

        def __exit__(self, *_a) -> None:
            return None

        def connect(self, *_a) -> None:
            raise OSError("network unreachable")

    monkeypatch.setattr(socket, "socket", _FailSock)
    with pytest.raises(RuntimeError, match="Unable to determine outbound local IP"):
        jc_mod.detect_outbound_ip("192.0.2.10", allow_loopback_fallback=False)
    assert jc_mod.detect_outbound_ip("192.0.2.10", allow_loopback_fallback=True) == "127.0.0.1"

    # 3. load_credentials error & fallback paths
    missing_creds = tmp_path / "missing.json"
    with pytest.raises(ValueError, match="No SSH credentials"):
        jc_mod.load_credentials(credentials_file=missing_creds)

    bad_creds = tmp_path / "bad.json"
    bad_creds.write_text('{"credentials": "not-a-list"}', encoding="utf-8")
    with pytest.raises(ValueError, match="No SSH credentials"):
        jc_mod.load_credentials(credentials_file=bad_creds)

    empty_creds = tmp_path / "empty.json"
    empty_creds.write_text('{"credentials": [{"username": ""}]}', encoding="utf-8")
    with pytest.raises(ValueError, match="No SSH credentials"):
        jc_mod.load_credentials(credentials_file=empty_creds)

    # 4. NetmikoJunosTransport disconnected guards, legacy SSHException fallback, scp_put, is_reachable
    tr = jc_mod.NetmikoJunosTransport(
        "192.0.2.10",
        [jc_mod.CredentialSet(username="admin")],
        ssh_strict=True,
    )
    with pytest.raises(RuntimeError, match="not connected"):
        tr.run_command("show version")
    with pytest.raises(RuntimeError, match="not connected"):
        tr.run_interactive_yes("request system reboot")
    with pytest.raises(RuntimeError, match="not connected"):
        tr.scp_put(tmp_path / "x.tgz", "/var/tmp/x.tgz")
    with pytest.raises(RuntimeError, match="not connected"):
        tr.configure_local_fallback_user("fb", password="pw")

    connect_attempts: list[dict[str, object]] = []

    class _LegacyFakeConn:
        def find_prompt(self) -> str:
            return "admin@sw> "

        def send_command(self, cmd: str, **_kw) -> str:
            return f"OK: {cmd}"

        def disconnect(self) -> None:
            raise OSError("already closed")

    def _legacy_connect(**kwargs):
        connect_attempts.append(kwargs)
        if "disabled_algorithms" not in kwargs:
            raise SSHException("Incompatible ssh peer (no acceptable kex algorithm)")
        return _LegacyFakeConn()

    monkeypatch.setattr(netmiko, "ConnectHandler", _legacy_connect)
    tr.connect()
    assert len(connect_attempts) == 2
    assert "disabled_algorithms" in connect_attempts[1]
    assert tr.run_command("show version") == "OK: show version"

    fake_scp_cls = MagicMock()
    monkeypatch.setattr(netmiko, "SCPConn", fake_scp_cls)
    pkg = tmp_path / "test.tgz"
    pkg.write_bytes(b"123")
    tr.scp_put(pkg, "/var/tmp/test.tgz")
    fake_scp_cls.return_value.scp_put_file.assert_called_once()
    fake_scp_cls.return_value.close.assert_called_once()

    tr.disconnect()
    assert tr._conn is None

    # is_reachable False & True
    monkeypatch.setattr(
        socket, "create_connection", lambda *_a, **_k: (_ for _ in ()).throw(OSError("refused"))
    )
    assert tr.is_reachable(timeout=0.1) is False

    class _OkConn:
        def __enter__(self):
            return self

        def __exit__(self, *_a) -> None:
            return None

    monkeypatch.setattr(socket, "create_connection", lambda *_a, **_k: _OkConn())
    assert tr.is_reachable(timeout=0.1) is True


def test_cli_init_repo_status_topology_and_firmware_commands(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    runner = CliRunner()

    # 1. init-repo
    repo_dir = tmp_path / "new_repo"
    r_init = runner.invoke(cli_mod.main, ["init-repo", str(repo_dir)])
    assert r_init.exit_code == 0, r_init.output
    assert (repo_dir / "deliverables" / "configs").is_dir()

    # 2. _resolve_password
    assert cli_mod._resolve_password("pw", False) == "pw"
    assert cli_mod._resolve_password(None, False) is None

    # 3. Build a 2-switch manifest for status, topology (--markdown/--html), reset-state, shopping-list
    manifest = tmp_path / "site-inventory.json"
    sw1 = SwitchRecord(
        site="LAB",
        hostname="sw-leaf-01",
        management_ip="192.0.2.21",
        model="ex3400-48p",
        serial_number="SN1",
        current_version="18.1R3-S4.2",
        role="Access",
        management_method="SSH",
        kernel_arch="arm-32",
        free_storage_mb=500,
        state=SwitchState.FAILED,
        last_error="test failure",
    )
    sw2 = SwitchRecord(
        site="LAB",
        hostname="sw-core-01",
        management_ip="192.0.2.11",
        model="ex4600-40f",
        serial_number="SN2",
        current_version="17.3R3-S4.2",
        role="Core",
        management_method="SSH",
        kernel_arch="qfx-5",
        free_storage_mb=2000,
        state=SwitchState.ANCESTOR_HOLD,
    )
    save_inventory([sw1, sw2], manifest)

    r_status = runner.invoke(cli_mod.main, ["status", "--manifest", str(manifest)])
    assert r_status.exit_code == 0, r_status.output
    assert "Switch Upgrade Status (2 devices)" in r_status.output

    monkeypatch.setattr(
        cli_mod,
        "build_topology_graph",
        lambda sws, origin=None: build_topology_graph(sws, origin=origin or FIXED_ORIGIN),
    )
    md_out = tmp_path / "topo.md"
    r_topo = runner.invoke(
        cli_mod.main,
        [
            "topology",
            "--manifest",
            str(manifest),
            "--markdown",
            str(md_out),
            "--write-manifest",
        ],
    )
    assert r_topo.exit_code == 0, r_topo.output
    assert md_out.is_file()

    # 4. reset-state
    r_rst = runner.invoke(
        cli_mod.main,
        ["reset-state", "--manifest", str(manifest), "--releases", str(RELEASES_YML)],
    )
    assert r_rst.exit_code == 0, r_rst.output

    # 5. firmware shopping-list
    r_shop = runner.invoke(
        cli_mod.main,
        [
            "firmware",
            "shopping-list",
            "--manifest",
            str(manifest),
            "--releases",
            str(RELEASES_YML),
            "--firmware-dir",
            str(tmp_path / "fw"),
        ],
    )
    assert r_shop.exit_code == 0, r_shop.output
    assert "Firmware Shopping List" in r_shop.output


def test_junos_client_connect_variants_and_cli_discover_create_latest(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    import netmiko

    # 1. NetmikoJunosTransport connect with password, existing _conn disconnect, and run_interactive_yes
    class _Conn:
        def __init__(self) -> None:
            self.disconnected = False

        def find_prompt(self) -> str:
            return "admin@sw> "

        def send_command(self, cmd: str, **_kw) -> str:
            if cmd == "request system snapshot recovery":
                return "Proceed? [yes,no] (no) "
            if cmd == "yes":
                return "Done\nadmin@sw> "
            return "Screen length set to 0"

        def disconnect(self) -> None:
            self.disconnected = True

    c1 = _Conn()
    monkeypatch.setattr(netmiko, "ConnectHandler", lambda **_kw: _Conn())
    tr = jc_mod.NetmikoJunosTransport(
        "192.0.2.10",
        [jc_mod.CredentialSet(username="admin", password="secret")],
    )
    tr._conn = c1
    tr.connect()
    assert c1.disconnected is True
    assert "Done" in tr.run_interactive_yes("request system snapshot recovery")
    assert tr.connected_username == "admin"

    # 2. load_credentials with explicit username+password and invalid JSON
    creds = jc_mod.load_credentials(username="ops", password="pw")
    assert len(creds) == 1 and creds[0].username == "ops"
    valid_creds_file = tmp_path / "creds.json"
    valid_creds_file.write_text(
        '{"credentials": [{"username": "u1", "password": "p1", "key_file": "~/.ssh/k"}]}',
        encoding="utf-8",
    )
    loaded = jc_mod.load_credentials(credentials_file=valid_creds_file)
    assert loaded[0].username == "u1"

    # 3. CLI discover (mocked discover_live_targets) and firmware create-latest
    runner = CliRunner()
    monkeypatch.setattr(cli_mod, "load_credentials", lambda *a, **k: creds)
    sw = SwitchRecord(
        site="LAB",
        hostname="sw-disc-01",
        management_ip="192.0.2.31",
        model="ex3400-48p",
        serial_number="SN31",
        current_version="18.1R3-S4.2",
        role="Access",
        management_method="SSH",
        kernel_arch="arm-32",
        free_storage_mb=500,
    )
    monkeypatch.setattr(cli_mod, "discover_live_targets", lambda *a, **k: [sw])
    disc_out = tmp_path / "disc.json"
    r_disc = runner.invoke(
        cli_mod.main,
        [
            "discover",
            "--targets",
            "192.0.2.31",
            "--site",
            "LAB",
            "--releases",
            str(RELEASES_YML),
            "--output",
            str(disc_out),
        ],
    )
    assert r_disc.exit_code == 0, r_disc.output
    assert "sw-disc-01" in r_disc.output

    # firmware create-latest
    rel_copy = tmp_path / "releases.yml"
    rel_copy.write_text(RELEASES_YML.read_text(encoding="utf-8"), encoding="utf-8")
    scan_dir = tmp_path / "scan"
    scan_dir.mkdir()
    r_be = runner.invoke(
        cli_mod.main,
        [
            "firmware",
            "create-latest",
            "--scan-dir",
            str(scan_dir),
            "--base-releases",
            str(rel_copy),
            "--firmware-dir",
            str(tmp_path / "fw"),
            "--output",
            str(tmp_path / "bleeding.yml"),
        ],
    )
    assert r_be.exit_code == 0, r_be.output

    # 4. Additional junos_client credential & error coverage
    creds_multi = tmp_path / "creds_multi.json"
    creds_multi.write_text(
        '{"credentials": [{"username": "", "password": "skip"}, {"username": "ops2", "key_file": "~/.ssh/k2"}]}',
        encoding="utf-8",
    )
    loaded_m = jc_mod.load_credentials(
        credentials_file=creds_multi, username="cli_u", password="cli_p"
    )
    assert loaded_m[0].username == "cli_u"
    assert any(c.username == "ops2" for c in loaded_m)

    # validate_fallback_username error paths
    with pytest.raises(ValueError):
        jc_mod.validate_fallback_username("1bad")
    with pytest.raises(ValueError):
        jc_mod.validate_fallback_username("root")

    # connect failure across all credentials raises
    monkeypatch.setattr(
        netmiko, "ConnectHandler", lambda **_k: (_ for _ in ()).throw(OSError("down"))
    )
    tr_fail = jc_mod.NetmikoJunosTransport("192.0.2.10", [jc_mod.CredentialSet("admin", "pw")])
    with pytest.raises(OSError, match="down"):
        tr_fail.connect()

    # 5. CLI init-from-crawler (valid + missing file) + topology --serve bind error
    crawler_dir = tmp_path / "crawler_deliv"
    crawler_dir.mkdir()
    (crawler_dir / "asset_inventory.csv").write_text(
        "Hostname,IP Address,Device Type,Model,Serial Number,Firmware,Role,Management Method\n"
        "cr-sw-01,192.0.2.40,Switch,EX3400-48P,SN123,18.1R3-S4.2,Access,SSH\n",
        encoding="utf-8",
    )
    crawler_out = tmp_path / "crawler_out.json"
    r_cr = runner.invoke(
        cli_mod.main,
        [
            "init-from-crawler",
            str(crawler_dir),
            "--releases",
            str(RELEASES_YML),
            "--output",
            str(crawler_out),
        ],
    )
    assert r_cr.exit_code == 0, r_cr.output
    assert crawler_out.is_file()

    r_cr_missing = runner.invoke(
        cli_mod.main,
        ["init-from-crawler", str(tmp_path / "empty_deliv"), "--output", str(crawler_out)],
    )
    assert r_cr_missing.exit_code != 0

    def _raise_oserror(*_a, **_kw):
        raise OSError("Address in use")

    monkeypatch.setattr(cli_mod, "UnifiedFirmwareServer", _raise_oserror)
    r_topo_err = runner.invoke(
        cli_mod.main,
        ["topology", "--manifest", str(crawler_out), "--serve", "--port", "8080"],
    )
    assert r_topo_err.exit_code != 0

    md_path = tmp_path / "topo.md"
    r_topo_md = runner.invoke(
        cli_mod.main,
        [
            "topology",
            "--manifest",
            str(crawler_out),
            "--markdown",
            str(md_path),
            "--redact",
            "--write-manifest",
        ],
    )
    assert r_topo_md.exit_code == 0, r_topo_md.output
    assert md_path.is_file()

    # 6. CLI firmware pull (ingested + empty/error)
    monkeypatch.setattr(
        cli_mod,
        "pull_signed_urls",
        lambda *_a, **_kw: [{"status": "ingested", "file": "jinstall-ex-3400.tgz"}],
    )
    r_pull_ok = runner.invoke(
        cli_mod.main,
        [
            "firmware",
            "pull",
            "--url",
            "https://example.com/pkg.tgz",
            "--firmware-dir",
            str(tmp_path / "fw"),
            "--releases",
            str(rel_copy),
        ],
    )
    assert r_pull_ok.exit_code == 0, r_pull_ok.output

    monkeypatch.setattr(
        cli_mod,
        "pull_signed_urls",
        lambda *_a, **_kw: [{"status": "skipped", "file": "bad.tgz"}],
    )
    r_pull_none = runner.invoke(
        cli_mod.main,
        [
            "firmware",
            "pull",
            "--url",
            "https://example.com/bad.tgz",
            "--firmware-dir",
            str(tmp_path / "fw"),
            "--releases",
            str(rel_copy),
        ],
    )
    assert r_pull_none.exit_code != 0


def test_orchestrator_wait_for_reboot_and_reconnect_polling() -> None:
    """Cover _wait_for_reboot and _reconnect_post_reboot polling/backoff branches."""
    from junos_upgrader.orchestrator import _reconnect_post_reboot, _wait_for_reboot

    class _FlakyRebootTransport:
        def __init__(self, sequence: list[bool], fail_connects: int = 0) -> None:
            self._seq = list(sequence)
            self._fail_connects = fail_connects

        def is_reachable(self, timeout: float = 2.0) -> bool:  # noqa: ARG002
            if self._seq:
                return self._seq.pop(0)
            return True

        def connect(self) -> None:
            if self._fail_connects > 0:
                self._fail_connects -= 1
                raise OSError("sshd starting")

    # Never goes down before wait_down_seconds expires -> returns False
    t_never_down = _FlakyRebootTransport([True, True, True, True])
    assert (
        _wait_for_reboot(
            t_never_down, timeout_seconds=1, poll_interval=0.01, wait_down_seconds=0.03
        )
        is False
    )

    # Goes down, stays down once, then comes back up -> returns True
    t_reboot = _FlakyRebootTransport([False, False, True])
    assert (
        _wait_for_reboot(t_reboot, timeout_seconds=1, poll_interval=0.01, wait_down_seconds=0.1)
        is True
    )

    # Never comes back up after going down -> returns False
    t_dead = _FlakyRebootTransport([False, False, False, False, False])
    assert (
        _wait_for_reboot(t_dead, timeout_seconds=0, poll_interval=0.01, wait_down_seconds=0.1)
        is False
    )

    # Reconnect retries with small backoff and succeeds
    t_reconn = _FlakyRebootTransport([], fail_connects=2)
    assert (
        _reconnect_post_reboot(t_reconn, poll_interval=0.01, reconnect_timeout_seconds=1.0) is None
    )


def test_vibe_sanity_fixes(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Regression tests for Windows/CWD portability and simulator URL scheme checks."""
    from junos_upgrader import topology as topo_mod

    # 1. detect_local_runner_origin returns "unknown" instead of "eth0" when ip is absent (e.g. Windows)
    monkeypatch.setattr(
        topo_mod.subprocess,
        "check_output",
        lambda *_a, **_kw: (_ for _ in ()).throw(FileNotFoundError("ip")),
    )
    monkeypatch.setattr(topo_mod, "detect_outbound_ip", lambda _ip: "192.0.2.99")
    origin = topo_mod.detect_local_runner_origin("192.0.2.10")
    assert origin.outbound_ip == "192.0.2.99"
    assert origin.outbound_iface == "unknown"

    # 2. _resolve_default_path resolves via JUNOS_UPGRADER_HOME when outside repo root
    home_dir = tmp_path / "home_ws"
    (home_dir / "deliverables").mkdir(parents=True)
    manifest = home_dir / "deliverables" / "site-inventory.json"
    manifest.write_text('{"switches": []}', encoding="utf-8")
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("JUNOS_UPGRADER_HOME", str(home_dir))
    assert (
        cli_mod._resolve_default_path(cli_mod.DEFAULT_MANIFEST, cli_mod.DEFAULT_MANIFEST)
        == manifest
    )

    # 3. junos_sim_shell rejects non-http/https schemes in file copy
    sim_path = Path(__file__).resolve().parents[1] / "lab" / "junos-sim"
    if sim_path.is_dir():
        import importlib.util

        spec = importlib.util.spec_from_file_location(
            "junos_sim_shell", sim_path / "junos_sim_shell.py"
        )
        assert spec is not None and spec.loader is not None
        sim_mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(sim_mod)
        sim_state = {
            "hostname": "sim-sw",
            "model": "ex3400-48p",
            "serial": "SN0",
            "version": "18.1R3-S4.2",
            "arch": "arm-32",
        }
        out, _, _ = sim_mod._handle_operational("file copy file:///etc/passwd /tmp/out", sim_state)
        assert "unsupported source scheme" in out
