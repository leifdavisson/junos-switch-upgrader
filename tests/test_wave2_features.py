# SPDX-License-Identifier: AGPL-3.0-or-later
"""Unit and E2E tests for Wave 2 features (#23, #29, #28, #30)."""

from __future__ import annotations

import json
from pathlib import Path
from unittest.mock import MagicMock

import pytest
from click.testing import CliRunner
from conftest import FakeJunosTransport

from junos_upgrader.checks import run_postchecks
from junos_upgrader.cli import main
from junos_upgrader.hardening import (
    BaselineHardeningOptions,
    build_hardening_commands,
    validate_login_banner,
    validate_rstp_bridge_priority,
    validate_time_zone,
)
from junos_upgrader.mist import MistApiClient
from junos_upgrader.models import SwitchRecord, SwitchState
from junos_upgrader.token_vault import delete_secret, load_secret, store_secret
from junos_upgrader.verify import VerifyOptions, verify_single_switch


def _sw(hostname: str = "sw-01", role: str = "Access") -> SwitchRecord:
    return SwitchRecord(
        site="SITEA",
        hostname=hostname,
        management_ip="192.0.2.10",
        model="ex3400-48p",
        serial_number="SN123456",
        current_version="23.4R2-S8.13",
        final_target="23.4R2-S8.13",
        role=role,
        management_method="SSH",
        state=SwitchState.COMPLETED,
    )


# ---------------------------------------------------------------------------
# #23: Role-aware edge-port down tolerance
# ---------------------------------------------------------------------------


def test_postchecks_allow_access_port_down_count_protects_uplinks_and_lldp() -> None:
    pre = {
        "show version": "Junos: 23.4R2-S8.13\n",
        "show system alarms": "No alarms currently active",
        "show chassis alarms": "No alarms currently active",
        "show interfaces terse": "ge-0/0/1 up up\nge-0/0/2 up up\nxe-0/2/0 up up\n",
        "show lldp neighbors": (
            "Local Interface Parent Interface Chassis Id Port info System Name\n"
            "xe-0/2/0 - 00:00:5e:00:53:01 xe-0/0/1 CORE_SW\n"
        ),
    }
    post_edge_down = {
        **pre,
        "show interfaces terse": "ge-0/0/1 up up\nxe-0/2/0 up up\n",
    }
    # Default 0 -> hard fail
    res_strict = run_postchecks(pre, post_edge_down, "23.4R2-S8.13")
    ifc_strict = next(c for c in res_strict if c.name == "interfaces_up_preserved")
    assert ifc_strict.passed is False and ifc_strict.hard_stop is True

    # Tolerance 1 -> warn (non-blocking) for non-LLDP edge port
    res_tol = run_postchecks(pre, post_edge_down, "23.4R2-S8.13", allow_access_port_down_count=1)
    ifc_tol = next(c for c in res_tol if c.name == "interfaces_up_preserved")
    assert ifc_tol.passed is True and ifc_tol.hard_stop is False and ifc_tol.severity == "warn"

    # Down uplink MUST still hard-fail even with generous tolerance
    post_uplink_down = {**pre, "show interfaces terse": "ge-0/0/1 up up\nge-0/0/2 up up\n"}
    res_up = run_postchecks(pre, post_uplink_down, "23.4R2-S8.13", allow_access_port_down_count=5)
    ifc_up = next(c for c in res_up if c.name == "interfaces_up_preserved")
    assert ifc_up.passed is False and ifc_up.hard_stop is True


# ---------------------------------------------------------------------------
# #29: Hardening hygiene validators, builder, and parallel CLI
# ---------------------------------------------------------------------------


def test_hardening_hygiene_options_and_validation() -> None:
    opts = BaselineHardeningOptions(
        harden_ssh=False,
        clean_debug_traceoptions=False,
        syslog_archive=False,
        auto_snapshot=False,
        enable_lldp=False,
        time_zone="UTC",
        login_banner="Authorized access only",
        strip_factory_irb_dhcp=True,
        strip_phone_home=True,
        rstp_bridge_priority="4k",
    )
    cmds = build_hardening_commands(opts)
    assert "set system time-zone UTC" in cmds
    assert 'set system login message "Authorized access only"' in cmds
    assert "delete interfaces irb unit 0 family inet dhcp" in cmds
    assert "delete system phone-home" in cmds
    assert "set protocols rstp bridge-priority 4k" in cmds

    with pytest.raises(ValueError):
        validate_time_zone("../UTC")
    with pytest.raises(ValueError):
        validate_login_banner('bad "banner"; reboot')
    with pytest.raises(ValueError):
        validate_rstp_bridge_priority("999")


def test_harden_cli_applies_rstp_priority_only_to_core_role(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    inv = tmp_path / "inv.json"
    inv.write_text(
        json.dumps(
            {"switches": [_sw("access-01", "Access").to_dict(), _sw("core-01", "Core").to_dict()]}
        ),
        encoding="utf-8",
    )
    captured: dict[str, list[str]] = {}

    def make_tr(sw: SwitchRecord):
        tr = MagicMock()
        conn = MagicMock()
        cmds: list[str] = []

        def send(cmd: str, **_kw):
            cmds.append(cmd)
            return "configuration check succeeds" if cmd == "commit check" else ""

        conn.send_command.side_effect = send
        tr._conn = conn
        tr.run_command.return_value = (
            "set system login user netops class super-user\n"
            'set system login user netops authentication encrypted-password "$6$x"\n'
        )
        captured[sw.hostname] = cmds
        return tr

    monkeypatch.setattr("junos_upgrader.cli._make_transport_factory", lambda _c: make_tr)
    res = CliRunner().invoke(
        main,
        [
            "harden",
            "--manifest",
            str(inv),
            "--username",
            "netops",
            "--password",
            "dummy",
            "--batch-size",
            "2",
            "--include-cores",
            "--rstp-bridge-priority",
            "4k",
            "--dry-run",
        ],
    )
    assert res.exit_code == 0, res.output
    assert "set protocols rstp bridge-priority 4k" in captured["core-01"]
    assert "set protocols rstp bridge-priority 4k" not in captured["access-01"]


# ---------------------------------------------------------------------------
# #28: Fleet verify (Victory Lap) & backup capture
# ---------------------------------------------------------------------------


def test_verify_single_switch_checks_version_snapshot_rescue_and_saves_backups(
    tmp_path: Path,
) -> None:
    sw = _sw()
    tr = FakeJunosTransport(
        hostname=sw.hostname,
        model=sw.model,
        serial_number=sw.serial_number,
        running_version="23.4R2-S8.13",
        snapshot_output=(
            "Recovery Snapshots:\nSnapshots available on the OAM volume:\n"
            "recovery.ufs\nJunos version: 23.4R2-S8.13\n"
        ),
        config_set_extra="set protocols lldp interface all\n",
    )
    orig = tr.run_command

    def custom(cmd: str, read_timeout: int = 60) -> str:
        if cmd == "show system configuration rescue | count":
            return "Count: 120 lines\n"
        if cmd == "commit check":
            return "configuration check succeeds\n"
        return orig(cmd, read_timeout=read_timeout)

    tr.run_command = custom  # type: ignore[method-assign]
    opts = VerifyOptions(
        output_dir=tmp_path / "verify",
        expect_no_radius=True,
        expect_no_jweb=True,
        expect_lldp=True,
        save_backups=True,
    )
    vr = verify_single_switch(tr, sw, None, opts)
    assert vr.passed is True
    assert vr.checks["target_version"] is True
    assert vr.checks["recovery_snapshot_parity"] is True
    assert vr.checks["rescue_config"] is True
    assert vr.checks["commit_check"] is True
    assert (tmp_path / "verify" / "SITEA" / "sw-01" / "sw-01.set.txt").is_file()
    assert (tmp_path / "verify" / "SITEA" / "sw-01" / "sw-01.conf").is_file()


# ---------------------------------------------------------------------------
# #30: Token vault & Mist site assignment / stats
# ---------------------------------------------------------------------------


def test_token_vault_roundtrip_with_mocked_keyring(monkeypatch: pytest.MonkeyPatch) -> None:
    store: dict[tuple[str, str], str] = {}

    class _FakeKR:
        @staticmethod
        def set_password(svc: str, acct: str, val: str) -> None:
            store[(svc, acct)] = val

        @staticmethod
        def get_password(svc: str, acct: str) -> str | None:
            return store.get((svc, acct))

        @staticmethod
        def delete_password(svc: str, acct: str) -> None:
            store.pop((svc, acct), None)

    monkeypatch.setattr("junos_upgrader.token_vault._load_keyring", lambda: _FakeKR)
    store_secret("mist-org-a", "dummy-token-value")
    assert load_secret("mist-org-a") == "dummy-token-value"
    delete_secret("mist-org-a")
    assert load_secret("mist-org-a") is None


def test_mist_assign_devices_to_site_enforces_monitor_only_defaults() -> None:
    client = MistApiClient("dummy-token")
    captured: list[tuple[str, dict]] = []

    def fake_put(path: str, payload: dict) -> dict:
        captured.append((path, payload))
        return {"success": ["00005e005301"]}

    client._put_json = fake_put  # type: ignore[method-assign]
    oid = "11111111-1111-1111-1111-111111111111"
    sid = "22222222-2222-2222-2222-222222222222"
    res = client.assign_devices_to_site(oid, sid, ["00:00:5e:00:53:01"])
    assert res == {"success": ["00005e005301"]}
    assert captured[0][0] == f"/api/v1/orgs/{oid}/inventory"
    assert captured[0][1] == {
        "op": "assign",
        "site_id": sid,
        "macs": ["00005e005301"],
        "managed": False,
        "disable_auto_config": True,
    }
