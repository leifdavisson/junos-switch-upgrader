# SPDX-License-Identifier: AGPL-3.0-or-later
"""Regression tests for bug-hunter and Phase 2 audit fixes."""

from __future__ import annotations

from pathlib import Path

import pytest
from conftest import TEST_ORIGIN, FakeJunosTransport, create_valid_tgz

from junos_upgrader.checks import evaluate_hardware_and_fs_triage
from junos_upgrader.cli import _filter_switches
from junos_upgrader.models import (
    NeighborExpectation,
    SwitchRecord,
    SwitchState,
    TriageVerdict,
)
from junos_upgrader.orchestrator import (
    UpgradeOptions,
    run_upgrade_batches,
    upgrade_single_switch,
)
from junos_upgrader.packages import validate_package_match
from junos_upgrader.planner import (
    compute_remaining_hops,
    load_release_catalog,
    match_platform_policy,
)
from junos_upgrader.topology import RunnerOrigin, build_topology_graph, redact_topology_graph
from junos_upgrader.transfer import stage_or_stream_package
from junos_upgrader.web_ui import render_topology_html

RELEASES_YML = Path(__file__).resolve().parents[1] / "manifests" / "approved-releases.yml"


def _make_sw(
    hostname: str,
    model: str = "ex3400-48p",
    version: str = "23.2R2-S3",
    ip: str = "192.0.2.10",
    role: str = "Access",
    neighbors: list[NeighborExpectation] | None = None,
) -> SwitchRecord:
    return SwitchRecord(
        site="SITE",
        hostname=hostname,
        management_ip=ip,
        model=model,
        serial_number=f"SN_{hostname}",
        current_version=version,
        role=role,
        management_method="SSH",
        state=SwitchState.READY,
        expected_neighbors=neighbors or [],
    )


def test_phase2_upgrade_preserves_prestaged_tgz_and_cleans_stale(tmp_path: Path) -> None:
    base_url, policies, exclusions = load_release_catalog(RELEASES_YML)
    pol = match_platform_policy("ex3400-48p", policies)
    assert pol is not None

    hop = pol.hops[-1]
    fw_dir = tmp_path / "firmware"
    pkg_path = fw_dir / "juniper" / "ex3400" / hop.train / hop.package_filename
    _, md5_hex, _ = create_valid_tgz(pkg_path, comment="arm-32")
    hop.checksum = md5_hex

    sw = _make_sw("IDF_STAGE_KEEP", "ex3400-48p", "23.2R2-S3")
    sw.state = SwitchState.STAGED
    sw.staged_package = f"/var/tmp/{hop.package_filename}"

    transport = FakeJunosTransport(
        hostname=sw.hostname,
        model=sw.model,
        serial_number=sw.serial_number,
        running_version="23.2R2-S3",
        checksums_by_filename={hop.package_filename: md5_hex},
        var_tmp_output=(
            f"-rw-r--r-- 1 root wheel 250000000 Nov 24 12:00 {hop.package_filename}\n"
            "-rw-r--r-- 1 root wheel 200000000 Nov 01 12:00 old-stale-image.tgz\n"
        ),
    )
    opts = UpgradeOptions(
        firmware_base_url=base_url,
        firmware_dir=fw_dir,
        evidence_root=tmp_path / "ev",
        config_root=tmp_path / "cfg",
        manifest_path=tmp_path / "manifest.json",
        change_number="CHG_KEEP",
        operator="netops",
        auto_cleanup=True,
        require_release_notes=False,
        reboot_poll_interval=0.0,
        reboot_wait_down_seconds=0.0,
        post_settle_seconds=0.0,
        reconnect_timeout_seconds=0.0,
    )

    res = upgrade_single_switch(sw, pol, exclusions, policies, transport, opts)
    assert res.state == SwitchState.COMPLETED
    assert res.hop_history[0]["transfer_mode"] == "pre-staged"
    assert f"file delete /var/tmp/{hop.package_filename}" not in transport.commands_executed
    assert "request system storage cleanup no-confirm" not in transport.commands_executed
    assert "file delete /var/tmp/old-stale-image.tgz" in transport.commands_executed


def test_ssh_connect_failure_marks_failed_and_holds_ancestors(tmp_path: Path) -> None:
    _, policies, exclusions = load_release_catalog(RELEASES_YML)
    transit = _make_sw(
        "TRANSIT_1",
        ip="192.0.2.2",
        neighbors=[NeighborExpectation("ge-0/0/10", "LEAF_1", "ge-0/2/0")],
    )
    leaf = _make_sw(
        "LEAF_1",
        ip="192.0.2.3",
        neighbors=[NeighborExpectation("ge-0/2/0", "TRANSIT_1", "ge-0/0/10", is_upstream=True)],
    )
    all_sw = [transit, leaf]
    graph = build_topology_graph(all_sw, origin=TEST_ORIGIN)

    class BrokenConnectTransport(FakeJunosTransport):
        def connect(self) -> None:
            raise TimeoutError("TCP connect timed out")

    def factory(sw: SwitchRecord) -> FakeJunosTransport:
        return BrokenConnectTransport(
            hostname=sw.hostname,
            model=sw.model,
            serial_number=sw.serial_number,
            running_version=sw.current_version,
        )

    manifest_path = tmp_path / "manifest.json"
    opts = UpgradeOptions(
        firmware_base_url="http://firmware-cache.example.internal",
        firmware_dir=tmp_path / "fw",
        evidence_root=tmp_path / "ev",
        config_root=tmp_path / "cfg",
        manifest_path=manifest_path,
        change_number="CHG_CONN",
        operator="netops",
        require_release_notes=False,
        reboot_poll_interval=0.0,
        reboot_wait_down_seconds=0.0,
        post_settle_seconds=0.0,
        reconnect_timeout_seconds=0.0,
    )

    processed, wave_ok = run_upgrade_batches(
        all_sw, all_sw, policies, exclusions, factory, opts, graph=graph
    )
    assert not wave_ok
    assert len(processed) == 1
    assert leaf.state == SwitchState.FAILED
    assert "TCP connect timed out" in leaf.last_error
    assert transit.state == SwitchState.ANCESTOR_HOLD
    assert manifest_path.exists()


def test_absent_psu_slot_without_hw_alarms_is_not_replace_recommended(tmp_path: Path) -> None:
    _, policies, _ = load_release_catalog(RELEASES_YML)
    pol = match_platform_policy("ex3400-48p", policies)
    assert pol is not None

    sw = _make_sw("SINGLE_PSU_SW")
    tr_ok = FakeJunosTransport(
        hostname=sw.hostname,
        model=sw.model,
        serial_number=sw.serial_number,
        running_version=sw.current_version,
        chassis_env=(
            "Power FPC 0 Power Supply 0 OK\n"
            "Power FPC 0 Power Supply 1 Absent\n"
            "Temp FPC 0 CPU Sensor OK 42 degrees C\n"
        ),
        sys_alarms="No alarms currently active",
        chas_alarms="No alarms currently active",
    )
    verdict, checks = evaluate_hardware_and_fs_triage(
        tr_ok, sw, pol, tmp_path / "ev_ok", tmp_path / "cfg_ok"
    )
    assert verdict == TriageVerdict.ELIGIBLE
    assert sw.state == SwitchState.READY
    assert all(c.passed for c in checks if c.hard_stop)

    # Absent PSU slot + minor /var usage system alarm (with CLEAN chassis alarms) -> NEEDS_REMEDIATION (not hard stop)
    sw_var = _make_sw("SINGLE_PSU_VAR_ALARM_SW")
    tr_var = FakeJunosTransport(
        hostname=sw_var.hostname,
        model=sw_var.model,
        serial_number=sw_var.serial_number,
        running_version=sw_var.current_version,
        chassis_env="Power FPC 0 Power Supply 0 OK\nPower FPC 0 Power Supply 1 Absent\n",
        sys_alarms="1 alarms currently active\nMinor RE 0 /var partition usage is high",
        chas_alarms="No alarms currently active",
    )
    verdict_var, checks_var = evaluate_hardware_and_fs_triage(
        tr_var, sw_var, pol, tmp_path / "ev_var", tmp_path / "cfg_var"
    )
    assert verdict_var == TriageVerdict.NEEDS_REMEDIATION
    assert sw_var.state == SwitchState.READY
    assert all(c.passed for c in checks_var if c.hard_stop)

    # Absent PSU + unrelated chassis alarm (Management Ethernet Link Down) -> NEEDS_REMEDIATION, NOT REPLACE_RECOMMENDED
    sw_mgmt = _make_sw("SINGLE_PSU_MGMT_ALARM_SW")
    tr_mgmt = FakeJunosTransport(
        hostname=sw_mgmt.hostname,
        model=sw_mgmt.model,
        serial_number=sw_mgmt.serial_number,
        running_version=sw_mgmt.current_version,
        chassis_env="Power FPC 0 Power Supply 0 OK\nPower FPC 0 Power Supply 1 Absent\n",
        sys_alarms="No alarms currently active",
        chas_alarms="1 alarms currently active\nMinor Management Ethernet Link Down",
    )
    verdict_mgmt, checks_mgmt = evaluate_hardware_and_fs_triage(
        tr_mgmt, sw_mgmt, pol, tmp_path / "ev_mgmt", tmp_path / "cfg_mgmt"
    )
    assert verdict_mgmt == TriageVerdict.NEEDS_REMEDIATION
    assert sw_mgmt.state == SwitchState.READY
    assert any(c.name == "chassis_health" and not c.passed and c.hard_stop for c in checks_mgmt)

    # Absent + active hardware PSU chassis alarm must still trigger REPLACE_RECOMMENDED
    sw_alarm = _make_sw("ALARM_PSU_SW")
    tr_alarm = FakeJunosTransport(
        hostname=sw_alarm.hostname,
        model=sw_alarm.model,
        serial_number=sw_alarm.serial_number,
        running_version=sw_alarm.current_version,
        chassis_env="Power FPC 0 Power Supply 1 Absent\n",
        sys_alarms="No alarms currently active",
        chas_alarms="1 alarms currently active\nMajor FPC 0 PSU 1 failure",
    )
    verdict_bad, _ = evaluate_hardware_and_fs_triage(
        tr_alarm, sw_alarm, pol, tmp_path / "ev_bad", tmp_path / "cfg_bad"
    )
    assert verdict_bad == TriageVerdict.REPLACE_RECOMMENDED

    # Benign Minor "Rescue configuration is not set" system alarm must warn, NOT fail/quarantine
    sw_rescue = _make_sw("RESCUE_UNSET_SW")
    tr_rescue = FakeJunosTransport(
        hostname=sw_rescue.hostname,
        model=sw_rescue.model,
        serial_number=sw_rescue.serial_number,
        running_version=sw_rescue.current_version,
        sys_alarms=(
            "1 alarms currently active\n"
            "Alarm time               Class  Description\n"
            "2026-07-31 03:48:14 PDT  Minor  Rescue configuration is not set"
        ),
        chas_alarms="No alarms currently active",
    )
    verdict_rescue, checks_rescue = evaluate_hardware_and_fs_triage(
        tr_rescue, sw_rescue, pol, tmp_path / "ev_rescue", tmp_path / "cfg_rescue"
    )
    assert verdict_rescue in (TriageVerdict.ELIGIBLE, TriageVerdict.NEEDS_REMEDIATION)
    assert sw_rescue.state == SwitchState.READY
    assert any(
        c.name == "chassis_health" and c.passed and not c.hard_stop and c.severity == "warn"
        for c in checks_rescue
    )


def test_missing_local_tgz_warns_in_validation_and_rejects_example_url(tmp_path: Path) -> None:
    base_url, policies, _ = load_release_catalog(RELEASES_YML)
    pol = match_platform_policy("ex2300-c-12p", policies)
    assert pol is not None

    sw = _make_sw("EX2300_MISS", "ex2300-c-12p", "23.4R2.13")
    sw.kernel_arch = "arm-32"
    sw.free_storage_mb = 306
    hop = pol.hops[-1]

    checks = validate_package_match(sw, pol, hop, local_file=None)
    assert any(
        c.name == "local_tgz_present" and not c.passed and c.severity == "warn" for c in checks
    )

    tr = FakeJunosTransport(sw.hostname, sw.model, sw.serial_number, sw.current_version)
    with pytest.raises(FileNotFoundError, match="not found"):
        stage_or_stream_package(
            transport=tr,
            switch=sw,
            policy=pol,
            hop=hop,
            firmware_dir=tmp_path / "empty_fw",
            server=None,
            external_base_url=base_url,  # http://firmware-cache.example.internal
            transfer_mode="auto",
        )


def test_compute_remaining_hops_never_downgrades_newer_intratrain() -> None:
    _, policies, _ = load_release_catalog(RELEASES_YML)
    pol = match_platform_policy("ex3400-48p", policies)
    assert pol is not None
    assert pol.final_target == "23.4R2-S8.13"

    # Switch already on 23.4R2-S9 (> 23.4R2-S8.13) must return 0 hops, not downgrade!
    assert compute_remaining_hops("23.4R2-S9", pol) == []


def test_cli_comma_hosts_redaction_order_and_svg_escaping() -> None:
    sw1 = _make_sw("SW_A", ip="192.0.2.1")
    sw2 = _make_sw("SW_B", ip="192.0.2.2")
    sw3 = _make_sw("SW_C", ip="192.0.2.3")
    filtered = _filter_switches([sw1, sw2, sw3], site=None, model=None, hosts=("SW_A,192.0.2.3",))
    assert [s.hostname for s in filtered] == ["SW_A", "SW_C"]

    # Reverse order so child appears before parent in graph.nodes
    child = _make_sw(
        "LEAF_X",
        ip="192.0.2.20",
        neighbors=[NeighborExpectation("ge-0/2/0", "PARENT_Y", "ge-0/0/1", is_upstream=True)],
    )
    parent = _make_sw(
        "PARENT_Y",
        ip="192.0.2.10",
        role="Core",
        neighbors=[NeighborExpectation("ge-0/0/1", "LEAF_X", "ge-0/2/0")],
    )
    graph = build_topology_graph([child, parent], origin=TEST_ORIGIN)
    redacted = redact_topology_graph(graph)
    leaf_node = next(n for n in redacted.nodes.values() if n["depth"] == 2)
    parent_node = next(n for n in redacted.nodes.values() if n["depth"] == 1)
    assert leaf_node["upstream"] == parent_node["id"]

    html = render_topology_html()
    assert "function esc(" in html
    assert "esc(n.label)" in html


def test_interactive_yes_reboot_and_non_error_install_failures(tmp_path: Path) -> None:
    from junos_upgrader.drivers.junos import JunosSwitchDriver
    from junos_upgrader.junos_client import NetmikoJunosTransport
    from junos_upgrader.models import HopSpec
    from junos_upgrader.transfer import TransferOutcome

    class FakeNetmikoConn:
        def __init__(self) -> None:
            self.sent: list[tuple[str, dict[str, object]]] = []

        def send_command(self, cmd: str, **kwargs: object) -> str:
            self.sent.append((cmd, kwargs))
            if cmd == "request system reboot":
                return "Reboot the system ? [yes,no] (no)"
            if cmd == "yes":
                raise EOFError("Socket closed during reboot")
            return ""

    tr = NetmikoJunosTransport(host="192.0.2.10", credentials=[])
    fake_conn = FakeNetmikoConn()
    tr._conn = fake_conn
    out = tr.run_interactive_yes("request system reboot", allow_disconnect=True)
    assert "Reboot the system" in out
    assert [c for c, _ in fake_conn.sent] == ["request system reboot", "yes"]
    assert "expect_string" in fake_conn.sent[0][1]
    assert "expect_string" in fake_conn.sent[1][1]

    # Non-"error:" software add failures must NOT trigger reboot
    class FailSoftwareAddTransport(FakeJunosTransport):
        def run_command(self, command: str, read_timeout: int = 60) -> str:
            self.commands_executed.append(command)
            if command.startswith("request system software add "):
                return "Validation failed: package incompatible"
            return super().run_command(command, read_timeout=read_timeout)

    drv = JunosSwitchDriver()
    fail_tr = FailSoftwareAddTransport("SW1", "ex3400-48p", "SN1", "23.2R2-S3")
    hop = HopSpec("23.4R2-S8", "23.4R2-S8", "junos-arm-32-23.4R2-S8.tgz", "md5", "a" * 32)
    ok, msg = drv.install_and_reboot(
        fail_tr,
        hop,
        TransferOutcome("http-stream", "http://192.0.2.1:8080/firmware/tok/pkg.tgz", True),
    )
    assert not ok
    assert "Validation failed" in msg
    assert "request system reboot" not in fail_tr.commands_executed


def test_lldp_multi_re_json_and_var_storage_and_live_version_refresh(tmp_path: Path) -> None:
    import json

    from junos_upgrader import __version__
    from junos_upgrader.checks import parse_junos_storage, run_prechecks
    from junos_upgrader.inventory import _parse_lldp_json

    lldp_multi_re = json.dumps(
        {
            "multi-routing-engine-results": [
                {
                    "multi-routing-engine-item": [
                        {
                            "lldp-neighbors-information": [
                                {
                                    "lldp-neighbor-information": {
                                        "lldp-local-port-id": [{"data": "xe-0/2/0.0"}],
                                        "lldp-remote-system-name": [{"data": "CORE_SW"}],
                                        "lldp-remote-port-id": [{"data": "xe-0/0/1"}],
                                        "lldp-remote-chassis-id": [{"data": "00:00:5e:00:53:01"}],
                                    }
                                }
                            ]
                        }
                    ]
                }
            ]
        }
    )
    stp_multi_re = json.dumps(
        {
            "multi-routing-engine-results": [
                {
                    "multi-routing-engine-item": [
                        {
                            "stp-interface-information": [
                                {
                                    "stp-instance": {
                                        "stp-interfaces": [
                                            {
                                                "stp-interface-entry": {
                                                    "interface-name": [{"data": "xe-0/2/0.0"}],
                                                    "port-role": [{"data": "ROOT"}],
                                                }
                                            }
                                        ]
                                    }
                                }
                            ]
                        }
                    ]
                }
            ]
        }
    )
    nbrs = _parse_lldp_json(lldp_multi_re, stp_multi_re)
    assert len(nbrs) == 1
    assert nbrs[0].remote_device == "CORE_SW"
    assert nbrs[0].is_upstream is True

    # /var should be selected ahead of / when /var/tmp is not a separate mount
    storage_txt = (
        "Filesystem Size Used Avail Capacity Mounted on\n"
        "/dev/da0s1a 200M 180M 20M 90% /\n"
        "/dev/da0s2e 2.0G 500M 1.5G 25% /var\n"
    )
    free_mb, _ = parse_junos_storage(storage_txt)
    assert free_mb == 1536

    # Stale manifest version refreshes from live show version when model & serial match
    _, policies, _ = load_release_catalog(RELEASES_YML)
    pol = match_platform_policy("ex3400-48p", policies)
    assert pol is not None
    sw = _make_sw("RESUME_SW", "ex3400-48p", "22.2R3-S5")
    tr = FakeJunosTransport("RESUME_SW", "ex3400-48p", sw.serial_number, "23.2R2-S3")
    checks = run_prechecks(
        tr,
        sw,
        pol,
        pol.hops[-1],
        tmp_path / "ev",
        tmp_path / "cfg",
        require_release_notes=False,
    )
    assert sw.current_version == "23.2R2-S3"
    assert all(c.passed for c in checks if c.hard_stop)

    # Origin caching avoids ip route calls and __version__ matches pyproject.toml
    origin = RunnerOrigin("cached-host", "192.0.2.5", "eth0", "192.0.2.1")
    g = build_topology_graph([sw], origin=origin)
    assert g.origin.hostname == "cached-host"
    assert __version__ == "0.3.0"

    # Orchestrator skips already-installed hop when manifest current_version was stale
    base_url, _, exclusions = load_release_catalog(RELEASES_YML)
    sw_stale = _make_sw("ORCH_RESUME_SW", "ex3400-48p", "22.2R3-S5")
    # Live switch is ALREADY at final target 23.4R2-S8.13!
    tr_done = FakeJunosTransport(
        "ORCH_RESUME_SW", "ex3400-48p", sw_stale.serial_number, "23.4R2-S8.13"
    )
    opts = UpgradeOptions(
        firmware_base_url=base_url,
        firmware_dir=tmp_path / "fw",
        evidence_root=tmp_path / "ev_orch",
        config_root=tmp_path / "cfg_orch",
        manifest_path=tmp_path / "manifest.json",
        change_number="CHG_RESUME",
        operator="netops",
        require_release_notes=False,
        reboot_poll_interval=0.0,
        reboot_wait_down_seconds=0.0,
        post_settle_seconds=0.0,
        reconnect_timeout_seconds=0.0,
    )
    res_done = upgrade_single_switch(sw_stale, pol, exclusions, policies, tr_done, opts)
    assert res_done.state == SwitchState.COMPLETED
    assert res_done.current_version == "23.4R2-S8.13"
    assert "request system reboot" not in tr_done.commands_executed


def test_campus_live_prep_fixes_poe_nomore_tmpfs_storage_and_cli(tmp_path: Path) -> None:
    from click.testing import CliRunner
    from conftest import create_valid_tgz

    from junos_upgrader.checks import _extract_poe_watts
    from junos_upgrader.cli import main
    from junos_upgrader.drivers.junos import JunosSwitchDriver
    from junos_upgrader.inventory import load_inventory, save_inventory
    from junos_upgrader.transfer import (
        TransferOutcome,
        UnifiedFirmwareServer,
        stage_or_stream_package,
    )

    # #11: _extract_poe_watts parses EX3400 controller rows with trailing asterisks ("0**")
    poe_out = (
        "Controller  Maximum   Power         Guard    Management   Status        Lldp\n"
        "index       power     consumption   band                                Priority\n"
        "   0**      740W      36.20W          0W     Class        AT_MODE       Disabled\n"
        "  **New PoE software upgrade available.\n"
    )
    assert _extract_poe_watts(poe_out) == pytest.approx(36.20)

    # #5 & #6: default boot_timeout_seconds >= 1200 and read-only precheck low storage != quarantine
    _, policies, _ = load_release_catalog(RELEASES_YML)
    pol = match_platform_policy("ex3400-48p", policies)
    assert pol is not None
    assert pol.boot_timeout_seconds >= 1200

    sw_low = _make_sw("LOW_STORAGE_SW", "ex3400-48p", "18.1R3-S4.2")
    tr_low = FakeJunosTransport(
        sw_low.hostname,
        sw_low.model,
        sw_low.serial_number,
        sw_low.current_version,
        free_storage_mb=100,
    )
    verdict_ro, _ = evaluate_hardware_and_fs_triage(
        tr_low, sw_low, pol, tmp_path / "ev_ro", tmp_path / "cfg_ro", execute_cleanup=False
    )
    assert verdict_ro == TriageVerdict.NEEDS_REMEDIATION
    assert sw_low.state == SwitchState.READY
    # #12: flash_log_scan uses | no-more
    assert any(
        "show log messages" in cmd and "| no-more" in cmd for cmd in tr_low.commands_executed
    )

    verdict_rw, _ = evaluate_hardware_and_fs_triage(
        tr_low, sw_low, pol, tmp_path / "ev_rw", tmp_path / "cfg_rw", execute_cleanup=True
    )
    assert verdict_rw == TriageVerdict.REPLACE_RECOMMENDED
    assert sw_low.state == SwitchState.REPLACE_RECOMMENDED

    # #10: /tmp (tmpfs) staging when /.mount is tight and tmpfs has headroom + failed install cleanup
    fw_dir = tmp_path / "fw"
    hop = pol.hops[-1]
    _, md5_hex, _ = create_valid_tgz(
        fw_dir / "juniper" / "ex3400" / hop.train / hop.package_filename
    )
    hop.checksum = md5_hex

    sw_tmp = _make_sw("TMPFS_SW", "ex3400-48p", "23.2R2-S3", ip="127.0.0.1")
    sw_tmp.free_storage_mb = 437
    sw_tmp.tmpfs_free_mb = 904
    tr_tmp = FakeJunosTransport(
        sw_tmp.hostname,
        sw_tmp.model,
        sw_tmp.serial_number,
        sw_tmp.current_version,
        checksums_by_filename={hop.package_filename: md5_hex},
    )
    with UnifiedFirmwareServer(firmware_dir=fw_dir, port=0, bind_host="127.0.0.1") as srv:
        outcome = stage_or_stream_package(
            tr_tmp, sw_tmp, pol, hop, fw_dir, srv, "", transfer_mode="auto"
        )
    assert outcome.mode_used == "http-tmpfs"
    assert outcome.remote_staged_path == f"/tmp/{hop.package_filename}"
    assert outcome.uses_no_copy is True

    drv = JunosSwitchDriver()
    ok_chk, _ = drv.verify_staged_checksum(tr_tmp, outcome.remote_staged_path, "md5", md5_hex)
    assert ok_chk is True

    # Failed software add cleans up stranded /tmp/<pkg>.tgz
    tr_fail = FakeJunosTransport(
        sw_tmp.hostname,
        sw_tmp.model,
        sw_tmp.serial_number,
        sw_tmp.current_version,
        fail_install=True,
    )
    ok_inst, _ = drv.install_and_reboot(
        tr_fail,
        hop,
        TransferOutcome(
            mode_used="http-tmpfs",
            software_add_target=f"/tmp/{hop.package_filename}",
            uses_no_copy=True,
            remote_staged_path=f"/tmp/{hop.package_filename}",
        ),
    )
    assert ok_inst is False
    assert f"file delete /tmp/{hop.package_filename}" in tr_fail.commands_executed

    # #7 & #8: CLI --verbose/--log-file and reset-state
    manifest_path = tmp_path / "site-inventory.json"
    sw_q = _make_sw("QUAR_SW", "ex3400-48p", "23.2R2-S3")
    sw_q.state = SwitchState.REPLACE_RECOMMENDED
    sw_q.last_error = "Storage 428 MB below minimum 600 MB floor."
    save_inventory([sw_q], manifest_path)

    log_file = tmp_path / "run.log"
    runner = CliRunner()
    res_cli = runner.invoke(
        main,
        [
            "--verbose",
            "--log-file",
            str(log_file),
            "reset-state",
            "--manifest",
            str(manifest_path),
            "--releases",
            str(RELEASES_YML),
        ],
    )
    assert res_cli.exit_code == 0, res_cli.output
    assert log_file.exists()
    reloaded = load_inventory(manifest_path)
    assert reloaded[0].state == SwitchState.READY
    assert reloaded[0].last_error == ""


def test_check_local_ssh_fallback_unit_matrix() -> None:
    from junos_upgrader.checks import check_local_ssh_fallback

    blocked_configs = [
        # Single radius, template super-user without local auth, root-login deny
        (
            "set system authentication-order radius\n"
            'set system radius-server 198.51.100.20 secret "$9$testdummy"\n'
            "set system login user remote uid 2000\n"
            "set system login user remote class super-user\n"
            "set system services ssh root-login deny\n"
        ),
        # Multi-line authentication-order + read-only user with password (not super-user)
        (
            "set system authentication-order radius\n"
            "set system authentication-order password\n"
            "set system login user remote class super-user\n"
            "set system login user viewer class read-only\n"
            'set system login user viewer authentication encrypted-password "$6$test$DummyHash"\n'
        ),
        # Bracketed list without spaces + empty encrypted-password
        (
            "set system authentication-order [radius password]\n"
            "set system login user localadmin class super-user\n"
            'set system login user localadmin authentication encrypted-password ""\n'
        ),
        # tacplus only, no local users
        (
            "set system authentication-order tacplus\n"
            'set system tacplus-server 203.0.113.20 secret "$9$testdummy"\n'
        ),
        # Deactivated user authentication
        (
            "set system authentication-order [ tacplus password ]\n"
            "set system login user localadmin class super-user\n"
            "set system login user localadmin authentication "
            'encrypted-password "$6$test$DummyHash"\n'
            "deactivate system login user localadmin authentication\n"
        ),
        # Deactivated user stanza / class / specific auth method / deleted auth
        (
            "set system authentication-order radius\n"
            "set system login user localadmin class super-user\n"
            "set system login user localadmin authentication "
            'encrypted-password "$6$test$DummyHash"\n'
            "deactivate system login user localadmin\n"
        ),
        (
            "set system authentication-order radius\n"
            "set system login user localadmin class super-user\n"
            "set system login user localadmin authentication "
            'encrypted-password "$6$test$DummyHash"\n'
            "deactivate system login user localadmin class\n"
        ),
        (
            "set system authentication-order radius\n"
            "set system login user localadmin class super-user\n"
            "set system login user localadmin authentication "
            'encrypted-password "$6$test$DummyHash"\n'
            "deactivate system login user localadmin authentication encrypted-password\n"
        ),
        (
            "set system authentication-order radius\n"
            "set system login user localadmin class super-user\n"
            "set system login user localadmin authentication "
            'encrypted-password "$6$test$DummyHash"\n'
            "delete system login user localadmin authentication encrypted-password\n"
        ),
        # root-login allow overridden or deactivated
        (
            "set system authentication-order radius\n"
            "set system services ssh root-login allow\n"
            "set system services ssh root-login deny-password\n"
        ),
        (
            "set system authentication-order radius\n"
            "set system services ssh root-login allow\n"
            "deactivate system services ssh root-login\n"
        ),
        (
            "set system authentication-order radius\n"
            "set system services ssh root-login allow\n"
            "deactivate system services ssh\n"
        ),
        (
            "set system authentication-order radius\n"
            "set system services ssh root-login allow\n"
            "delete system services ssh root-login allow\n"
        ),
    ]
    for cfg in blocked_configs:
        res = check_local_ssh_fallback(cfg, allow_aaa_only_ssh=False)
        assert res.name == "local_ssh_fallback"
        assert res.passed is False, cfg
        assert res.hard_stop is True, cfg
        assert res.severity == "fail", cfg
        assert res.details["aaa_methods"], cfg

    # Override turns hard_stop into non-blocking warning
    overridden = check_local_ssh_fallback(blocked_configs[0], allow_aaa_only_ssh=True)
    assert overridden.name == "local_ssh_fallback"
    assert overridden.passed is False
    assert overridden.hard_stop is False
    assert overridden.severity == "warn"

    passing_aaa_configs = [
        # Bracketed list + unquoted super-user with encrypted-password
        (
            "set system authentication-order [ radius password ]\n"
            "set system login user remote class super-user\n"
            "set system login user localadmin class super-user\n"
            "set system login user localadmin authentication "
            'encrypted-password "$6$test$DummyHash"\n'
        ),
        # Quoted super-user with ssh-ed25519
        (
            "set system authentication-order radius\n"
            'set system login user "net ops" class super-user\n'
            'set system login user "net ops" authentication ssh-ed25519 '
            '"ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIFakeTestPublicKeyMaterialOnly '
            'netops@example.invalid"\n'
        ),
        # tacplus + ssh-rsa
        (
            "set system authentication-order tacplus\n"
            "set system login user localadmin class super-user\n"
            "set system login user localadmin authentication ssh-rsa "
            '"ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAABgQFakeTestPublicKeyMaterialOnly '
            'netops@example.invalid"\n'
        ),
        # [ tacplus password ] + ssh-ecdsa
        (
            "set system authentication-order [ tacplus password ]\n"
            "set system login user localadmin class super-user\n"
            "set system login user localadmin authentication ssh-ecdsa "
            '"ecdsa-sha2-nistp256 AAAAE2VjZHNhLXNoYTItbmlzdHAyNTYAAAAIFakeTestKeyMaterialOnly '
            'netops@example.invalid"\n'
        ),
        # Deactivated password but active ssh-ed25519 still provides fallback
        (
            "set system authentication-order radius\n"
            "set system login user localadmin class super-user\n"
            "set system login user localadmin authentication "
            'encrypted-password "$6$test$DummyHash"\n'
            "deactivate system login user localadmin authentication encrypted-password\n"
            "set system login user localadmin authentication ssh-ed25519 "
            '"ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIFakeTestPublicKeyMaterialOnly"\n'
        ),
        # root-login allow
        (
            "set system authentication-order radius\n"
            "set system login user remote class super-user\n"
            "set system services ssh root-login allow\n"
        ),
    ]
    for cfg in passing_aaa_configs:
        res = check_local_ssh_fallback(cfg, allow_aaa_only_ssh=False)
        assert res.name == "local_ssh_fallback"
        assert res.passed is True, cfg
        assert res.hard_stop is False, cfg
        assert res.severity == "info", cfg

    non_aaa_configs = [
        "",
        "set system authentication-order password\n",
        (
            "set system authentication-order [ radius password ]\n"
            "deactivate system authentication-order\n"
        ),
        "set system authentication-order radius\ndeactivate system authentication-order radius\n",
        "set system authentication-order radius\ndelete system authentication-order\n",
    ]
    for cfg in non_aaa_configs:
        res = check_local_ssh_fallback(cfg, allow_aaa_only_ssh=False)
        assert res.name == "local_ssh_fallback"
        assert res.passed is True, cfg
        assert res.hard_stop is False, cfg
        assert res.severity == "info", cfg
        assert res.details["aaa_methods"] == [], cfg


def test_aaa_only_ssh_gate_run_prechecks_and_orchestrator(tmp_path: Path) -> None:
    from junos_upgrader.checks import run_prechecks

    base_url, policies, exclusions = load_release_catalog(RELEASES_YML)
    pol = match_platform_policy("ex3400-48p", policies)
    assert pol is not None
    hop = pol.hops[-1]

    fw_dir = tmp_path / "fw"
    pkg_path = fw_dir / "juniper" / "ex3400" / hop.train / hop.package_filename
    _, md5_hex, _ = create_valid_tgz(pkg_path, comment="arm-32")
    hop.checksum = md5_hex

    aaa_only_cfg = (
        "set system authentication-order [ radius password ]\n"
        "set system login user remote class super-user\n"
        "set system services ssh root-login deny\n"
    )

    # A. Direct run_prechecks
    sw_pre = _make_sw("AAA_PRE_SW", "ex3400-48p", "23.2R2-S3")
    tr_pre = FakeJunosTransport(
        sw_pre.hostname,
        sw_pre.model,
        sw_pre.serial_number,
        sw_pre.current_version,
        config_set_extra=aaa_only_cfg,
    )
    checks_blocked = run_prechecks(
        tr_pre,
        sw_pre,
        pol,
        hop,
        tmp_path / "ev_blk",
        tmp_path / "cfg_blk",
        local_pkg_file=pkg_path,
        require_release_notes=False,
        allow_aaa_only_ssh=False,
    )
    gate_blk = [c for c in checks_blocked if c.name == "local_ssh_fallback"]
    assert len(gate_blk) == 1
    assert gate_blk[0].passed is False
    assert gate_blk[0].hard_stop is True
    assert gate_blk[0].severity == "fail"

    checks_warn = run_prechecks(
        tr_pre,
        sw_pre,
        pol,
        hop,
        tmp_path / "ev_warn",
        tmp_path / "cfg_warn",
        local_pkg_file=pkg_path,
        require_release_notes=False,
        allow_aaa_only_ssh=True,
    )
    gate_warn = [c for c in checks_warn if c.name == "local_ssh_fallback"]
    assert len(gate_warn) == 1
    assert gate_warn[0].passed is False
    assert gate_warn[0].hard_stop is False
    assert gate_warn[0].severity == "warn"

    def _opts(*, stage_only: bool, allow_aaa: bool) -> UpgradeOptions:
        return UpgradeOptions(
            firmware_base_url=base_url,
            firmware_dir=fw_dir,
            evidence_root=tmp_path / f"ev_{stage_only}_{allow_aaa}",
            config_root=tmp_path / f"cfg_{stage_only}_{allow_aaa}",
            manifest_path=tmp_path / "manifest.json",
            change_number="CHG_AAA",
            operator="netops",
            transfer_mode="scp",
            require_release_notes=False,
            stage_only=stage_only,
            allow_aaa_only_ssh=allow_aaa,
            reboot_poll_interval=0.0,
            reboot_wait_down_seconds=0.0,
            post_settle_seconds=0.0,
            reconnect_timeout_seconds=0.0,
        )

    # B. Orchestrator stage_only=True
    sw_stg_blk = _make_sw("AAA_STAGE_BLK", "ex3400-48p", "23.2R2-S3")
    tr_stg_blk = FakeJunosTransport(
        sw_stg_blk.hostname,
        sw_stg_blk.model,
        sw_stg_blk.serial_number,
        sw_stg_blk.current_version,
        config_set_extra=aaa_only_cfg,
        checksums_by_filename={hop.package_filename: md5_hex},
    )
    res_stg_blk = upgrade_single_switch(
        sw_stg_blk, pol, exclusions, policies, tr_stg_blk, _opts(stage_only=True, allow_aaa=False)
    )
    assert res_stg_blk.state == SwitchState.FAILED
    assert "aaa" in res_stg_blk.last_error.lower() or "ssh" in res_stg_blk.last_error.lower()
    assert tr_stg_blk.scp_uploads == []
    assert not any(
        c.startswith("request system software add ") for c in tr_stg_blk.commands_executed
    )

    sw_stg_ok = _make_sw("AAA_STAGE_OK", "ex3400-48p", "23.2R2-S3")
    tr_stg_ok = FakeJunosTransport(
        sw_stg_ok.hostname,
        sw_stg_ok.model,
        sw_stg_ok.serial_number,
        sw_stg_ok.current_version,
        config_set_extra=aaa_only_cfg,
        checksums_by_filename={hop.package_filename: md5_hex},
    )
    res_stg_ok = upgrade_single_switch(
        sw_stg_ok, pol, exclusions, policies, tr_stg_ok, _opts(stage_only=True, allow_aaa=True)
    )
    assert res_stg_ok.state == SwitchState.STAGED
    assert res_stg_ok.staged_package == f"/var/tmp/{hop.package_filename}"
    assert res_stg_ok.last_error == ""

    # C. Orchestrator stage_only=False
    sw_upg_blk = _make_sw("AAA_UPG_BLK", "ex3400-48p", "23.2R2-S3")
    tr_upg_blk = FakeJunosTransport(
        sw_upg_blk.hostname,
        sw_upg_blk.model,
        sw_upg_blk.serial_number,
        sw_upg_blk.current_version,
        config_set_extra=aaa_only_cfg,
        checksums_by_filename={hop.package_filename: md5_hex},
    )
    res_upg_blk = upgrade_single_switch(
        sw_upg_blk, pol, exclusions, policies, tr_upg_blk, _opts(stage_only=False, allow_aaa=False)
    )
    assert res_upg_blk.state == SwitchState.FAILED
    assert not any(
        c.startswith("request system software add ") for c in tr_upg_blk.commands_executed
    )
    assert "request system reboot" not in tr_upg_blk.commands_executed

    sw_upg_ok = _make_sw("AAA_UPG_OK", "ex3400-48p", "23.2R2-S3")
    tr_upg_ok = FakeJunosTransport(
        sw_upg_ok.hostname,
        sw_upg_ok.model,
        sw_upg_ok.serial_number,
        sw_upg_ok.current_version,
        config_set_extra=aaa_only_cfg,
        checksums_by_filename={hop.package_filename: md5_hex},
    )
    res_upg_ok = upgrade_single_switch(
        sw_upg_ok, pol, exclusions, policies, tr_upg_ok, _opts(stage_only=False, allow_aaa=True)
    )
    assert res_upg_ok.state == SwitchState.COMPLETED
    assert res_upg_ok.current_version == "23.4R2-S8.13"
    assert "request system reboot" in tr_upg_ok.commands_executed


def test_cli_allow_aaa_only_ssh_on_precheck_stage_and_upgrade(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from click.testing import CliRunner

    import junos_upgrader.cli as cli_mod
    from junos_upgrader.inventory import load_inventory, save_inventory

    _, policies, _ = load_release_catalog(RELEASES_YML)
    pol = match_platform_policy("ex3400-48p", policies)
    assert pol is not None
    hop = pol.hops[-1]

    fw_dir = tmp_path / "fw"
    pkg_path = fw_dir / "juniper" / "ex3400" / hop.train / hop.package_filename
    _, md5_hex, _ = create_valid_tgz(pkg_path, comment="arm-32")
    rel_copy = tmp_path / "releases.yml"
    rel_copy.write_text(
        RELEASES_YML.read_text(encoding="utf-8").replace(hop.checksum, md5_hex),
        encoding="utf-8",
    )

    aaa_only_cfg = (
        "set system authentication-order [ radius password ]\n"
        "set system login user remote class super-user\n"
        "set system services ssh root-login deny\n"
    )

    monkeypatch.setattr(cli_mod, "load_credentials", lambda *a, **k: [])
    monkeypatch.setattr(
        cli_mod,
        "build_topology_graph",
        lambda sws, origin=None: build_topology_graph(sws, origin=origin or TEST_ORIGIN),
    )
    monkeypatch.setattr(
        cli_mod,
        "_make_transport_factory",
        lambda creds: (
            lambda sw: FakeJunosTransport(
                sw.hostname,
                sw.model,
                sw.serial_number,
                sw.current_version,
                config_set_extra=aaa_only_cfg,
                checksums_by_filename={hop.package_filename: md5_hex},
            )
        ),
    )

    manifest = tmp_path / "inv.json"
    ev_dir = tmp_path / "ev"
    cfg_dir = tmp_path / "cfg"
    runner = CliRunner()

    def _reset_manifest() -> SwitchRecord:
        sw = _make_sw("AAA_CLI_SW", "ex3400-48p", "23.2R2-S3")
        save_inventory([sw], manifest)
        return sw

    # 1. precheck
    _reset_manifest()
    pre_args = [
        "precheck",
        "--manifest",
        str(manifest),
        "--releases",
        str(rel_copy),
        "--firmware-dir",
        str(fw_dir),
        "--evidence-dir",
        str(ev_dir),
        "--config-dir",
        str(cfg_dir),
        "--skip-release-notes-gate",
        "--allow-unverified-checksums",
    ]
    res_pre_blk = runner.invoke(cli_mod.main, pre_args)
    assert res_pre_blk.exit_code != 0
    assert "aaa" in load_inventory(manifest)[0].last_error.lower()

    res_pre_ok = runner.invoke(cli_mod.main, [*pre_args, "--allow-aaa-only-ssh"])
    assert res_pre_ok.exit_code == 0, res_pre_ok.output
    assert "WARN" in res_pre_ok.output
    assert load_inventory(manifest)[0].state == SwitchState.READY
    assert load_inventory(manifest)[0].last_error == ""

    # 2. stage
    _reset_manifest()
    stage_args = [
        "stage",
        "--manifest",
        str(manifest),
        "--releases",
        str(rel_copy),
        "--firmware-dir",
        str(fw_dir),
        "--evidence-dir",
        str(ev_dir),
        "--config-dir",
        str(cfg_dir),
        "--transfer-mode",
        "scp",
        "--change-number",
        "CHG_AAA",
        "--operator",
        "netops",
        "--skip-release-notes-gate",
        "--allow-unverified-checksums",
    ]
    res_stg_blk = runner.invoke(cli_mod.main, stage_args)
    assert res_stg_blk.exit_code != 0
    assert load_inventory(manifest)[0].state == SwitchState.FAILED

    _reset_manifest()
    res_stg_ok = runner.invoke(cli_mod.main, [*stage_args, "--allow-aaa-only-ssh"])
    assert res_stg_ok.exit_code == 0, res_stg_ok.output
    assert load_inventory(manifest)[0].state == SwitchState.STAGED

    # 3. upgrade --dry-run (end-to-end gate check)
    _reset_manifest()
    upg_dry_args = [
        "upgrade",
        "--manifest",
        str(manifest),
        "--releases",
        str(rel_copy),
        "--firmware-dir",
        str(fw_dir),
        "--evidence-dir",
        str(ev_dir),
        "--config-dir",
        str(cfg_dir),
        "--transfer-mode",
        "scp",
        "--change-number",
        "CHG_AAA",
        "--operator",
        "netops",
        "--skip-release-notes-gate",
        "--allow-unverified-checksums",
        "--dry-run",
    ]
    res_upg_blk = runner.invoke(cli_mod.main, upg_dry_args)
    assert res_upg_blk.exit_code != 0

    _reset_manifest()
    res_upg_ok = runner.invoke(cli_mod.main, [*upg_dry_args, "--allow-aaa-only-ssh"])
    assert res_upg_ok.exit_code == 0, res_upg_ok.output

    # 4. upgrade non-dry-run UpgradeOptions.allow_aaa_only_ssh wiring
    captured_opts: list[UpgradeOptions] = []

    def _fake_batches(
        all_switches,
        targets,
        policies_arg,
        exclusions_arg,
        factory_arg,
        opts,
        **kwargs,
    ):
        captured_opts.append(opts)
        return list(targets), True

    monkeypatch.setattr(cli_mod, "run_upgrade_batches", _fake_batches)
    _reset_manifest()
    upg_args = [
        "upgrade",
        "--manifest",
        str(manifest),
        "--releases",
        str(RELEASES_YML),
        "--firmware-dir",
        str(fw_dir),
        "--evidence-dir",
        str(ev_dir),
        "--config-dir",
        str(cfg_dir),
        "--transfer-mode",
        "scp",
        "--change-number",
        "CHG_AAA",
        "--operator",
        "netops",
        "--skip-release-notes-gate",
        "--allow-unverified-checksums",
    ]
    res_wire_default = runner.invoke(cli_mod.main, upg_args)
    assert res_wire_default.exit_code == 0, res_wire_default.output
    res_wire_flag = runner.invoke(cli_mod.main, [*upg_args, "--allow-aaa-only-ssh"])
    assert res_wire_flag.exit_code == 0, res_wire_flag.output
    assert len(captured_opts) == 2
    assert captured_opts[0].allow_aaa_only_ssh is False
    assert captured_opts[1].allow_aaa_only_ssh is True


def test_check_local_ssh_fallback_deactivate_delete_multikey_and_malformed_quotes() -> None:
    from junos_upgrader.checks import check_local_ssh_fallback

    # 1. deactivate -> delete -> set on system / authentication-order / authentication-order <m>
    # Must NOT retain stale deactivation state (would silently bypass the AAA lockout gate).
    aaa_reconfigured_after_delete = [
        (
            "set system authentication-order radius\n"
            "deactivate system\n"
            "delete system\n"
            "set system authentication-order radius\n"
        ),
        (
            "set system authentication-order radius\n"
            "deactivate system authentication-order\n"
            "delete system authentication-order\n"
            "set system authentication-order radius\n"
        ),
        (
            "set system authentication-order radius\n"
            "deactivate system authentication-order radius\n"
            "delete system authentication-order radius\n"
            "set system authentication-order radius\n"
        ),
    ]
    for cfg in aaa_reconfigured_after_delete:
        res = check_local_ssh_fallback(cfg, allow_aaa_only_ssh=False)
        assert res.passed is False, cfg
        assert res.hard_stop is True, cfg
        assert res.severity == "fail", cfg
        assert res.details["aaa_methods"] == ["radius"], cfg

    # 2. deactivate -> delete -> set on fallback user, class, authentication, and root-login allow
    # Must NOT retain stale deactivation state (would cause false-positive upgrade blocks).
    fallback_reconfigured_after_delete = [
        (
            "set system authentication-order radius\n"
            "set system login user localadmin class super-user\n"
            "set system login user localadmin authentication "
            'encrypted-password "$6$test$DummyOldHash"\n'
            "deactivate system login\n"
            "delete system login\n"
            "set system login user localadmin class super-user\n"
            "set system login user localadmin authentication "
            'encrypted-password "$6$test$DummyNewHash"\n'
        ),
        (
            "set system authentication-order radius\n"
            "set system login user localadmin class super-user\n"
            "set system login user localadmin authentication "
            'encrypted-password "$6$test$DummyOldHash"\n'
            "deactivate system login user localadmin\n"
            "delete system login user localadmin\n"
            "set system login user localadmin class super-user\n"
            "set system login user localadmin authentication "
            'encrypted-password "$6$test$DummyNewHash"\n'
        ),
        (
            "set system authentication-order radius\n"
            "set system login user localadmin class super-user\n"
            "set system login user localadmin authentication "
            'encrypted-password "$6$test$DummyHash"\n'
            "deactivate system login user localadmin class\n"
            "delete system login user localadmin class\n"
            "set system login user localadmin class super-user\n"
        ),
        (
            "set system authentication-order radius\n"
            "set system login user localadmin class super-user\n"
            "set system login user localadmin authentication "
            'encrypted-password "$6$test$DummyOldHash"\n'
            "deactivate system login user localadmin authentication\n"
            "delete system login user localadmin authentication\n"
            "set system login user localadmin authentication "
            'encrypted-password "$6$test$DummyNewHash"\n'
        ),
        (
            "set system authentication-order radius\n"
            "set system login user localadmin class super-user\n"
            "set system login user localadmin authentication "
            'encrypted-password "$6$test$DummyOldHash"\n'
            "deactivate system login user localadmin authentication encrypted-password\n"
            "delete system login user localadmin authentication encrypted-password\n"
            "set system login user localadmin authentication "
            'encrypted-password "$6$test$DummyNewHash"\n'
        ),
        (
            "set system authentication-order radius\n"
            "set system services ssh root-login allow\n"
            "deactivate system services ssh root-login allow\n"
            "delete system services ssh root-login allow\n"
            "set system services ssh root-login allow\n"
        ),
        (
            "set system authentication-order radius\n"
            "set system services ssh root-login allow\n"
            "deactivate system services ssh\n"
            "delete system services ssh\n"
            "set system services ssh root-login allow\n"
        ),
        (
            "set system authentication-order radius\n"
            "set system services ssh root-login allow\n"
            "deactivate system services\n"
            "delete system services\n"
            "set system services ssh root-login allow\n"
        ),
    ]
    for cfg in fallback_reconfigured_after_delete:
        res = check_local_ssh_fallback(cfg, allow_aaa_only_ssh=False)
        assert res.passed is True, cfg
        assert res.hard_stop is False, cfg
        assert res.severity == "info", cfg

    # 3. Multiple SSH keys of the same auth_type (ssh-ed25519 KEY1 + KEY2)
    key1 = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIFakeTestKeyOneOnly"
    key2 = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIFakeTestKeyTwoOnly"
    two_keys_base = (
        "set system authentication-order radius\n"
        "set system login user localadmin class super-user\n"
        f'set system login user localadmin authentication ssh-ed25519 "{key1}"\n'
        f'set system login user localadmin authentication ssh-ed25519 "{key2}"\n'
    )

    # Deactivating or deleting KEY1 alone leaves KEY2 active -> passes
    for suffix in (
        f'deactivate system login user localadmin authentication ssh-ed25519 "{key1}"\n',
        f'delete system login user localadmin authentication ssh-ed25519 "{key1}"\n',
    ):
        res = check_local_ssh_fallback(two_keys_base + suffix, allow_aaa_only_ssh=False)
        assert res.passed is True, suffix
        assert res.details["fallback_users"] == ["localadmin"], suffix

    # Re-adding KEY1 after deactivate -> delete -> set also passes
    readded_key = (
        "set system authentication-order radius\n"
        "set system login user localadmin class super-user\n"
        f'set system login user localadmin authentication ssh-ed25519 "{key1}"\n'
        f'deactivate system login user localadmin authentication ssh-ed25519 "{key1}"\n'
        f'delete system login user localadmin authentication ssh-ed25519 "{key1}"\n'
        f'set system login user localadmin authentication ssh-ed25519 "{key1}"\n'
    )
    res_readded = check_local_ssh_fallback(readded_key, allow_aaa_only_ssh=False)
    assert res_readded.passed is True
    assert res_readded.details["fallback_users"] == ["localadmin"]

    # Deactivating/deleting both keys individually or the whole ssh-ed25519 stanza -> blocks
    for suffix in (
        (
            f'deactivate system login user localadmin authentication ssh-ed25519 "{key1}"\n'
            f'deactivate system login user localadmin authentication ssh-ed25519 "{key2}"\n'
        ),
        (
            f'delete system login user localadmin authentication ssh-ed25519 "{key1}"\n'
            f'delete system login user localadmin authentication ssh-ed25519 "{key2}"\n'
        ),
        "deactivate system login user localadmin authentication ssh-ed25519\n",
        "delete system login user localadmin authentication ssh-ed25519\n",
    ):
        res = check_local_ssh_fallback(two_keys_base + suffix, allow_aaa_only_ssh=False)
        assert res.passed is False, suffix
        assert res.hard_stop is True, suffix
        assert res.details["fallback_users"] == [], suffix

    # 4. Unbalanced lone quote in encrypted-password must not count as valid password or crash
    lone_quote_cfg = (
        "set system authentication-order radius\n"
        "set system login user localadmin class super-user\n"
        'set system login user localadmin authentication encrypted-password "\n'
    )
    res_quote = check_local_ssh_fallback(lone_quote_cfg, allow_aaa_only_ssh=False)
    assert res_quote.passed is False
    assert res_quote.hard_stop is True
    assert res_quote.details["fallback_users"] == []


class StatefulRemediationTransport(FakeJunosTransport):
    """Stateful FakeJunosTransport simulating rescue save, /var/tmp cleanup, and pkg purge."""

    def __init__(
        self,
        *args: object,
        cleanup_reclaim_mb: int = 0,
        pkg_purge_reclaim_mb: int = 0,
        fail_rescue_save: bool = False,
        fail_pkg_purge: bool = False,
        **kwargs: object,
    ) -> None:
        super().__init__(*args, **kwargs)  # type: ignore[arg-type]
        self.cleanup_reclaim_mb = cleanup_reclaim_mb
        self.pkg_purge_reclaim_mb = pkg_purge_reclaim_mb
        self.fail_rescue_save = fail_rescue_save
        self.fail_pkg_purge = fail_pkg_purge
        self._cleanup_done = False
        self._pkg_rm_done = False
        self._pkg_purge_done = False

    def run_command(self, command: str, read_timeout: int = 60) -> str:
        cmd = command.strip()
        if cmd == "request system configuration rescue save":
            self.commands_executed.append(command)
            if self.fail_rescue_save:
                return "error: rescue configuration save failed"
            if self.sys_alarms and "rescue configuration is not set" in self.sys_alarms.lower():
                self.sys_alarms = "No alarms currently active"
            return "Rescue configuration saved"
        if cmd.startswith("file delete "):
            self.commands_executed.append(command)
            target_path = cmd[len("file delete ") :].strip()
            target_name = Path(target_path).name
            kept_lines = [
                ln
                for ln in self.var_tmp_output.splitlines()
                if target_name not in ln.split() and target_path not in ln.split()
            ]
            self.var_tmp_output = "\n".join(kept_lines) + ("\n" if kept_lines else "")
            return f"deleted {target_path}"
        if cmd == "request system storage cleanup no-confirm":
            self.commands_executed.append(command)
            if not self._cleanup_done:
                self._cleanup_done = True
                self.free_storage_mb += self.cleanup_reclaim_mb
            return f"Freed {self.cleanup_reclaim_mb}MB"
        if cmd == 'start shell command "pkg setop rm previous"':
            self.commands_executed.append(command)
            if self.fail_pkg_purge:
                return "error: permission denied"
            self._pkg_rm_done = True
            return "Removed previous package set"
        if cmd == 'start shell command "pkg delete old"':
            self.commands_executed.append(command)
            if self.fail_pkg_purge:
                return "error: permission denied"
            if self._pkg_rm_done and not self._pkg_purge_done:
                self._pkg_purge_done = True
                self.free_storage_mb += self.pkg_purge_reclaim_mb
            return f"Deleted old packages, freed {self.pkg_purge_reclaim_mb}MB"
        return super().run_command(command, read_timeout=read_timeout)


_MUTATING_PRECHECK_PREFIXES = (
    "request system configuration rescue save",
    "file delete ",
    "request system storage cleanup no-confirm",
    'start shell command "pkg ',
)


def _mutating_commands(commands: list[str]) -> list[str]:
    return [c for c in commands if c.strip().startswith(_MUTATING_PRECHECK_PREFIXES)]


def test_precheck_default_readonly_and_purge_requires_fix(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Scenarios (a) and (b): default precheck is read-only; --purge-previous-pkg requires --fix."""
    from click.testing import CliRunner

    import junos_upgrader.cli as cli_mod
    from junos_upgrader.inventory import load_inventory, save_inventory

    _, policies, _ = load_release_catalog(RELEASES_YML)
    pol = match_platform_policy("ex3400-48p", policies)
    assert pol is not None
    hop = pol.hops[-1]

    fw_dir = tmp_path / "fw"
    pkg_path = fw_dir / "juniper" / "ex3400" / hop.train / hop.package_filename
    create_valid_tgz(pkg_path, comment="arm-32")

    manifest = tmp_path / "inv.json"
    sw = _make_sw("PRE_RO_SW", "ex3400-48p", "23.2R2-S3")
    save_inventory([sw], manifest)

    transports: list[StatefulRemediationTransport] = []

    def _factory(rec: SwitchRecord) -> StatefulRemediationTransport:
        tr = StatefulRemediationTransport(
            rec.hostname,
            rec.model,
            rec.serial_number,
            rec.current_version,
            free_storage_mb=150,
            cleanup_reclaim_mb=200,
            sys_alarms=(
                "1 alarms currently active\n"
                "2026-07-31 03:48:14 PDT  Minor  Rescue configuration is not set"
            ),
            var_tmp_output="-rw-r--r-- 1 root wheel 200000000 Nov 01 12:00 old-stale.tgz\n",
        )
        transports.append(tr)
        return tr

    monkeypatch.setattr(cli_mod, "load_credentials", lambda *a, **k: [])
    monkeypatch.setattr(
        cli_mod,
        "build_topology_graph",
        lambda sws, origin=None: build_topology_graph(sws, origin=origin or TEST_ORIGIN),
    )
    monkeypatch.setattr(cli_mod, "_make_transport_factory", lambda creds: _factory)

    runner = CliRunner()
    base_args = [
        "precheck",
        "--manifest",
        str(manifest),
        "--releases",
        str(RELEASES_YML),
        "--firmware-dir",
        str(fw_dir),
        "--evidence-dir",
        str(tmp_path / "ev"),
        "--config-dir",
        str(tmp_path / "cfg"),
        "--skip-release-notes-gate",
        "--allow-unverified-checksums",
    ]

    # (b) --purge-previous-pkg without --fix fails fast with zero SSH calls
    res_bad_flag = runner.invoke(cli_mod.main, [*base_args, "--purge-previous-pkg"])
    assert res_bad_flag.exit_code != 0
    assert "--purge-previous-pkg requires --fix" in res_bad_flag.output
    assert transports == []

    # (a) Default precheck remains strictly read-only
    res_ro = runner.invoke(cli_mod.main, base_args)
    assert res_ro.exit_code != 0  # storage_floor fails in read-only mode
    assert len(transports) == 1
    assert _mutating_commands(transports[0].commands_executed) == []
    reloaded = load_inventory(manifest)[0]
    assert reloaded.triage_verdict == TriageVerdict.NEEDS_REMEDIATION.value
    assert reloaded.state == SwitchState.READY


def test_precheck_fix_remediates_rescue_and_storage_and_preserves_staged_var_tmp(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Scenario (c): precheck --fix saves rescue, cleans /var/tmp, preserves /var/tmp/<pkg>.tgz."""
    from click.testing import CliRunner

    import junos_upgrader.cli as cli_mod
    from junos_upgrader.inventory import load_inventory, save_inventory

    _, policies, _ = load_release_catalog(RELEASES_YML)
    pol = match_platform_policy("ex3400-48p", policies)
    assert pol is not None
    hop = pol.hops[-1]

    fw_dir = tmp_path / "fw"
    pkg_path = fw_dir / "juniper" / "ex3400" / hop.train / hop.package_filename
    _, md5_hex, _ = create_valid_tgz(pkg_path, comment="arm-32")
    rel_copy = tmp_path / "releases.yml"
    rel_copy.write_text(
        RELEASES_YML.read_text(encoding="utf-8").replace(hop.checksum, md5_hex),
        encoding="utf-8",
    )

    monkeypatch.setattr(cli_mod, "load_credentials", lambda *a, **k: [])
    monkeypatch.setattr(
        cli_mod,
        "build_topology_graph",
        lambda sws, origin=None: build_topology_graph(sws, origin=origin or TEST_ORIGIN),
    )

    runner = CliRunner()

    # Case 1: /tmp/<pkg>.tgz staged (or unstaged NOT_READY) -> runs storage cleanup no-confirm & cleans stale /var/tmp/*.tgz
    manifest_1 = tmp_path / "inv1.json"
    sw_1 = _make_sw("FIX_FULL_SW", "ex3400-48p", "23.2R2-S3")
    sw_1.state = SwitchState.NOT_READY
    sw_1.staged_package = f"/tmp/{hop.package_filename}"
    save_inventory([sw_1], manifest_1)

    tr_1 = StatefulRemediationTransport(
        sw_1.hostname,
        sw_1.model,
        sw_1.serial_number,
        sw_1.current_version,
        free_storage_mb=150,
        cleanup_reclaim_mb=250,
        tmpfs_free_mb=900,
        sys_alarms=(
            "1 alarms currently active\n"
            "2026-07-31 03:48:14 PDT  Minor  Rescue configuration is not set"
        ),
        var_tmp_output="-rw-r--r-- 1 root wheel 200000000 Nov 01 12:00 old-stale.tgz\n",
    )
    monkeypatch.setattr(cli_mod, "_make_transport_factory", lambda creds: lambda _sw: tr_1)

    ev_1 = tmp_path / "ev1"
    res_1 = runner.invoke(
        cli_mod.main,
        [
            "precheck",
            "--manifest",
            str(manifest_1),
            "--releases",
            str(rel_copy),
            "--firmware-dir",
            str(fw_dir),
            "--evidence-dir",
            str(ev_1),
            "--config-dir",
            str(tmp_path / "cfg1"),
            "--skip-release-notes-gate",
            "--allow-unverified-checksums",
            "--fix",
        ],
    )
    assert res_1.exit_code == 0, res_1.output
    assert "request system configuration rescue save" in tr_1.commands_executed
    assert "file delete /var/tmp/old-stale.tgz" in tr_1.commands_executed
    assert "request system storage cleanup no-confirm" in tr_1.commands_executed
    assert not any("pkg " in c for c in tr_1.commands_executed)
    updated_1 = load_inventory(manifest_1)[0]
    assert updated_1.triage_verdict == TriageVerdict.ELIGIBLE.value
    assert updated_1.triage_reasons == []
    assert updated_1.state == SwitchState.READY
    assert updated_1.free_storage_mb == 400
    assert (ev_1 / "SITE" / "precheck" / sw_1.hostname / "rescue_save_fix.txt").is_file()

    # Case 2: active staged /var/tmp/<hop.package_filename> -> preserved, storage cleanup skipped, stale /var/tmp deleted
    manifest_2 = tmp_path / "inv2.json"
    sw_2 = _make_sw("FIX_KEEP_SW", "ex3400-48p", "23.2R2-S3")
    sw_2.state = SwitchState.STAGED
    sw_2.staged_package = f"/var/tmp/{hop.package_filename}"
    save_inventory([sw_2], manifest_2)

    tr_2 = StatefulRemediationTransport(
        sw_2.hostname,
        sw_2.model,
        sw_2.serial_number,
        sw_2.current_version,
        free_storage_mb=950,
        sys_alarms=(
            "1 alarms currently active\n"
            "2026-07-31 03:48:14 PDT  Minor  Rescue configuration is not set"
        ),
        var_tmp_output=(
            f"-rw-r--r-- 1 root wheel 250000000 Nov 24 12:00 {hop.package_filename}\n"
            "-rw-r--r-- 1 root wheel 200000000 Nov 01 12:00 stray-old.tgz\n"
        ),
    )
    monkeypatch.setattr(cli_mod, "_make_transport_factory", lambda creds: lambda _sw: tr_2)

    res_2 = runner.invoke(
        cli_mod.main,
        [
            "precheck",
            "--manifest",
            str(manifest_2),
            "--releases",
            str(rel_copy),
            "--firmware-dir",
            str(fw_dir),
            "--evidence-dir",
            str(tmp_path / "ev2"),
            "--config-dir",
            str(tmp_path / "cfg2"),
            "--skip-release-notes-gate",
            "--allow-unverified-checksums",
            "--fix",
        ],
    )
    assert res_2.exit_code == 0, res_2.output
    assert "request system configuration rescue save" in tr_2.commands_executed
    assert "file delete /var/tmp/stray-old.tgz" in tr_2.commands_executed
    assert f"file delete /var/tmp/{hop.package_filename}" not in tr_2.commands_executed
    assert "request system storage cleanup no-confirm" not in tr_2.commands_executed
    updated_2 = load_inventory(manifest_2)[0]
    assert updated_2.triage_verdict == TriageVerdict.ELIGIBLE.value
    assert updated_2.triage_reasons == []
    assert updated_2.state == SwitchState.STAGED


def test_precheck_fix_skips_remediation_on_identity_failure_or_replace_recommended(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Scenario (d): precheck --fix skips remediation on identity mismatch or REPLACE_RECOMMENDED."""
    from click.testing import CliRunner

    import junos_upgrader.cli as cli_mod
    from junos_upgrader.inventory import load_inventory, save_inventory

    _, policies, _ = load_release_catalog(RELEASES_YML)
    pol = match_platform_policy("ex3400-48p", policies)
    assert pol is not None
    hop = pol.hops[-1]

    fw_dir = tmp_path / "fw"
    create_valid_tgz(fw_dir / "juniper" / "ex3400" / hop.train / hop.package_filename, "arm-32")

    monkeypatch.setattr(cli_mod, "load_credentials", lambda *a, **k: [])
    monkeypatch.setattr(
        cli_mod,
        "build_topology_graph",
        lambda sws, origin=None: build_topology_graph(sws, origin=origin or TEST_ORIGIN),
    )

    runner = CliRunner()

    # 1. Identity mismatch (live model differs from manifest)
    manifest_id = tmp_path / "inv_id.json"
    sw_id = _make_sw("ID_FAIL_SW", "ex3400-48p", "23.2R2-S3")
    save_inventory([sw_id], manifest_id)
    tr_id = StatefulRemediationTransport(
        sw_id.hostname,
        "ex2300-24p",  # wrong live model -> identity_and_version hard_stop
        sw_id.serial_number,
        sw_id.current_version,
        free_storage_mb=400,
        sys_alarms=(
            "1 alarms currently active\n"
            "2026-07-31 03:48:14 PDT  Minor  Rescue configuration is not set"
        ),
    )
    monkeypatch.setattr(cli_mod, "_make_transport_factory", lambda creds: lambda _sw: tr_id)
    res_id = runner.invoke(
        cli_mod.main,
        [
            "precheck",
            "--manifest",
            str(manifest_id),
            "--releases",
            str(RELEASES_YML),
            "--firmware-dir",
            str(fw_dir),
            "--evidence-dir",
            str(tmp_path / "ev_id"),
            "--config-dir",
            str(tmp_path / "cfg_id"),
            "--skip-release-notes-gate",
            "--allow-unverified-checksums",
            "--fix",
        ],
    )
    assert res_id.exit_code != 0
    assert _mutating_commands(tr_id.commands_executed) == []

    # 2. Hardware/FS fault (RO mount -> REPLACE_RECOMMENDED during initial triage)
    manifest_ro = tmp_path / "inv_ro.json"
    sw_ro = _make_sw("RO_FAIL_SW", "ex3400-48p", "23.2R2-S3")
    save_inventory([sw_ro], manifest_ro)
    tr_ro = StatefulRemediationTransport(
        sw_ro.hostname,
        sw_ro.model,
        sw_ro.serial_number,
        sw_ro.current_version,
        mount_output="/dev/gpt/junos on /.mount (ufs, local, read-only)\n",
        free_storage_mb=400,
        sys_alarms=(
            "1 alarms currently active\n"
            "2026-07-31 03:48:14 PDT  Minor  Rescue configuration is not set"
        ),
    )
    monkeypatch.setattr(cli_mod, "_make_transport_factory", lambda creds: lambda _sw: tr_ro)
    res_ro = runner.invoke(
        cli_mod.main,
        [
            "precheck",
            "--manifest",
            str(manifest_ro),
            "--releases",
            str(RELEASES_YML),
            "--firmware-dir",
            str(fw_dir),
            "--evidence-dir",
            str(tmp_path / "ev_ro"),
            "--config-dir",
            str(tmp_path / "cfg_ro"),
            "--skip-release-notes-gate",
            "--allow-unverified-checksums",
            "--fix",
        ],
    )
    assert res_ro.exit_code != 0
    assert _mutating_commands(tr_ro.commands_executed) == []
    assert load_inventory(manifest_ro)[0].state == SwitchState.REPLACE_RECOMMENDED


def test_precheck_fix_purge_previous_pkg_conditional_on_storage_and_platform(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Scenario (e): --purge-previous-pkg runs only when EX2300/EX3400 remains below floor."""
    from click.testing import CliRunner

    import junos_upgrader.cli as cli_mod
    from junos_upgrader.inventory import load_inventory, save_inventory

    _, policies, _ = load_release_catalog(RELEASES_YML)
    pol_ex3400 = match_platform_policy("ex3400-48p", policies)
    pol_ex4400 = match_platform_policy("ex4400-48p", policies)
    assert pol_ex3400 is not None
    assert pol_ex4400 is not None

    fw_dir = tmp_path / "fw"
    hop34 = pol_ex3400.hops[-1]
    hop44 = pol_ex4400.hops[-1]
    _, md5_34, _ = create_valid_tgz(
        fw_dir / "juniper" / "ex3400" / hop34.train / hop34.package_filename, "arm-32"
    )
    create_valid_tgz(fw_dir / "juniper" / "ex4400" / hop44.train / hop44.package_filename, "x86-64")
    rel_copy = tmp_path / "releases.yml"
    rel_copy.write_text(
        RELEASES_YML.read_text(encoding="utf-8").replace(hop34.checksum, md5_34),
        encoding="utf-8",
    )

    monkeypatch.setattr(cli_mod, "load_credentials", lambda *a, **k: [])
    monkeypatch.setattr(
        cli_mod,
        "build_topology_graph",
        lambda sws, origin=None: build_topology_graph(sws, origin=origin or TEST_ORIGIN),
    )

    runner = CliRunner()

    # 1. EX3400: first run `--fix` alone leaves storage below floor -> stays READY / needs-remediation (NOT REPLACE_RECOMMENDED)
    manifest_1 = tmp_path / "inv_purge.json"
    sw_1 = _make_sw("PURGE_EX3400", "ex3400-48p", "23.2R2-S3")
    save_inventory([sw_1], manifest_1)
    tr_1 = StatefulRemediationTransport(
        sw_1.hostname,
        sw_1.model,
        sw_1.serial_number,
        sw_1.current_version,
        free_storage_mb=150,
        cleanup_reclaim_mb=50,  # 200 MB < 250 MB floor
        pkg_purge_reclaim_mb=200,  # 400 MB >= 250 MB floor
    )
    monkeypatch.setattr(cli_mod, "_make_transport_factory", lambda creds: lambda _sw: tr_1)

    ev_1 = tmp_path / "ev_purge"
    base_args_1 = [
        "precheck",
        "--manifest",
        str(manifest_1),
        "--releases",
        str(rel_copy),
        "--firmware-dir",
        str(fw_dir),
        "--evidence-dir",
        str(ev_1),
        "--config-dir",
        str(tmp_path / "cfg_purge"),
        "--skip-release-notes-gate",
        "--allow-unverified-checksums",
        "--fix",
    ]
    res_no_purge = runner.invoke(cli_mod.main, base_args_1)
    assert res_no_purge.exit_code != 0
    mid_sw = load_inventory(manifest_1)[0]
    assert mid_sw.state == SwitchState.READY  # NOT quarantined as REPLACE_RECOMMENDED
    assert mid_sw.triage_verdict == TriageVerdict.NEEDS_REMEDIATION.value
    assert not any("pkg " in c for c in tr_1.commands_executed)

    # Re-run with `--fix --purge-previous-pkg` without reset-state -> runs pkg purge and recovers to ELIGIBLE
    res_purge = runner.invoke(cli_mod.main, [*base_args_1, "--purge-previous-pkg"])
    assert res_purge.exit_code == 0, res_purge.output
    assert 'start shell command "pkg setop rm previous"' in tr_1.commands_executed
    assert 'start shell command "pkg delete old"' in tr_1.commands_executed
    assert (ev_1 / "SITE" / "precheck" / sw_1.hostname / "pkg_purge_previous.txt").is_file()
    final_sw = load_inventory(manifest_1)[0]
    assert final_sw.triage_verdict == TriageVerdict.ELIGIBLE.value
    assert final_sw.triage_reasons == []
    assert final_sw.state == SwitchState.READY
    assert final_sw.free_storage_mb == 400

    # 2. EX3400 where standard cleanup already reaches floor -> skips pkg purge commands
    manifest_2 = tmp_path / "inv_enough.json"
    sw_2 = _make_sw("ENOUGH_EX3400", "ex3400-48p", "23.2R2-S3")
    save_inventory([sw_2], manifest_2)
    tr_2 = StatefulRemediationTransport(
        sw_2.hostname,
        sw_2.model,
        sw_2.serial_number,
        sw_2.current_version,
        free_storage_mb=150,
        cleanup_reclaim_mb=200,  # 350 MB >= 250 MB floor already met
        pkg_purge_reclaim_mb=200,
    )
    monkeypatch.setattr(cli_mod, "_make_transport_factory", lambda creds: lambda _sw: tr_2)
    res_enough = runner.invoke(
        cli_mod.main,
        [
            "precheck",
            "--manifest",
            str(manifest_2),
            "--releases",
            str(rel_copy),
            "--firmware-dir",
            str(fw_dir),
            "--evidence-dir",
            str(tmp_path / "ev_enough"),
            "--config-dir",
            str(tmp_path / "cfg_enough"),
            "--skip-release-notes-gate",
            "--allow-unverified-checksums",
            "--fix",
            "--purge-previous-pkg",
        ],
    )
    assert res_enough.exit_code == 0, res_enough.output
    assert not any("pkg " in c for c in tr_2.commands_executed)

    # 3. Non-EX2300/EX3400 platform (EX4400) -> skips pkg purge commands even below floor
    manifest_3 = tmp_path / "inv_ex4400.json"
    sw_3 = _make_sw("SKIP_EX4400", "ex4400-48p", "22.4R3-S7")
    save_inventory([sw_3], manifest_3)
    tr_3 = StatefulRemediationTransport(
        sw_3.hostname,
        sw_3.model,
        sw_3.serial_number,
        sw_3.current_version,
        pkg_arch_tag="junos-ex-4400",
        free_storage_mb=400,
        cleanup_reclaim_mb=0,
        pkg_purge_reclaim_mb=500,
    )
    monkeypatch.setattr(cli_mod, "_make_transport_factory", lambda creds: lambda _sw: tr_3)
    res_ex44 = runner.invoke(
        cli_mod.main,
        [
            "precheck",
            "--manifest",
            str(manifest_3),
            "--releases",
            str(RELEASES_YML),
            "--firmware-dir",
            str(fw_dir),
            "--evidence-dir",
            str(tmp_path / "ev_ex44"),
            "--config-dir",
            str(tmp_path / "cfg_ex44"),
            "--skip-release-notes-gate",
            "--allow-unverified-checksums",
            "--fix",
            "--purge-previous-pkg",
        ],
    )
    assert res_ex44.exit_code != 0
    assert not any("pkg " in c for c in tr_3.commands_executed)


def test_precheck_fix_with_aaa_only_ssh_gate_applies_safe_fixes_but_keeps_lockout_block(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Scenario (f): precheck --fix still remediates triage while preserving local_ssh_fallback block."""
    from click.testing import CliRunner

    import junos_upgrader.cli as cli_mod
    from junos_upgrader.inventory import load_inventory, save_inventory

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

    aaa_only_cfg = (
        "set system authentication-order [ radius password ]\n"
        "set system login user remote class super-user\n"
        "set system services ssh root-login deny\n"
    )
    manifest = tmp_path / "inv_aaa.json"
    sw = _make_sw("AAA_FIX_SW", "ex3400-48p", "23.2R2-S3")
    save_inventory([sw], manifest)

    tr = StatefulRemediationTransport(
        sw.hostname,
        sw.model,
        sw.serial_number,
        sw.current_version,
        free_storage_mb=150,
        cleanup_reclaim_mb=250,
        config_set_extra=aaa_only_cfg,
        sys_alarms=(
            "1 alarms currently active\n"
            "2026-07-31 03:48:14 PDT  Minor  Rescue configuration is not set"
        ),
    )

    monkeypatch.setattr(cli_mod, "load_credentials", lambda *a, **k: [])
    monkeypatch.setattr(
        cli_mod,
        "build_topology_graph",
        lambda sws, origin=None: build_topology_graph(sws, origin=origin or TEST_ORIGIN),
    )
    monkeypatch.setattr(cli_mod, "_make_transport_factory", lambda creds: lambda _sw: tr)

    runner = CliRunner()
    base_args = [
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
        "--skip-release-notes-gate",
        "--allow-unverified-checksums",
        "--fix",
    ]

    # Without --allow-aaa-only-ssh: safe triage fixes run, but local_ssh_fallback hard-stop still fails
    res_blk = runner.invoke(cli_mod.main, base_args)
    assert res_blk.exit_code != 0
    assert "request system configuration rescue save" in tr.commands_executed
    assert "request system storage cleanup no-confirm" in tr.commands_executed
    reloaded = load_inventory(manifest)[0]
    assert reloaded.triage_verdict == TriageVerdict.ELIGIBLE.value
    assert reloaded.triage_reasons == []
    assert "aaa" in reloaded.last_error.lower() or "ssh" in reloaded.last_error.lower()

    # With --allow-aaa-only-ssh: passes with WARN
    res_ok = runner.invoke(cli_mod.main, [*base_args, "--allow-aaa-only-ssh"])
    assert res_ok.exit_code == 0, res_ok.output
    assert "WARN" in res_ok.output
    reloaded_ok = load_inventory(manifest)[0]
    assert reloaded_ok.state == SwitchState.READY
    assert reloaded_ok.last_error == ""


def test_precheck_fix_order_live_alarms_and_explicit_fallback_user_approval(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from click.testing import CliRunner
    from conftest import create_valid_tgz

    import junos_upgrader.cli as cli_mod
    from junos_upgrader.inventory import load_inventory, save_inventory
    from junos_upgrader.junos_client import parse_ssh_public_key, validate_fallback_username

    # Username & SSH key validation
    assert validate_fallback_username("localadmin") == "localadmin"
    for bad in ("root", "ROOT", "bad;user", "../x", ""):
        with pytest.raises(ValueError):
            validate_fallback_username(bad)
    ktype, kclean = parse_ssh_public_key("ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAITestKey user@host\n")
    assert ktype == "ssh-ed25519" and kclean == "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAITestKey"

    _, policies, _ = load_release_catalog(RELEASES_YML)
    pol = match_platform_policy("ex3400-48p", policies)
    assert pol is not None
    hop = pol.hops[-1]
    fw_dir = tmp_path / "fw"
    _, md5_hex, _ = create_valid_tgz(
        fw_dir / "juniper" / "ex3400" / hop.train / hop.package_filename
    )
    rel_copy = tmp_path / "approved-releases.yml"
    rel_text = RELEASES_YML.read_text(encoding="utf-8")
    rel_text = rel_text.replace(hop.checksum, md5_hex)
    rel_text = rel_text.replace("REPLACE_WITH_JUNIPER_MD5", md5_hex)
    rel_text = rel_text.replace("release_notes_reviewed: false", "release_notes_reviewed: true")
    rel_copy.write_text(rel_text, encoding="utf-8")

    sw = _make_sw("AAA_FIX_SW", "ex3400-48p", "23.2R2-S3")
    manifest = tmp_path / "site-inventory.json"
    save_inventory([sw], manifest)

    # Pre-seed a STALE show_system_alarms.txt saying "No alarms currently active"
    ev_dir = tmp_path / "ev"
    stale_ev = ev_dir / sw.site / "precheck" / sw.hostname
    stale_ev.mkdir(parents=True)
    (stale_ev / "show_system_alarms.txt").write_text(
        "No alarms currently active\n", encoding="utf-8"
    )

    pub_key_file = tmp_path / "fallback.pub"
    pub_key_file.write_text(
        "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAITestKey netops@host\n", encoding="utf-8"
    )

    tr = FakeJunosTransport(
        sw.hostname,
        sw.model,
        sw.serial_number,
        sw.current_version,
        free_storage_mb=450,
        sys_alarms=(
            "1 alarms currently active\n"
            "2026-07-31 03:48:14 PDT  Minor  Rescue configuration is not set"
        ),
        config_set_extra=(
            "set system authentication-order radius\nset system login user remote class super-user"
        ),
    )
    monkeypatch.setattr(cli_mod, "_make_transport_factory", lambda _creds: lambda _sw: tr)

    runner = CliRunner()
    common = [
        "precheck",
        "--manifest",
        str(manifest),
        "--releases",
        str(rel_copy),
        "--firmware-dir",
        str(fw_dir),
        "--evidence-dir",
        str(ev_dir),
        "--config-dir",
        str(tmp_path / "cfg"),
        "--username",
        "netops",
        "--password",
        "valid-pw",
    ]

    # 1. --create-fallback-user requires --fix
    res_nofix = runner.invoke(
        cli_mod.main,
        [*common, "--create-fallback-user", "localadmin", "--fallback-ssh-key", str(pub_key_file)],
    )
    assert res_nofix.exit_code != 0
    assert "--create-fallback-user requires --fix" in res_nofix.output

    # 2. Declining interactive confirmation aborts cleanly without touching switch
    res_decline = runner.invoke(
        cli_mod.main,
        [
            *common,
            "--fix",
            "--create-fallback-user",
            "localadmin",
            "--fallback-ssh-key",
            str(pub_key_file),
        ],
        input="n\n",
    )
    assert res_decline.exit_code != 0
    assert "not approved" in res_decline.output.lower()
    assert tr.commands_executed == []

    # 3. Approving interactively creates fallback user, cleans storage BEFORE rescue save,
    #    ignores stale show_system_alarms.txt, and transitions AAA-only switch to PASS!
    res_approve = runner.invoke(
        cli_mod.main,
        [
            *common,
            "--fix",
            "--create-fallback-user",
            "localadmin",
            "--fallback-ssh-key",
            str(pub_key_file),
        ],
        input="y\n",
    )
    assert res_approve.exit_code == 0, res_approve.output
    assert "PASS" in res_approve.output
    assert "configure_local_fallback_user:localadmin" in tr.commands_executed
    cleanup_idx = tr.commands_executed.index("request system storage cleanup no-confirm")
    rescue_idx = tr.commands_executed.index("request system configuration rescue save")
    assert cleanup_idx < rescue_idx
    reloaded = load_inventory(manifest)[0]
    assert reloaded.state == SwitchState.READY
    assert reloaded.last_error == ""


def test_discover_live_targets_progress_callback(tmp_path: Path, monkeypatch) -> None:
    """discover_live_targets emits reassuring live progress milestones across mixed hosts."""
    import junos_upgrader.inventory as inv_mod
    from junos_upgrader.junos_client import CredentialSet

    monkeypatch.setattr(inv_mod, "_tcp_ssh_open", lambda host, _port, _t: host != "192.0.2.99")

    def _fake_probe_detailed(
        host: str, _creds, site: str, *, port: int = 22
    ) -> tuple[SwitchRecord | None, str]:
        if host == "192.0.2.10":
            return _make_sw("SW_LAB_01", "ex3400-48p", "23.2R2-S3", ip=host), "junos"
        if host == "192.0.2.11":
            return _make_sw("FW_LAB_01", "srx300", "23.4R2-S3", ip=host), "junos"
        if host == "192.0.2.12":
            return None, "auth_failed"
        if host == "192.0.2.20":
            return None, "non_junos"
        return None, "unreachable"

    monkeypatch.setattr(inv_mod, "_probe_single_switch_detailed", _fake_probe_detailed)

    events: list[str] = []
    out_manifest = tmp_path / "site-inventory.json"
    records = inv_mod.discover_live_targets(
        ["192.0.2.10", "192.0.2.11", "192.0.2.12", "192.0.2.20", "192.0.2.21", "192.0.2.99"],
        [CredentialSet(username="netops", password="pw")],
        RELEASES_YML,
        out_manifest,
        site_name="LAB",
        progress_cb=events.append,
    )
    assert len(records) == 2
    joined = "\n".join(events)
    assert "Crawling 6 target(s)" in joined
    assert "Found 5 host(s) with SSH open" in joined
    assert "Found Junos switch: SW_LAB_01 (192.0.2.10)" in joined
    assert "Found Juniper device (no switch upgrade policy): FW_LAB_01 (192.0.2.11)" in joined
    assert "Probed 5/5 SSH host(s) (2 Junos, 1 auth failed, 1 non-Junos, 1 timeout/err)" in joined
    assert "Auth failed on 1 SSH host(s): 192.0.2.12" in joined
    assert "Building topology graph & saving 2 switch(es)" in joined

    # Larger target sweep emits periodic TCP crawl heartbeats
    big_events: list[str] = []
    inv_mod.discover_live_targets(
        [f"192.0.2.{i}" for i in range(1, 71)],
        [CredentialSet(username="netops", password="pw")],
        RELEASES_YML,
        tmp_path / "big-inventory.json",
        site_name="LAB",
        progress_cb=big_events.append,
    )
    assert any("Crawled 32/70 target(s)" in e for e in big_events)


def test_probe_single_switch_detailed_mixed_environment(monkeypatch) -> None:
    """_probe_single_switch_detailed classifies auth_failed, non_junos, and unreachable cleanly."""
    from netmiko import NetmikoAuthenticationException

    import junos_upgrader.inventory as inv_mod
    from junos_upgrader.junos_client import CredentialSet

    class _MixedTransport:
        def __init__(self, host: str, credentials, port: int = 22) -> None:
            self.host = host
            self.disconnected = False

        def connect(self) -> None:
            if self.host == "192.0.2.1":
                raise NetmikoAuthenticationException("bad password")
            if self.host == "192.0.2.2":
                raise RuntimeError("Non-Junos SSH peer on 192.0.2.2:22: bad command name")
            if self.host == "192.0.2.4":
                raise TimeoutError("timed out")

        def run_command(self, cmd: str) -> str:
            # 192.0.2.3 simulates a Linux/bash peer where `set cli screen-length 0` silently succeeded
            return f"bash: {cmd.split()[0]}: command not found"

        def disconnect(self) -> None:
            self.disconnected = True

    monkeypatch.setattr(inv_mod, "NetmikoJunosTransport", _MixedTransport)
    creds = [CredentialSet(username="netops", password="pw")]

    assert inv_mod._probe_single_switch_detailed("192.0.2.1", creds, "LAB") == (None, "auth_failed")
    assert inv_mod._probe_single_switch_detailed("192.0.2.2", creds, "LAB") == (None, "non_junos")
    assert inv_mod._probe_single_switch_detailed("192.0.2.3", creds, "LAB") == (None, "non_junos")
    assert inv_mod._probe_single_switch_detailed("192.0.2.4", creds, "LAB") == (None, "unreachable")


def test_upgrade_single_switch_progress_callback(tmp_path: Path) -> None:
    """upgrade_single_switch emits stage-by-stage progress messages for operators."""
    base_url, policies, exclusions = load_release_catalog(RELEASES_YML)
    pol = match_platform_policy("ex3400-48p", policies)
    assert pol is not None
    hop = compute_remaining_hops("23.2R2-S3", pol)[0]

    fw_dir = tmp_path / "fw"
    pkg_path = fw_dir / "juniper" / "ex3400" / hop.train / hop.package_filename
    _, md5_hex, _ = create_valid_tgz(pkg_path, comment="arm-32")
    hop.checksum = md5_hex

    sw = _make_sw("SW_PROG_01", "ex3400-48p", "23.2R2-S3")
    tr = FakeJunosTransport(
        sw.hostname,
        sw.model,
        sw.serial_number,
        sw.current_version,
        checksums_by_filename={hop.package_filename: md5_hex},
    )
    events: list[str] = []
    opts = UpgradeOptions(
        firmware_base_url=base_url,
        firmware_dir=fw_dir,
        evidence_root=tmp_path / "ev",
        config_root=tmp_path / "cfg",
        manifest_path=tmp_path / "manifest.json",
        change_number="CHG_PROG",
        operator="netops",
        transfer_mode="scp",
        require_release_notes=False,
        allow_unverified_checksums=True,
        reboot_poll_interval=0.0,
        reboot_wait_down_seconds=0.0,
        post_settle_seconds=0.0,
        reconnect_timeout_seconds=0.0,
        progress_cb=events.append,
    )
    res = upgrade_single_switch(sw, pol, exclusions, policies, tr, opts)
    assert res.state == SwitchState.COMPLETED
    joined = "\n".join(events)
    assert "[SW_PROG_01] Connecting over SSH" in joined
    assert "[SW_PROG_01] Running pre-upgrade" in joined
    assert "[SW_PROG_01] Transferring " in joined
    assert "[SW_PROG_01] Installing " in joined
    assert "[SW_PROG_01] Switch rebooting" in joined
    assert "[SW_PROG_01] Capturing post-upgrade telemetry" in joined
    assert f"[SW_PROG_01] Hop {hop.target_version} validated" in joined


def test_netmiko_transport_rejects_non_junos_peer(monkeypatch) -> None:
    """NetmikoJunosTransport.connect() aborts cleanly on non-Junos CLI error responses."""
    import netmiko

    from junos_upgrader.junos_client import CredentialSet, NetmikoJunosTransport

    disconnected = {"called": False}

    class _FakeMikroTikConn:
        def send_command(self, _cmd: str, **_kwargs) -> str:
            return "bad command name set (line 1 column 1)"

        def disconnect(self) -> None:
            disconnected["called"] = True

    monkeypatch.setattr(netmiko, "ConnectHandler", lambda **_kwargs: _FakeMikroTikConn())
    transport = NetmikoJunosTransport(
        "192.0.2.1",
        [CredentialSet(username="admin", password="pw")],
    )
    with pytest.raises(RuntimeError, match="Non-Junos SSH peer"):
        transport.connect()
    assert disconnected["called"] is True
    assert transport._conn is None


def test_netmiko_transport_recovers_from_freebsd_csh_prompt(monkeypatch) -> None:
    """root login landing in FreeBSD csh (`%` prompt) enters `cli` instead of false non-Junos skip."""
    import netmiko

    from junos_upgrader.junos_client import CredentialSet, NetmikoJunosTransport

    cmds: list[str] = []

    class _FakeCshJunosConn:
        def __init__(self) -> None:
            self.in_cli = False

        def find_prompt(self) -> str:
            return "root@desktop-switch> " if self.in_cli else "root@desktop-switch:RE:0% "

        def send_command(self, cmd: str, **_kwargs) -> str:
            cmds.append(cmd)
            if cmd == "cli":
                self.in_cli = True
                return "{master:0}\n"
            if cmd == "set cli screen-length 0" and not self.in_cli:
                return "set: Syntax Error."
            return "Screen length set to 0"

        def disconnect(self) -> None:
            pass

    monkeypatch.setattr(netmiko, "ConnectHandler", lambda **_kwargs: _FakeCshJunosConn())
    transport = NetmikoJunosTransport(
        "192.0.2.3",
        [CredentialSet(username="root", password="pw")],
    )
    transport.connect()
    assert "cli" in cmds
    assert cmds.count("set cli screen-length 0") == 2
    assert "set cli screen-width 511" in cmds
    assert transport.connected_username == "root"


def test_checks_multi_re_scan_case_insensitive_serial_and_simultaneous_benign_alarms(
    tmp_path: Path,
) -> None:
    """Verify multi-RE JSON scanning, case-insensitive serial, and simultaneous benign alarms."""
    from junos_upgrader.checks import (
        _extract_json_section,
        evaluate_hardware_and_fs_triage,
        run_prechecks,
    )

    # 1. _extract_json_section scans past items[0] when items[0] lacks the section
    multi_re_data = {
        "multi-routing-engine-results": [
            {
                "multi-routing-engine-item": [
                    {"re-name": [{"data": "fpc0"}]},
                    {
                        "re-name": [{"data": "fpc1"}],
                        "software-information": [{"host-name": [{"data": "vc-sw"}]}],
                    },
                ]
            }
        ]
    }
    assert _extract_json_section(multi_re_data, "software-information") == {
        "host-name": [{"data": "vc-sw"}]
    }

    _, policies, _ = load_release_catalog(RELEASES_YML)
    pol = match_platform_policy("ex3400-48p", policies)
    assert pol is not None
    hop = pol.hops[-1]

    # 2. Simultaneous benign minor alarms (/var usage + rescue unset) -> NEEDS_REMEDIATION, not hard_stop
    sw = _make_sw("MULTI_ALARM_SW", "ex3400-48p", "23.2R2-S3")
    tr = FakeJunosTransport(
        hostname=sw.hostname,
        model=sw.model,
        serial_number=sw.serial_number.lower(),  # lowercase serial in manifest vs uppercase in hw_out
        running_version=sw.current_version,
        sys_alarms=(
            "2 alarms currently active\n"
            "Alarm time               Class  Description\n"
            "2026-12-01 10:00:00 UTC  Minor  /var partition usage is high\n"
            "2026-12-01 10:00:00 UTC  Minor  Rescue configuration is not set\n"
        ),
        chas_alarms="No alarms currently active",
    )
    verdict, checks = evaluate_hardware_and_fs_triage(
        tr, sw, pol, tmp_path / "ev_multi", tmp_path / "cfg_multi"
    )
    assert verdict == TriageVerdict.NEEDS_REMEDIATION
    assert all(c.passed for c in checks if c.hard_stop)

    # 3. Case-insensitive serial match in run_prechecks
    fw_dir = tmp_path / "fw"
    pkg_path = fw_dir / "juniper" / "ex3400" / hop.train / hop.package_filename
    create_valid_tgz(pkg_path, comment="arm-32")
    pre_checks = run_prechecks(
        tr,
        sw,
        pol,
        hop,
        tmp_path / "ev_pre",
        tmp_path / "cfg_pre",
        local_pkg_file=pkg_path,
        require_release_notes=False,
    )
    id_chk = [c for c in pre_checks if c.name == "identity_and_version"][0]
    assert id_chk.passed is True

    # 4. Empty show chassis environment fails closed as REPLACE_RECOMMENDED
    sw_empty_env = _make_sw("EMPTY_ENV_SW", "ex3400-48p", "23.2R2-S3")
    tr_empty_env = FakeJunosTransport(
        hostname=sw_empty_env.hostname,
        model=sw_empty_env.model,
        serial_number=sw_empty_env.serial_number,
        running_version=sw_empty_env.current_version,
        chassis_env="",
        sys_alarms="No alarms currently active",
        chas_alarms="No alarms currently active",
    )
    verdict_empty, _ = evaluate_hardware_and_fs_triage(
        tr_empty_env, sw_empty_env, pol, tmp_path / "ev_empty", tmp_path / "cfg_empty"
    )
    assert verdict_empty == TriageVerdict.REPLACE_RECOMMENDED


def test_transfer_external_http_priority_and_broken_pipe_handling(
    tmp_path: Path,
) -> None:
    """Verify external-http overrides local server and BrokenPipeError does not send_error."""
    import http.client

    from junos_upgrader.transfer import UnifiedFirmwareServer, stage_or_stream_package

    _, policies, _ = load_release_catalog(RELEASES_YML)
    pol = match_platform_policy("ex3400-48p", policies)
    assert pol is not None
    hop = pol.hops[-1]

    fw_dir = tmp_path / "fw"
    pkg_path = fw_dir / "juniper" / "ex3400" / hop.train / hop.package_filename
    create_valid_tgz(pkg_path, comment="arm-32")

    sw = _make_sw("EXT_HTTP_SW", "ex3400-48p", "23.2R2-S3")
    tr = FakeJunosTransport(sw.hostname, sw.model, sw.serial_number, sw.current_version)
    srv = UnifiedFirmwareServer(firmware_dir=fw_dir, bind_host="127.0.0.1", port=0)
    srv.start()
    try:
        outcome = stage_or_stream_package(
            transport=tr,
            switch=sw,
            policy=pol,
            hop=hop,
            firmware_dir=fw_dir,
            server=srv,
            external_base_url="https://198.51.100.50/repo",
            transfer_mode="external-http",
        )
        assert any(
            cmd.startswith("file copy https://198.51.100.50/repo/") for cmd in tr.commands_executed
        )
        assert outcome.remote_staged_path == f"/var/tmp/{hop.package_filename}"

        # Simulate client disconnect mid-stream (aborted GET after HTTP 200 headers)
        url = srv.build_http_url("127.0.0.1", f"juniper/ex3400/{hop.train}/{hop.package_filename}")
        path = "/" + url.split("://", 1)[1].split("/", 1)[1]
        conn = http.client.HTTPConnection("127.0.0.1", srv.port, timeout=3)
        conn.request("GET", path)
        resp = conn.getresponse()
        assert resp.status == 200
        resp.read(16)
        conn.close()
    finally:
        srv.stop()


def test_orchestrator_post_backup_failure_does_not_skew_version(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """If post-upgrade backup_and_recovery raises, current_version and hop_history must not advance."""
    import junos_upgrader.drivers.junos as junos_drv_mod

    _, policies, exclusions = load_release_catalog(RELEASES_YML)
    pol = match_platform_policy("ex3400-48p", policies)
    assert pol is not None
    hop = pol.hops[-1]

    fw_dir = tmp_path / "fw"
    pkg_path = fw_dir / "juniper" / "ex3400" / hop.train / hop.package_filename
    _, md5_hex, _ = create_valid_tgz(pkg_path, comment="arm-32")

    sw = _make_sw("BACKUP_FAIL_SW", "ex3400-48p", "23.2R2-S3")
    tr = FakeJunosTransport(
        sw.hostname,
        sw.model,
        sw.serial_number,
        sw.current_version,
        checksums_by_filename={hop.package_filename: md5_hex},
    )

    orig_backup = junos_drv_mod.JunosSwitchDriver.backup_and_recovery
    call_count = 0

    def _fail_post_backup(self, *args, **kwargs):
        nonlocal call_count
        call_count += 1
        if kwargs.get("save_rescue") is True and call_count >= 2:
            raise OSError("disk full saving post-upgrade backup")
        return orig_backup(self, *args, **kwargs)

    monkeypatch.setattr(junos_drv_mod.JunosSwitchDriver, "backup_and_recovery", _fail_post_backup)
    opts = UpgradeOptions(
        firmware_base_url="http://127.0.0.1:1/fw",
        firmware_dir=fw_dir,
        evidence_root=tmp_path / "ev",
        config_root=tmp_path / "cfg",
        manifest_path=tmp_path / "manifest.json",
        change_number="CHG_BK",
        operator="netops",
        transfer_mode="scp",
        require_release_notes=False,
        reboot_poll_interval=0.0,
        reboot_wait_down_seconds=0.0,
        post_settle_seconds=0.0,
        reconnect_timeout_seconds=0.0,
    )
    res = upgrade_single_switch(sw, pol, exclusions, policies, tr, opts)
    assert res.state == SwitchState.FAILED
    assert res.current_version == "23.2R2-S3"
    assert res.hop_history == []


def test_run_interactive_yes_swallows_netmiko_read_timeout_when_allow_disconnect_true() -> None:
    """Netmiko 4.3+ raises ReadTimeout (not NetmikoTimeoutException) when reboot drops the prompt."""
    from netmiko import ReadTimeout

    from junos_upgrader.junos_client import CredentialSet, NetmikoJunosTransport

    class _RebootDropConn:
        def send_command(self, cmd: str, **_kwargs) -> str:
            if cmd == "request system reboot":
                return "Reboot the system ? [yes,no] (no) "
            if cmd == "yes":
                raise ReadTimeout("Pattern not detected after reboot disconnect")
            return ""

    tr = NetmikoJunosTransport("192.0.2.10", [CredentialSet("admin", "pw")])
    tr._conn = _RebootDropConn()
    out = tr.run_interactive_yes("request system reboot", read_timeout=5, allow_disconnect=True)
    assert "Reboot the system ?" in out

    with pytest.raises(ReadTimeout):
        tr.run_interactive_yes("request system reboot", read_timeout=5, allow_disconnect=False)


def test_junos_client_configure_fallback_user_and_password_redaction() -> None:
    """Cover configure_local_fallback_user happy paths, commit check rollback, and secret redaction."""
    from junos_upgrader.junos_client import CredentialSet, NetmikoJunosTransport

    class _MockCfgConn:
        def __init__(self, *, commit_check_ok: bool = True, raise_with_pw: str = "") -> None:
            self.commit_check_ok = commit_check_ok
            self.raise_with_pw = raise_with_pw
            self.cmds: list[str] = []
            self.exited = False

        def config_mode(self, config_command: str = "configure") -> str:
            self.cmds.append(config_command)
            return "Entering configuration mode\n[edit]\n"

        def exit_config_mode(self) -> str:
            self.exited = True
            return "Exiting configuration mode\n"

        def send_command(self, cmd: str, **_kwargs) -> str:
            self.cmds.append(cmd)
            if self.raise_with_pw and cmd == self.raise_with_pw:
                raise RuntimeError(f"failed sending secret {self.raise_with_pw}")
            if cmd == "commit check":
                return (
                    "configuration check succeeds"
                    if self.commit_check_ok
                    else "error: configuration check-out failed"
                )
            if cmd.startswith("commit comment"):
                return "commit complete"
            return ""

    tr = NetmikoJunosTransport("192.0.2.10", [CredentialSet("admin", "pw")])

    # 1. Password happy path
    c1 = _MockCfgConn(commit_check_ok=True)
    tr._conn = c1
    ok1, msg1 = tr.configure_local_fallback_user("fb_user", password="MySecret#2026")
    assert ok1 is True
    assert "fb_user" in msg1
    assert c1.exited is True

    # 2. SSH public key happy path
    c2 = _MockCfgConn(commit_check_ok=True)
    tr._conn = c2
    ok2, _ = tr.configure_local_fallback_user(
        "fb_key", ssh_public_key="ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAITestKey comment"
    )
    assert ok2 is True
    assert any("authentication ssh-ed25519" in c for c in c2.cmds)

    # 3. commit check failure triggers rollback 0
    c3 = _MockCfgConn(commit_check_ok=False)
    tr._conn = c3
    ok3, msg3 = tr.configure_local_fallback_user("fb_fail", password="MySecret#2026")
    assert ok3 is False
    assert "rolled back" in msg3
    assert "rollback 0" in c3.cmds

    # 4. Exception containing password is redacted
    c4 = _MockCfgConn(raise_with_pw="SuperSecretPw!99")
    tr._conn = c4
    ok4, msg4 = tr.configure_local_fallback_user("fb_err", password="SuperSecretPw!99")
    assert ok4 is False
    assert "SuperSecretPw!99" not in msg4
    assert "<redacted>" in msg4


def test_verify_staged_checksum_rejects_nested_subpath_and_scan_under_contents(
    tmp_path: Path,
) -> None:
    """Verify nested /var/tmp/sub/pkg.tgz is rejected and scan_dir under contents/ still scans."""
    from junos_upgrader.drivers.junos import JunosSwitchDriver
    from junos_upgrader.firmware_fetcher import scan_and_ingest_directory

    drv = JunosSwitchDriver()
    tr = FakeJunosTransport("SW", "ex3400-48p", "SN1", "23.4R2-S8")
    ok, msg = drv.verify_staged_checksum(
        tr, "/var/tmp/sub/junos-arm-32-23.4R2-S8.tgz", "md5", "a" * 32
    )
    assert ok is False
    assert "direct file" in msg

    scan_root = tmp_path / "contents" / "drop"
    fw_dir = tmp_path / "fw"
    _, md5_hex, _ = create_valid_tgz(scan_root / "junos-arm-32-23.4R2-S8.tgz", comment="arm-32")
    _, policies, _ = load_release_catalog(RELEASES_YML)
    rel_copy = tmp_path / "approved-releases.yml"
    rel_copy.write_text(RELEASES_YML.read_text(encoding="utf-8"), encoding="utf-8")
    ingested = scan_and_ingest_directory(
        scan_root, fw_dir, rel_copy, policies, update_manifest=False
    )
    assert len(ingested) == 1
    assert ingested[0]["md5"] == md5_hex


def test_windows_portability_helpers_and_ssh_agent_fallback(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    """Verify Windows UTF-8 console setup, idle sleep guard, and win32 ssh-agent fallback."""
    import sys
    import types

    import netmiko
    from netmiko import NetmikoAuthenticationException

    import junos_upgrader.cli as cli_mod
    import junos_upgrader.junos_client as jc_mod

    # 1. _configure_utf8_console calls reconfigure(encoding="utf-8", errors="replace")
    calls: list[tuple[str, str]] = []

    class _FakeStream:
        def reconfigure(self, *, encoding: str, errors: str) -> None:
            calls.append((encoding, errors))

    monkeypatch.setattr(sys, "stdout", _FakeStream())
    monkeypatch.setattr(sys, "stderr", _FakeStream())
    cli_mod._configure_utf8_console()
    assert calls == [("utf-8", "replace"), ("utf-8", "replace")]

    # 2. _prevent_windows_sleep invokes SetThreadExecutionState on win32 and restores in finally
    exec_states: list[int] = []
    fake_kernel32 = types.SimpleNamespace(
        SetThreadExecutionState=lambda state: exec_states.append(state)
    )
    fake_ctypes = types.SimpleNamespace(windll=types.SimpleNamespace(kernel32=fake_kernel32))
    monkeypatch.setitem(sys.modules, "ctypes", fake_ctypes)
    monkeypatch.setattr(cli_mod.sys, "platform", "win32")
    with cli_mod._prevent_windows_sleep():
        assert exec_states == [0x80000001]
    assert exec_states == [0x80000001, 0x80000000]

    # 3. NetmikoJunosTransport encrypted-key fallback activates on win32 even without SSH_AUTH_SOCK
    monkeypatch.delenv("SSH_AUTH_SOCK", raising=False)
    monkeypatch.setattr(jc_mod.sys, "platform", "win32")
    connect_calls: list[dict[str, object]] = []

    class _FakeConn:
        def find_prompt(self) -> str:
            return "admin@sw> "

        def send_command(self, *_a, **_kw) -> str:
            return "Screen length set to 0"

        def disconnect(self) -> None:
            pass

    def _fake_connect(**kwargs):
        connect_calls.append(kwargs)
        if kwargs.get("use_keys"):
            raise NetmikoAuthenticationException("Private key file is encrypted")
        return _FakeConn()

    monkeypatch.setattr(netmiko, "ConnectHandler", _fake_connect)
    fake_key = tmp_path / "id_ed25519"
    fake_key.write_text("ENCRYPTED-TEST-KEY-PLACEHOLDER\n", encoding="utf-8")
    tr = jc_mod.NetmikoJunosTransport(
        "192.0.2.10", [jc_mod.CredentialSet("admin", key_file=str(fake_key))]
    )
    tr.connect()
    assert len(connect_calls) == 2
    assert connect_calls[1]["allow_agent"] is True
    tr.disconnect()


def test_historical_commit_confirmed_does_not_fail_clean_commit_state(tmp_path: Path) -> None:
    """Historical `commit confirmed` entries (commits 1..N) must not trigger clean_commit_state."""
    from junos_upgrader.checks import run_prechecks

    _, policies, _ = load_release_catalog(RELEASES_YML)
    pol = match_platform_policy("ex3400-48p", policies)
    assert pol is not None
    hop = pol.hops[0]
    sw = _make_sw("HIST_COMMIT_SW", "ex3400-48p", "18.1R3-S4.2")

    class _HistoricalCommitTransport(FakeJunosTransport):
        def __init__(self, commit_output: str) -> None:
            super().__init__(sw.hostname, sw.model, sw.serial_number, sw.current_version)
            self._commit_output = commit_output

        def run_command(self, command: str, read_timeout: int = 60) -> str:
            if command.strip() == "show system commit":
                return self._commit_output
            return super().run_command(command, read_timeout=read_timeout)

    # 1. Clean commit 0 with historical `commit confirmed` in entry 3 -> PASS
    hist_out = (
        "0   2026-12-14 16:06:02 PST by root via cli\n"
        "1   2025-04-28 16:26:55 PDT by netops via cli\n"
        "2   2019-07-31 10:03:29 PDT by root via other\n"
        "3   2019-07-31 09:52:57 PDT by netops via cli commit confirmed, rollback in 10mins\n"
    )
    tr_ok = _HistoricalCommitTransport(hist_out)
    checks_ok = run_prechecks(
        transport=tr_ok,
        switch=sw,
        policy=pol,
        hop=hop,
        evidence_dir=tmp_path / "ev_ok",
        config_root=tmp_path / "cfg_ok",
        require_release_notes=False,
        allow_unverified_checksums=True,
    )
    c_map_ok = {c.name: c for c in checks_ok}
    assert c_map_ok["clean_commit_state"].passed is True

    # 2. Active `commit confirmed` on commit 0 -> FAIL
    active_out = (
        "0   2026-12-14 16:06:02 PST by netops via cli commit confirmed, rollback in 10mins\n"
        "1   2025-04-28 16:26:55 PDT by netops via cli\n"
    )
    tr_bad = _HistoricalCommitTransport(active_out)
    checks_bad = run_prechecks(
        transport=tr_bad,
        switch=sw,
        policy=pol,
        hop=hop,
        evidence_dir=tmp_path / "ev_bad",
        config_root=tmp_path / "cfg_bad",
        require_release_notes=False,
        allow_unverified_checksums=True,
    )
    c_map_bad = {c.name: c for c in checks_bad}
    assert c_map_bad["clean_commit_state"].passed is False


def test_postcheck_ignores_internal_pfe_pfh_and_allows_self_rooted_stp_mac_shift() -> None:
    """EX3400 18.1->21.4 removes pfe-/pfh- pseudo-interfaces and shifts self-root bridge MAC by 1."""
    from junos_upgrader.checks import run_postchecks

    pre_base = {
        "show version": "Junos: 18.1R3-S4.2\n",
        "show system alarms": "No alarms currently active\n",
        "show chassis alarms": "No alarms currently active\n",
        "show interfaces terse": (
            "me0                     up    up\n"
            "me0.0                   up    up   inet     192.0.2.10/24\n"
            "pfe-0/0/0               up    up\n"
            "pfe-0/0/0.16383         up    up   inet\n"
            "pfh-0/0/0               up    up\n"
            "pfh-0/0/0.16383         up    up   inet\n"
            "pfh-0/0/0.16384         up    up   inet\n"
        ),
        "show lldp neighbors": "",
        "show spanning-tree bridge": (
            "STP bridge parameters\n"
            "  Root ID   : 32768.00:00:5e:00:53:1b\n"
            "  Local parameters\n"
            "    Bridge ID : 32768.00:00:5e:00:53:1b\n"
        ),
        "show poe controller": "",
        "show configuration | display set | no-more": "set version 18.1R3-S4.2\n",
    }
    post_base = {
        "show version": "Junos: 21.4R3-S10.13\n",
        "show system alarms": "No alarms currently active\n",
        "show chassis alarms": "No alarms currently active\n",
        "show interfaces terse": (
            "me0                     up    up\n"
            "me0.0                   up    up   inet     192.0.2.10/24\n"
        ),
        "show lldp neighbors": "",
        "show spanning-tree bridge": (
            "STP bridge parameters\n"
            "  Root ID   : 32768.00:00:5e:00:53:1a\n"
            "  Local parameters\n"
            "    Bridge ID : 32768.00:00:5e:00:53:1a\n"
        ),
        "show poe controller": "",
        "show configuration | display set | no-more": "set version 21.4R3-S10.13\n",
    }
    checks = run_postchecks(pre_base, post_base, expected_version="21.4R3-S10.13")
    c_map = {c.name: c for c in checks}
    assert c_map["interfaces_up_preserved"].passed is True
    assert c_map["rstp_root_preserved"].passed is True

    # Upstream root bridge changing (not self-rooted) MUST still fail
    post_bad_root = dict(post_base)
    post_bad_root["show spanning-tree bridge"] = (
        "STP bridge parameters\n"
        "  Root ID   : 4096.00:00:5e:00:53:ff\n"
        "  Local parameters\n"
        "    Bridge ID : 32768.00:00:5e:00:53:1a\n"
    )
    checks_bad = run_postchecks(pre_base, post_bad_root, expected_version="21.4R3-S10.13")
    c_map_bad = {c.name: c for c in checks_bad}
    assert c_map_bad["rstp_root_preserved"].passed is False


def test_routing_engine_cpu_distinguishes_cli_spike_daemon_bug_and_starvation(
    tmp_path: Path,
) -> None:
    """Verify `routing_engine_cpu` handles transient 5s CLI spikes, 18.x daemon bugs, and wedged installers."""
    from junos_upgrader.checks import check_routing_engine_cpu, run_prechecks

    _, policies, _ = load_release_catalog(RELEASES_YML)
    pol = match_platform_policy("ex3400-48p", policies)
    assert pol is not None
    hop = pol.hops[0]
    sw = _make_sw("ACCESS_CPU_SW", "ex3400-48p", "18.1R3-S4.2")

    # 1. Transient 5s CLI spike (82% busy instantaneous, calm 0.46 5-min load avg) -> info, no false alarm
    tr_spike = FakeJunosTransport(
        sw.hostname,
        sw.model,
        sw.serial_number,
        sw.current_version,
        re_cpu_idle=18,
        re_load_avg_5m=0.46,
    )
    res_spike = check_routing_engine_cpu(tr_spike, evidence_dir=tmp_path / "ev_spike")
    assert res_spike.passed is True
    assert res_spike.hard_stop is False
    assert res_spike.severity == "info"
    assert res_spike.details is not None and res_spike.details.get("transient_cli_spike") is True
    assert "show system processes extensive | no-more" not in tr_spike.commands_executed

    # 2. Sustained 81% CPU from known Junos 18.x `jdhcpd` spin -> warn (non-blocking) + process dump saved
    tr_bug = FakeJunosTransport(
        sw.hostname,
        sw.model,
        sw.serial_number,
        sw.current_version,
        re_cpu_idle=19,
        re_load_avg_5m=1.85,
        processes_extensive_output=(
            "  PID USERNAME  THR PRI NICE   SIZE    RES STATE    TIME    WCPU COMMAND\n"
            "   11 root        2 155 ki31     0K    16K RUN    412.5H 118.26% [idle]\n"
            " 1842 root        1  96    0 76432K 24120K RUN    842:15  78.42% jdhcpd{jdhcpd}\n"
            " 1791 root        2  20    0   142M 48912K kqread 210:44   4.15% pfed\n"
        ),
    )
    ev_bug = tmp_path / "ev_bug"
    pre_checks = run_prechecks(tr_bug, sw, pol, hop, ev_bug, tmp_path / "cfg_bug")
    cpu_chk = next(c for c in pre_checks if c.name == "routing_engine_cpu")
    assert cpu_chk.passed is True
    assert cpu_chk.hard_stop is False
    assert cpu_chk.severity == "warn"
    assert "jdhcpd" in cpu_chk.message
    assert "dhcp-service traceoptions" in cpu_chk.message
    assert (ev_bug / "high_cpu_processes.txt").is_file()

    # 3. Wedged concurrent `pkg` installer process under high CPU -> hard-stop fail
    tr_pkg = FakeJunosTransport(
        sw.hostname,
        sw.model,
        sw.serial_number,
        sw.current_version,
        re_cpu_idle=15,
        re_load_avg_5m=2.10,
        processes_extensive_output=(
            "  PID USERNAME  THR PRI NICE   SIZE    RES STATE    TIME    WCPU COMMAND\n"
            " 9411 root        1  98    0 88212K 41200K RUN     18:22  81.10% /usr/sbin/pkg add\n"
        ),
    )
    res_pkg = check_routing_engine_cpu(tr_pkg, evidence_dir=tmp_path / "ev_pkg")
    assert res_pkg.passed is False
    assert res_pkg.hard_stop is True
    assert res_pkg.severity == "fail"
    assert "pkg" in res_pkg.message

    # 4. Critical 98% RE CPU starvation (load_5m >= 2.5) -> hard-stop fail
    tr_starve = FakeJunosTransport(
        sw.hostname,
        sw.model,
        sw.serial_number,
        sw.current_version,
        re_cpu_idle=2,
        re_load_avg_5m=3.60,
        processes_extensive_output=(
            "  PID USERNAME  THR PRI NICE   SIZE    RES STATE    TIME    WCPU COMMAND\n"
            " 2201 root        1 102    0 96432K 34120K RUN    912:15  96.50% rpd\n"
        ),
    )
    res_starve = check_routing_engine_cpu(tr_starve, evidence_dir=tmp_path / "ev_starve")
    assert res_starve.passed is False
    assert res_starve.hard_stop is True
    assert res_starve.severity == "fail"


def test_field_gotcha_guards_snap_cleanup_poe_port_diff_poe_mcu_and_jweb(
    tmp_path: Path,
) -> None:
    """Verify 4 low-risk guards: snap.* fallback cleanup, per-port PoE diff, PoE MCU status, and J-Web warning."""
    from junos_upgrader.checks import (
        check_config_landmines,
        evaluate_hardware_and_fs_triage,
        run_postchecks,
    )

    _, policies, _ = load_release_catalog(RELEASES_YML)
    pol = match_platform_policy("ex3400-48p", policies)
    assert pol is not None

    # 1a. Non-recovery `snap.*` fallback cleanup rescues a low-storage EX3400 without touching OAM recovery
    sw_low = _make_sw("LOW_SNAP_SW", "ex3400-48p", "18.1R3-S4.2")
    tr_low = FakeJunosTransport(
        sw_low.hostname,
        sw_low.model,
        sw_low.serial_number,
        sw_low.current_version,
        free_storage_mb=220,
        snapshot_delete_frees_mb=180,
    )
    verdict, triage_checks = evaluate_hardware_and_fs_triage(
        tr_low,
        sw_low,
        pol,
        tmp_path / "ev_snap",
        tmp_path / "cfg_snap",
        execute_cleanup=True,
    )
    assert verdict == TriageVerdict.ELIGIBLE
    assert sw_low.free_storage_mb == 400
    assert "request system snapshot delete snap.*" in tr_low.commands_executed
    assert any(c.name == "storage_floor" and c.passed for c in triage_checks)

    # 4a. Active `web-management` triggers a non-blocking `config_landmines` warning
    lm_checks = check_config_landmines(
        "set system services web-management https system-generated-certificate\n"
    )
    assert any(
        c.name == "config_landmines"
        and not c.passed
        and not c.hard_stop
        and "--disable-jweb" in c.message
        for c in lm_checks
    )

    # 2a & 3a. Per-port PoE power drop (`legacy-pd` hint) + PoE MCU `DOWNLOAD_REQUIRED` vs `DEVICE_FAIL`
    pre_base = {
        "show version": "Junos: 21.4R3-S10.13\n",
        "show system alarms": "No alarms currently active\n",
        "show chassis alarms": "No alarms currently active\n",
        "show interfaces terse": "ge-0/0/0 up up\n",
        "show lldp neighbors": "",
        "show spanning-tree bridge": "  Root ID : 32768.00:00:5e:00:53:01\n",
        "show poe controller": (
            "Controller  Maximum   Power         Guard    Management   Status\n"
            "   0        740W      42.00W         0W     Class        AT_MODE\n"
        ),
        "show poe interface": (
            "Interface    Admin       Oper    Pair/Mode  Max        Priority       Power          Class\n"
            " ge-0/0/0    Enabled     Powered  2P/AT     30.0W      Low            12.4W           4\n"
            " ge-0/0/4    Enabled     Powered  2P/AT     30.0W      Low             3.8W           1\n"
        ),
        "show configuration | display set | no-more": "set version 21.4R3-S10.13\n",
    }
    post_warn = dict(pre_base)
    post_warn["show version"] = "Junos: 23.4R2-S8.13\n"
    post_warn["show poe controller"] = (
        "Controller  Maximum   Power         Guard    Management   Status\n"
        "   0**      740W      38.20W         0W     Class        AT_MODE\n"
        "   **New PoE software upgrade available.\n"
    )
    post_warn["show poe interface"] = (
        "Interface    Admin       Oper    Pair/Mode  Max        Priority       Power          Class\n"
        " ge-0/0/0    Enabled     Powered  2P/AT     30.0W      Low            12.4W           4\n"
        " ge-0/0/4    Enabled     Searching 2P/AT    30.0W      Low             0.0W           0\n"
    )
    checks_warn = run_postchecks(pre_base, post_warn, expected_version="23.4R2-S8.13")
    c_warn_map = {c.name: c for c in checks_warn}
    assert c_warn_map["poe_delivery_preserved"].passed is True
    assert c_warn_map["poe_ports_preserved"].severity == "warn"
    assert c_warn_map["poe_ports_preserved"].hard_stop is False
    assert "ge-0/0/4" in c_warn_map["poe_ports_preserved"].message
    assert "legacy-pd" in c_warn_map["poe_ports_preserved"].message
    assert c_warn_map["poe_controller_firmware"].severity == "warn"
    assert c_warn_map["poe_controller_firmware"].hard_stop is False

    post_fail = dict(post_warn)
    post_fail["show poe controller"] = (
        "Controller  Maximum   Power         Guard    Management   Status\n"
        "   0        740W       0.00W         0W     Class        DEVICE_FAIL\n"
    )
    checks_fail = run_postchecks(pre_base, post_fail, expected_version="23.4R2-S8.13")
    c_fail_map = {c.name: c for c in checks_fail}
    assert c_fail_map["poe_controller_firmware"].passed is False
    assert c_fail_map["poe_controller_firmware"].hard_stop is True


def test_http_copy_timeout_reconnects_before_cleanup_and_scp_fallback(tmp_path: Path) -> None:
    """Regression for issue #18: HTTP file copy ReadTimeout must disconnect+reconnect before file delete."""
    from junos_upgrader.models import HopSpec, PlatformPolicy
    from junos_upgrader.transfer import stage_or_stream_package

    fw_dir = tmp_path / "firmware"
    pkg_dir = fw_dir / "juniper" / "ex3400" / "21.4"
    pkg_dir.mkdir(parents=True)
    pkg = pkg_dir / "junos-arm-32-21.4R3-S10.13.tgz"
    pkg.write_bytes(b"fake-junos-pkg")
    events: list[str] = []

    class FakeServer:
        def build_http_url(self, target_ip: str, rel_path: str) -> str:
            return f"http://192.0.2.1:8080/firmware/tok/{rel_path}"

    class TimeoutHttpTransport(FakeJunosTransport):
        def run_command(self, command: str, read_timeout: int = 60) -> str:
            if command.startswith("file copy http://"):
                assert read_timeout >= 1200
                events.append("http_copy_timeout")
                raise TimeoutError("simulated Netmiko ReadTimeout at 1200s")
            if command.startswith("file delete "):
                events.append("file_delete")
                return ""
            return super().run_command(command, read_timeout=read_timeout)

        def disconnect(self) -> None:
            events.append("disconnect")
            super().disconnect()

        def connect(self) -> None:
            events.append("connect")
            super().connect()

        def scp_put(self, local_path: Path, remote_path: str) -> None:
            events.append("scp_put")

    sw = _make_sw("SW1", ip="192.0.2.10", model="ex3400-48p", version="18.1R3-S4.2")
    sw.free_storage_mb = 450
    sw.tmpfs_free_mb = 800
    hop = HopSpec("21.4", "21.4R3-S10.13", pkg.name, "md5", "a" * 32)
    policy = PlatformPolicy(
        model_pattern="ex3400*",
        vendor="juniper",
        role_scope="access",
        final_target="23.4R2-S8.13",
        package_family="junos-arm-32",
        expected_arch="arm-32",
        prefer_http_stream=False,
        min_free_storage_mb=400,
        boot_timeout_seconds=1200,
        hops=[hop],
    )
    tr = TimeoutHttpTransport("SW1", "ex3400-48p", "SN1", "18.1R3-S4.2")
    outcome = stage_or_stream_package(
        tr,
        switch=sw,
        policy=policy,
        hop=hop,
        firmware_dir=fw_dir,
        server=FakeServer(),  # type: ignore[arg-type]
        external_base_url="",
        transfer_mode="auto",
    )
    assert outcome.mode_used == "scp-tmpfs"
    assert events == ["http_copy_timeout", "disconnect", "connect", "file_delete", "scp_put"]


def test_optics_triage_ignores_admin_down_unused_sfp_but_flags_admin_up(tmp_path: Path) -> None:
    """Regression for issue #19: ignore DOM alarms on admin-down unused SFPs; enforce on admin-up."""
    from junos_upgrader.checks import evaluate_hardware_and_fs_triage
    from junos_upgrader.models import PlatformPolicy, TriageVerdict

    class OpticsTriageTransport(FakeJunosTransport):
        def __init__(self, optics_out: str, terse_out: str) -> None:
            super().__init__("SW1", "ex3400-48p", "SN1", "18.1R3-S4.2")
            self._optics_out = optics_out
            self._terse_out = terse_out

        def run_command(self, command: str, read_timeout: int = 60) -> str:
            if command == "show interfaces diagnostics optics":
                return self._optics_out
            if command == "show interfaces terse":
                return self._terse_out
            return super().run_command(command, read_timeout=read_timeout)

    policy = PlatformPolicy(
        model_pattern="ex3400*",
        vendor="juniper",
        role_scope="access",
        final_target="23.4R2-S8.13",
        package_family="junos-arm-32",
        expected_arch="arm-32",
        prefer_http_stream=False,
        min_free_storage_mb=400,
        boot_timeout_seconds=1200,
        hops=[],
    )
    mixed_optics = (
        "Physical interface: xe-0/2/0\n"
        "    Laser rx power low alarm                : Off\n"
        "Physical interface: ge-0/2/1\n"
        "    Laser rx power low alarm                : On\n"
    )
    terse_down = (
        "Interface               Admin Link Proto    Local                 Remote\n"
        "xe-0/2/0                up    up\n"
        "ge-0/2/1                down  down\n"
    )
    sw_ok = _make_sw("SW1", ip="192.0.2.10", model="ex3400-48p", version="18.1R3-S4.2")
    verdict_ok, checks_ok = evaluate_hardware_and_fs_triage(
        OpticsTriageTransport(mixed_optics, terse_down),
        sw_ok,
        policy,
        tmp_path / "ev_ok",
        tmp_path / "cfg_ok",
        execute_cleanup=False,
    )
    assert verdict_ok != TriageVerdict.REPLACE_RECOMMENDED
    opt_chk_ok = next(c for c in checks_ok if c.name == "uplink_optics_health")
    assert opt_chk_ok.passed is True

    terse_up = (
        "Interface               Admin Link Proto    Local                 Remote\n"
        "xe-0/2/0                up    up\n"
        "ge-0/2/1                up    down\n"
    )
    sw_bad = _make_sw("SW1", ip="192.0.2.10", model="ex3400-48p", version="18.1R3-S4.2")
    verdict_bad, checks_bad = evaluate_hardware_and_fs_triage(
        OpticsTriageTransport(mixed_optics, terse_up),
        sw_bad,
        policy,
        tmp_path / "ev_bad",
        tmp_path / "cfg_bad",
        execute_cleanup=False,
    )
    assert verdict_bad == TriageVerdict.REPLACE_RECOMMENDED
    opt_chk_bad = next(c for c in checks_bad if c.name == "uplink_optics_health")
    assert opt_chk_bad.passed is False
    assert "ge-0/2/1" in opt_chk_bad.message


def test_precheck_and_harden_exclude_cores_by_default(tmp_path: Path) -> None:
    """Regression for issue #21: precheck and harden exclude Core switches unless --include-cores."""
    from click.testing import CliRunner

    from junos_upgrader.cli import main
    from junos_upgrader.inventory import save_inventory

    manifest = tmp_path / "site-inventory.json"
    core_sw = _make_sw(
        "SITE_CORE_01", ip="192.0.2.1", role="Core", model="ex4600-40f", version="17.3R3-S4.2"
    )
    core_sw.site = "LAB"
    save_inventory([core_sw], manifest)

    runner = CliRunner()
    res_pre = runner.invoke(
        main,
        ["precheck", "--manifest", str(manifest), "--site", "LAB"],
    )
    assert res_pre.exit_code == 0, res_pre.output
    assert "Skipping 1 Core switch(es)" in res_pre.output

    res_hard = runner.invoke(
        main,
        ["harden", "--manifest", str(manifest), "--site", "LAB", "--dry-run"],
    )
    assert res_hard.exit_code != 0
    assert "Skipping 1 Core switch(es)" in res_hard.output
    assert "No switches matched" in res_hard.output
