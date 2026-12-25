# SPDX-License-Identifier: AGPL-3.0-or-later
"""End-to-end regression tests for Wave 0 fixes, version/package supersedence, and dependencies."""

from __future__ import annotations

import json
from pathlib import Path
from unittest.mock import MagicMock

import yaml
from click.testing import CliRunner
from conftest import FakeJunosTransport, create_valid_tgz

from junos_upgrader.checks import (
    extract_host_software_version,
    find_orphaned_package_entries,
    parse_host_disk_free_mb,
    remediate_precheck_issues,
    run_postchecks,
    run_prechecks,
)
from junos_upgrader.cli import main
from junos_upgrader.drivers.junos import JunosSwitchDriver
from junos_upgrader.firmware_fetcher import scan_and_ingest_directory
from junos_upgrader.hardening import (
    BaselineHardeningOptions,
    apply_baseline_hardening,
    build_hardening_commands,
    validate_ssh_algorithm,
)
from junos_upgrader.mist import (
    MistAdoptionOptions,
    MistApiClient,
    apply_mist_adoption,
    normalize_mist_token,
    verify_switches_monitoring_only_in_mist,
)
from junos_upgrader.models import HopSpec, PlatformPolicy, SwitchRecord, SwitchState
from junos_upgrader.planner import (
    compute_remaining_hops,
    load_release_catalog,
    parse_junos_version_key,
)
from junos_upgrader.transfer import TransferOutcome, stage_or_stream_package


def _make_policy(
    model_pattern: str = "ex3400*",
    expected_arch: str = "arm-32",
    package_family: str = "junos-arm-32",
    final_target: str = "23.4R2-S8.13",
    min_free_storage_mb: int = 450,
    prefer_direct_scp: bool = False,
    hops: list[HopSpec] | None = None,
) -> PlatformPolicy:
    return PlatformPolicy(
        model_pattern=model_pattern,
        vendor="juniper",
        role_scope="access",
        final_target=final_target,
        package_family=package_family,
        expected_arch=expected_arch,
        min_free_storage_mb=min_free_storage_mb,
        boot_timeout_seconds=600,
        prefer_direct_scp=prefer_direct_scp,
        hops=hops or [],
    )


def _make_switch(
    hostname: str = "sw-01",
    model: str = "ex3400-48p",
    version: str = "18.1R3-S11",
    var_free_mb: int | None = None,
    free_storage_mb: int | None = 800,
    tmpfs_free_mb: int | None = None,
) -> SwitchRecord:
    return SwitchRecord(
        site="SITEA",
        hostname=hostname,
        management_ip="192.0.2.10",
        model=model,
        serial_number="SN123456",
        current_version=version,
        role="Access",
        management_method="SSH",
        state=SwitchState.READY,
        free_storage_mb=free_storage_mb,
        tmpfs_free_mb=tmpfs_free_mb,
        var_free_mb=var_free_mb,
    )


# ---------------------------------------------------------------------------
# Version & Package Supersedence (#25 -limited suffix, hop skip, firmware scan)
# ---------------------------------------------------------------------------


def test_version_parser_and_hop_supersedence_handles_limited_and_newer_patches() -> None:
    assert parse_junos_version_key("20.4R3-S1.3-limited") == parse_junos_version_key("20.4R3-S1.3")
    assert parse_junos_version_key("19.4R3-S12-domestic") == parse_junos_version_key("19.4R3-S12")

    hops = [
        HopSpec(
            train="20.4",
            target_version="20.4R3-S1.3-limited",
            package_filename="jinstall-host-qfx-5-20.4R3-S1.3-limited-signed.tgz",
            checksum_type="md5",
            checksum="0" * 32,
        ),
        HopSpec(
            train="21.4R3-S12.5",
            target_version="21.4R3-S12.5",
            package_filename="jinstall-host-qfx-5-21.4R3-S12.5-signed.tgz",
            checksum_type="md5",
            checksum="1" * 32,
        ),
    ]
    policy = _make_policy(
        model_pattern="ex4600*",
        expected_arch="qfx-5",
        package_family="jinstall-host-qfx-5",
        final_target="21.4R3-S12.5",
        hops=hops,
    )

    # 17.3R3 -> needs both 20.4R3-S1.3-limited and 21.4R3-S12.5
    rem_from_17 = compute_remaining_hops("17.3R3-S4.2", policy)
    assert [h.target_version for h in rem_from_17] == ["20.4R3-S1.3-limited", "21.4R3-S12.5"]

    # Already on 20.4R3-S10 -> supersedes Hop 1 (20.4R3-S1.3-limited), only needs 21.4R3-S12.5
    rem_from_newer_20 = compute_remaining_hops("20.4R3-S10", policy)
    assert [h.target_version for h in rem_from_newer_20] == ["21.4R3-S12.5"]

    # Already on 21.4R3-S13 -> supersedes final_target (21.4R3-S12.5), 0 hops remaining
    assert compute_remaining_hops("21.4R3-S13", policy) == []


def test_firmware_scan_rejects_superseded_older_patch_without_polluting_dir(tmp_path: Path) -> None:
    releases_yml = tmp_path / "approved-releases.yml"
    releases_yml.write_text(
        yaml.safe_dump(
            {
                "schema_version": 2,
                "platforms": [
                    {
                        "model_pattern": "ex3400*",
                        "vendor": "juniper",
                        "role_scope": "access",
                        "final_target": "23.4R2-S8.13",
                        "package_family": "junos-arm-32",
                        "expected_arch": "arm-32",
                        "min_free_storage_mb": 250,
                        "boot_timeout_seconds": 600,
                        "hops": [
                            {
                                "train": "23.4R2-S8.13",
                                "target_version": "23.4R2-S8.13",
                                "package_filename": "junos-arm-32-23.4R2-S8.13.tgz",
                                "checksum_type": "md5",
                                "checksum": "63051bef041c3d80109f16cc0ed2815f",
                            }
                        ],
                    }
                ],
            },
            sort_keys=False,
        ),
        encoding="utf-8",
    )
    _, policies, _ = load_release_catalog(releases_yml)

    scan_dir = tmp_path / "downloads"
    fw_dir = tmp_path / "firmware"
    # Older S4.11 package is superseded by catalog's S8.13
    create_valid_tgz(scan_dir / "junos-arm-32-23.4R2-S4.11.tgz", comment="arm-32")

    results = scan_and_ingest_directory(scan_dir, fw_dir, releases_yml, policies)
    assert len(results) == 1
    assert results[0]["status"] == "superseded"
    assert not list(fw_dir.rglob("*.tgz"))


# ---------------------------------------------------------------------------
# Issue #22: End-to-end precheck me0 detection, orphan/symlink dependency safety
# ---------------------------------------------------------------------------


def test_install_and_reboot_ignores_harmless_optional_realpath_warning() -> None:
    driver = JunosSwitchDriver()
    transport = MagicMock()
    transport.run_command.return_value = (
        "Checking pending install on fpc0\n"
        "NOTICE: 'pending' set will be activated at next reboot.\n"
        "realpath: /packages/sets/active/optional/legacy-pkg: No such file or directory\n"
    )
    transport.run_interactive_yes.return_value = "Shutdown NOW!\n"

    hop = HopSpec(
        train="23.4R2",
        target_version="23.4R2-S8.13",
        package_filename="pkg.tgz",
        checksum_type="md5",
        checksum="0" * 32,
    )
    transfer = TransferOutcome(
        mode_used="http-tmpfs",
        software_add_target="/tmp/pkg.tgz",
        uses_no_copy=True,
        remote_staged_path="/tmp/pkg.tgz",
    )

    ok, msg = driver.install_and_reboot(transport, hop, transfer)
    assert ok is True
    assert "pending" in msg.lower()


def test_install_and_reboot_still_fails_on_no_space_with_pending_notice() -> None:
    driver = JunosSwitchDriver()
    transport = MagicMock()
    transport.run_command.return_value = (
        "NOTICE: 'pending' set will be activated at next reboot.\n"
        "ERROR: /var/tmp: No space left on device\n"
    )

    hop = HopSpec(
        train="23.4R2",
        target_version="23.4R2-S8.13",
        package_filename="pkg.tgz",
        checksum_type="md5",
        checksum="0" * 32,
    )
    transfer = TransferOutcome(
        mode_used="scp",
        software_add_target="/var/tmp/pkg.tgz",
        uses_no_copy=False,
        remote_staged_path="/var/tmp/pkg.tgz",
    )

    ok, msg = driver.install_and_reboot(transport, hop, transfer)
    assert ok is False
    assert "no space left" in msg.lower()


def test_run_prechecks_reports_me0_alarm_hygiene_end_to_end(tmp_path: Path) -> None:
    pkg_path, md5_hex, _ = create_valid_tgz(
        tmp_path / "junos-arm-32-21.4R3-S10.13.tgz", comment="arm-32"
    )
    hop = HopSpec(
        train="21.4",
        target_version="21.4R3-S10.13",
        package_filename=pkg_path.name,
        checksum_type="md5",
        checksum=md5_hex,
        release_notes_reviewed=True,
    )
    policy = _make_policy(hops=[hop])
    sw = _make_switch()
    tr = FakeJunosTransport(
        hostname=sw.hostname,
        model=sw.model,
        serial_number=sw.serial_number,
        running_version=sw.current_version,
        interfaces_terse_output="me0 up down\nge-0/0/0 up up\n",
        config_set_extra=(
            "set system login user netops class super-user\n"
            'set system login user netops authentication encrypted-password "$6$hash"\n'
        ),
    )

    checks = run_prechecks(
        tr,
        sw,
        policy,
        hop,
        evidence_dir=tmp_path / "ev",
        config_root=tmp_path / "cfg",
        local_pkg_file=pkg_path,
    )
    me0_checks = [c for c in checks if c.name == "me0_alarm_hygiene"]
    assert len(me0_checks) == 1
    assert me0_checks[0].passed is False
    assert me0_checks[0].severity == "warn"


def test_find_orphaned_package_entries_prevents_prefix_collision_and_catches_deleted_targets() -> (
    None
):
    # CRITICAL REGRESSION CHECKS:
    # 1. Orphan `os-arm-23.4R2` is a prefix of active `os-arm-23.4R2-S8.13` -> active optional link MUST NOT be flagged!
    # 2. `jweb-15.1X53` was ALREADY deleted from `/packages/db/`, so its optional link is dangling and MUST be flagged!
    # 3. `os-arm-23.4R2-pending` is referenced in `/packages/sets/pending/` -> MUST NOT be marked orphaned!
    result = find_orphaned_package_entries(
        db_dirs=[
            "os-arm-23.4R2",
            "os-arm-23.4R2-S8.13",
            "os-arm-23.4R2-pending",
        ],
        mounted_output="/dev/md0 on /packages/mnt/os-arm-23.4R2-S8.13",
        sets_refs_output=(
            "/packages/sets/active/boot/os -> /packages/db/os-arm-23.4R2-S8.13\n"
            "/packages/sets/pending/boot/os -> /packages/db/os-arm-23.4R2-pending\n"
        ),
        optional_symlinks_output=(
            "lrwxr-xr-x 1 root wheel 40 Dec 1 opt-active -> /packages/db/os-arm-23.4R2-S8.13\n"
            "lrwxr-xr-x 1 root wheel 40 Dec 1 opt-already-gone -> /packages/db/jweb-15.1X53\n"
            "lrwxr-xr-x 1 root wheel 40 Dec 1 opt-orphan -> /packages/db/os-arm-23.4R2\n"
        ),
    )
    assert result["orphaned_db_dirs"] == ["os-arm-23.4R2"]
    assert result["dangling_optional_symlinks"] == ["opt-already-gone", "opt-orphan"]


def test_remediate_precheck_issues_purges_orphans_and_dangling_links_end_to_end(
    tmp_path: Path,
) -> None:
    hop = HopSpec(
        train="21.4",
        target_version="21.4R3-S10.13",
        package_filename="junos-arm-32-21.4R3-S10.13.tgz",
        checksum_type="md5",
        checksum="0" * 32,
    )
    policy = _make_policy(min_free_storage_mb=750, hops=[hop])
    sw = _make_switch(free_storage_mb=400)

    base_tr = FakeJunosTransport(
        hostname=sw.hostname,
        model=sw.model,
        serial_number=sw.serial_number,
        running_version=sw.current_version,
        free_storage_mb=400,
    )
    orig_run = base_tr.run_command

    def custom_run(command: str, read_timeout: int = 60) -> str:
        base_tr.commands_executed.append(command)
        if command == 'start shell command "ls -1 /packages/db"':
            return "os-arm-18.1R3\nos-arm-15.1X53\n"
        if command == 'start shell command "mount"':
            return "/dev/md0 on /packages/mnt/os-arm-18.1R3\n"
        if command.startswith('start shell command "ls -la /packages/sets/active '):
            return "os -> /packages/db/os-arm-18.1R3\n"
        if command.startswith('start shell command "ls -la /packages/sets/active/optional'):
            return (
                "lrwxr-xr-x 1 root wheel 40 Dec 1 jweb-old -> /packages/db/jweb-deleted-earlier\n"
                "lrwxr-xr-x 1 root wheel 40 Dec 1 os-15 -> /packages/db/os-arm-15.1X53\n"
                "lrwxr-xr-x 1 root wheel 40 Dec 1 os-cur -> /packages/db/os-arm-18.1R3\n"
            )
        base_tr.commands_executed.pop()
        return orig_run(command, read_timeout=read_timeout)

    base_tr.run_command = custom_run  # type: ignore[method-assign]
    actions = remediate_precheck_issues(
        base_tr, sw, policy, hop, tmp_path / "ev", purge_previous_pkg=True
    )

    assert any("Cleaned 1 unmounted/unreferenced" in a and "2 dangling" in a for a in actions)
    assert (
        'start shell command "rm -f /packages/sets/active/optional/jweb-old"'
        in base_tr.commands_executed
    )
    assert (
        'start shell command "rm -f /packages/sets/active/optional/os-15"'
        in base_tr.commands_executed
    )
    assert 'start shell command "rm -rf /packages/db/os-arm-15.1X53"' in base_tr.commands_executed
    assert not any("os-arm-18.1R3" in c and "rm " in c for c in base_tr.commands_executed)


# ---------------------------------------------------------------------------
# Issue #25: End-to-end stage_or_stream_package SCP routing & dual-OS lockstep
# ---------------------------------------------------------------------------


def test_stage_or_stream_package_skips_http_and_uses_scp_when_var_is_small(tmp_path: Path) -> None:
    fw_dir = tmp_path / "firmware"
    pkg_name = "jinstall-host-qfx-5-20.4R3-S1.3-limited-signed.tgz"
    pkg_path = fw_dir / "juniper" / "ex4600" / "20.4" / pkg_name
    pkg_path.parent.mkdir(parents=True, exist_ok=True)
    pkg_path.write_bytes(b"0" * (2 * 1024 * 1024))  # 2 MB

    hop = HopSpec(
        train="20.4",
        target_version="20.4R3-S1.3-limited",
        package_filename=pkg_name,
        checksum_type="md5",
        checksum="0" * 32,
    )
    policy = _make_policy(
        model_pattern="ex4600*",
        expected_arch="qfx-5",
        package_family="jinstall-host-qfx-5",
        final_target="21.4R3-S12.5",
        min_free_storage_mb=1500,
        hops=[hop],
    )
    # /var/tmp has 1800 MB free, while /var only has 32 MB (< 2 + 64 MB staging floor)
    sw = _make_switch(
        hostname="core-01",
        model="ex4600-40f",
        version="17.3R3-S4.2",
        free_storage_mb=1800,
        var_free_mb=32,
    )
    tr = FakeJunosTransport(
        hostname=sw.hostname,
        model=sw.model,
        serial_number=sw.serial_number,
        running_version=sw.current_version,
        free_storage_mb=1800,
    )
    fake_server = MagicMock()
    fake_server.build_http_url.return_value = f"http://192.0.2.5:8080/firmware/tok/{pkg_name}"

    outcome = stage_or_stream_package(
        transport=tr,
        switch=sw,
        policy=policy,
        hop=hop,
        firmware_dir=fw_dir,
        server=fake_server,  # type: ignore[arg-type]
        external_base_url="",
        transfer_mode="auto",
    )

    assert outcome.mode_used == "scp"
    assert outcome.remote_staged_path == f"/var/tmp/{pkg_name}"
    # Proof that HTTP `file copy` was completely bypassed (zero /var pressure!)
    assert not any(c.startswith("file copy ") for c in tr.commands_executed)
    assert len(tr.scp_uploads) == 1
    assert tr.scp_uploads[0][1] == f"/var/tmp/{pkg_name}"


def test_stage_or_stream_package_preserves_http_tmpfs_on_low_flash_arm32(tmp_path: Path) -> None:
    # Ensure small /var on low-flash EX3400 does NOT hijack `http-tmpfs` RAM staging!
    fw_dir = tmp_path / "firmware"
    pkg_name = "junos-arm-32-21.4R3-S10.13.tgz"
    pkg_path = fw_dir / "juniper" / "ex3400" / "21.4" / pkg_name
    pkg_path.parent.mkdir(parents=True, exist_ok=True)
    pkg_path.write_bytes(b"0" * (2 * 1024 * 1024))  # 2 MB

    hop = HopSpec(
        train="21.4",
        target_version="21.4R3-S10.13",
        package_filename=pkg_name,
        checksum_type="md5",
        checksum="0" * 32,
    )
    policy = _make_policy(hops=[hop])
    sw = _make_switch(free_storage_mb=2, var_free_mb=2, tmpfs_free_mb=512)
    tr = FakeJunosTransport(
        hostname=sw.hostname,
        model=sw.model,
        serial_number=sw.serial_number,
        running_version=sw.current_version,
        free_storage_mb=2,
        tmpfs_free_mb=512,
    )
    fake_server = MagicMock()
    fake_server.build_http_url.return_value = f"http://192.0.2.5:8080/firmware/tok/{pkg_name}"

    outcome = stage_or_stream_package(
        transport=tr,
        switch=sw,
        policy=policy,
        hop=hop,
        firmware_dir=fw_dir,
        server=fake_server,  # type: ignore[arg-type]
        external_base_url="",
        transfer_mode="auto",
    )
    assert outcome.mode_used == "http-tmpfs"
    assert outcome.remote_staged_path == f"/tmp/{pkg_name}"


def test_host_software_lockstep_handles_json_and_limited_suffix() -> None:
    ver_json = json.dumps(
        {
            "software-information": [
                {
                    "product-model": [{"data": "ex4600-40f"}],
                    "junos-version": [{"data": "20.4R3-S1.3-limited"}],
                    "package-information": [
                        {
                            "name": [{"data": "junos-host"}],
                            "comment": [{"data": "JUNOS Host Software [20.4R3-S1.3]"}],
                        }
                    ],
                }
            ]
        }
    )
    assert extract_host_software_version("", ver_json) == "20.4R3-S1.3"

    base_pre = {"show interfaces terse": "xe-0/0/0 up up\n", "show lldp neighbors": ""}
    checks = run_postchecks(
        base_pre,
        {
            "show version | display json": ver_json,
            "show system alarms": "No alarms currently active",
            "show chassis alarms": "No alarms currently active",
            "show interfaces terse": "xe-0/0/0 up up\n",
            "show lldp neighbors": "",
        },
        expected_version="20.4R3-S1.3-limited",
    )
    by_name = {c.name: c for c in checks}
    assert by_name["target_version_active"].passed is True
    assert by_name["host_software_lockstep"].passed is True
    assert parse_host_disk_free_mb("/dev/sda2 14G 3.2G 9.8G 25% /\n", "/") == int(9.8 * 1024)


# ---------------------------------------------------------------------------
# Issue #26: SSH PQC preservation, CLI harden flags, Mist VC multi-serial/MAC
# ---------------------------------------------------------------------------


def test_hardening_cli_and_builder_preserve_pqc_kex_and_retry_rate_limit(
    tmp_path: Path, monkeypatch
) -> None:
    cmds_default = build_hardening_commands(BaselineHardeningOptions(harden_ssh=True))
    assert not any("key-exchange" in c for c in cmds_default)

    try:
        validate_ssh_algorithm("bad; rm -rf /")
        raise AssertionError("Expected ValueError")
    except ValueError:
        pass

    # Verify CLI `harden --ssh-macs` wires all the way through `harden_cmd`
    inv_path = tmp_path / "site-inventory.json"
    sw = _make_switch()
    inv_path.write_text(json.dumps({"switches": [sw.to_dict()]}), encoding="utf-8")

    sent_cmds: list[str] = []
    mock_conn = MagicMock()

    def record_send(cmd: str, **kwargs):
        sent_cmds.append(cmd)
        if cmd == "commit check":
            return "configuration check succeeds"
        return ""

    mock_conn.send_command.side_effect = record_send
    mock_tr = MagicMock()
    mock_tr._conn = mock_conn
    mock_tr.run_command.return_value = (
        "set system login user netops class super-user\n"
        'set system login user netops authentication encrypted-password "$6$abc"\n'
    )

    monkeypatch.setattr(
        "junos_upgrader.cli._make_transport_factory", lambda _creds: lambda _sw: mock_tr
    )
    runner = CliRunner()
    res = runner.invoke(
        main,
        [
            "harden",
            "--manifest",
            str(inv_path),
            "--username",
            "netops",
            "--password",
            "dummy-pw",
            "--ssh-macs",
            "hmac-sha2-512",
            "--dry-run",
        ],
    )
    assert res.exit_code == 0, res.output
    assert "set system services ssh macs hmac-sha2-512" in sent_cmds
    assert not any("key-exchange" in c for c in sent_cmds)

    # Verify login retry backoff after sshd rate-limit reload
    calls = {"n": 0}

    def flaky_verify() -> tuple[bool, str]:
        calls["n"] += 1
        return (False, "EOFError") if calls["n"] < 2 else (True, "ok")

    retry_conn = MagicMock()
    retry_conn.send_command.side_effect = [
        "",
        "",
        "",
        "",
        "configuration check succeeds",
        "commit complete",
        "commit complete",
    ]
    mock_tr._conn = retry_conn
    ok, _, _ = apply_baseline_hardening(
        mock_tr,
        BaselineHardeningOptions(
            harden_ssh=True,
            clean_debug_traceoptions=False,
            syslog_archive=False,
            auto_snapshot=False,
            enable_lldp=False,
            save_rescue=False,
            verify_login_retries=3,
            verify_login_backoff_s=0.0,
        ),
        verify_login_fn=flaky_verify,
    )
    assert ok is True and calls["n"] == 2


def test_mist_token_vc_multiserial_mac_and_cmd_verify_false() -> None:
    assert normalize_mist_token("  'Authorization: Token abc123'  ") == "abc123"
    assert MistApiClient("Token xyz789\n")._token == "xyz789"

    # VC stack with comma-separated member serials OR virtual vc_mac matches inventory!
    inventory = [
        {
            "serial": "SN-MEMBER-1",
            "mac": "00:00:5e:00:53:aa",
            "mist_configured": False,
            "managed": False,
            "disable_auto_config": True,
        },
        {
            "serial": "UNLISTED-SN",
            "vc_mac": "00:00:5e:00:53:01",
            "mist_configured": True,
            "managed": True,
            "disable_auto_config": False,
        },
    ]
    try:
        verify_switches_monitoring_only_in_mist(
            inventory,
            target_serials={"SN-MEMBER-0,SN-MEMBER-1": "vc-access-01"},
            target_macs={"0000.5e00.5301": "vc-core-01"},
        )
        raise AssertionError("Expected ValueError when vc_mac matched managed switch")
    except ValueError as exc:
        assert "vc-core-01" in str(exc)

    transport = MagicMock()
    transport.run_command.side_effect = [
        "set system host-name sw-01\n",
        "",
        "tcp4 0 0 192.0.2.2.54321 198.51.100.3.443 ESTABLISHED\n",
    ]
    conn = MagicMock()
    conn.send_command.side_effect = ["", "configuration check succeeds", "commit complete"]
    transport._conn = conn

    ok, msg = apply_mist_adoption(
        transport,
        ["set system services outbound-ssh client mist device-id 1234"],
        MistAdoptionOptions(
            reachability_check=False,
            save_rescue=False,
            verify_tunnel=True,
            verify_polls=1,
            verify_interval_s=0.0,
        ),
    )
    assert ok is True
    assert "TCP/443" in msg
    assert conn.send_command.call_args_list[0].kwargs.get("cmd_verify") is False
