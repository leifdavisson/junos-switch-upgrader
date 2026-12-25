# SPDX-License-Identifier: AGPL-3.0-or-later
"""Read-only parallel fleet verification ('Victory Lap') and backup capture."""

from __future__ import annotations

import re
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any, Callable

from junos_upgrader.checks import (
    extract_host_software_version,
    parse_junos_storage,
    parse_recovery_snapshot,
)
from junos_upgrader.junos_client import SwitchTransport
from junos_upgrader.models import (
    PlatformPolicy,
    SwitchRecord,
    ensure_within_directory,
    validate_safe_path_segment,
)
from junos_upgrader.planner import match_platform_policy, parse_junos_version_key


@dataclass
class VerifyOptions:
    """Configurable read-only fleet verification policy assertions."""

    batch_size: int = 4
    output_dir: Path = Path("deliverables/configs/verify")
    expect_no_radius: bool = False
    expect_no_jweb: bool = False
    expect_no_traceoptions: bool = False
    expect_lldp: bool = False
    save_backups: bool = True


@dataclass
class VerifyResult:
    """Per-switch verification outcome suitable for Rich tables and JSON reports."""

    hostname: str
    site: str
    model: str
    management_ip: str
    passed: bool
    live_version: str = ""
    host_version: str = ""
    target_version: str = ""
    snapshot_version: str = ""
    free_storage_mb: int | None = None
    active_alarms: int = 0
    commit_check_ok: bool = False
    rescue_present: bool = False
    checks: dict[str, bool] = field(default_factory=dict)
    messages: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def _versions_match(actual: str, expected: str) -> bool:
    if not actual or not expected:
        return False
    if actual.strip().lower() == expected.strip().lower():
        return True
    try:
        return parse_junos_version_key(actual) == parse_junos_version_key(expected)
    except ValueError:
        return False


def _extract_version_line(show_version: str) -> str:
    for line in (show_version or "").splitlines():
        stripped = line.strip()
        if stripped.lower().startswith("junos:"):
            return stripped.split(":", 1)[1].strip()
    return ""


def _count_alarms(alarm_output: str) -> int:
    text = (alarm_output or "").strip()
    if not text or "no alarms currently active" in text.lower():
        return 0
    for line in text.splitlines():
        parts = line.strip().split()
        if parts and parts[0].isdigit() and "alarm" in line.lower():
            return int(parts[0])
    return 1


def verify_single_switch(
    transport: SwitchTransport,
    switch: SwitchRecord,
    policy: PlatformPolicy | None,
    opts: VerifyOptions,
) -> VerifyResult:
    """Run read-only post-upgrade verification checks and optionally save fresh backups."""
    target = switch.final_target or (policy.final_target if policy else "")
    res = VerifyResult(
        hostname=switch.hostname,
        site=switch.site,
        model=switch.model,
        management_ip=switch.management_ip,
        passed=False,
        target_version=target,
    )

    try:
        ver_out = transport.run_command("show version", read_timeout=30)
        res.live_version = _extract_version_line(ver_out)
        host_ver = extract_host_software_version(ver_out)
        res.host_version = host_ver or ""
        if target:
            ver_ok = _versions_match(res.live_version, target)
            res.checks["target_version"] = ver_ok
            if not ver_ok:
                res.messages.append(
                    f"Version mismatch: live={res.live_version or 'unknown'} vs target={target}"
                )
            if host_ver is not None:
                host_ok = _versions_match(host_ver, target)
                res.checks["host_software_lockstep"] = host_ok
                if not host_ok:
                    res.messages.append(f"Host OS mismatch: host={host_ver} vs target={target}")

        sys_alarms = transport.run_command("show system alarms", read_timeout=30)
        chas_alarms = transport.run_command("show chassis alarms", read_timeout=30)
        res.active_alarms = _count_alarms(sys_alarms) + _count_alarms(chas_alarms)
        res.checks["zero_alarms"] = res.active_alarms == 0
        if res.active_alarms:
            res.messages.append(f"{res.active_alarms} active alarm(s)")

        snap_out = transport.run_command("show system snapshot media internal", read_timeout=30)
        res.snapshot_version = parse_recovery_snapshot(snap_out)
        if res.live_version:
            snap_ok = bool(res.snapshot_version) and _versions_match(
                res.snapshot_version, res.live_version
            )
            res.checks["recovery_snapshot_parity"] = snap_ok
            if not snap_ok:
                res.messages.append(
                    f"Snapshot mismatch: snapshot={res.snapshot_version or 'none'} vs live={res.live_version}"
                )

        rescue_out = transport.run_command(
            "show system configuration rescue | count", read_timeout=30
        )
        m_rescue = re.search(r"\bcount:\s*(\d+)\s*lines?\b", rescue_out, re.IGNORECASE)
        rescue_ok = (
            bool(rescue_out.strip())
            and "error:" not in rescue_out.lower()
            and (int(m_rescue.group(1)) > 0 if m_rescue else False)
        )
        res.rescue_present = rescue_ok
        res.checks["rescue_config"] = rescue_ok
        if not rescue_ok:
            res.messages.append("Rescue configuration missing or unreadable")

        storage_out = transport.run_command("show system storage | display json", read_timeout=30)
        if not storage_out.strip().startswith("{"):
            storage_out = transport.run_command("show system storage", read_timeout=30)
        free_mb, _ = parse_junos_storage(storage_out)
        res.free_storage_mb = free_mb
        if policy is not None:
            flash_ok = free_mb is not None and free_mb >= policy.min_free_storage_mb
            res.checks["storage_floor"] = flash_ok
            if not flash_ok:
                res.messages.append(
                    f"Free storage {free_mb} MB < policy floor {policy.min_free_storage_mb} MB"
                )

        conn = getattr(transport, "_conn", None)
        if conn is not None:
            try:
                conn.config_mode(config_command="configure private")
                chk_out = str(
                    conn.send_command("commit check", expect_string=r"#\s*$", read_timeout=120)
                )
                conn.exit_config_mode()
                res.commit_check_ok = (
                    "configuration check succeeds" in chk_out.lower()
                    and "error:" not in chk_out.lower()
                )
            except Exception as exc:  # noqa: BLE001
                res.commit_check_ok = False
                res.messages.append(f"commit check error: {exc}")
        else:
            chk_out = transport.run_command("commit check", read_timeout=60)
            res.commit_check_ok = (
                "configuration check succeeds" in chk_out.lower()
                and "error:" not in chk_out.lower()
            )
        res.checks["commit_check"] = res.commit_check_ok
        if not res.commit_check_ok and not any("commit check" in m for m in res.messages):
            res.messages.append("commit check failed")

        cfg_set = transport.run_command(
            "show configuration | display set | no-more", read_timeout=60
        )
        cfg_lower = cfg_set.lower()
        if opts.expect_no_radius:
            ok = "set system radius-server" not in cfg_lower
            res.checks["no_radius"] = ok
            if not ok:
                res.messages.append("Legacy `system radius-server` still configured")
        if opts.expect_no_jweb:
            ok = "set system services web-management" not in cfg_lower
            res.checks["no_jweb"] = ok
            if not ok:
                res.messages.append("J-Web (`system services web-management`) still enabled")
        if opts.expect_no_traceoptions:
            ok = "set system processes dhcp-service traceoptions" not in cfg_lower
            res.checks["no_traceoptions"] = ok
            if not ok:
                res.messages.append("Debug `dhcp-service traceoptions` still enabled")
        if opts.expect_lldp:
            ok = "set protocols lldp" in cfg_lower
            res.checks["lldp_enabled"] = ok
            if not ok:
                res.messages.append("LLDP not configured")

        if opts.save_backups:
            cfg_hier = transport.run_command("show configuration | no-more", read_timeout=60)
            site_seg = validate_safe_path_segment(switch.site or "default", "site")
            host_seg = validate_safe_path_segment(switch.hostname, "hostname")
            dest_dir = ensure_within_directory(
                opts.output_dir, opts.output_dir / site_seg / host_seg
            )
            dest_dir.mkdir(parents=True, exist_ok=True)
            (dest_dir / f"{host_seg}.set.txt").write_text(cfg_set, encoding="utf-8")
            (dest_dir / f"{host_seg}.conf").write_text(cfg_hier, encoding="utf-8")

        res.passed = all(res.checks.values()) if res.checks else True
        return res
    except Exception as exc:  # noqa: BLE001
        res.passed = False
        res.messages.append(f"Verification error: {exc}")
        return res


def run_fleet_verify(
    switches: list[SwitchRecord],
    policies: list[PlatformPolicy],
    transport_factory: Callable[[SwitchRecord], SwitchTransport],
    opts: VerifyOptions,
) -> list[VerifyResult]:
    """Run read-only verification in parallel across `switches`."""

    def _run_one(sw: SwitchRecord) -> VerifyResult:
        policy = match_platform_policy(sw.model, policies)
        tr = transport_factory(sw)
        try:
            tr.connect()
            return verify_single_switch(tr, sw, policy, opts)
        except Exception as exc:  # noqa: BLE001
            return VerifyResult(
                hostname=sw.hostname,
                site=sw.site,
                model=sw.model,
                management_ip=sw.management_ip,
                passed=False,
                messages=[f"SSH connect failed: {exc}"],
            )
        finally:
            tr.disconnect()

    workers = max(1, int(opts.batch_size))
    if workers == 1 or len(switches) <= 1:
        return [_run_one(sw) for sw in switches]

    results_by_host: dict[str, VerifyResult] = {}
    with ThreadPoolExecutor(max_workers=workers) as pool:
        future_map = {pool.submit(_run_one, sw): sw.hostname for sw in switches}
        for fut in as_completed(future_map):
            host = future_map[fut]
            results_by_host[host] = fut.result()
    return [results_by_host[sw.hostname] for sw in switches]
