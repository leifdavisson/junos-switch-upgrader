# SPDX-License-Identifier: AGPL-3.0-or-later
"""Pre-upgrade health gates, storage cleanup, filesystem/hardware triage, and baseline checks."""

from __future__ import annotations

import difflib
import ipaddress
import json
import re
import shlex
from datetime import datetime
from pathlib import Path
from typing import Any

from junos_upgrader.junos_client import SwitchTransport
from junos_upgrader.models import (
    CheckResult,
    HopSpec,
    PlatformPolicy,
    SwitchRecord,
    SwitchState,
    TriageVerdict,
)
from junos_upgrader.packages import extract_switch_arch, validate_package_match
from junos_upgrader.planner import parse_junos_version_key
from junos_upgrader.transfer import SAFE_PACKAGE_FILENAME_RE

BASELINE_COMMANDS: list[tuple[str, str]] = [
    ("show_version.txt", "show version"),
    ("show_version.json", "show version | display json"),
    ("show_chassis_hardware.txt", "show chassis hardware"),
    ("show_chassis_environment.txt", "show chassis environment"),
    ("show_chassis_routing_engine.txt", "show chassis routing-engine"),
    ("show_chassis_firmware.txt", "show chassis firmware"),
    ("show_system_uptime.txt", "show system uptime"),
    ("show_system_alarms.txt", "show system alarms"),
    ("show_chassis_alarms.txt", "show chassis alarms"),
    ("show_system_storage.txt", "show system storage"),
    ("show_system_storage.json", "show system storage | display json"),
    ("show_system_snapshot.txt", "show system snapshot media internal"),
    ("show_system_commit.txt", "show system commit"),
    ("show_interfaces_terse.txt", "show interfaces terse"),
    ("show_interfaces_extensive.txt", "show interfaces extensive"),
    ("show_interfaces_diagnostics_optics.txt", "show interfaces diagnostics optics"),
    ("show_vlans.txt", "show vlans"),
    ("show_spanning_tree_bridge.txt", "show spanning-tree bridge"),
    ("show_spanning_tree_interface.txt", "show spanning-tree interface"),
    ("show_lldp_neighbors.txt", "show lldp neighbors"),
    ("show_ethernet_switching_table.txt", "show ethernet-switching table"),
    ("show_lacp_interfaces.txt", "show lacp interfaces"),
    ("show_route_summary.txt", "show route summary"),
    ("show_route.txt", "show route"),
    ("show_poe_controller.txt", "show poe controller"),
    ("show_poe_interface.txt", "show poe interface"),
    ("config_set.txt", "show configuration | display set | no-more"),
    ("config_hierarchical.txt", "show configuration | no-more"),
]

FAST_DELTA_COMMANDS: list[tuple[str, str]] = [
    ("show_version.txt", "show version"),
    ("show_system_alarms.txt", "show system alarms"),
    ("show_chassis_alarms.txt", "show chassis alarms"),
    ("show_system_storage.json", "show system storage | display json"),
    ("show_interfaces_terse.txt", "show interfaces terse"),
    ("show_lldp_neighbors.txt", "show lldp neighbors"),
    ("show_spanning_tree_bridge.txt", "show spanning-tree bridge"),
    ("show_poe_controller.txt", "show poe controller"),
    ("show_poe_interface.txt", "show poe interface"),
    ("show_ethernet_switching_table.txt", "show ethernet-switching table"),
    ("show_lacp_interfaces.txt", "show lacp interfaces"),
    ("config_set.txt", "show configuration | display set | no-more"),
]

_HEAVY_BASELINE_COMMANDS = frozenset(
    {
        "show interfaces extensive",
        "show ethernet-switching table",
        "show route",
        "show configuration | display set | no-more",
        "show configuration | no-more",
    }
)

_STORAGE_SIZE_RE = re.compile(r"^(\d+(?:\.\d+)?)\s*([BKMGT])?$", re.IGNORECASE)
_ROOT_ID_RE = re.compile(r"Root ID\s*:\s*(\S+)", re.IGNORECASE)
_BRIDGE_ID_RE = re.compile(r"Bridge ID\s*:\s*(\S+)", re.IGNORECASE)
_INTERNAL_PSEUDO_IFACE_PREFIXES = (
    "pfe-",
    "pfh-",
    "bme",
    "cbp",
    "demux",
    "dsc",
    "esi",
    "fte",
    "gre",
    "ipip",
    "jsrv",
    "lc-",
    "lsi",
    "mtun",
    "pimd",
    "pime",
    "pip",
    "pp0",
    "tap",
    "vtep",
    "gr-",
    "ip-",
    "lt-",
    "ut-",
)
_SNAPSHOT_VER_RE = re.compile(r"Junos version\s*:\s*(\S+)", re.IGNORECASE)
_FLASH_ERROR_RE = re.compile(
    r"(g_vfs_done|"
    r"(?:kernel:|da\d+|ad\d+|ada\d+|mmc\d*|flash|ufs|g_vfs).*Input/output error|"
    r"mmc\d*:.*error|bad block|UNEXPECTED INCONSISTENCY)",
    re.IGNORECASE,
)
_RO_MOUNT_RE = re.compile(
    r"^(?!.*(?:cd9660|nullfs|devfs|procfs|fdescfs|linprocfs)).*"
    r"\bon\s+(/\.mount|/var(?:/\S*)?|/)\s+\([^)]*\bread-only\b",
    re.IGNORECASE | re.MULTILINE,
)
_OPTICS_ACTIVE_ALARM_RE = re.compile(
    r"(?:rx\s+power\s+low|output\s+power\s+low|tx\s+power\s+low|laser\s+bias\s+current\s+high)"
    r"\s+alarm\s*:\s*on\b",
    re.IGNORECASE,
)
_HW_ALARM_RE = re.compile(
    r"\b(psu|power\s+supply|pem|fan|fpc|temp|thermal|over\s*temp|hardware|chassis|fru|slot)\b",
    re.IGNORECASE,
)
_MAC_RE = re.compile(r"\b(?:[0-9a-f]{2}:){5}[0-9a-f]{2}\b", re.IGNORECASE)
_POE_ROW_RE = re.compile(r"^\s*\d+\**\s+(\d+(?:\.\d+)?)\s*W\s+(\d+(?:\.\d+)?)\s*W", re.IGNORECASE)
_WEAK_SSH_RE = re.compile(
    r"(cbc|hmac-sha1|ssh-dss|diffie-hellman-group1-sha1|protocol-version\s+v1)",
    re.IGNORECASE,
)
_LEGACY_SWITCHING_RE = re.compile(
    r"^\s*set\s+.*\bethernet-switching-options\b", re.IGNORECASE | re.MULTILINE
)
_TELNET_RE = re.compile(r"^\s*set\s+system\s+services\s+telnet\b", re.IGNORECASE | re.MULTILINE)
_DEACTIVATE_TELNET_RE = re.compile(
    r"^\s*deactivate\s+system\s+services\s+telnet\b", re.IGNORECASE | re.MULTILINE
)
_DEACTIVATE_SSH_RE = re.compile(
    r"^\s*deactivate\s+system\s+services\s+ssh\s*$", re.IGNORECASE | re.MULTILINE
)
_MODEL_LINE_RE = re.compile(r"^\s*Model\s*:\s*(\S+)", re.IGNORECASE | re.MULTILINE)
_JUNOS_VER_LINE_RE = re.compile(r"^\s*Junos\s*:\s*(\S+)", re.IGNORECASE | re.MULTILINE)
_JUNOS_BRACKET_VER_RE = re.compile(
    r"\[(\d+\.\d+[RX]\d+(?:[-.]?[SD]\d+(?:\.\d+)?|\.\d+)?(?:-[A-Za-z0-9.]+)?)\]",
    re.IGNORECASE,
)
_VC_MEMBER_RE = re.compile(
    r"(?:\b(?:Prsnt|NotPrsnt|Inactive|Unprvsnd)\b|^\s*\d+\s+\(FPC\s+\d+\))",
    re.IGNORECASE,
)
_COMMIT_ERR_RE = re.compile(
    r"(?:^\s*error:|\b(?:uncommitted|commit\s+confirmed|rollback\s+in\s+\d+|"
    r"automatically\s+rolled\s+back|auto-rollback)\b)",
    re.IGNORECASE | re.MULTILINE,
)
_HISTORICAL_COMMIT_ENTRY_RE = re.compile(r"^\s*[1-9]\d*\s+\d{4}-\d{2}-\d{2}\b")
_CURRENT_TIME_RE = re.compile(
    r"Current time:\s*(\d{4}-\d{2}-\d{2}\s+\d{2}:\d{2}:\d{2})\b",
    re.IGNORECASE,
)


def parse_junos_current_time(uptime_output: str) -> datetime | None:
    """Parse `Current time: YYYY-MM-DD HH:MM:SS <TZ>` from `show system uptime`."""
    match = _CURRENT_TIME_RE.search(uptime_output)
    if not match:
        return None
    try:
        return datetime.strptime(match.group(1), "%Y-%m-%d %H:%M:%S")
    except ValueError:
        return None


def check_system_clock_skew(
    uptime_output: str,
    *,
    now: datetime | None = None,
    max_skew_hours: float = 24.0,
) -> CheckResult:
    """Detect switch clock drift that can break Junos veriexec package certificate validation."""
    sw_time = parse_junos_current_time(uptime_output)
    if sw_time is None:
        return CheckResult(
            name="system_clock_skew",
            passed=True,
            hard_stop=False,
            severity="info",
            message="Switch clock timestamp not reported in `show system uptime`.",
        )
    ref_now = now or datetime.now()
    delta_hours = abs((ref_now - sw_time).total_seconds()) / 3600.0
    if sw_time.year < ref_now.year or delta_hours > max_skew_hours:
        return CheckResult(
            name="system_clock_skew",
            passed=False,
            hard_stop=False,
            severity="warn",
            message=(
                f"Switch clock ({sw_time.strftime('%Y-%m-%d %H:%M:%S')}) is skewed by "
                f"{delta_hours:.1f}h vs controller ({ref_now.strftime('%Y-%m-%d %H:%M:%S')}); "
                "stale clocks cause `veriexec: certificate is not yet valid` during install. "
                "Run `precheck --fix` or `set date` / fix NTP."
            ),
        )
    return CheckResult(
        name="system_clock_skew",
        passed=True,
        hard_stop=False,
        severity="info",
        message=f"Switch clock is in sync ({sw_time.strftime('%Y-%m-%d %H:%M:%S')}).",
    )


_RE_CPU_WARN_PCT = 70.0
_RE_CPU_CRIT_PCT = 95.0
_RE_TRANSIENT_LOAD5_CEIL = 1.0
_RE_STARVATION_LOAD5_FLOOR = 2.5

_CLI_IDLE_PCT_RE = re.compile(
    r"^\s*Idle\s+(\d+(?:\.\d+)?)\s+percent\b", re.IGNORECASE | re.MULTILINE
)
_CLI_5MIN_ROW_RE = re.compile(
    r"^\s*5\s*min\s+\d+\s+\d+\s+\d+\s+\d+\s+(\d+(?:\.\d+)?)\b",
    re.IGNORECASE | re.MULTILINE,
)
_CLI_LOAD_AVG_RE = re.compile(
    r"Load averages:\s*(\d+(?:\.\d+)?)\s+(\d+(?:\.\d+)?)\s+(\d+(?:\.\d+)?)",
    re.IGNORECASE,
)
_TOP_PROC_LINE_RE = re.compile(r"^\s*(\d+)\s+\S+\s+.*?(\d+(?:\.\d+)?)%\s+(.+?)\s*$")
_IDLE_PROC_RE = re.compile(r"^\[?(?:idle(?::.*)?|swi\d*:.*|intr)\]?$", re.IGNORECASE)
_INSTALLER_PROC_RE = re.compile(r"(?:^|/|\b)(?:pkg|jinstall|request-package-add)\b", re.IGNORECASE)

_KNOWN_JUNOS_CPU_BUG_DAEMONS: dict[str, str] = {
    "jdhcpd": (
        "known Junos 18.x/19.x DHCP daemon CPU spin (commonly triggered by "
        "`dhcp-service traceoptions`; cleared by upgrade + `harden --clean-debug-traceoptions`)"
    ),
    "pfed": "known legacy Junos PFE telemetry/slow-path daemon CPU bug (cleared by upgrade)",
    "fxpc": "known EX2300/EX3400 FPC slow-path CPU bug on legacy Junos (cleared by upgrade)",
    "pfesta": "known legacy Junos PFE statistics daemon CPU bug (cleared by upgrade)",
    "mib2d": "SNMP MIB walk / heavy NMS polling spike on mib2d",
    "snmpd": "SNMP polling spike on snmpd",
    "chassisd": "chassisd sensor/transceiver polling spike",
    "httpd": "J-Web httpd overhead (cleared by `harden --disable-jweb`)",
    "php": "J-Web PHP worker overhead (cleared by `harden --disable-jweb`)",
}


def _first_float_field(node: dict[str, Any], key: str) -> float | None:
    raw_list = node.get(key)
    if isinstance(raw_list, list) and raw_list:
        first = raw_list[0]
        raw_val = first.get("data") if isinstance(first, dict) else first
    elif isinstance(raw_list, dict):
        raw_val = raw_list.get("data")
    else:
        raw_val = raw_list
    if raw_val is None:
        return None
    try:
        return float(str(raw_val).strip())
    except ValueError:
        return None


def parse_routing_engine_cpu(
    re_output: str,
) -> tuple[float | None, float | None, float | None]:
    """Parse `(idle_5s_pct, idle_5m_pct, load_avg_5m)` from JSON or CLI `show chassis routing-engine`."""
    stripped = re_output.strip()
    if not stripped:
        return None, None, None

    if stripped.startswith("{"):
        try:
            data = json.loads(stripped)
        except json.JSONDecodeError:
            data = None
        if isinstance(data, dict):
            re_items: list[dict[str, Any]] = []
            if "multi-routing-engine-results" in data:
                for res in _as_list(data.get("multi-routing-engine-results")):
                    if isinstance(res, dict):
                        for item in _as_list(res.get("multi-routing-engine-item")):
                            if isinstance(item, dict):
                                for rei in _as_list(item.get("route-engine-information")):
                                    if isinstance(rei, dict):
                                        for re_node in _as_list(rei.get("route-engine")):
                                            if isinstance(re_node, dict):
                                                re_items.append(re_node)
            for rei in _as_list(data.get("route-engine-information")):
                if isinstance(rei, dict):
                    for re_node in _as_list(rei.get("route-engine")):
                        if isinstance(re_node, dict):
                            re_items.append(re_node)

            if re_items:
                idle_5s_vals = [
                    v
                    for v in (_first_float_field(n, "cpu-idle") for n in re_items)
                    if v is not None
                ]
                idle_5m_vals = [
                    v
                    for v in (_first_float_field(n, "cpu-idle2") for n in re_items)
                    if v is not None
                ]
                load5_vals = [
                    v
                    for v in (_first_float_field(n, "load-average-five") for n in re_items)
                    if v is not None
                ]
                return (
                    min(idle_5s_vals) if idle_5s_vals else None,
                    min(idle_5m_vals) if idle_5m_vals else None,
                    max(load5_vals) if load5_vals else None,
                )

    idle_5s: float | None = None
    idle_5m: float | None = None
    load_5m: float | None = None

    m_5m = _CLI_5MIN_ROW_RE.search(re_output)
    if m_5m:
        idle_5m = float(m_5m.group(1))
    m_idle = _CLI_IDLE_PCT_RE.search(re_output)
    if m_idle:
        idle_5s = float(m_idle.group(1))
    m_load = _CLI_LOAD_AVG_RE.search(re_output)
    if m_load:
        load_5m = float(m_load.group(2))
    return idle_5s, idle_5m, load_5m


def _parse_top_processes(proc_output: str, limit: int = 3) -> list[tuple[int, float, str]]:
    """Extract top `(pid, wcpu_pct, command)` non-idle processes from `show system processes extensive`."""
    procs: list[tuple[int, float, str]] = []
    for raw_line in proc_output.splitlines():
        m = _TOP_PROC_LINE_RE.match(raw_line)
        if not m:
            continue
        pid = int(m.group(1))
        wcpu = float(m.group(2))
        cmd = m.group(3).strip()
        # Strip FreeBSD thread suffix like `jdhcpd{jdhcpd}` while keeping readable name
        clean_cmd = cmd.split("{", 1)[0].strip() or cmd
        if _IDLE_PROC_RE.match(clean_cmd):
            continue
        if wcpu <= 0.0:
            continue
        procs.append((pid, wcpu, clean_cmd))
    procs.sort(key=lambda item: item[1], reverse=True)
    return procs[:limit]


def check_routing_engine_cpu(
    transport: SwitchTransport,
    evidence_dir: Path | None = None,
) -> CheckResult:
    """Inspect Routing Engine CPU & top daemons to distinguish transient CLI spikes, daemon bugs, and starvation."""
    re_out = transport.run_command("show chassis routing-engine | display json")
    if not re_out.strip().startswith("{"):
        re_txt = transport.run_command("show chassis routing-engine")
        if re_txt.strip() and not re_txt.strip().startswith("OK:"):
            re_out = re_txt

    if evidence_dir is not None:
        evidence_dir.mkdir(parents=True, exist_ok=True)
        (evidence_dir / "routing_engine_cpu.txt").write_text(re_out, encoding="utf-8")

    idle_5s, idle_5m, load_5m = parse_routing_engine_cpu(re_out)
    if idle_5m is None and idle_5s is None:
        return CheckResult(
            name="routing_engine_cpu",
            passed=True,
            hard_stop=False,
            severity="info",
            message="Routing Engine CPU telemetry unavailable or non-standard format.",
        )

    using_5m = idle_5m is not None
    effective_idle = idle_5m if idle_5m is not None else (idle_5s or 0.0)
    busy_pct = round(max(0.0, min(100.0, 100.0 - effective_idle)), 1)
    load_note = f", load_5m={load_5m:.2f}" if load_5m is not None else ""

    if busy_pct < _RE_CPU_WARN_PCT:
        window_lbl = "5m avg" if using_5m else "sample"
        return CheckResult(
            name="routing_engine_cpu",
            passed=True,
            hard_stop=False,
            severity="info",
            message=f"Routing Engine CPU normal ({busy_pct:.1f}% busy [{window_lbl}]{load_note}).",
            details={"busy_pct": busy_pct, "load_5m": load_5m, "using_5m": using_5m},
        )

    # On Junos 18.x EX3400, `cpu-idle` is an instantaneous 5-second window that spikes during SSH/CLI
    # queries while `load-average-five` stays well below 1.0. Do not false-alarm on transient CLI spikes.
    if (
        not using_5m
        and busy_pct < _RE_CPU_CRIT_PCT
        and load_5m is not None
        and load_5m < _RE_TRANSIENT_LOAD5_CEIL
    ):
        return CheckResult(
            name="routing_engine_cpu",
            passed=True,
            hard_stop=False,
            severity="info",
            message=(
                f"Routing Engine 5-min load average normal (load_5m={load_5m:.2f}; "
                f"transient 5s CLI sample={busy_pct:.1f}% busy)."
            ),
            details={
                "busy_pct": busy_pct,
                "load_5m": load_5m,
                "using_5m": False,
                "transient_cli_spike": True,
            },
        )

    proc_out = transport.run_command("show system processes extensive | no-more", read_timeout=60)
    if evidence_dir is not None:
        (evidence_dir / "high_cpu_processes.txt").write_text(proc_out, encoding="utf-8")

    top_procs = _parse_top_processes(proc_out, limit=3)
    top_summary = (
        ", ".join(f"{cmd} ({wcpu:.1f}%, pid {pid})" for pid, wcpu, cmd in top_procs)
        if top_procs
        else "no active user/daemon hog parsed"
    )

    installer_hog = next(
        (
            (pid, wcpu, cmd)
            for pid, wcpu, cmd in top_procs
            if _INSTALLER_PROC_RE.search(cmd) and wcpu >= 5.0
        ),
        None,
    )
    if installer_hog is not None:
        pid, wcpu, cmd = installer_hog
        return CheckResult(
            name="routing_engine_cpu",
            passed=False,
            hard_stop=True,
            severity="fail",
            message=(
                f"Active/wedged package installer process `{cmd}` (pid {pid}, {wcpu:.1f}% WCPU) "
                f"detected with RE CPU at {busy_pct:.1f}%{load_note}; aborting to prevent concurrent install corruption."
            ),
            details={"busy_pct": busy_pct, "load_5m": load_5m, "top_processes": top_procs},
        )

    bug_hint = ""
    suspected_bug_daemon = ""
    for _pid, _wcpu, cmd in top_procs:
        base_name = Path(cmd.split()[0]).name.strip("[]").lower()
        for daemon_key, hint in _KNOWN_JUNOS_CPU_BUG_DAEMONS.items():
            if base_name == daemon_key or base_name.startswith(f"{daemon_key}."):
                suspected_bug_daemon = daemon_key
                bug_hint = f" Likely {hint}."
                break
        if bug_hint:
            break

    if busy_pct >= _RE_CPU_CRIT_PCT and (load_5m is None or load_5m >= _RE_STARVATION_LOAD5_FLOOR):
        return CheckResult(
            name="routing_engine_cpu",
            passed=False,
            hard_stop=True,
            severity="fail",
            message=(
                f"Critical Routing Engine CPU starvation ({busy_pct:.1f}% busy{load_note}; "
                f"top: {top_summary}).{bug_hint} Clear runaway process before `software add` so `mgd` does not stall."
            ),
            details={
                "busy_pct": busy_pct,
                "load_5m": load_5m,
                "top_processes": top_procs,
                "suspected_daemon_bug": suspected_bug_daemon,
            },
        )

    return CheckResult(
        name="routing_engine_cpu",
        passed=True,
        hard_stop=False,
        severity="warn",
        message=(
            f"Elevated Routing Engine CPU ({busy_pct:.1f}% busy{load_note}; top: {top_summary})."
            f"{bug_hint} Captured `high_cpu_processes.txt`; `mgd` headroom sufficient to proceed."
        ),
        details={
            "busy_pct": busy_pct,
            "load_5m": load_5m,
            "top_processes": top_procs,
            "suspected_daemon_bug": suspected_bug_daemon,
        },
    )


_CLI_ERROR_RE = re.compile(
    r"(?:^\s*error:|syntax error|unknown command|permission denied)",
    re.IGNORECASE | re.MULTILINE,
)
_PATH_SAFE_RE = re.compile(r"[^A-Za-z0-9._-]+")

TRIAGE_CHECKS = frozenset(
    {
        "fs_read_write",
        "fs_flash_errors",
        "chassis_health",
        "no_crash_dumps",
        "uplink_optics_health",
        "storage_floor",
        "recovery_snapshot",
    }
)


def sanitize_path_segment(value: str, fallback: str = "unknown") -> str:
    """Sanitize a single path component so it cannot traverse or inject path separators."""
    cleaned = _PATH_SAFE_RE.sub("_", value.strip())
    cleaned = cleaned.strip("._")
    if not cleaned or cleaned in (".", "..") or ".." in cleaned:
        return fallback
    return cleaned


def safe_subpath(root: Path, *segments: str) -> Path:
    """Join sanitized path segments under root and verify containment."""
    root_resolved = root.resolve()
    target = root.joinpath(*(sanitize_path_segment(seg) for seg in segments))
    target_resolved = target.resolve()
    if target_resolved != root_resolved and root_resolved not in target_resolved.parents:
        raise ValueError(f"Resolved path {target_resolved} escapes root {root_resolved}")
    return target


def _parse_mb(token: str) -> int | None:
    match = _STORAGE_SIZE_RE.match(token.strip())
    if not match:
        return None
    val = float(match.group(1))
    unit = (match.group(2) or "").upper()
    if not unit:
        return 0 if val == 0 else None
    scale = {
        "B": 1 / (1024 * 1024),
        "K": 1 / 1024,
        "M": 1,
        "G": 1024,
        "T": 1024 * 1024,
    }[unit]
    return int(val * scale)


def _as_list(val: Any) -> list[Any]:
    if isinstance(val, list):
        return val
    if isinstance(val, dict):
        return [val]
    return []


def _extract_json_section(data: dict[str, Any], section: str) -> dict[str, Any]:
    if "multi-routing-engine-results" in data:
        results = _as_list(data.get("multi-routing-engine-results"))
        for res in results:
            if not isinstance(res, dict):
                continue
            items = _as_list(res.get("multi-routing-engine-item"))
            for item in items:
                if not isinstance(item, dict):
                    continue
                secs = _as_list(item.get(section))
                if secs and isinstance(secs[0], dict):
                    return secs[0]
        return {}
    secs = _as_list(data.get(section))
    return secs[0] if secs and isinstance(secs[0], dict) else {}


def parse_junos_storage(storage_output: str) -> tuple[int | None, dict[str, int]]:
    """Parse available MB from `show system storage` (JSON or text), prioritizing /var/tmp, /var, /.mount."""
    mounts: dict[str, int] = {}
    text = storage_output.strip()
    if text.startswith("{"):
        try:
            data = json.loads(text)
            if isinstance(data, dict):
                sec = _extract_json_section(data, "system-storage-information")
                fs_list = _as_list(sec.get("filesystem"))
                for fs in fs_list:
                    if not isinstance(fs, dict):
                        continue
                    mount_nodes = _as_list(fs.get("mounted-on"))
                    mount = (
                        str(mount_nodes[0].get("data", "")).strip()
                        if mount_nodes and isinstance(mount_nodes[0], dict)
                        else ""
                    )
                    avail_nodes = _as_list(fs.get("available-blocks"))
                    avail_node = (
                        avail_nodes[0] if avail_nodes and isinstance(avail_nodes[0], dict) else {}
                    )
                    attrs = avail_node.get("attributes")
                    fmt = (
                        str(attrs.get("junos:format", "")).strip()
                        if isinstance(attrs, dict)
                        else ""
                    )
                    blocks = str(avail_node.get("data", "")).strip()
                    mb = _parse_mb(fmt) if fmt else None
                    if mb is None and blocks.isdigit():
                        mb = int(blocks) // 2048
                    if mount and mb is not None:
                        mounts[mount] = mb
        except (ValueError, KeyError, IndexError, TypeError, AttributeError):
            mounts = {}

    if not mounts:
        pending_dev: str | None = None
        for line in text.splitlines():
            parts = line.split()
            if not parts:
                pending_dev = None
                continue
            if len(parts) == 1 and parts[0].startswith("/"):
                pending_dev = parts[0]
                continue
            if pending_dev is not None and len(parts) == 5:
                parts = [pending_dev, *parts]
                pending_dev = None
            else:
                pending_dev = None

            if len(parts) >= 6:
                mount = parts[-1]
                avail_mb = _parse_mb(parts[3])
            elif len(parts) == 5 and parts[-1].startswith("/") and _parse_mb(parts[0]) is not None:
                mount = parts[-1]
                avail_mb = _parse_mb(parts[2])
            else:
                continue

            if avail_mb is not None:
                mounts[mount] = avail_mb

    for preferred in ("/var/tmp", "/var", "/.mount", "/"):  # nosec B108
        if preferred in mounts:
            return mounts[preferred], mounts
    return None, mounts


def parse_recovery_snapshot(snapshot_output: str) -> str:
    """Extract recovery snapshot Junos version from `show system snapshot media internal`."""
    in_recovery = False
    for line in snapshot_output.splitlines():
        if "Recovery Snapshots:" in line:
            in_recovery = True
            continue
        if in_recovery:
            match = _SNAPSHOT_VER_RE.search(line)
            if match:
                return match.group(1)
    return ""


def _extract_version_and_model(ver_json: str, ver_txt: str) -> tuple[str, str]:
    """Extract exact (junos_version, product_model) from JSON or text `show version`."""
    live_ver = ""
    live_model = ""
    if ver_json.strip().startswith("{"):
        try:
            vdata = json.loads(ver_json)
            if isinstance(vdata, dict):
                sw_info = _extract_json_section(vdata, "software-information")
                ver_nodes = _as_list(sw_info.get("junos-version"))
                if ver_nodes and isinstance(ver_nodes[0], dict):
                    live_ver = str(ver_nodes[0].get("data", "")).strip()
                model_nodes = _as_list(sw_info.get("product-model"))
                if model_nodes and isinstance(model_nodes[0], dict):
                    live_model = str(model_nodes[0].get("data", "")).strip()
        except (ValueError, KeyError, IndexError, TypeError, AttributeError):
            live_ver = ""
            live_model = ""

    if not live_ver and ver_txt:
        m_ver = _JUNOS_VER_LINE_RE.search(ver_txt) or _JUNOS_BRACKET_VER_RE.search(ver_txt)
        if m_ver:
            live_ver = m_ver.group(1).strip()

    if not live_model and ver_txt:
        m_model = _MODEL_LINE_RE.search(ver_txt)
        if m_model:
            live_model = m_model.group(1).strip()

    return live_ver, live_model


def collect_baseline(
    transport: SwitchTransport,
    output_dir: Path,
    fast_delta: bool = False,
) -> dict[str, str]:
    """Run baseline commands (full 28-cmd capture or fast 11-cmd intermediate delta)."""
    output_dir.mkdir(parents=True, exist_ok=True)
    results: dict[str, str] = {}
    commands = FAST_DELTA_COMMANDS if fast_delta else BASELINE_COMMANDS
    for filename, cmd in commands:
        timeout = 180 if cmd in _HEAVY_BASELINE_COMMANDS else 60
        output = transport.run_command(cmd, read_timeout=timeout)
        results[cmd] = output
        (output_dir / filename).write_text(output, encoding="utf-8")
    return results


def check_config_landmines(
    config_set_text: str,
    evidence_dir: Path | None = None,
) -> list[CheckResult]:
    """Scan set-format configuration for deprecated SSH, legacy switching, and telnet risks."""
    warnings: list[str] = []
    ssh_deactivated = bool(_DEACTIVATE_SSH_RE.search(config_set_text))
    telnet_deactivated = bool(_DEACTIVATE_TELNET_RE.search(config_set_text))

    if not ssh_deactivated:
        seen_ssh: set[str] = set()
        for line in config_set_text.splitlines():
            stripped = line.strip()
            if not stripped.lower().startswith("set "):
                continue
            if "system services ssh" in stripped.lower() and _WEAK_SSH_RE.search(stripped):
                if stripped not in seen_ssh:
                    seen_ssh.add(stripped)
                    warnings.append(f"Deprecated SSH crypto/protocol stanza: {stripped}")

    if _LEGACY_SWITCHING_RE.search(config_set_text):
        warnings.append(
            "Legacy non-ELS `ethernet-switching-options` syntax detected (review release notes before crossing trains)."
        )
    if not telnet_deactivated and _TELNET_RE.search(config_set_text):
        warnings.append("Plaintext `system services telnet` is enabled.")

    jweb_deactivated = bool(
        re.search(
            r"^\s*deactivate\s+system(?:\s+services(?:\s+web-management\b)?)?\s*$",
            config_set_text,
            re.IGNORECASE | re.MULTILINE,
        )
    )
    if not jweb_deactivated and re.search(
        r"^\s*set\s+system\s+services\s+web-management\b",
        config_set_text,
        re.IGNORECASE | re.MULTILINE,
    ):
        warnings.append(
            "J-Web (`system services web-management`) is enabled — high CVE surface and EX2300/EX3400 "
            "RAM/flash overhead (remove post-upgrade via `junos-upgrader harden --disable-jweb`)."
        )

    if evidence_dir is not None:
        evidence_dir.mkdir(parents=True, exist_ok=True)
        body = "\n".join(warnings) if warnings else "No configuration landmines detected."
        (evidence_dir / "config_landmines.txt").write_text(body + "\n", encoding="utf-8")

    if not warnings:
        return [
            CheckResult(
                name="config_landmines",
                passed=True,
                hard_stop=False,
                severity="info",
                message="No cross-train configuration landmines detected.",
            )
        ]

    return [
        CheckResult(
            name="config_landmines",
            passed=False,
            hard_stop=False,
            severity="warn",
            message=w,
        )
        for w in warnings
    ]


def _read_existing_recovery_field(output_path: Path, prefix: str) -> str:
    if not output_path.is_file():
        return ""
    try:
        for line in output_path.read_text(encoding="utf-8").splitlines():
            if line.startswith(prefix):
                val = line[len(prefix) :].strip()
                if val and not val.startswith("<"):
                    return val
    except OSError:
        return ""
    return ""


def generate_recovery_sheet(
    switch: SwitchRecord,
    policy: PlatformPolicy,
    baseline: dict[str, str],
    output_path: Path,
) -> Path:
    """Generate a ready-to-paste loader/USB/TFTP recovery cheat-sheet from live baseline data."""
    cfg_set = baseline.get("show configuration | display set | no-more", "")
    route_txt = baseline.get("show route", "")

    netmask = "255.255.255.0"
    cidr_match = re.search(rf"\b{re.escape(switch.management_ip)}/(\d+)\b", cfg_set)
    if cidr_match:
        try:
            iface = ipaddress.IPv4Interface(f"{switch.management_ip}/{cidr_match.group(1)}")
            netmask = str(iface.netmask)
        except ValueError:
            pass
    else:
        prev_mask = _read_existing_recovery_field(output_path, "Netmask:")
        if prev_mask:
            netmask = prev_mask

    gateway = "<DEFAULT_GATEWAY>"
    gw_cfg = re.search(r"routing-options static route 0\.0\.0\.0/0 next-hop (\S+)", cfg_set)
    if gw_cfg:
        gateway = gw_cfg.group(1)
    else:
        gw_rt = re.search(r"0\.0\.0\.0/0.*?\bto\s+(\d+\.\d+\.\d+\.\d+)", route_txt, re.DOTALL)
        if gw_rt:
            gateway = gw_rt.group(1)
        else:
            prev_gw = _read_existing_recovery_field(output_path, "Gateway:")
            if prev_gw:
                gateway = prev_gw

    if any(tok in policy.expected_arch for tok in ("vmhost", "qfx", "ex-4650")):
        recovery_cmds = (
            "Boot Alternate Slice / USB Recovery (Host/QFX/EX4300-MP):\n"
            "  1. Capture console output and check boot menu for alternate slice.\n"
            "  2. If VMHost fails: boot from certified USB install media and restore config.set.txt.\n"
            "  3. Post-boot verify `show vmhost status` and `request system configuration rescue save`.\n"
        )
    else:
        recovery_cmds = (
            "Loader TFTP Format/Install Procedure (EX2300/EX3400/EX4100/EX4300/EX4400):\n"
            f"  loader> set ipaddr={switch.management_ip}\n"
            f"  loader> set netmask={netmask}\n"
            f"  loader> set gatewayip={gateway}\n"
            "  loader> set serverip=<TFTP_SERVER_IP>\n"
            f"  loader> install --format tftp://<TFTP_SERVER_IP>/<junos-install-media-net-{policy.family_dir}.tgz>\n"
        )

    lines = [
        f"# Recovery Cheat-Sheet: {switch.hostname}",
        f"Site: {switch.site}",
        f"Model: {switch.model} (arch={switch.kernel_arch or policy.expected_arch})",
        f"Serial: {switch.serial_number}",
        f"Management IP: {switch.management_ip}",
        f"Netmask: {netmask}",
        f"Gateway: {gateway}",
        f"Version at Backup: {switch.current_version} -> Target: {switch.final_target or policy.final_target}",
        f"OAM Recovery Snapshot: {switch.recovery_snapshot or 'none recorded'}",
        f"Console Server / Port: {switch.console_port or 'UNASSIGNED (local console required)'}",
        f"Upstream Switch: {switch.upstream_switch or 'unknown'} ({switch.upstream_local_port} <-> {switch.upstream_remote_port})",
        "",
        recovery_cmds.rstrip(),
        "",
        "Restore saved config after recovery boot:",
        "  configure",
        "  load override /var/tmp/config.set.txt",
        "  commit and-quit",
    ]
    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return output_path


def backup_configuration(
    transport: SwitchTransport,
    config_dir: Path,
    baseline: dict[str, str],
    save_rescue: bool = True,
) -> Path:
    """Persist set-format and hierarchical configs (when captured) and optionally save rescue config."""
    config_dir.mkdir(parents=True, exist_ok=True)
    set_cfg = baseline.get("show configuration | display set | no-more", "")
    set_path = config_dir / "config.set.txt"
    set_path.write_text(set_cfg, encoding="utf-8")

    hier_cfg = baseline.get("show configuration | no-more", "")
    if hier_cfg:
        hier_path = config_dir / "config.hierarchical.txt"
        hier_path.write_text(hier_cfg, encoding="utf-8")

    if save_rescue:
        transport.run_command("request system configuration rescue save")
    return set_path


def _extract_safe_var_tmp_tgz_paths(tmp_list: str) -> list[str]:
    """Extract only safe regular `/var/tmp/<name>.tgz` paths from `file list /var/tmp detail`."""
    paths: list[str] = []
    seen: set[str] = set()
    for raw_line in tmp_list.splitlines():
        line = raw_line.strip()
        if not line or line.lower().startswith("total ") or line.endswith(":"):
            continue
        # Never follow or delete symlink entries or symlink targets
        if line.startswith("l") or " -> " in line:
            continue
        parts = line.split()
        if not parts:
            continue
        # In `ls -l` detail output, columns 0..7 are perms/links/owner/group/size/month/day/time
        if len(parts) >= 9 and parts[0][0] in "-d":
            if parts[0].startswith("d"):
                continue
            token = " ".join(parts[8:])
        elif len(parts) == 1:
            token = parts[0]
        else:
            token = parts[-1]

        if token.startswith("/var/tmp/"):  # nosec B108
            candidate_name = token[len("/var/tmp/") :]  # nosec B108
        elif "/" in token or "\\" in token:
            continue
        else:
            candidate_name = token

        if ".." in candidate_name or not SAFE_PACKAGE_FILENAME_RE.fullmatch(candidate_name):
            continue
        full_path = f"/var/tmp/{candidate_name}"  # nosec B108
        if full_path not in seen:
            seen.add(full_path)
            paths.append(full_path)
    return paths


def auto_cleanup_storage(
    transport: SwitchTransport,
    evidence_dir: Path,
    execute_cleanup: bool = True,
    preserve_paths: set[str] | None = None,
    mounts_out: dict[str, int] | None = None,
) -> tuple[int | None, str]:
    """Audit /var/crash & /var/tmp, preview cleanup, and optionally execute safe cleanup."""
    evidence_dir.mkdir(parents=True, exist_ok=True)
    crash_list = transport.run_command("file list /var/crash detail")
    tmp_list = transport.run_command("file list /var/tmp detail")
    dry_clean = transport.run_command("request system storage cleanup dry-run", read_timeout=90)

    (evidence_dir / "var_crash_list.txt").write_text(crash_list, encoding="utf-8")
    (evidence_dir / "var_tmp_list.txt").write_text(tmp_list, encoding="utf-8")
    (evidence_dir / "storage_cleanup_dry_run.txt").write_text(dry_clean, encoding="utf-8")

    preserved = {p.strip() for p in (preserve_paths or set()) if p.strip()}
    if execute_cleanup:
        for full_path in _extract_safe_var_tmp_tgz_paths(tmp_list):
            if full_path in preserved:
                continue
            transport.run_command(f"file delete {full_path}")
        # Junos `request system storage cleanup` purges /var/tmp/*; skip it when preserving a pre-staged image
        if not any(p.startswith("/var/tmp/") for p in preserved):  # nosec B108
            clean_out = transport.run_command(
                "request system storage cleanup no-confirm", read_timeout=120
            )
            (evidence_dir / "storage_cleanup_executed.txt").write_text(clean_out, encoding="utf-8")

    storage_json = transport.run_command("show system storage | display json")
    if not storage_json.strip().startswith("{"):
        storage_json = transport.run_command("show system storage")
    free_mb, parsed_mounts = parse_junos_storage(storage_json)
    if mounts_out is not None:
        mounts_out.update(parsed_mounts)
    return free_mb, dry_clean


def _cleanup_non_recovery_snapshots_if_needed(
    transport: SwitchTransport,
    evidence_dir: Path,
    free_mb: int | None,
    min_free_mb: int,
    mounts_out: dict[str, int] | None = None,
) -> tuple[int | None, bool]:
    """Delete non-recovery `snap.*` user snapshots ONLY when standard cleanup leaves flash below floor.

    Never touches the OAM `recovery.ufs` snapshot.
    """
    if free_mb is not None and free_mb >= min_free_mb:
        return free_mb, False
    snap_del_out = transport.run_command("request system snapshot delete snap.*", read_timeout=120)
    (evidence_dir / "snapshot_user_cleanup.txt").write_text(snap_del_out, encoding="utf-8")
    lower = snap_del_out.lower()
    if (
        not lower.strip()
        or _CLI_ERROR_RE.search(snap_del_out)
        or "no matching" in lower
        or "not found" in lower
        or snap_del_out.strip().startswith("OK:")
    ):
        return free_mb, False

    storage_json = transport.run_command("show system storage | display json")
    if not storage_json.strip().startswith("{"):
        storage_json = transport.run_command("show system storage")
    new_free_mb, parsed_mounts = parse_junos_storage(storage_json)
    if mounts_out is not None and parsed_mounts:
        mounts_out.update(parsed_mounts)
    return (new_free_mb if new_free_mb is not None else free_mb), True


def evaluate_hardware_and_fs_triage(
    transport: SwitchTransport,
    switch: SwitchRecord,
    policy: PlatformPolicy,
    evidence_dir: Path,
    config_root: Path,
    execute_cleanup: bool = False,
    ignore_old_cores: bool = False,
    expected_hop_filename: str = "",
) -> tuple[TriageVerdict, list[CheckResult]]:
    """Run hardware, flash filesystem, crash, and optics triage to separate Replace vs Upgrade."""
    evidence_dir.mkdir(parents=True, exist_ok=True)
    checks: list[CheckResult] = []
    replace_triggers: list[str] = []

    preserve: set[str] | None = None
    # Only preserve when an image is actually staged on-device under /var/tmp/
    if switch.staged_package and switch.staged_package.startswith("/var/tmp/"):  # nosec B108
        staged_name = Path(switch.staged_package).name
        if not expected_hop_filename or staged_name == expected_hop_filename:
            preserve = {f"/var/tmp/{staged_name}"}  # nosec B108
    parsed_mounts: dict[str, int] = {}
    free_mb, _ = auto_cleanup_storage(
        transport,
        evidence_dir,
        execute_cleanup=execute_cleanup,
        preserve_paths=preserve,
        mounts_out=parsed_mounts,
    )
    switch.free_storage_mb = free_mb
    if parsed_mounts:
        tmpfs_mb = parsed_mounts.get("/.mount/tmp")
        if tmpfs_mb is None:
            tmpfs_mb = parsed_mounts.get("/tmp")  # nosec B108
        switch.tmpfs_free_mb = tmpfs_mb
        var_mb = parsed_mounts.get("/var")
        if var_mb is None:
            var_mb = parsed_mounts.get("/.mount/var")
        if var_mb is not None:
            switch.var_free_mb = var_mb

    # 1. Read-only mount check (fail-closed if mount output is empty or permission-denied)
    mount_out = transport.run_command('start shell command "mount"')
    (evidence_dir / "mounts.txt").write_text(mount_out, encoding="utf-8")
    mount_cmd_err = not mount_out.strip() or bool(_CLI_ERROR_RE.search(mount_out))
    ro_bad = (not mount_cmd_err) and bool(_RO_MOUNT_RE.search(mount_out))
    if mount_cmd_err:
        checks.append(
            CheckResult(
                name="fs_read_write",
                passed=False,
                hard_stop=True,
                severity="fail",
                message=(
                    'Unable to inspect mount state via `start shell command "mount"`: '
                    f"{mount_out.strip()[:160] or 'empty output'}"
                ),
            )
        )
    else:
        checks.append(
            CheckResult(
                name="fs_read_write",
                passed=not ro_bad,
                severity="replace" if ro_bad else "info",
                message=(
                    "Flash filesystems are mounted read-write."
                    if not ro_bad
                    else "CRITICAL: Root or /var/.mount filesystem mounted READ-ONLY!"
                ),
            )
        )
    if ro_bad:
        replace_triggers.append("Read-only filesystem detected")

    # 2. Flash/MMC hardware I/O errors in syslog (ignore our own UI_CMDLINE audit echo)
    log_out = transport.run_command(
        'show log messages | match "g_vfs_done|Input/output error|mmc[0-9]*:.*[Ee]rror|bad block|UNEXPECTED INCONSISTENCY" | except UI_CMDLINE | last 25 | no-more'
    )
    (evidence_dir / "flash_log_scan.txt").write_text(log_out, encoding="utf-8")
    filtered_log = "\n".join(
        ln
        for ln in log_out.splitlines()
        if "UI_CMDLINE" not in ln and "show log messages" not in ln
    )
    flash_err = bool(_FLASH_ERROR_RE.search(filtered_log))
    checks.append(
        CheckResult(
            name="fs_flash_errors",
            passed=not flash_err,
            severity="replace" if flash_err else "info",
            message=(
                "No flash/MMC I/O errors found in syslog."
                if not flash_err
                else f"CRITICAL: Flash/MMC I/O errors detected in messages: {filtered_log.strip()[:160]}"
            ),
        )
    )
    if flash_err:
        replace_triggers.append("Flash/MMC I/O errors in syslog")

    # 3. Chassis environment & alarms (Fan, Thermal, PSU, FPC, PoE hardware faults)
    env_out = transport.run_command("show chassis environment")
    chas_alarms = transport.run_command("show chassis alarms")
    sys_alarms = transport.run_command("show system alarms")
    (evidence_dir / "chassis_environment.txt").write_text(env_out, encoding="utf-8")
    (evidence_dir / "show_system_alarms.txt").write_text(sys_alarms, encoding="utf-8")

    alarm_bad = (
        "No alarms currently active" not in chas_alarms
        or "No alarms currently active" not in sys_alarms
    )
    chas_non_var_alarm = "No alarms currently active" not in chas_alarms and not (
        "1 alarms currently active" in chas_alarms and "/var partition usage is high" in chas_alarms
    )
    chas_hw_alarm = chas_non_var_alarm and bool(_HW_ALARM_RE.search(chas_alarms))
    # Empty redundant PSU/module slots report "Absent" even on healthy switches with unrelated alarms
    env_lower = env_out.lower()
    env_unreadable = not env_out.strip() or env_lower.lstrip().startswith("error:")
    hw_fault = (
        env_unreadable
        or any(bad in env_lower for bad in ("failed", "over temp", "defect", "offline"))
        or ("absent" in env_lower and chas_hw_alarm)
    )
    sys_alarm_match = re.search(r"(\d+)\s+alarms?\s+currently\s+active", sys_alarms, re.IGNORECASE)
    sys_alarm_count = int(sys_alarm_match.group(1)) if sys_alarm_match else 0
    sys_alarms_lower = sys_alarms.lower()
    var_usage_count = (
        sys_alarms_lower.count("/var partition usage is high")
        if "/var partition usage is high" in sys_alarms_lower
        and (free_mb is not None and free_mb >= policy.min_free_storage_mb)
        else 0
    )
    rescue_unset_count = sys_alarms_lower.count("rescue configuration is not set")
    benign_sys_count = var_usage_count + rescue_unset_count
    benign_minor_alarm = (
        alarm_bad
        and not chas_non_var_alarm
        and not hw_fault
        and sys_alarm_count > 0
        and benign_sys_count == sys_alarm_count
    )
    only_var_usage_alarm = benign_minor_alarm and var_usage_count > 0 and rescue_unset_count == 0
    only_rescue_unset_alarm = benign_minor_alarm and rescue_unset_count > 0 and var_usage_count == 0
    checks.append(
        CheckResult(
            name="chassis_health",
            passed=not (hw_fault or (alarm_bad and not benign_minor_alarm)),
            hard_stop=(hw_fault or (alarm_bad and not benign_minor_alarm)),
            severity=(
                "replace"
                if hw_fault
                else ("warn" if benign_minor_alarm else ("fail" if alarm_bad else "info"))
            ),
            message=(
                "Chassis environment OK and zero active alarms."
                if not (hw_fault or alarm_bad)
                else (
                    "Minor storage usage alarm active (/var partition usage is high) — auto-cleanup enabled for install."
                    if only_var_usage_alarm
                    else (
                        "Minor system alarm active (Rescue configuration is not set) — will be saved during backup."
                        if only_rescue_unset_alarm
                        else (
                            "Minor system alarms active (/var usage & rescue not set) — will be handled automatically."
                            if benign_minor_alarm
                            else f"Hardware/alarm fault: env_fault={hw_fault}, sys={sys_alarms.strip()!r}, chas={chas_alarms.strip()!r}"
                        )
                    )
                )
            ),
        )
    )
    if hw_fault:
        replace_triggers.append("Chassis fan/thermal/PSU/FPC hardware fault")

    # 4. Crash dumps in /var/crash
    crash_txt = (evidence_dir / "var_crash_list.txt").read_text(encoding="utf-8")
    crash_files = [
        line.strip()
        for line in crash_txt.splitlines()
        if any(ext in line for ext in ("vmcore", ".core"))
    ]
    crash_bad = len(crash_files) > 0 and not ignore_old_cores
    checks.append(
        CheckResult(
            name="no_crash_dumps",
            passed=not crash_bad,
            severity="replace" if crash_bad else "info",
            message=(
                "No kernel/process crash dumps in /var/crash."
                if not crash_bad
                else f"Crash dumps present in /var/crash: {', '.join(crash_files[:3])}"
            ),
        )
    )
    if crash_bad:
        replace_triggers.append("Core/vmcore crash dumps in /var/crash")

    # 5. Uplink optics alarms (only active ': On' alarms on admin-up ports, never ': Off' or admin-down unused SFPs)
    optics_out = transport.run_command("show interfaces diagnostics optics")
    optics_blocks = re.split(r"(?m)^(?=Physical interface:\s+\S+)", optics_out)
    optics_alarm_ifaces: list[str] = []
    optics_untagged_alarm = False
    for blk in optics_blocks:
        if not _OPTICS_ACTIVE_ALARM_RE.search(blk):
            continue
        m_if = re.match(r"Physical interface:\s+(\S+)", blk.strip())
        if m_if:
            optics_alarm_ifaces.append(m_if.group(1))
        else:
            optics_untagged_alarm = True
    if optics_alarm_ifaces:
        terse_out = transport.run_command("show interfaces terse")
        admin_down_ifaces = {
            parts[0]
            for ln in terse_out.splitlines()
            if len((parts := ln.split())) >= 3 and parts[1].lower() == "down"
        }
        optics_alarm_ifaces = [
            iface for iface in optics_alarm_ifaces if iface not in admin_down_ifaces
        ]
    optics_bad = optics_untagged_alarm or bool(optics_alarm_ifaces)
    checks.append(
        CheckResult(
            name="uplink_optics_health",
            passed=not optics_bad,
            severity="replace" if optics_bad else "info",
            message=(
                "Optics levels within normal thresholds (or copper only / admin-down unused SFPs)."
                if not optics_bad
                else (
                    "Optics alarm detected on active port(s) "
                    f"({', '.join(optics_alarm_ifaces) or 'unknown'}) — risk of link loss after reboot!"
                )
            ),
        )
    )
    if optics_bad:
        replace_triggers.append("Optics alarm on SFP/SFP+ link")

    # 6. Storage floor (only quarantine as replace-recommended if cleanup was already attempted)
    if execute_cleanup and (free_mb is None or free_mb < policy.min_free_storage_mb):
        free_mb, deleted_snaps = _cleanup_non_recovery_snapshots_if_needed(
            transport,
            evidence_dir,
            free_mb,
            policy.min_free_storage_mb,
            mounts_out=parsed_mounts,
        )
        if deleted_snaps:
            switch.free_storage_mb = free_mb
    storage_ok = free_mb is not None and free_mb >= policy.min_free_storage_mb
    storage_quarantine = (not storage_ok) and execute_cleanup
    checks.append(
        CheckResult(
            name="storage_floor",
            passed=storage_ok,
            severity="replace" if storage_quarantine else ("fail" if not storage_ok else "info"),
            message=(
                f"Free storage {free_mb} MB >= {policy.min_free_storage_mb} MB floor."
                if storage_ok
                else (
                    f"Storage {free_mb} MB below minimum {policy.min_free_storage_mb} MB floor."
                    if execute_cleanup
                    else (
                        f"Storage {free_mb} MB below minimum {policy.min_free_storage_mb} MB floor "
                        "(read-only precheck: run `stage`/`upgrade` with --auto-cleanup or free space first)."
                    )
                )
            ),
            details={"free_mb": free_mb, "min_mb": policy.min_free_storage_mb},
        )
    )
    if storage_quarantine:
        replace_triggers.append(
            f"Insufficient storage ({free_mb} MB < {policy.min_free_storage_mb} MB)"
        )

    # 6b. Hypervisor / KVM host disk floor on dual-OS platforms (`jinstall-host-*`)
    if any(tok in policy.expected_arch.lower() for tok in ("vmhost", "qfx", "ex-4650")):
        host_df_out = transport.run_command('request app-engine host-cmd "df -h"')
        host_free_mb = parse_host_disk_free_mb(host_df_out, "/")
        if host_free_mb is not None:
            (evidence_dir / "host_df.txt").write_text(host_df_out, encoding="utf-8")
            host_ok = host_free_mb >= policy.min_free_storage_mb
            checks.append(
                CheckResult(
                    name="host_storage_floor",
                    passed=host_ok,
                    hard_stop=not host_ok,
                    severity="info" if host_ok else "fail",
                    message=(
                        f"Host OS root free storage {host_free_mb} MB >= {policy.min_free_storage_mb} MB floor."
                        if host_ok
                        else (
                            f"Host OS root free storage {host_free_mb} MB below "
                            f'{policy.min_free_storage_mb} MB floor (`request app-engine host-cmd "df -h"`).'
                        )
                    ),
                    details={"host_free_mb": host_free_mb, "min_mb": policy.min_free_storage_mb},
                )
            )

    # 7. Recovery snapshot info (informational/warning)
    snap_out = transport.run_command("show system snapshot media internal")
    switch.recovery_snapshot = parse_recovery_snapshot(snap_out)
    checks.append(
        CheckResult(
            name="recovery_snapshot",
            passed=True,
            hard_stop=False,
            severity="info" if switch.recovery_snapshot else "warn",
            message=(
                f"Recovery OAM snapshot present: {switch.recovery_snapshot}."
                if switch.recovery_snapshot
                else "No internal OAM recovery snapshot detected."
            ),
        )
    )

    if replace_triggers:
        # Immediately quarantine and export live config while the switch is reachable!
        q_dir = safe_subpath(config_root, switch.site, switch.hostname, "quarantine_backup")
        set_cfg = transport.run_command("show configuration | display set | no-more")
        hier_cfg = transport.run_command("show configuration | no-more")
        backup_configuration(
            transport,
            q_dir,
            {
                "show configuration | display set | no-more": set_cfg,
                "show configuration | no-more": hier_cfg,
            },
            save_rescue=False,
        )
        switch.triage_verdict = TriageVerdict.REPLACE_RECOMMENDED.value
        switch.triage_reasons = replace_triggers
        switch.state = SwitchState.REPLACE_RECOMMENDED
        return TriageVerdict.REPLACE_RECOMMENDED, checks

    if alarm_bad or mount_cmd_err or not storage_ok:
        switch.triage_verdict = TriageVerdict.NEEDS_REMEDIATION.value
        reasons: list[str] = []
        if mount_cmd_err:
            reasons.append("Unable to inspect flash mount state (shell mount error)")
        if not storage_ok:
            reasons.append(
                f"Storage {free_mb} MB below {policy.min_free_storage_mb} MB floor (cleanup not yet executed)"
            )
        if alarm_bad:
            reasons.append(
                "Minor /var partition usage alarm (auto-cleanup recommended)"
                if only_var_usage_alarm
                else (
                    "Minor Rescue configuration is not set alarm (saved during backup)"
                    if only_rescue_unset_alarm
                    else "Active system/chassis alarm"
                )
            )
        switch.triage_reasons = reasons
        return TriageVerdict.NEEDS_REMEDIATION, checks

    switch.triage_verdict = TriageVerdict.ELIGIBLE.value
    switch.triage_reasons = []
    return TriageVerdict.ELIGIBLE, checks


def remediate_precheck_issues(
    transport: SwitchTransport,
    switch: SwitchRecord,
    policy: PlatformPolicy,
    hop: HopSpec,
    evidence_dir: Path,
    *,
    purge_previous_pkg: bool = False,
    fallback_username: str | None = None,
    fallback_password: str | None = None,
    fallback_ssh_key: str | None = None,
    needs_fallback_user: bool = False,
    commit_state_clean: bool = True,
    sync_clock: bool = False,
    ignore_me0_alarm_fix: bool = False,
) -> list[str]:
    """Run safe non-rebooting precheck remediations (storage cleanup, optional fallback user, rescue save, optional pkg purge)."""
    evidence_dir.mkdir(parents=True, exist_ok=True)
    actions: list[str] = []

    preserve: set[str] | None = None
    # /tmp/<pkg>.tgz is untouched by `request system storage cleanup no-confirm`;
    # keeping preserve=None for /tmp/ allows `storage cleanup` to clean /var/tmp.
    if switch.staged_package and switch.staged_package.startswith("/var/tmp/"):  # nosec B108
        staged_name = Path(switch.staged_package).name
        if not hop.package_filename or staged_name == hop.package_filename:
            preserve = {f"/var/tmp/{staged_name}"}  # nosec B108

    # 1. Clean storage FIRST so rescue save / config commit never fail on a full /.mount
    parsed_mounts: dict[str, int] = {}
    free_mb, _ = auto_cleanup_storage(
        transport,
        evidence_dir,
        execute_cleanup=True,
        preserve_paths=preserve,
        mounts_out=parsed_mounts,
    )
    switch.free_storage_mb = free_mb
    if parsed_mounts:
        tmpfs_mb = parsed_mounts.get("/.mount/tmp")
        if tmpfs_mb is None:
            tmpfs_mb = parsed_mounts.get("/tmp")  # nosec B108
        switch.tmpfs_free_mb = tmpfs_mb
        var_mb = parsed_mounts.get("/var")
        if var_mb is None:
            var_mb = parsed_mounts.get("/.mount/var")
        if var_mb is not None:
            switch.var_free_mb = var_mb

    preserved = {p.strip() for p in (preserve or set()) if p.strip()}
    tmp_list_path = evidence_dir / "var_tmp_list.txt"
    if tmp_list_path.is_file():
        tmp_list = tmp_list_path.read_text(encoding="utf-8")
        all_tgz = _extract_safe_var_tmp_tgz_paths(tmp_list)
        deleted_tgz = [p for p in all_tgz if p not in preserved]
        kept_tgz = [p for p in all_tgz if p in preserved]
        if deleted_tgz:
            actions.append(f"Deleted stale /var/tmp package(s): {', '.join(deleted_tgz)}.")
        if kept_tgz:
            actions.append(f"Preserved staged /var/tmp package(s): {', '.join(kept_tgz)}.")

    if any(p.startswith("/var/tmp/") for p in preserved):  # nosec B108
        actions.append(
            "Skipped `request system storage cleanup no-confirm` to protect preserved /var/tmp package."
        )
    else:
        actions.append(f"Executed `request system storage cleanup no-confirm` (free={free_mb} MB).")

    if free_mb is None or free_mb < policy.min_free_storage_mb:
        free_mb, deleted_snaps = _cleanup_non_recovery_snapshots_if_needed(
            transport,
            evidence_dir,
            free_mb,
            policy.min_free_storage_mb,
            mounts_out=parsed_mounts,
        )
        if deleted_snaps:
            switch.free_storage_mb = free_mb
            actions.append(
                f"Deleted non-recovery user snapshots (`request system snapshot delete snap.*`; free={free_mb} MB)."
            )

    # 1b. Optional clock sync when switch clock is skewed (prevents veriexec cert validity failures)
    if sync_clock:
        date_arg = datetime.now().strftime("%Y%m%d%H%M.%S")
        date_out = transport.run_command(f"set date {date_arg}", read_timeout=30)
        (evidence_dir / "clock_sync_fix.txt").write_text(date_out, encoding="utf-8")
        actions.append(
            f"Synced switch clock via `set date {date_arg}` "
            "(prevents veriexec certificate-validity failures)."
        )

    # 2. Optional explicit local SSH fallback super-user creation (only when AAA-only & clean commit state)
    created_fallback = False
    if fallback_username:
        if not needs_fallback_user:
            actions.append(
                f"Skipped fallback user '{fallback_username}' (switch already has a local SSH fallback super-user)."
            )
        elif not commit_state_clean:
            actions.append(
                f"Skipped fallback user '{fallback_username}' (commit state is not clean; resolve pending commit first)."
            )
        elif not hasattr(transport, "configure_local_fallback_user"):
            actions.append(
                f"Skipped fallback user '{fallback_username}' (transport does not support config commit)."
            )
        else:
            ok_fb, fb_msg = transport.configure_local_fallback_user(
                fallback_username,
                password=fallback_password,
                ssh_public_key=fallback_ssh_key,
            )
            (evidence_dir / "fallback_user_fix.txt").write_text(fb_msg + "\n", encoding="utf-8")
            if ok_fb:
                created_fallback = True
            actions.append(fb_msg)

    # 2b. Optional `me0` link-down alarm ignore commit when unplugged & commit state is clean
    committed_me0_fix = False
    if ignore_me0_alarm_fix and commit_state_clean:
        conn = getattr(transport, "_conn", None)
        if conn is not None:
            try:
                conn.config_mode(config_command="configure exclusive")
                conn.send_command(
                    "set chassis alarm management-ethernet link-down ignore",
                    expect_string=r"#\s*$",
                    read_timeout=30,
                )
                chk = str(
                    conn.send_command("commit check", expect_string=r"#\s*$", read_timeout=90)
                )
                if "configuration check succeeds" in chk.lower() and "error:" not in chk.lower():
                    c_out = str(
                        conn.send_command(
                            'commit comment "junos-upgrader: ignore unplugged me0 link-down alarm"',
                            expect_string=r"#\s*$",
                            read_timeout=90,
                        )
                    )
                    conn.exit_config_mode()
                    if "commit complete" in c_out.lower() and "error:" not in c_out.lower():
                        committed_me0_fix = True
                        actions.append(
                            "Committed `set chassis alarm management-ethernet link-down ignore`."
                        )
                    else:
                        actions.append(f"Failed to commit me0 alarm ignore: {c_out.strip()[:160]}")
                else:
                    conn.send_command("rollback 0", expect_string=r"#\s*$", read_timeout=30)
                    conn.exit_config_mode()
                    actions.append(
                        f"Rolled back me0 alarm ignore (`commit check` failed: {chk.strip()[:160]})."
                    )
            except Exception as exc:  # noqa: BLE001
                try:
                    conn.send_command("rollback 0", expect_string=r"#\s*$", read_timeout=15)
                    conn.exit_config_mode()
                except Exception:  # noqa: BLE001
                    pass
                actions.append(f"Skipped me0 alarm ignore commit due to error: {exc}")

    # 3. Always query LIVE system alarms (never a stale evidence file) before saving rescue config
    sys_alarms = transport.run_command("show system alarms")
    if (
        created_fallback
        or committed_me0_fix
        or "rescue configuration is not set" in sys_alarms.lower()
    ):
        rescue_out = transport.run_command(
            "request system configuration rescue save", read_timeout=120
        )
        (evidence_dir / "rescue_save_fix.txt").write_text(rescue_out, encoding="utf-8")
        if _CLI_ERROR_RE.search(rescue_out):
            actions.append(
                "Attempted rescue configuration save, but CLI reported an error: "
                f"{rescue_out.strip()[:160]}"
            )
        else:
            actions.append(
                "Saved rescue configuration (`request system configuration rescue save`)."
            )

    # 4. Optional EX2300/EX3400 previous pkg purge (requires root shell privileges)
    if purge_previous_pkg and (free_mb is None or free_mb < policy.min_free_storage_mb):
        model_lower = switch.model.lower()
        if "ex2300" in model_lower or "ex3400" in model_lower or policy.expected_arch == "arm-32":
            rm_out = transport.run_command(
                'start shell command "pkg setop rm previous"', read_timeout=120
            )
            del_out = transport.run_command(
                'start shell command "pkg delete old"', read_timeout=120
            )
            combined = (
                "$ pkg setop rm previous\n"
                f"{rm_out.rstrip()}\n\n"
                "$ pkg delete old\n"
                f"{del_out.rstrip()}\n"
            )
            (evidence_dir / "pkg_purge_previous.txt").write_text(combined, encoding="utf-8")
            combined_lower = combined.lower()
            if (
                _CLI_ERROR_RE.search(rm_out)
                or _CLI_ERROR_RE.search(del_out)
                or "operation not permitted" in combined_lower
                or "permission denied" in combined_lower
            ):
                actions.append(
                    "Attempted `pkg setop rm previous` / `pkg delete old`, but shell reported an error "
                    "(requires root shell; run `start shell user root` manually if logged in as a non-root user; "
                    f"see {evidence_dir / 'pkg_purge_previous.txt'})."
                )
            else:
                actions.append(
                    "Purged previous Junos pkg set (`pkg setop rm previous` + `pkg delete old`)."
                )
                db_ls = transport.run_command(
                    'start shell command "ls -1 /packages/db"', read_timeout=30
                )
                mnt_now = transport.run_command('start shell command "mount"', read_timeout=30)
                sets_ls = transport.run_command(
                    'start shell command "ls -la /packages/sets/active /packages/sets/active/boot '
                    "/packages/sets/previous /packages/sets/previous/boot "
                    '/packages/sets/pending /packages/sets/pending/boot 2>/dev/null"',
                    read_timeout=30,
                )
                opt_ls = transport.run_command(
                    'start shell command "ls -la /packages/sets/active/optional 2>/dev/null"',
                    read_timeout=30,
                )
                if (
                    db_ls.strip()
                    and not db_ls.strip().startswith("OK:")
                    and not _CLI_ERROR_RE.search(db_ls)
                    and mnt_now.strip()
                    and not _CLI_ERROR_RE.search(mnt_now)
                ):
                    orphans = find_orphaned_package_entries(
                        db_dirs=db_ls.splitlines(),
                        mounted_output=mnt_now,
                        sets_refs_output=sets_ls,
                        optional_symlinks_output=opt_ls,
                    )
                    safe_links = [
                        lk
                        for lk in orphans["dangling_optional_symlinks"]
                        if _SAFE_PKG_ENTRY_RE.fullmatch(lk)
                    ]
                    safe_dirs = [
                        dr for dr in orphans["orphaned_db_dirs"] if _SAFE_PKG_ENTRY_RE.fullmatch(dr)
                    ]
                    for lk in safe_links:
                        transport.run_command(
                            f'start shell command "rm -f /packages/sets/active/optional/{lk}"',
                            read_timeout=30,
                        )
                    for dr in safe_dirs:
                        transport.run_command(
                            f'start shell command "rm -rf /packages/db/{dr}"',
                            read_timeout=60,
                        )
                    if safe_links or safe_dirs:
                        actions.append(
                            f"Cleaned {len(safe_dirs)} unmounted/unreferenced `/packages/db/` dir(s) "
                            f"and {len(safe_links)} dangling optional symlink(s)."
                        )
            storage_json = transport.run_command("show system storage | display json")
            if not storage_json.strip().startswith("{"):
                storage_json = transport.run_command("show system storage")
            post_free_mb, post_mounts = parse_junos_storage(storage_json)
            if post_free_mb is not None:
                switch.free_storage_mb = post_free_mb
            if post_mounts:
                tmpfs_mb = post_mounts.get("/.mount/tmp")
                if tmpfs_mb is None:
                    tmpfs_mb = post_mounts.get("/tmp")  # nosec B108
                switch.tmpfs_free_mb = tmpfs_mb
                var_mb = post_mounts.get("/var")
                if var_mb is None:
                    var_mb = post_mounts.get("/.mount/var")
                if var_mb is not None:
                    switch.var_free_mb = var_mb
        else:
            actions.append(
                f"Skipped `--purge-previous-pkg` (unsupported platform {switch.model}; "
                "only EX2300/EX3400 arm-32 supported)."
            )
    elif purge_previous_pkg:
        actions.append(
            f"Skipped `--purge-previous-pkg` (free storage {free_mb} MB already >= "
            f"{policy.min_free_storage_mb} MB floor)."
        )

    return actions


_AAA_AUTH_METHODS = frozenset({"radius", "tacplus"})
_LOCAL_USER_AUTH_TYPES = frozenset({"encrypted-password", "ssh-rsa", "ssh-ecdsa", "ssh-ed25519"})


def _tokenize_set_line(line: str) -> list[str]:
    """Split a Junos display-set line respecting quotes, falling back on unbalanced quotes."""
    try:
        return shlex.split(line, comments=False)
    except ValueError:
        return [tok.strip("\"'") for tok in line.split()]


def _extract_auth_order_tokens(raw_tokens: list[str]) -> list[str]:
    """Normalize Junos authentication-order tokens, handling bracketed lists."""
    methods: list[str] = []
    for tok in raw_tokens:
        cleaned = tok.strip("[]").strip().lower()
        if cleaned:
            methods.append(cleaned)
    return methods


def check_local_ssh_fallback(
    config_set_text: str,
    allow_aaa_only_ssh: bool = False,
) -> CheckResult:
    """Gate AAA-only (RADIUS/TACACS+) configs lacking local super-user or SSH root fallback."""
    auth_order_methods: set[str] = set()
    deactivated_auth_methods: set[str] = set()
    system_deactivated = False
    auth_order_deactivated = False
    login_deactivated = False
    services_deactivated = False
    ssh_deactivated = False
    ssh_root_login_deactivated = False

    user_classes: dict[str, str] = {}
    user_auth_methods: dict[str, set[tuple[str, str]]] = {}
    deactivated_users: set[str] = set()
    deactivated_user_class: set[str] = set()
    deactivated_user_auth: set[str] = set()
    deactivated_user_auth_types: dict[str, set[str]] = {}
    deactivated_user_auth_methods: dict[str, set[tuple[str, str]]] = {}
    root_login_mode: str | None = None

    def _clear_auth_type(
        mapping: dict[str, set[tuple[str, str]]],
        user: str,
        kind: str,
    ) -> None:
        entries = mapping.get(user)
        if entries:
            entries.difference_update({item for item in entries if item[0] == kind})

    for raw_line in config_set_text.splitlines():
        stripped = raw_line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        tokens = _tokenize_set_line(stripped)
        if len(tokens) < 2:
            continue
        op = tokens[0].lower()
        if op not in ("set", "deactivate", "delete"):
            continue
        if tokens[1].lower() != "system":
            continue

        if len(tokens) == 2:
            if op == "deactivate":
                system_deactivated = True
            elif op == "delete":
                system_deactivated = False
                auth_order_deactivated = False
                login_deactivated = False
                services_deactivated = False
                ssh_deactivated = False
                ssh_root_login_deactivated = False
                auth_order_methods.clear()
                deactivated_auth_methods.clear()
                user_classes.clear()
                user_auth_methods.clear()
                deactivated_users.clear()
                deactivated_user_class.clear()
                deactivated_user_auth.clear()
                deactivated_user_auth_types.clear()
                deactivated_user_auth_methods.clear()
                root_login_mode = None
            continue

        sub = tokens[2].lower()
        if sub == "authentication-order":
            if op == "set" and len(tokens) >= 4:
                auth_order_methods.update(_extract_auth_order_tokens(tokens[3:]))
            elif op == "deactivate":
                if len(tokens) == 3:
                    auth_order_deactivated = True
                else:
                    deactivated_auth_methods.update(_extract_auth_order_tokens(tokens[3:]))
            elif op == "delete":
                if len(tokens) == 3:
                    auth_order_methods.clear()
                    auth_order_deactivated = False
                    deactivated_auth_methods.clear()
                else:
                    for method in _extract_auth_order_tokens(tokens[3:]):
                        auth_order_methods.discard(method)
                        deactivated_auth_methods.discard(method)
        elif sub == "login":
            if len(tokens) == 3:
                if op == "deactivate":
                    login_deactivated = True
                elif op == "delete":
                    login_deactivated = False
                    user_classes.clear()
                    user_auth_methods.clear()
                    deactivated_users.clear()
                    deactivated_user_class.clear()
                    deactivated_user_auth.clear()
                    deactivated_user_auth_types.clear()
                    deactivated_user_auth_methods.clear()
            elif len(tokens) >= 5 and tokens[3].lower() == "user":
                username = tokens[4]
                if not username:
                    continue
                if len(tokens) == 5:
                    if op == "deactivate":
                        deactivated_users.add(username)
                    elif op == "delete":
                        user_classes.pop(username, None)
                        user_auth_methods.pop(username, None)
                        deactivated_users.discard(username)
                        deactivated_user_class.discard(username)
                        deactivated_user_auth.discard(username)
                        deactivated_user_auth_types.pop(username, None)
                        deactivated_user_auth_methods.pop(username, None)
                else:
                    attr = tokens[5].lower()
                    if attr == "class":
                        if op == "set" and len(tokens) >= 7:
                            user_classes[username] = tokens[6].lower()
                        elif op == "deactivate":
                            deactivated_user_class.add(username)
                        elif op == "delete":
                            user_classes.pop(username, None)
                            deactivated_user_class.discard(username)
                    elif attr == "authentication":
                        if len(tokens) == 6:
                            if op == "deactivate":
                                deactivated_user_auth.add(username)
                            elif op == "delete":
                                user_auth_methods.pop(username, None)
                                deactivated_user_auth.discard(username)
                                deactivated_user_auth_types.pop(username, None)
                                deactivated_user_auth_methods.pop(username, None)
                        else:
                            auth_type = tokens[6].lower()
                            if auth_type in _LOCAL_USER_AUTH_TYPES:
                                value = " ".join(
                                    cleaned
                                    for tok in tokens[7:]
                                    if (cleaned := tok.strip(" \t\r\n\"'"))
                                )
                                if op == "set":
                                    if value:
                                        if auth_type == "encrypted-password":
                                            _clear_auth_type(user_auth_methods, username, auth_type)
                                        user_auth_methods.setdefault(username, set()).add(
                                            (auth_type, value)
                                        )
                                    else:
                                        _clear_auth_type(user_auth_methods, username, auth_type)
                                elif op == "deactivate":
                                    if not tokens[7:]:
                                        deactivated_user_auth_types.setdefault(username, set()).add(
                                            auth_type
                                        )
                                    elif value:
                                        deactivated_user_auth_methods.setdefault(
                                            username, set()
                                        ).add((auth_type, value))
                                elif op == "delete":
                                    if not tokens[7:]:
                                        _clear_auth_type(user_auth_methods, username, auth_type)
                                        _clear_auth_type(
                                            deactivated_user_auth_methods, username, auth_type
                                        )
                                        deactivated_user_auth_types.get(username, set()).discard(
                                            auth_type
                                        )
                                    elif value:
                                        user_auth_methods.get(username, set()).discard(
                                            (auth_type, value)
                                        )
                                        deactivated_user_auth_methods.get(username, set()).discard(
                                            (auth_type, value)
                                        )
        elif sub == "services":
            if len(tokens) == 3:
                if op == "deactivate":
                    services_deactivated = True
                elif op == "delete":
                    services_deactivated = False
                    ssh_deactivated = False
                    ssh_root_login_deactivated = False
                    root_login_mode = None
            elif len(tokens) >= 4 and tokens[3].lower() == "ssh":
                if len(tokens) == 4:
                    if op == "deactivate":
                        ssh_deactivated = True
                    elif op == "delete":
                        ssh_deactivated = False
                        ssh_root_login_deactivated = False
                        root_login_mode = None
                elif len(tokens) >= 5 and tokens[4].lower() == "root-login":
                    if len(tokens) == 5:
                        if op == "deactivate":
                            ssh_root_login_deactivated = True
                        elif op == "delete":
                            ssh_root_login_deactivated = False
                            root_login_mode = None
                    else:
                        mode = tokens[5].lower()
                        if op == "set":
                            root_login_mode = mode
                        elif op == "deactivate" and mode == "allow":
                            ssh_root_login_deactivated = True
                        elif op == "delete":
                            if root_login_mode == mode:
                                root_login_mode = None
                            if mode == "allow":
                                ssh_root_login_deactivated = False

    active_auth_order = (
        set()
        if (system_deactivated or auth_order_deactivated)
        else (auth_order_methods - deactivated_auth_methods)
    )
    aaa_methods = sorted(m for m in active_auth_order if m in _AAA_AUTH_METHODS)

    fallback_users: list[str] = []
    if not system_deactivated and not login_deactivated:
        for username, cls in sorted(user_classes.items()):
            if cls != "super-user":
                continue
            if (
                username in deactivated_users
                or username in deactivated_user_class
                or username in deactivated_user_auth
            ):
                continue
            deact_types = deactivated_user_auth_types.get(username, set())
            deact_creds = deactivated_user_auth_methods.get(username, set())
            active_user_auth = {
                cred
                for cred in user_auth_methods.get(username, set())
                if cred[0] not in deact_types and cred not in deact_creds
            }
            if active_user_auth:
                fallback_users.append(username)

    non_root_superusers = [u for u in fallback_users if u.lower() != "root"]
    remote_defined = (
        not system_deactivated
        and not login_deactivated
        and "remote" in user_classes
        and "remote" not in deactivated_users
    )
    remote_deact_types = deactivated_user_auth_types.get("remote", set())
    remote_deact_creds = deactivated_user_auth_methods.get("remote", set())
    remote_active_creds = {
        cred
        for cred in user_auth_methods.get("remote", set())
        if cred[0] not in remote_deact_types and cred not in remote_deact_creds
    }
    uncredentialed_remote_user = remote_defined and not bool(remote_active_creds)

    root_login_allow = (
        root_login_mode == "allow"
        and not system_deactivated
        and not services_deactivated
        and not ssh_deactivated
        and not ssh_root_login_deactivated
    )

    details = {
        "aaa_methods": aaa_methods,
        "fallback_users": fallback_users,
        "non_root_superusers": non_root_superusers,
        "uncredentialed_remote_user": uncredentialed_remote_user,
        "root_login_allow": root_login_allow,
    }

    if not aaa_methods:
        return CheckResult(
            name="local_ssh_fallback",
            passed=True,
            hard_stop=False,
            severity="info",
            message=(
                "No AAA-only SSH lockout risk "
                "(RADIUS/TACACS+ not active in system authentication-order)."
            ),
            details=details,
        )

    if fallback_users or root_login_allow:
        sources: list[str] = []
        if fallback_users:
            sources.append(f"local super-user(s): {', '.join(fallback_users)}")
        if root_login_allow:
            sources.append("services ssh root-login allow")
        return CheckResult(
            name="local_ssh_fallback",
            passed=True,
            hard_stop=False,
            severity="info",
            message=(
                f"Local SSH fallback verified alongside AAA ({', '.join(aaa_methods)}): "
                f"{'; '.join(sources)}."
            ),
            details=details,
        )

    return CheckResult(
        name="local_ssh_fallback",
        passed=False,
        hard_stop=not allow_aaa_only_ssh,
        severity="warn" if allow_aaa_only_ssh else "fail",
        message=(
            f"AAA-only SSH lockout risk: system authentication-order uses "
            f"{', '.join(aaa_methods)} with no active local class super-user authentication "
            "(encrypted-password/ssh-key) and no `system services ssh root-login allow`. "
            "Add a local super-user fallback or pass --allow-aaa-only-ssh to override."
        ),
        details=details,
    )


def run_prechecks(
    transport: SwitchTransport,
    switch: SwitchRecord,
    policy: PlatformPolicy,
    hop: HopSpec,
    evidence_dir: Path,
    config_root: Path,
    local_pkg_file: Path | None = None,
    require_release_notes: bool = True,
    execute_cleanup: bool = False,
    ignore_old_cores: bool = False,
    allow_no_console: bool = False,
    allow_unverified_checksums: bool = False,
    allow_aaa_only_ssh: bool = False,
) -> list[CheckResult]:
    """Execute release-note, identity, VC, package-match, and hardware/FS triage gates."""
    checks: list[CheckResult] = []

    # 1. Release notes gate
    rn_ok = (not require_release_notes) or hop.release_notes_reviewed
    checks.append(
        CheckResult(
            name="release_notes_reviewed",
            passed=rn_ok,
            message=(
                f"Release notes gate passed for {hop.target_version}."
                if rn_ok
                else f"Hop {hop.target_version} has release_notes_reviewed=false in approved-releases.yml."
            ),
        )
    )

    # 2. Live identity + architecture (exact model/version comparison, never substring)
    ver_json = transport.run_command("show version | display json")
    ver_txt = transport.run_command("show version")
    hw_out = transport.run_command("show chassis hardware")
    switch.kernel_arch = extract_switch_arch(
        ver_json if ver_json.strip().startswith("{") else ver_txt
    )

    live_ver, live_model = _extract_version_and_model(ver_json, ver_txt)
    model_ok = bool(live_model) and live_model.lower() == switch.model.strip().lower()
    serial_ok = not switch.serial_number or bool(
        re.search(rf"\b{re.escape(switch.serial_number.strip())}\b", hw_out, re.IGNORECASE)
    )
    version_ok = bool(live_ver) and live_ver.lower() == switch.current_version.strip().lower()

    if model_ok and serial_ok and live_ver and not version_ok:
        old_ver = switch.current_version
        switch.current_version = live_ver
        checks.append(
            CheckResult(
                name="identity_and_version",
                passed=True,
                hard_stop=False,
                severity="warn",
                message=(
                    f"Live version {live_ver} differs from manifest {old_ver}; "
                    f"refreshed current_version to {live_ver} (arch={switch.kernel_arch})."
                ),
            )
        )
    else:
        checks.append(
            CheckResult(
                name="identity_and_version",
                passed=model_ok and serial_ok and version_ok,
                message=(
                    f"Identity verified ({switch.model}, {switch.serial_number}, {switch.current_version}, arch={switch.kernel_arch})."
                    if (model_ok and serial_ok and version_ok)
                    else (
                        f"Identity mismatch: model_ok={model_ok} (live={live_model!r}), "
                        f"serial_ok={serial_ok}, version_ok={version_ok} (live={live_ver!r})"
                    )
                ),
            )
        )

    # 3. Virtual Chassis gate (1-member FPC 0 on standalone EX2300/EX3400 is normal; >1 is a VC)
    vc_out = transport.run_command("show virtual-chassis status")
    vc_members = sum(1 for ln in vc_out.splitlines() if _VC_MEMBER_RE.search(ln))
    vc_active = "Virtual Chassis ID:" in vc_out and vc_members > 1
    checks.append(
        CheckResult(
            name="no_virtual_chassis",
            passed=not vc_active,
            message=(
                "No Virtual Chassis detected; switch is operationally independent."
                if not vc_active
                else "Virtual Chassis detected! Hard-stop: requires VC-specific procedure."
            ),
        )
    )

    # 4. Clean commit state (check header + current commit 0 only; ignore historical commits 1..N
    # and commit comments so old `commit confirmed` entries from years ago never false-positive)
    commit_out = transport.run_command("show system commit")
    active_commit_lines: list[str] = []
    for ln in commit_out.splitlines():
        if _HISTORICAL_COMMIT_ENTRY_RE.match(ln):
            break
        if ln.lstrip().lower().startswith("comment:"):
            continue
        active_commit_lines.append(ln)
    non_comment_commit = "\n".join(active_commit_lines)
    commit_ok = not bool(_COMMIT_ERR_RE.search(non_comment_commit))
    checks.append(
        CheckResult(
            name="clean_commit_state",
            passed=commit_ok,
            message=(
                "Configuration commit state is clean."
                if commit_ok
                else f"Commit state check failed: {commit_out.strip()}"
            ),
        )
    )

    # 4b. System clock skew check (prevents `veriexec: certificate is not yet valid` on stale RTC/NTP)
    uptime_out = transport.run_command("show system uptime")
    checks.append(check_system_clock_skew(uptime_out))

    # 4c. Routing Engine CPU & runaway daemon bug inspection (captures top processes if elevated)
    checks.append(check_routing_engine_cpu(transport, evidence_dir=evidence_dir))

    # 5. Console access gate (Core requires console_port unless allow_no_console; transit warns)
    if switch.role.lower() == "core" and not switch.console_port:
        checks.append(
            CheckResult(
                name="console_access",
                passed=False,
                hard_stop=not allow_no_console,
                severity="warn" if allow_no_console else "fail",
                message=(
                    f"Core switch {switch.hostname} has no console_port assigned in manifest "
                    "(pass --allow-no-console only if on-site console is staged)."
                ),
            )
        )
    elif switch.downstream_switches and not switch.console_port:
        checks.append(
            CheckResult(
                name="console_access",
                passed=False,
                hard_stop=False,
                severity="warn",
                message=(
                    f"Transit switch {switch.hostname} feeds {len(switch.downstream_switches)} "
                    "downstream switch(es) and has no console_port recorded."
                ),
            )
        )
    else:
        checks.append(
            CheckResult(
                name="console_access",
                passed=True,
                hard_stop=False,
                severity="info",
                message=(
                    f"Console port recorded: {switch.console_port}."
                    if switch.console_port
                    else "Access leaf switch; console optional."
                ),
            )
        )

    # 6. Cross-train configuration landmine scan, me0 alarm hygiene & AAA-only SSH lockout gate
    cfg_set = transport.run_command("show configuration | display set | no-more")
    terse_out = transport.run_command("show interfaces terse")
    checks.extend(check_config_landmines(cfg_set, evidence_dir=evidence_dir))
    checks.append(check_me0_alarm_hygiene(cfg_set, terse_out))
    checks.append(check_local_ssh_fallback(cfg_set, allow_aaa_only_ssh=allow_aaa_only_ssh))

    # 7. Package-to-switch compatibility
    chassis_fw = (
        transport.run_command("show chassis firmware") if "-mp" in switch.model.lower() else ""
    )
    checks.extend(
        validate_package_match(
            switch,
            policy,
            hop,
            local_file=local_pkg_file,
            chassis_firmware_out=chassis_fw,
            allow_unverified_checksums=allow_unverified_checksums,
        )
    )

    # 8. Hardware & filesystem triage
    _, triage_checks = evaluate_hardware_and_fs_triage(
        transport,
        switch,
        policy,
        evidence_dir=evidence_dir,
        config_root=config_root,
        execute_cleanup=execute_cleanup,
        ignore_old_cores=ignore_old_cores,
        expected_hop_filename=hop.package_filename,
    )
    checks.extend(triage_checks)
    return checks


def _extract_up_interfaces(terse_output: str) -> set[str]:
    up: set[str] = set()
    for line in terse_output.splitlines():
        parts = line.split()
        if len(parts) >= 3 and parts[1].lower() == "up" and parts[2].lower() == "up":
            if parts[0].lower().startswith(_INTERNAL_PSEUDO_IFACE_PREFIXES):
                continue
            up.add(parts[0])
    return up


def _extract_lldp_pairs(lldp_output: str) -> set[tuple[str, str]]:
    """Extract (local_interface, remote_identity) pairs from ELS 5-col or legacy 3-col LLDP output."""
    pairs: set[tuple[str, str]] = set()
    iface_prefixes = ("ge-", "xe-", "et-", "mge-", "me0", "vme")
    for line in lldp_output.splitlines():
        parts = line.split()
        if len(parts) < 2 or not parts[0].startswith(iface_prefixes):
            continue
        local_if = parts[0]
        # Real ELS Junos: Local Interface | Parent Interface | Chassis Id | Port info | System Name
        if len(parts) >= 5 and (
            parts[1] == "-"
            or parts[1].startswith(("ae", "ge-", "xe-", "et-", "mge-"))
            or _MAC_RE.fullmatch(parts[2])
        ):
            chassis_id = parts[2]
            sys_name = parts[-1]
            remote_id = f"{chassis_id}/{sys_name}" if sys_name != chassis_id else chassis_id
            pairs.add((local_if, remote_id))
        elif len(parts) == 4 and (parts[1] == "-" or parts[1].startswith("ae")):
            pairs.add((local_if, parts[2]))
        else:
            pairs.add((local_if, parts[1]))
    return pairs


def _extract_powered_poe_ports(poe_iface_output: str) -> set[str]:
    """Extract interfaces in `Enabled` + `Powered` state from `show poe interface`."""
    powered: set[str] = set()
    if (
        not poe_iface_output
        or "not valid" in poe_iface_output.lower()
        or "error:" in poe_iface_output.lower()
    ):
        return powered
    row_re = re.compile(
        r"^\s*((?:ge|mge|xe)-\d+/\d+/\d+)\s+enabled\s+powered\b",
        re.IGNORECASE,
    )
    for line in poe_iface_output.splitlines():
        m = row_re.match(line)
        if m:
            powered.add(m.group(1).lower())
    return powered


def _extract_poe_watts(poe_output: str) -> float | None:
    """Extract total PoE power consumption in Watts from `show poe controller`."""
    if not poe_output or "not valid" in poe_output.lower() or "error:" in poe_output.lower():
        return None
    total = 0.0
    matched = False
    for line in poe_output.splitlines():
        m = _POE_ROW_RE.match(line)
        if m:
            total += float(m.group(2))
            matched = True
    return total if matched else None


def _extract_mac_count(eth_table_output: str) -> int:
    """Count dynamically learned MAC entries in `show ethernet-switching table`."""
    count = 0
    for ln in eth_table_output.splitlines():
        if not _MAC_RE.search(ln):
            continue
        parts = ln.split()
        mac_idx = next((i for i, tok in enumerate(parts) if _MAC_RE.fullmatch(tok)), -1)
        if mac_idx >= 0 and mac_idx + 1 < len(parts):
            flag = parts[mac_idx + 1].upper()
            # Skip static/local/CPU entries (S, L, SL, R) so only learned forwarding MACs count
            if flag in ("S", "L", "SL", "R", "STATIC", "LOCAL"):
                continue
        if parts and parts[-1].lower().startswith(("irb", "vme", "router", "cpu")):
            continue
        count += 1
    return count


def _extract_lacp_up_members(lacp_output: str) -> set[str]:
    """Return member interfaces in Collecting/Distributing (`CD`) state from `show lacp interfaces`."""
    active: set[str] = set()
    for line in lacp_output.splitlines():
        parts = line.split()
        lower = line.lower()
        if (
            len(parts) >= 2
            and parts[0].startswith(("ge-", "xe-", "et-", "mge-"))
            and "collecting distributing" in lower
            and not any(bad in lower for bad in ("defaulted", "expired", "detached"))
        ):
            active.add(parts[0])
    return active


_HOST_SW_VERSION_RE = re.compile(r"JUNOS Host Software\s*\[([^\]]+)\]", re.IGNORECASE)
_SAFE_PKG_ENTRY_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]*$")
_PKG_DB_TARGET_RE = re.compile(r"(?:^|/)(?:packages/)?db/([^/\s]+)")
_DF_UNIT_TO_MB = {"K": 1 / 1024, "M": 1.0, "G": 1024.0, "T": 1024.0 * 1024.0}


def _versions_equivalent(actual: str, expected: str) -> bool:
    a = (actual or "").strip()
    b = (expected or "").strip()
    if not a or not b:
        return False
    if a.lower() == b.lower():
        return True
    try:
        return parse_junos_version_key(a) == parse_junos_version_key(b)
    except ValueError:
        return False


def extract_host_software_version(
    show_version_text: str, show_version_json: str = ""
) -> str | None:
    """Extract `JUNOS Host Software [<ver>]` from text or JSON `show version` on dual-OS platforms."""
    match = _HOST_SW_VERSION_RE.search(show_version_text or "")
    if match:
        return match.group(1).strip()
    jtxt = (show_version_json or "").strip()
    if jtxt.startswith("{"):
        try:
            vdata = json.loads(jtxt)
            if isinstance(vdata, dict):
                sw_info = _extract_json_section(vdata, "software-information")
                for pkg in _as_list(sw_info.get("package-information")):
                    if not isinstance(pkg, dict):
                        continue
                    comment_nodes = _as_list(pkg.get("comment"))
                    comment = (
                        str(comment_nodes[0].get("data", "")).strip()
                        if comment_nodes and isinstance(comment_nodes[0], dict)
                        else ""
                    )
                    m_json = _HOST_SW_VERSION_RE.search(comment)
                    if m_json:
                        return m_json.group(1).strip()
        except (ValueError, KeyError, IndexError, TypeError, AttributeError):
            pass
    return None


def parse_host_disk_free_mb(host_df_output: str, mount_point: str = "/") -> int | None:
    """Parse free MB for `mount_point` from hypervisor/host `df -h` or `df -m` output."""
    target = mount_point.strip() or "/"
    for line in (host_df_output or "").splitlines():
        parts = line.strip().split()
        if len(parts) < 5 or parts[-1] != target:
            continue
        avail = parts[-3]
        match = re.fullmatch(r"([0-9]+(?:\.[0-9]+)?)([KMGT]?)", avail, re.IGNORECASE)
        if not match:
            continue
        val = float(match.group(1))
        unit = match.group(2).upper()
        if unit in _DF_UNIT_TO_MB:
            return int(val * _DF_UNIT_TO_MB[unit])
        # Assume plain integers are 1K blocks if large, otherwise MB
        return int(val / 1024) if val > 100000 else int(val)
    return None


def check_me0_alarm_hygiene(config_text: str, interfaces_terse: str) -> CheckResult:
    """Warn if management interface (`me0`) is link-down without `link-down ignore` configured."""
    cfg_lower = (config_text or "").lower()
    has_ignore = "chassis alarm management-ethernet link-down ignore" in cfg_lower
    me0_admin_up_link_down = False
    for line in (interfaces_terse or "").splitlines():
        parts = line.strip().split()
        if len(parts) >= 3 and parts[0] in ("me0", "me0.0"):
            if parts[1].lower() == "up" and parts[2].lower() == "down":
                me0_admin_up_link_down = True
                break
    if me0_admin_up_link_down and not has_ignore:
        return CheckResult(
            name="me0_alarm_hygiene",
            passed=False,
            hard_stop=False,
            severity="warn",
            message=(
                "Management interface `me0` is unplugged (up/down) without "
                "`set chassis alarm management-ethernet link-down ignore`; "
                "newer Junos releases raise a Major alarm on boot."
            ),
        )
    return CheckResult(
        name="me0_alarm_hygiene",
        passed=True,
        hard_stop=False,
        severity="info",
        message="Management interface alarm hygiene is clean.",
    )


def find_orphaned_package_entries(
    db_dirs: list[str],
    mounted_output: str,
    sets_refs_output: str,
    optional_symlinks_output: str = "",
) -> dict[str, list[str]]:
    """Identify unmounted/unreferenced `/packages/db/` directories and dangling optional symlinks.

    Protects every directory referenced in `mounted_output` or `sets_refs_output` (`active`,
    `previous`, `pending`), uses exact component matching (never substring matching), and also
    detects optional symlinks pointing to `/packages/db/<dir>` entries that were already deleted.
    """
    active_blob = f"{mounted_output or ''}\n{sets_refs_output or ''}"
    present_db_dirs: set[str] = set()
    orphaned_dirs: set[str] = set()
    for raw_name in db_dirs:
        name = raw_name.strip().rstrip("/").split("/")[-1]
        if not name or name in (".", "..") or name.lower().startswith("total "):
            continue
        present_db_dirs.add(name)
        if re.search(rf"(?<![A-Za-z0-9._-]){re.escape(name)}(?![A-Za-z0-9._-])", active_blob):
            continue
        orphaned_dirs.add(name)

    dangling_links: set[str] = set()
    for line in (optional_symlinks_output or "").splitlines():
        if "->" not in line:
            continue
        left, right = line.split("->", 1)
        left_parts = left.strip().split()
        if not left_parts:
            continue
        link_name = left_parts[-1].rstrip("/").split("/")[-1]
        if not link_name or link_name in (".", ".."):
            continue
        target = right.strip()
        m_db = _PKG_DB_TARGET_RE.search(target)
        target_db_dir = m_db.group(1) if m_db else target.rstrip("/").split("/")[-1]
        if not target_db_dir:
            continue
        if target_db_dir in orphaned_dirs or (
            present_db_dirs and target_db_dir not in present_db_dirs
        ):
            dangling_links.add(link_name)

    return {
        "orphaned_db_dirs": sorted(orphaned_dirs),
        "dangling_optional_symlinks": sorted(dangling_links),
    }


def run_postchecks(
    pre_baseline: dict[str, str],
    post_baseline: dict[str, str],
    expected_version: str,
    diff_output_path: Path | None = None,
    *,
    allow_access_port_down_count: int = 0,
) -> list[CheckResult]:
    """Compare post-upgrade state against expected version and pre-hop baseline."""
    checks: list[CheckResult] = []

    ver_json = post_baseline.get("show version | display json", "")
    ver_out = post_baseline.get("show version", "")
    live_ver, _ = _extract_version_and_model(ver_json, ver_out)
    ver_ok = bool(live_ver) and _versions_equivalent(live_ver, expected_version)
    checks.append(
        CheckResult(
            name="target_version_active",
            passed=ver_ok,
            message=(
                f"Running target version {expected_version}."
                if ver_ok
                else f"Expected version {expected_version} not active (detected {live_ver or 'unknown'} in `show version`)."
            ),
        )
    )

    host_ver = extract_host_software_version(ver_out, ver_json)
    if host_ver is not None:
        host_ok = _versions_equivalent(host_ver, expected_version)
        checks.append(
            CheckResult(
                name="host_software_lockstep",
                passed=host_ok,
                message=(
                    f"JUNOS Host Software matches target version {expected_version}."
                    if host_ok
                    else (
                        f"JUNOS Host Software mismatch: expected {expected_version}, "
                        f"found {host_ver}."
                    )
                ),
            )
        )

    sys_alarms = post_baseline.get("show system alarms", "")
    chas_alarms = post_baseline.get("show chassis alarms", "")
    chas_clean = "No alarms currently active" in chas_alarms
    sys_clean = "No alarms currently active" in sys_alarms
    only_var_alarm = (
        chas_clean
        and not sys_clean
        and "1 alarms currently active" in sys_alarms
        and "/var partition usage is high" in sys_alarms
    )
    alarms_ok = sys_clean and chas_clean
    checks.append(
        CheckResult(
            name="post_no_active_alarms",
            passed=alarms_ok,
            hard_stop=not (alarms_ok or only_var_alarm),
            severity="info" if alarms_ok else ("warn" if only_var_alarm else "fail"),
            message=(
                "No post-upgrade system or chassis alarms."
                if alarms_ok
                else (
                    f"Minor post-upgrade /var storage alarm: {sys_alarms.strip()}"
                    if only_var_alarm
                    else f"Post-upgrade alarms detected! sys={sys_alarms.strip()!r}, chas={chas_alarms.strip()!r}"
                )
            ),
        )
    )

    pre_terse = pre_baseline.get("show interfaces terse", "")
    post_terse = post_baseline.get("show interfaces terse", "")
    pre_up = _extract_up_interfaces(pre_terse)
    post_up = _extract_up_interfaces(post_terse)
    terse_errored = (
        bool(_CLI_ERROR_RE.search(pre_terse))
        or bool(_CLI_ERROR_RE.search(post_terse))
        or (not pre_up and not post_up)
    )
    pre_lldp_raw = pre_baseline.get("show lldp neighbors", "")
    pre_lldp_ifaces = {pair[0].split(".")[0].lower() for pair in _extract_lldp_pairs(pre_lldp_raw)}
    missing_up = sorted(pre_up - post_up)
    if terse_errored or not missing_up:
        checks.append(
            CheckResult(
                name="interfaces_up_preserved",
                passed=(not terse_errored) and len(missing_up) == 0,
                message=(
                    f"All {len(pre_up)} previously up interfaces are up."
                    if (not terse_errored and not missing_up)
                    else "Unable to verify interface status (`show interfaces terse` empty or errored)."
                ),
            )
        )
    else:
        critical_missing = [
            iface
            for iface in missing_up
            if not iface.lower().startswith(("ge-", "mge-"))
            or iface.split(".")[0].lower() in pre_lldp_ifaces
        ]
        edge_missing = [iface for iface in missing_up if iface not in critical_missing]
        tolerated = (
            allow_access_port_down_count > 0
            and not critical_missing
            and len(edge_missing) <= allow_access_port_down_count
        )
        checks.append(
            CheckResult(
                name="interfaces_up_preserved",
                passed=tolerated,
                hard_stop=not tolerated,
                severity="warn" if tolerated else "fail",
                message=(
                    f"WARN: {len(edge_missing)} non-uplink edge access port(s) stayed down "
                    f"(within --allow-access-port-down-count={allow_access_port_down_count}): "
                    f"{', '.join(edge_missing)}"
                    if tolerated
                    else f"Interfaces failed to return up: {', '.join(missing_up)}"
                ),
                details={
                    "missing_up": missing_up,
                    "critical_missing": critical_missing,
                    "edge_missing": edge_missing,
                },
            )
        )
    post_lldp_raw = post_baseline.get("show lldp neighbors", "")
    lldp_errored = bool(_CLI_ERROR_RE.search(pre_lldp_raw)) or bool(
        _CLI_ERROR_RE.search(post_lldp_raw)
    )
    pre_lldp = _extract_lldp_pairs(pre_lldp_raw)
    post_lldp = _extract_lldp_pairs(post_lldp_raw)
    missing_lldp = sorted(pre_lldp - post_lldp)
    checks.append(
        CheckResult(
            name="lldp_neighbors_preserved",
            passed=(not lldp_errored) and len(missing_lldp) == 0,
            message=(
                f"All {len(pre_lldp)} LLDP neighbor links preserved."
                if (not lldp_errored and not missing_lldp)
                else (
                    "Unable to verify LLDP neighbors (`show lldp neighbors` returned an error)."
                    if lldp_errored
                    else f"Missing LLDP neighbors after reboot: {missing_lldp}"
                )
            ),
        )
    )

    pre_stp_text = pre_baseline.get("show spanning-tree bridge", "")
    post_stp_text = post_baseline.get("show spanning-tree bridge", "")
    pre_stp = _ROOT_ID_RE.findall(pre_stp_text)
    post_stp = _ROOT_ID_RE.findall(post_stp_text)
    pre_bridge = _BRIDGE_ID_RE.findall(pre_stp_text)
    post_bridge = _BRIDGE_ID_RE.findall(post_stp_text)
    self_rooted_shift = (
        bool(pre_stp) and bool(post_stp) and pre_stp == pre_bridge and post_stp == post_bridge
    )
    stp_ok = (pre_stp == post_stp) or self_rooted_shift
    checks.append(
        CheckResult(
            name="rstp_root_preserved",
            passed=stp_ok,
            message=(
                "RSTP root bridge ID matches pre-upgrade baseline."
                if pre_stp == post_stp
                else (
                    "Switch remained its own RSTP root bridge "
                    f"(local bridge MAC offset updated: pre={pre_stp}, post={post_stp})."
                    if self_rooted_shift
                    else f"RSTP root bridge ID changed after upgrade (pre={pre_stp}, post={post_stp})!"
                )
            ),
        )
    )

    # PoE power delivery check
    post_poe_ctrl_raw = post_baseline.get("show poe controller", "")
    pre_poe = _extract_poe_watts(pre_baseline.get("show poe controller", ""))
    post_poe = _extract_poe_watts(post_poe_ctrl_raw)
    if pre_poe is not None and pre_poe >= 5.0:
        if post_poe is None or post_poe < 1.0:
            checks.append(
                CheckResult(
                    name="poe_delivery_preserved",
                    passed=False,
                    hard_stop=True,
                    severity="fail",
                    message=f"PoE power delivery dropped from {pre_poe:.1f}W to {post_poe or 0.0:.1f}W!",
                )
            )
        elif post_poe < pre_poe * 0.5:
            checks.append(
                CheckResult(
                    name="poe_delivery_preserved",
                    passed=False,
                    hard_stop=False,
                    severity="warn",
                    message=f"PoE consumption dropped >50% ({pre_poe:.1f}W -> {post_poe:.1f}W); verify APs/phones.",
                )
            )
        else:
            checks.append(
                CheckResult(
                    name="poe_delivery_preserved",
                    passed=True,
                    message=f"PoE delivery verified ({pre_poe:.1f}W -> {post_poe:.1f}W).",
                )
            )

    # Per-port PoE power preservation check (catches single legacy-pd clock/intercom drops on 23.4R2-S4+)
    pre_poe_if_raw = pre_baseline.get("show poe interface", "")
    post_poe_if_raw = post_baseline.get("show poe interface", "")
    pre_powered_ports = _extract_powered_poe_ports(pre_poe_if_raw)
    if pre_powered_ports and post_poe_if_raw.strip() and not _CLI_ERROR_RE.search(post_poe_if_raw):
        post_powered_ports = _extract_powered_poe_ports(post_poe_if_raw)
        lost_poe_ports = sorted(pre_powered_ports - post_powered_ports)
        if lost_poe_ports:
            checks.append(
                CheckResult(
                    name="poe_ports_preserved",
                    passed=True,
                    hard_stop=False,
                    severity="warn",
                    message=(
                        f"PoE port(s) previously Powered did not resume power: {', '.join(lost_poe_ports)}. "
                        "On Junos 23.4R2-S4+, pre-standard capacitive PDs (legacy clocks/intercoms) require "
                        "manual `set poe interface <port> legacy-pd` after verifying the attached device."
                    ),
                    details={"lost_ports": lost_poe_ports},
                )
            )

    # PoE controller microcode status check (`DOWNLOAD_REQUIRED` warning vs `DEVICE_FAIL` hard-stop)
    if post_poe_ctrl_raw and not _CLI_ERROR_RE.search(post_poe_ctrl_raw):
        ctrl_lower = post_poe_ctrl_raw.lower()
        if "device_fail" in ctrl_lower:
            checks.append(
                CheckResult(
                    name="poe_controller_firmware",
                    passed=False,
                    hard_stop=True,
                    severity="fail",
                    message=(
                        "PoE controller reports DEVICE_FAIL! Cold power-cycle the switch and recover via "
                        "`request system firmware upgrade poe fpc-slot 0 file /usr/libdata/poe_latest.s19` "
                        "(see OPERATOR_GUIDE.md)."
                    ),
                )
            )
        elif (
            "download_required" in ctrl_lower
            or "new poe software upgrade available" in ctrl_lower
            or "sw_download" in ctrl_lower
        ):
            checks.append(
                CheckResult(
                    name="poe_controller_firmware",
                    passed=True,
                    hard_stop=False,
                    severity="warn",
                    message=(
                        "PoE controller microcode update available (`show poe controller`). "
                        "Do NOT flash during tight windows; schedule `request system firmware upgrade poe fpc-slot 0` "
                        "in a dedicated 20-minute PoE outage window (see OPERATOR_GUIDE.md)."
                    ),
                )
            )

    # MAC table repopulation check
    pre_macs = _extract_mac_count(pre_baseline.get("show ethernet-switching table", ""))
    post_macs = _extract_mac_count(post_baseline.get("show ethernet-switching table", ""))
    if pre_macs >= 2:
        mac_ok = post_macs > 0
        checks.append(
            CheckResult(
                name="mac_table_repopulated",
                passed=mac_ok,
                hard_stop=True,
                severity="info" if mac_ok else "fail",
                message=(
                    f"MAC table repopulated ({post_macs} learned vs {pre_macs} pre-hop)."
                    if mac_ok
                    else f"MAC table is empty after settle (0 learned vs {pre_macs} pre-hop)!"
                ),
            )
        )

    # LACP bundle preservation check
    pre_lacp = _extract_lacp_up_members(pre_baseline.get("show lacp interfaces", ""))
    if pre_lacp:
        post_lacp = _extract_lacp_up_members(post_baseline.get("show lacp interfaces", ""))
        missing_lacp = sorted(pre_lacp - post_lacp)
        checks.append(
            CheckResult(
                name="lacp_bundles_preserved",
                passed=len(missing_lacp) == 0,
                hard_stop=True,
                severity="info" if not missing_lacp else "fail",
                message=(
                    f"All {len(pre_lacp)} LACP member(s) Collecting/Distributing."
                    if not missing_lacp
                    else f"LACP member(s) failed to bundle post-upgrade: {', '.join(missing_lacp)}"
                ),
            )
        )

    if diff_output_path is not None:
        pre_cfg = pre_baseline.get("show configuration | display set | no-more", "").splitlines()
        post_cfg = post_baseline.get("show configuration | display set | no-more", "").splitlines()
        diff_lines = list(
            difflib.unified_diff(
                pre_cfg, post_cfg, fromfile="pre.set", tofile="post.set", lineterm=""
            )
        )
        diff_output_path.parent.mkdir(parents=True, exist_ok=True)
        diff_output_path.write_text("\n".join(diff_lines) + "\n", encoding="utf-8")

    return checks
