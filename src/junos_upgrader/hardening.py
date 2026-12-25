# SPDX-License-Identifier: AGPL-3.0-or-later
"""Site-generic post-upgrade Junos baseline hardening & hygiene helper."""

from __future__ import annotations

import ipaddress
import re
import time
from collections.abc import Callable
from dataclasses import dataclass, field

from junos_upgrader.checks import check_local_ssh_fallback
from junos_upgrader.junos_client import SwitchTransport

_HOSTNAME_RE = re.compile(
    r"^(?=.{1,253}$)(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)*"
    r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?$"
)
_SSH_ALGO_RE = re.compile(r"^[A-Za-z0-9._@+-]+$")
_TIMEZONE_RE = re.compile(r"^[A-Za-z0-9_+-]+(?:/[A-Za-z0-9_+-]+)*$")
_RSTP_PRIORITY_VALUES = frozenset(
    {
        "0",
        "4k",
        "8k",
        "12k",
        "16k",
        "20k",
        "24k",
        "28k",
        "32k",
        "36k",
        "40k",
        "44k",
        "48k",
        "52k",
        "56k",
        "60k",
        "4096",
        "8192",
        "12288",
        "16384",
        "20480",
        "24576",
        "28672",
        "32768",
        "36864",
        "40960",
        "45056",
        "49152",
        "53248",
        "57344",
        "61440",
    }
)


def validate_ssh_algorithm(value: str, label: str = "SSH algorithm") -> str:
    """Validate an SSH algorithm token (rejects whitespace and CLI metacharacters)."""
    clean = value.strip()
    if not clean or not _SSH_ALGO_RE.fullmatch(clean):
        raise ValueError(f"Invalid {label} {value!r}.")
    return clean


def validate_time_zone(value: str) -> str:
    """Validate an IANA timezone string (e.g. UTC, America/New_York)."""
    clean = value.strip()
    if not clean or ".." in clean or not _TIMEZONE_RE.fullmatch(clean):
        raise ValueError(f"Invalid time zone {value!r}.")
    return clean


def validate_login_banner(value: str) -> str:
    """Validate a single-line legal login banner string for safe Junos CLI quoting."""
    clean = value.strip()
    if not clean:
        raise ValueError("Login banner must not be empty.")
    if any(ch in clean for ch in ("\r", "\n", "\x00", '"', ";")):
        raise ValueError("Login banner must not contain newlines, quotes, semicolons, or NUL.")
    return clean


def validate_rstp_bridge_priority(value: str) -> str:
    """Validate a Junos RSTP bridge priority (e.g. `4k`, `8k`, `4096`)."""
    clean = value.strip().lower()
    if clean not in _RSTP_PRIORITY_VALUES:
        raise ValueError(
            f"Invalid RSTP bridge priority {value!r}: expected 4k..60k or 0..61440 in 4096 steps."
        )
    return clean


def validate_ip_address(value: str, label: str = "IP address") -> str:
    """Validate an IPv4 or IPv6 address (rejects CLI metacharacters and hostnames)."""
    clean = value.strip()
    try:
        return str(ipaddress.ip_address(clean))
    except ValueError as exc:
        raise ValueError(f"Invalid {label} {value!r}: must be a valid IPv4/IPv6 address.") from exc


def validate_host_or_ip(value: str, label: str = "host") -> str:
    """Validate an IPv4/IPv6 address or RFC 1123 hostname (no whitespace or CLI metacharacters)."""
    clean = value.strip()
    if not clean:
        raise ValueError(f"Empty {label}.")
    try:
        return str(ipaddress.ip_address(clean))
    except ValueError:
        pass
    if not _HOSTNAME_RE.fullmatch(clean):
        raise ValueError(
            f"Invalid {label} {value!r}: must be a valid IP address or RFC 1123 hostname."
        )
    return clean


@dataclass
class BaselineHardeningOptions:
    """Site-generic Junos baseline hygiene & hardening parameters."""

    dns_servers: list[str] = field(default_factory=list)
    ntp_servers: list[str] = field(default_factory=list)
    set_ntp_boot_server: bool = True
    harden_ssh: bool = True
    ssh_kex: list[str] = field(default_factory=list)
    ssh_macs: list[str] = field(default_factory=list)
    remove_radius: bool = False
    disable_jweb: bool = False
    clean_debug_traceoptions: bool = True
    syslog_archive: bool = True
    syslog_hosts: list[str] = field(default_factory=list)
    auto_snapshot: bool = True
    ignore_me0_alarm: bool = False
    enable_lldp: bool = True
    time_zone: str = ""
    login_banner: str = ""
    strip_factory_irb_dhcp: bool = False
    strip_phone_home: bool = False
    rstp_bridge_priority: str = ""
    save_rescue: bool = True
    commit_confirmed_minutes: int = 3
    verify_login_retries: int = 3
    verify_login_backoff_s: float = 2.0
    dry_run: bool = False


def build_hardening_commands(
    opts: BaselineHardeningOptions,
    *,
    delete_uncredentialed_remote_user: bool = False,
) -> list[str]:
    """Validate options and build the ordered list of Junos configuration `set`/`delete` commands."""
    if not (1 <= opts.commit_confirmed_minutes <= 60):
        raise ValueError(
            f"Invalid commit_confirmed_minutes {opts.commit_confirmed_minutes}: must be 1..60."
        )
    cmds: list[str] = []

    if opts.dns_servers:
        validated_dns = [validate_ip_address(s, "DNS server") for s in opts.dns_servers]
        cmds.append("delete system name-server")
        for ip in validated_dns:
            cmds.append(f"set system name-server {ip}")

    if opts.ntp_servers:
        validated_ntp = [validate_host_or_ip(s, "NTP server") for s in opts.ntp_servers]
        cmds.append("delete system ntp server")
        if opts.set_ntp_boot_server:
            cmds.append("delete system ntp boot-server")
            cmds.append(f"set system ntp boot-server {validated_ntp[0]}")
        for idx, srv in enumerate(validated_ntp):
            suffix = " prefer" if idx == 0 else ""
            cmds.append(f"set system ntp server {srv}{suffix}")

    if opts.remove_radius:
        cmds.extend(
            [
                "delete system radius-server",
                "delete system authentication-order",
                "set system authentication-order password",
            ]
        )
        if delete_uncredentialed_remote_user:
            cmds.append("delete system login user remote")

    if opts.harden_ssh:
        cmds.extend(
            [
                "set system services ssh protocol-version v2",
                "set system services ssh root-login deny",
                "set system services ssh connection-limit 10",
                "set system services ssh rate-limit 5",
            ]
        )

    # Preserve platform-default SSH key-exchange (including OpenSSH hybrid PQC) unless explicitly overridden.
    if opts.ssh_kex:
        validated_kex = [validate_ssh_algorithm(k, "SSH key-exchange") for k in opts.ssh_kex]
        cmds.append("delete system services ssh key-exchange")
        for alg in validated_kex:
            cmds.append(f"set system services ssh key-exchange {alg}")

    if opts.ssh_macs:
        validated_macs = [validate_ssh_algorithm(m, "SSH MAC") for m in opts.ssh_macs]
        cmds.append("delete system services ssh macs")
        for alg in validated_macs:
            cmds.append(f"set system services ssh macs {alg}")

    if opts.disable_jweb:
        cmds.append("delete system services web-management")

    if opts.clean_debug_traceoptions:
        cmds.append("delete system processes dhcp-service traceoptions")

    if opts.syslog_archive:
        cmds.append("set system syslog file messages archive size 1m files 5")

    for host in opts.syslog_hosts:
        clean_host = validate_host_or_ip(host, "syslog host")
        cmds.append(f"set system syslog host {clean_host} any notice")

    if opts.auto_snapshot:
        cmds.append("set system auto-snapshot")

    if opts.ignore_me0_alarm:
        cmds.append("set chassis alarm management-ethernet link-down ignore")

    if opts.enable_lldp:
        cmds.append("set protocols lldp interface all")

    if opts.time_zone:
        cmds.append(f"set system time-zone {validate_time_zone(opts.time_zone)}")

    if opts.login_banner:
        cmds.append(f'set system login message "{validate_login_banner(opts.login_banner)}"')

    if opts.strip_factory_irb_dhcp:
        cmds.append("delete interfaces irb unit 0 family inet dhcp")

    if opts.strip_phone_home:
        cmds.append("delete system phone-home")

    if opts.rstp_bridge_priority:
        cmds.append(
            f"set protocols rstp bridge-priority {validate_rstp_bridge_priority(opts.rstp_bridge_priority)}"
        )

    return cmds


def apply_baseline_hardening(
    transport: SwitchTransport,
    opts: BaselineHardeningOptions,
    *,
    verify_login_fn: Callable[[], tuple[bool, str]] | None = None,
) -> tuple[bool, str, list[str]]:
    """Apply validated baseline hardening commands via `configure exclusive` + `commit check`.

    When `harden_ssh` or `remove_radius` is enabled, verifies an active non-root local
    `class super-user` with password or SSH key exists before mutating authentication, and
    uses `commit confirmed` + `verify_login_fn` (when provided) before confirming the commit.
    In `dry_run=True` mode, runs `commit check` and always rolls back (`rollback 0`) without committing.
    """
    commands = build_hardening_commands(opts)
    if not commands:
        return True, "No baseline hardening commands selected.", []

    conn = getattr(transport, "_conn", None)
    if conn is None:
        return (
            False,
            "Transport does not expose an active Junos configuration session.",
            commands,
        )

    mutates_auth = opts.harden_ssh or opts.remove_radius
    if mutates_auth:
        cfg_text = transport.run_command(
            "show configuration | display set | no-more", read_timeout=60
        )
        auth_chk = check_local_ssh_fallback(cfg_text)
        non_root_supers = list((auth_chk.details or {}).get("non_root_superusers", []))
        if not non_root_supers:
            return (
                False,
                "Refusing to disable root SSH or remove RADIUS: no active non-root local "
                "`class super-user` with password or SSH key exists on this switch. "
                "Run `precheck --fix --create-fallback-user <user>` and verify login first.",
                [],
            )
        del_remote = bool(
            opts.remove_radius and (auth_chk.details or {}).get("uncredentialed_remote_user", False)
        )
        commands = build_hardening_commands(opts, delete_uncredentialed_remote_user=del_remote)

    try:
        conn.config_mode(config_command="configure exclusive")
        for cmd in commands:
            conn.send_command(cmd, expect_string=r"#\s*$", read_timeout=30)

        check_out = str(conn.send_command("commit check", expect_string=r"#\s*$", read_timeout=120))
        if "configuration check succeeds" not in check_out.lower() or "error:" in check_out.lower():
            conn.send_command("rollback 0", expect_string=r"#\s*$", read_timeout=30)
            conn.exit_config_mode()
            return False, f"commit check failed (rolled back): {check_out.strip()}", commands

        if opts.dry_run:
            conn.send_command("rollback 0", expect_string=r"#\s*$", read_timeout=30)
            conn.exit_config_mode()
            return (
                True,
                f"DRY-RUN: `commit check` succeeded for {len(commands)} command(s) (rolled back).",
                commands,
            )

        if mutates_auth and verify_login_fn is not None:
            confirmed_cmd = (
                f"commit confirmed {opts.commit_confirmed_minutes} "
                'comment "junos-upgrader: auth hardening (pending live SSH verification)"'
            )
            confirmed_out = str(
                conn.send_command(confirmed_cmd, expect_string=r"#\s*$", read_timeout=120)
            )
            conn.exit_config_mode()
            if "commit complete" not in confirmed_out.lower() or "error:" in confirmed_out.lower():
                return False, f"commit confirmed failed: {confirmed_out.strip()}", commands

            v_ok = False
            v_msg = "not attempted"
            attempts = max(1, opts.verify_login_retries)
            for attempt in range(attempts):
                v_ok, v_msg = verify_login_fn()
                if v_ok:
                    break
                if attempt < attempts - 1 and opts.verify_login_backoff_s > 0:
                    time.sleep(opts.verify_login_backoff_s * (attempt + 1))
            if not v_ok:
                try:
                    conn.config_mode(config_command="configure exclusive")
                    conn.send_command("rollback 1", expect_string=r"#\s*$", read_timeout=30)
                    conn.send_command(
                        'commit comment "junos-upgrader: revert unverified auth hardening"',
                        expect_string=r"#\s*$",
                        read_timeout=120,
                    )
                    conn.exit_config_mode()
                except Exception:  # noqa: BLE001
                    pass
                return (
                    False,
                    f"Post-commit fresh SSH login verification failed ({v_msg}); rolled back automatically.",
                    commands,
                )

            conn.config_mode(config_command="configure exclusive")
            commit_out = str(
                conn.send_command(
                    'commit comment "junos-upgrader: post-upgrade baseline hardening (SSH verified)"',
                    expect_string=r"#\s*$",
                    read_timeout=120,
                )
            )
            conn.exit_config_mode()
        else:
            commit_out = str(
                conn.send_command(
                    'commit comment "junos-upgrader: post-upgrade baseline hardening"',
                    expect_string=r"#\s*$",
                    read_timeout=120,
                )
            )
            conn.exit_config_mode()

        if "commit complete" not in commit_out.lower() or "error:" in commit_out.lower():
            return False, f"commit failed: {commit_out.strip()}", commands

        if opts.save_rescue:
            transport.run_command("request system configuration rescue save", read_timeout=60)

        return (
            True,
            f"Committed {len(commands)} baseline hardening command(s)"
            + (
                " (fresh SSH login verified)"
                if (mutates_auth and verify_login_fn is not None)
                else ""
            )
            + (" and saved rescue config." if opts.save_rescue else "."),
            commands,
        )
    except Exception as exc:  # noqa: BLE001
        try:
            conn.send_command("rollback 0", expect_string=r"#\s*$", read_timeout=15)
            conn.exit_config_mode()
        except Exception:  # noqa: BLE001
            pass
        return False, f"Baseline hardening failed: {exc}", commands
