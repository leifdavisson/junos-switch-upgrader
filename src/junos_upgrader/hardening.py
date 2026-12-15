# SPDX-License-Identifier: AGPL-3.0-or-later
"""Site-generic post-upgrade Junos baseline hardening & hygiene helper."""

from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass, field

from junos_upgrader.junos_client import SwitchTransport

_HOSTNAME_RE = re.compile(
    r"^(?=.{1,253}$)(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)*"
    r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?$"
)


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
    disable_jweb: bool = False
    clean_debug_traceoptions: bool = True
    syslog_archive: bool = True
    syslog_hosts: list[str] = field(default_factory=list)
    auto_snapshot: bool = True
    ignore_me0_alarm: bool = False
    enable_lldp: bool = True
    save_rescue: bool = True
    dry_run: bool = False


def build_hardening_commands(opts: BaselineHardeningOptions) -> list[str]:
    """Validate options and build the ordered list of Junos configuration `set`/`delete` commands."""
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

    if opts.harden_ssh:
        cmds.extend(
            [
                "set system services ssh protocol-version v2",
                "set system services ssh root-login deny",
                "set system services ssh connection-limit 10",
                "set system services ssh rate-limit 5",
            ]
        )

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

    return cmds


def apply_baseline_hardening(
    transport: SwitchTransport,
    opts: BaselineHardeningOptions,
) -> tuple[bool, str, list[str]]:
    """Apply validated baseline hardening commands via `configure exclusive` + `commit check`.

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
