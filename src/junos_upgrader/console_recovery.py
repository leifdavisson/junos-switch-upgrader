# SPDX-License-Identifier: AGPL-3.0-or-later
"""Automated out-of-band serial console root/admin password recovery for Junos EX/QFX switches."""

from __future__ import annotations

import ipaddress
import os
import re
import select
import time
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Protocol

from junos_upgrader.junos_client import validate_fallback_username

try:
    import termios as _termios
except ImportError:  # pragma: no cover - Windows
    _termios = None  # type: ignore[assignment]

_SUPPORTED_BAUDRATES = (9600, 19200, 38400, 57600, 115200)
_CLI_OPER_PROMPT_RE = re.compile(r"root(?:@[^\s>#]*)?>\s*$")
_CLI_CFG_PROMPT_RE = re.compile(r"#\s*$")
_SHELL_OR_REBOOT_RE = re.compile(r"(?:reboot the system\?|%\s*$|#\s*$)", re.IGNORECASE)


class SerialTransport(Protocol):
    """Minimal serial port interface for Junos console recovery."""

    def read_available(self, timeout: float = 0.2) -> str: ...
    def write(self, data: bytes) -> None: ...
    def flush_input(self) -> None: ...
    def close(self) -> None: ...


class PosixSerialTransport:
    """Zero-dependency POSIX serial console transport using termios + select."""

    def __init__(self, port: str, baudrate: int = 9600) -> None:
        if _termios is None:  # pragma: no cover - Windows
            raise RuntimeError("POSIX termios is unavailable on this platform.")
        if baudrate not in _SUPPORTED_BAUDRATES:
            raise ValueError(
                f"Unsupported baudrate {baudrate}; expected one of {_SUPPORTED_BAUDRATES}."
            )
        baud_const = getattr(_termios, f"B{baudrate}")
        self._fd = os.open(port, os.O_RDWR | os.O_NOCTTY | os.O_NONBLOCK)
        try:
            attrs = _termios.tcgetattr(self._fd)
            attrs[0] = 0
            attrs[1] = 0
            attrs[2] = _termios.CS8 | _termios.CREAD | _termios.CLOCAL
            attrs[3] = 0
            attrs[4] = baud_const
            attrs[5] = baud_const
            _termios.tcsetattr(self._fd, _termios.TCSANOW, attrs)
        except Exception:
            os.close(self._fd)
            raise

    def read_available(self, timeout: float = 0.2) -> str:
        ready, _, _ = select.select([self._fd], [], [], max(0.0, timeout))
        if not ready:
            return ""
        try:
            chunk = os.read(self._fd, 4096)
        except BlockingIOError:
            return ""
        if not chunk:
            return ""
        return chunk.replace(b"\x00", b"").decode("utf-8", errors="replace")

    def write(self, data: bytes) -> None:
        if len(data) <= 2:
            os.write(self._fd, data)
            return
        for idx in range(len(data)):
            os.write(self._fd, data[idx : idx + 1])
            time.sleep(0.008)

    def flush_input(self) -> None:
        if _termios is not None:
            _termios.tcflush(self._fd, _termios.TCIOFLUSH)

    def close(self) -> None:
        if self._fd >= 0:
            try:
                os.close(self._fd)
            finally:
                self._fd = -1


class PySerialTransport:
    """Cross-platform serial console transport backed by pyserial (used on Windows)."""

    def __init__(self, port: str, baudrate: int = 9600) -> None:
        try:
            import serial  # type: ignore[import-not-found]
        except ImportError as exc:
            raise RuntimeError(
                "pyserial is required for serial console recovery on Windows. "
                "Install it with: pip install pyserial"
            ) from exc
        self._ser: Any = serial.Serial(port=port, baudrate=baudrate, timeout=0.2)

    def read_available(self, timeout: float = 0.2) -> str:
        self._ser.timeout = max(0.05, timeout)
        waiting = getattr(self._ser, "in_waiting", 0) or 1
        chunk: bytes = self._ser.read(waiting)
        if not chunk:
            return ""
        return chunk.replace(b"\x00", b"").decode("utf-8", errors="replace")

    def write(self, data: bytes) -> None:
        if len(data) <= 2:
            self._ser.write(data)
            self._ser.flush()
            return
        for idx in range(len(data)):
            self._ser.write(data[idx : idx + 1])
            self._ser.flush()
            time.sleep(0.008)

    def flush_input(self) -> None:
        self._ser.reset_input_buffer()

    def close(self) -> None:
        self._ser.close()


def open_serial_transport(port: str, baudrate: int = 9600) -> SerialTransport:
    """Open a serial console device using POSIX termios on Unix or pyserial on Windows."""
    if _termios is not None:
        return PosixSerialTransport(port=port, baudrate=baudrate)
    return PySerialTransport(port=port, baudrate=baudrate)  # pragma: no cover - Windows


def validate_me0_cidr(value: str) -> str:
    """Validate an IPv4/IPv6 CIDR interface address for `set interfaces me0 unit 0`."""
    clean = value.strip()
    if "/" not in clean:
        raise ValueError(f"me0 address must include prefix length (e.g. 192.0.2.10/24): {value!r}")
    iface = ipaddress.ip_interface(clean)
    return str(iface)


@dataclass
class RecoveryOptions:
    """Configuration for an automated Junos serial console password recovery."""

    new_password: str = field(repr=False)
    admin_user: str | None = None
    me0_dhcp: bool = False
    me0_ip: str | None = None
    reboot_after: bool = True
    boot_timeout_seconds: float = 300.0
    cli_timeout_seconds: float = 360.0
    commit_timeout_seconds: float = 120.0
    log_path: Path | None = None
    status_cb: Callable[[str], None] | None = None


@dataclass
class RecoveryResult:
    """Outcome of a Junos serial console password recovery run."""

    success: bool
    loader_style: str
    message: str
    rebooted: bool = False
    log_path: Path | None = None


def _redact(text: str, secret: str) -> str:
    if not secret:
        return text
    return text.replace(secret, "<redacted>")


def _send_and_expect(
    transport: SerialTransport,
    command: str,
    expect_re: re.Pattern[str],
    *,
    timeout: float,
    log_fn: Callable[[str], None],
    secret: str,
) -> tuple[bool, str]:
    time.sleep(0.15)
    transport.write((command + "\r").encode("utf-8"))
    out = ""
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        chunk = transport.read_available(timeout=0.2)
        if chunk:
            log_fn(_redact(chunk, secret))
            out += chunk
            if expect_re.search(out[-300:]):
                return True, _redact(out, secret)
    return False, _redact(out, secret)


def recover_junos_password(
    transport: SerialTransport,
    opts: RecoveryOptions,
) -> RecoveryResult:
    """Watch a rebooting Junos switch on console, enter recovery CLI, reset passwords, and commit.

    Supports both:
    - Modern EX2300/EX3400/EX4100/EX4400 FreeBSD U-Boot loader (`Ctrl-C` -> `5` -> `2`)
    - Legacy EX4300/EX4600/QFX FreeBSD loader (`Space` -> `boot -s` -> `recovery`)
    """
    if not opts.new_password or any(ch in opts.new_password for ch in ("\r", "\n")):
        raise ValueError("Recovery password must be non-empty and single-line.")
    clean_admin: str | None = None
    if opts.admin_user:
        clean_admin = validate_fallback_username(opts.admin_user)
    if opts.me0_dhcp and opts.me0_ip:
        raise ValueError("Specify either --me0-dhcp or --me0-ip, not both.")
    clean_me0_ip: str | None = None
    if opts.me0_ip:
        clean_me0_ip = validate_me0_cidr(opts.me0_ip)

    def _emit(msg: str) -> None:
        if opts.status_cb is not None:
            opts.status_cb(msg)

    log_fh = None
    if opts.log_path is not None:
        opts.log_path.parent.mkdir(parents=True, exist_ok=True)
        log_fh = opts.log_path.open("w", encoding="utf-8", buffering=1)

    def _log(text: str) -> None:
        if log_fh is not None:
            log_fh.write(text)

    loader_style = "unknown"
    try:
        transport.flush_input()
        _emit("Listening on serial console — power-cycle/reboot the switch now...")

        stage = "WAIT_LOADER"
        saw_fbsd_uboot_loader = False
        buf = ""
        boot_deadline = time.monotonic() + opts.boot_timeout_seconds
        cli_deadline = boot_deadline + opts.cli_timeout_seconds

        while True:
            now = time.monotonic()
            active_deadline = cli_deadline if stage == "WAIT_RECOVERY_CLI" else boot_deadline
            if now >= active_deadline:
                return RecoveryResult(
                    success=False,
                    loader_style=loader_style,
                    message=f"Timed out waiting at stage {stage}.",
                    log_path=opts.log_path,
                )

            chunk = transport.read_available(timeout=0.15)
            if chunk:
                _log(_redact(chunk, opts.new_password))
                buf += chunk
                if len(buf) > 16384:
                    buf = buf[-8192:]

            lower = buf.lower()

            if stage == "WAIT_LOADER":
                if not saw_fbsd_uboot_loader and "freebsd/armv6 u-boot loader" in lower:
                    saw_fbsd_uboot_loader = True
                    _emit("Detected FreeBSD/armv6 U-Boot loader...")

                if saw_fbsd_uboot_loader and ("autoboot in" in lower or "press ctrl-c" in lower):
                    transport.write(b"\x03")
                    loader_style = "ex-menu"
                    stage = "WAIT_EX_MAIN_MENU"
                    buf = ""
                    _emit("Sent Ctrl-C to FreeBSD loader — waiting for Main Menu...")
                elif (
                    "space bar for command prompt" in lower
                    or "hit [enter] to boot immediately" in lower
                ):
                    transport.write(b" ")
                    loader_style = "legacy-loader"
                    stage = "WAIT_LEGACY_LOADER"
                    buf = ""
                    _emit("Sent Space to legacy loader — waiting for loader> prompt...")

            elif stage == "WAIT_EX_MAIN_MENU":
                if (
                    "more options" in lower or "[m]ore options" in lower or "main menu" in lower
                ) and "choice:" in lower:
                    transport.write(b"5")
                    stage = "WAIT_EX_OPTIONS_MENU"
                    buf = ""
                    _emit("Selected Main Menu -> 5 (More options)...")

            elif stage == "WAIT_EX_OPTIONS_MENU":
                if "recovery mode" in lower and "choice:" in lower:
                    transport.write(b"2")
                    stage = "WAIT_RECOVERY_CLI"
                    cli_deadline = time.monotonic() + opts.cli_timeout_seconds
                    buf = ""
                    _emit("Selected Options Menu -> 2 (Recovery mode - CLI); booting...")

            elif stage == "WAIT_LEGACY_LOADER":
                if re.search(r"loader>\s*$", buf[-100:]):
                    transport.write(b"boot -s\r")
                    stage = "WAIT_SINGLE_USER"
                    buf = ""
                    _emit("Entered loader> — running `boot -s`...")

            elif stage == "WAIT_SINGLE_USER":
                if "for root password recovery" in lower or "enter full pathname of shell" in lower:
                    transport.write(b"recovery\r")
                    stage = "WAIT_RECOVERY_CLI"
                    cli_deadline = time.monotonic() + opts.cli_timeout_seconds
                    buf = ""
                    _emit("Entered single-user prompt — running `recovery`...")

            elif stage == "WAIT_RECOVERY_CLI":
                if _CLI_OPER_PROMPT_RE.search(buf[-250:]):
                    _emit("Recovery CLI prompt ready — applying configuration...")
                    break

        ok, out = _send_and_expect(
            transport,
            "configure",
            _CLI_CFG_PROMPT_RE,
            timeout=20.0,
            log_fn=_log,
            secret=opts.new_password,
        )
        if not ok:
            return RecoveryResult(
                success=False,
                loader_style=loader_style,
                message=f"Failed to enter configuration mode: {out[-200:].strip()}",
                log_path=opts.log_path,
            )

        # Reset root password
        steps: list[tuple[str, re.Pattern[str]]] = [
            (
                "set system root-authentication plain-text-password",
                re.compile(r"New password:", re.IGNORECASE),
            ),
            (opts.new_password, re.compile(r"Retype new password:", re.IGNORECASE)),
            (opts.new_password, _CLI_CFG_PROMPT_RE),
        ]
        if clean_admin:
            steps.extend(
                [
                    (f"set system login user {clean_admin} class super-user", _CLI_CFG_PROMPT_RE),
                    (
                        f"set system login user {clean_admin} authentication plain-text-password",
                        re.compile(r"New password:", re.IGNORECASE),
                    ),
                    (opts.new_password, re.compile(r"Retype new password:", re.IGNORECASE)),
                    (opts.new_password, _CLI_CFG_PROMPT_RE),
                ]
            )
        if opts.me0_dhcp:
            steps.extend(
                [
                    ("delete chassis auto-image-upgrade", _CLI_CFG_PROMPT_RE),
                    ("delete interfaces vme", _CLI_CFG_PROMPT_RE),
                    ("delete interfaces me0 unit 0 family inet address", _CLI_CFG_PROMPT_RE),
                    ("set interfaces me0 unit 0 family inet dhcp", _CLI_CFG_PROMPT_RE),
                    ("set system services ssh", _CLI_CFG_PROMPT_RE),
                ]
            )
        elif clean_me0_ip:
            steps.extend(
                [
                    ("delete chassis auto-image-upgrade", _CLI_CFG_PROMPT_RE),
                    ("delete interfaces vme", _CLI_CFG_PROMPT_RE),
                    ("delete interfaces me0 unit 0 family inet dhcp", _CLI_CFG_PROMPT_RE),
                    (
                        f"set interfaces me0 unit 0 family inet address {clean_me0_ip}",
                        _CLI_CFG_PROMPT_RE,
                    ),
                    ("set system services ssh", _CLI_CFG_PROMPT_RE),
                ]
            )

        for cmd, pat in steps:
            ok, out = _send_and_expect(
                transport,
                cmd,
                pat,
                timeout=20.0,
                log_fn=_log,
                secret=opts.new_password,
            )
            if not ok:
                _send_and_expect(
                    transport,
                    "rollback 0",
                    _CLI_CFG_PROMPT_RE,
                    timeout=15.0,
                    log_fn=_log,
                    secret=opts.new_password,
                )
                return RecoveryResult(
                    success=False,
                    loader_style=loader_style,
                    message=f"Configuration step failed (rolled back): {out[-200:].strip()}",
                    log_path=opts.log_path,
                )

        _emit("Running `commit check`...")
        ok, check_out = _send_and_expect(
            transport,
            "commit check",
            _CLI_CFG_PROMPT_RE,
            timeout=opts.commit_timeout_seconds,
            log_fn=_log,
            secret=opts.new_password,
        )
        if (
            not ok
            or "configuration check succeeds" not in check_out.lower()
            or "error:" in check_out.lower()
        ):
            _send_and_expect(
                transport,
                "rollback 0",
                _CLI_CFG_PROMPT_RE,
                timeout=15.0,
                log_fn=_log,
                secret=opts.new_password,
            )
            return RecoveryResult(
                success=False,
                loader_style=loader_style,
                message=f"`commit check` failed (rolled back): {check_out[-250:].strip()}",
                log_path=opts.log_path,
            )

        _emit("Committing recovery configuration (`commit and-quit`)...")
        ok, commit_out = _send_and_expect(
            transport,
            "commit and-quit",
            _CLI_OPER_PROMPT_RE,
            timeout=opts.commit_timeout_seconds,
            log_fn=_log,
            secret=opts.new_password,
        )
        if not ok or "commit complete" not in commit_out.lower() or "error:" in commit_out.lower():
            return RecoveryResult(
                success=False,
                loader_style=loader_style,
                message=f"`commit and-quit` failed: {commit_out[-250:].strip()}",
                log_path=opts.log_path,
            )

        rebooted = False
        if opts.reboot_after:
            _emit("Exiting recovery CLI and rebooting into normal multi-user mode...")
            ok_exit, exit_out = _send_and_expect(
                transport,
                "exit",
                _SHELL_OR_REBOOT_RE,
                timeout=15.0,
                log_fn=_log,
                secret=opts.new_password,
            )
            if ok_exit and "reboot the system" in exit_out.lower():
                transport.write(b"y\r")
                rebooted = True
            elif ok_exit:
                transport.write(b"reboot\r")
                rebooted = True

        summary_parts = ["root password reset"]
        if clean_admin:
            summary_parts.append(f"local super-user '{clean_admin}' configured")
        if opts.me0_dhcp:
            summary_parts.append("me0.0 set to DHCP")
        elif clean_me0_ip:
            summary_parts.append(f"me0.0 set to {clean_me0_ip}")
        if rebooted:
            summary_parts.append("switch rebooting")

        return RecoveryResult(
            success=True,
            loader_style=loader_style,
            message="Recovery succeeded: " + ", ".join(summary_parts) + ".",
            rebooted=rebooted,
            log_path=opts.log_path,
        )
    finally:
        if log_fh is not None:
            log_fh.close()
