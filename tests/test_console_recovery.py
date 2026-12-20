# SPDX-License-Identifier: AGPL-3.0-or-later
"""Offline unit tests for automated Junos serial console password recovery."""

from __future__ import annotations

from collections import deque
from pathlib import Path

import pytest
from click.testing import CliRunner

from junos_upgrader.cli import main
from junos_upgrader.console_recovery import (
    RecoveryOptions,
    recover_junos_password,
    validate_me0_cidr,
)


class FakeSerialTransport:
    """Scripted serial console transport for deterministic offline recovery tests."""

    def __init__(self, initial_chunks: list[str], responses: dict[bytes, list[str]]) -> None:
        self._queue: deque[str] = deque(initial_chunks)
        self._responses = responses
        self.writes: list[bytes] = []
        self.flushed = False
        self.closed = False

    def read_available(self, timeout: float = 0.2) -> str:
        if self._queue:
            return self._queue.popleft()
        return ""

    def write(self, data: bytes) -> None:
        self.writes.append(data)
        if data in self._responses:
            for chunk in self._responses[data]:
                self._queue.append(chunk)

    def flush_input(self) -> None:
        self.flushed = True

    def close(self) -> None:
        self.closed = True


def test_ex3400_menu_recovery_with_admin_me0_dhcp_and_redaction(tmp_path: Path) -> None:
    secret = "S3cretLabPass!99"
    log_file = tmp_path / "recovery.log"
    initial = [
        "U-Boot 2016.01-rc1\nHit ^C to stop autoboot:  1 0\n",
        "FreeBSD/armv6 U-Boot loader, Revision 1.2\n",
        "Autoboot in 3 seconds... (press Ctrl-C to interrupt) ",
    ]
    responses: dict[bytes, list[str]] = {
        b"\x03": ["Main Menu\n1. Boot [J]unos volume\n5. [M]ore options\nChoice: "],
        b"5": ["Options Menu\n2. Recovery mode - [C]LI\nChoice: "],
        b"2": ["NOTE: to reset the root password\nStarting CLI ...\n{linecard:0}\nroot> "],
        b"configure\r": ["Entering configuration mode\n{linecard:0}[edit]\nroot# "],
        b"set system root-authentication plain-text-password\r": ["New password:"],
        (secret + "\r").encode(): ["Retype new password:", "{linecard:0}[edit]\nroot# "],
        b"set system login user admin class super-user\r": ["{linecard:0}[edit]\nroot# "],
        b"set system login user admin authentication plain-text-password\r": ["New password:"],
        b"delete chassis auto-image-upgrade\r": [
            "warning: statement not found\n{linecard:0}[edit]\nroot# "
        ],
        b"delete interfaces vme\r": ["warning: statement not found\n{linecard:0}[edit]\nroot# "],
        b"delete interfaces me0 unit 0 family inet address\r": [
            "warning: statement not found\n{linecard:0}[edit]\nroot# "
        ],
        b"set interfaces me0 unit 0 family inet dhcp\r": ["{linecard:0}[edit]\nroot# "],
        b"set system services ssh\r": ["{linecard:0}[edit]\nroot# "],
        b"commit check\r": ["configuration check succeeds\n{linecard:0}[edit]\nroot# "],
        b"commit and-quit\r": ["commit complete\nExiting configuration mode\nroot@EX3400> "],
        b"exit\r": ["NOTE: Type 'exit' to restart the system.\n# "],
        b"reboot\r": ["Syncing disks...\n"],
    }

    # Handle the two-step password confirmation cleanly per prompt
    pw_bytes = (secret + "\r").encode()

    class PasswordAwareSerial(FakeSerialTransport):
        def __init__(self) -> None:
            super().__init__(initial, responses)
            self._pw_count = 0

        def write(self, data: bytes) -> None:
            self.writes.append(data)
            if data == pw_bytes:
                self._pw_count += 1
                if self._pw_count in (1, 3):
                    self._queue.append(f"{secret}\nRetype new password:")
                else:
                    self._queue.append(f"{secret}\n{{linecard:0}}[edit]\nroot# ")
                return
            if data in self._responses:
                for chunk in self._responses[data]:
                    self._queue.append(chunk)

    transport = PasswordAwareSerial()
    statuses: list[str] = []
    res = recover_junos_password(
        transport,
        RecoveryOptions(
            new_password=secret,
            admin_user="admin",
            me0_dhcp=True,
            reboot_after=True,
            log_path=log_file,
            status_cb=statuses.append,
        ),
    )

    assert res.success is True
    assert res.loader_style == "ex-menu"
    assert res.rebooted is True
    assert "admin" in res.message
    assert "DHCP" in res.message
    assert b"\x03" in transport.writes
    assert b"5" in transport.writes
    assert b"2" in transport.writes
    assert b"reboot\r" in transport.writes

    # Ensure plaintext password was NEVER written to the sanitized console log
    log_text = log_file.read_text(encoding="utf-8")
    assert secret not in log_text
    assert "<redacted>" in log_text


def test_legacy_loader_recovery_with_static_me0_ip_no_reboot() -> None:
    secret = "LegacyPass!42"
    pw_bytes = (secret + "\r").encode()
    initial = ["Hit [Enter] to boot immediately, or space bar for command prompt.\n"]
    responses: dict[bytes, list[str]] = {
        b" ": ["\nloader> "],
        b"boot -s\r": ["Enter full pathname of shell or 'recovery' for root password recovery: "],
        b"recovery\r": ["Performing recovery...\nStarting CLI ...\nroot> "],
        b"configure\r": ["root# "],
        b"set system root-authentication plain-text-password\r": ["New password:"],
        b"delete chassis auto-image-upgrade\r": ["root# "],
        b"delete interfaces vme\r": ["root# "],
        b"delete interfaces me0 unit 0 family inet dhcp\r": ["root# "],
        b"set interfaces me0 unit 0 family inet address 192.0.2.10/24\r": ["root# "],
        b"set system services ssh\r": ["root# "],
        b"commit check\r": ["configuration check succeeds\nroot# "],
        b"commit and-quit\r": ["commit complete\nroot> "],
    }

    class LegacySerial(FakeSerialTransport):
        def __init__(self) -> None:
            super().__init__(initial, responses)
            self._pw_count = 0

        def write(self, data: bytes) -> None:
            self.writes.append(data)
            if data == pw_bytes:
                self._pw_count += 1
                self._queue.append("Retype new password:" if self._pw_count == 1 else "root# ")
                return
            if data in self._responses:
                for chunk in self._responses[data]:
                    self._queue.append(chunk)

    transport = LegacySerial()
    res = recover_junos_password(
        transport,
        RecoveryOptions(
            new_password=secret,
            me0_ip="192.0.2.10/24",
            reboot_after=False,
        ),
    )

    assert res.success is True
    assert res.loader_style == "legacy-loader"
    assert res.rebooted is False
    assert "192.0.2.10/24" in res.message
    assert b" " in transport.writes
    assert b"boot -s\r" in transport.writes
    assert b"recovery\r" in transport.writes
    assert b"reboot\r" not in transport.writes


def test_recovery_rolls_back_on_commit_check_failure() -> None:
    secret = "RollbackTest!7"
    pw_bytes = (secret + "\r").encode()
    initial = [
        "FreeBSD/armv6 U-Boot loader, Revision 1.2\nAutoboot in 3 seconds... (press Ctrl-C to interrupt) "
    ]
    responses: dict[bytes, list[str]] = {
        b"\x03": ["Main Menu\n5. [M]ore options\nChoice: "],
        b"5": ["Options Menu\n2. Recovery mode - [C]LI\nChoice: "],
        b"2": ["Starting CLI ...\nroot> "],
        b"configure\r": ["root# "],
        b"set system root-authentication plain-text-password\r": ["New password:"],
        b"commit check\r": ["error: syntax error in existing config\nroot# "],
        b"rollback 0\r": ["load complete\nroot# "],
    }

    class FailingCommitSerial(FakeSerialTransport):
        def __init__(self) -> None:
            super().__init__(initial, responses)
            self._pw_count = 0

        def write(self, data: bytes) -> None:
            self.writes.append(data)
            if data == pw_bytes:
                self._pw_count += 1
                self._queue.append("Retype new password:" if self._pw_count == 1 else "root# ")
                return
            if data in self._responses:
                for chunk in self._responses[data]:
                    self._queue.append(chunk)

    transport = FailingCommitSerial()
    res = recover_junos_password(transport, RecoveryOptions(new_password=secret))

    assert res.success is False
    assert "commit check" in res.message.lower()
    assert b"rollback 0\r" in transport.writes
    assert b"commit and-quit\r" not in transport.writes


def test_recovery_validation_guards() -> None:
    transport = FakeSerialTransport([], {})
    with pytest.raises(ValueError, match="non-empty"):
        recover_junos_password(transport, RecoveryOptions(new_password=""))
    with pytest.raises(ValueError, match="single-line"):
        recover_junos_password(transport, RecoveryOptions(new_password="bad\npass"))
    with pytest.raises(ValueError, match="Invalid fallback username"):
        recover_junos_password(
            transport, RecoveryOptions(new_password="GoodPassword!1", admin_user="root")
        )
    with pytest.raises(ValueError, match="not both"):
        recover_junos_password(
            transport,
            RecoveryOptions(
                new_password="GoodPassword!1",
                me0_dhcp=True,
                me0_ip="192.0.2.10/24",
            ),
        )
    with pytest.raises(ValueError, match="prefix length"):
        validate_me0_cidr("192.0.2.10")
    assert validate_me0_cidr("192.0.2.10/24") == "192.0.2.10/24"


def test_cli_recover_password_command(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    import junos_upgrader.console_recovery as cr

    secret = "CliPass!99"
    pw_bytes = (secret + "\r").encode()
    initial = [
        "FreeBSD/armv6 U-Boot loader, Revision 1.2\nAutoboot in 3 seconds... (press Ctrl-C to interrupt) "
    ]
    responses: dict[bytes, list[str]] = {
        b"\x03": ["Main Menu\n5. [M]ore options\nChoice: "],
        b"5": ["Options Menu\n2. Recovery mode - [C]LI\nChoice: "],
        b"2": ["Starting CLI ...\nroot> "],
        b"configure\r": ["root# "],
        b"set system root-authentication plain-text-password\r": ["New password:"],
        b"set system login user admin class super-user\r": ["root# "],
        b"set system login user admin authentication plain-text-password\r": ["New password:"],
        b"delete chassis auto-image-upgrade\r": ["root# "],
        b"delete interfaces vme\r": ["root# "],
        b"delete interfaces me0 unit 0 family inet address\r": ["root# "],
        b"set interfaces me0 unit 0 family inet dhcp\r": ["root# "],
        b"set system services ssh\r": ["root# "],
        b"commit check\r": ["configuration check succeeds\nroot# "],
        b"commit and-quit\r": ["commit complete\nroot> "],
        b"exit\r": ["Reboot the system? [y/n] "],
    }

    class CliFakeSerial(FakeSerialTransport):
        def __init__(self) -> None:
            super().__init__(initial, responses)
            self._pw_count = 0

        def write(self, data: bytes) -> None:
            self.writes.append(data)
            if data == pw_bytes:
                self._pw_count += 1
                self._queue.append("Retype new password:" if self._pw_count in (1, 3) else "root# ")
                return
            if data in self._responses:
                for chunk in self._responses[data]:
                    self._queue.append(chunk)

    fake = CliFakeSerial()
    monkeypatch.setattr(cr, "open_serial_transport", lambda port, baudrate=9600: fake)

    runner = CliRunner()
    log_path = tmp_path / "cli-recovery.log"
    result = runner.invoke(
        main,
        [
            "recover-password",
            "--port",
            "/dev/ttyUSB0",
            "--admin-user",
            "admin",
            "--me0-dhcp",
            "--password-stdin",
            "--log-file",
            str(log_path),
        ],
        input=f"{secret}\n",
    )

    assert result.exit_code == 0, result.output
    assert "Recovery succeeded" in result.output
    assert secret not in result.output
    assert fake.closed is True
    assert b"y\r" in fake.writes


def test_ex_menu_recovery_without_starting_cli_banner(tmp_path: Path) -> None:
    """23.4R2-S8.13 boots directly to `{linecard:0}\\nroot> ` without a Starting CLI banner."""
    secret = "BenchPass!99"
    pw_bytes = (secret + "\r").encode()
    initial = [
        "FreeBSD/armv6 U-Boot loader, Revision 1.2\nAutoboot in 3 seconds... (press Ctrl-C to interrupt) "
    ]
    responses: dict[bytes, list[str]] = {
        b"\x03": ["Main Menu\n5. [M]ore options\nChoice: "],
        b"5": ["Options Menu\n2. Recovery mode - [C]LI\nChoice: "],
        b"2": [
            "Starting MGD\nmgd: error: database schema is out of date, rebuilding it\n{linecard:0}\nroot> "
        ],
        b"configure\r": ["root# "],
        b"set system root-authentication plain-text-password\r": ["New password:"],
        b"commit check\r": ["configuration check succeeds\nroot# "],
        b"commit and-quit\r": ["commit complete\nroot> "],
        b"exit\r": ["Reboot the system? [y/n] "],
    }

    class DirectPromptFakeSerial(FakeSerialTransport):
        def __init__(self) -> None:
            super().__init__(initial, responses)
            self._pw_count = 0

        def write(self, data: bytes) -> None:
            self.writes.append(data)
            if data == pw_bytes:
                self._pw_count += 1
                self._queue.append("Retype new password:" if self._pw_count == 1 else "root# ")
                return
            if data in self._responses:
                for chunk in self._responses[data]:
                    self._queue.append(chunk)

    fake = DirectPromptFakeSerial()
    opts = RecoveryOptions(
        new_password=secret,
        admin_user=None,
        boot_timeout_seconds=5.0,
        cli_timeout_seconds=5.0,
    )
    assert opts.cli_timeout_seconds == 5.0
    assert RecoveryOptions(new_password=secret).cli_timeout_seconds == 360.0
    result = recover_junos_password(fake, opts)
    assert result.success is True, result.message
    assert result.rebooted is True
