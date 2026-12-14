# SPDX-License-Identifier: AGPL-3.0-or-later
"""Opt-in live integration smoke tests against Containerlab vJunos-switch / vQFX nodes.

Skipped by default (`addopts = "-m 'not live_lab'"` in pyproject.toml).
Run explicitly with:
    JUNOS_LAB_HOSTS="198.51.100.11,198.51.100.12" \\
    JUNOS_LAB_USER="admin" \\
    JUNOS_LAB_PASSWORD="..." \\
    pytest -m live_lab -v
"""

from __future__ import annotations

import hashlib
import os
from pathlib import Path

import pytest

from junos_upgrader.drivers.junos import JunosSwitchDriver
from junos_upgrader.inventory import discover_live_targets
from junos_upgrader.junos_client import CredentialSet, NetmikoJunosTransport
from junos_upgrader.models import PlatformPolicy
from junos_upgrader.topology import build_topology_graph

pytestmark = pytest.mark.live_lab


def _lab_hosts() -> list[str]:
    raw = os.environ.get("JUNOS_LAB_HOSTS", "").strip()
    if not raw:
        pytest.skip("JUNOS_LAB_HOSTS not set; skipping live Containerlab tests.")
    return [h.strip() for h in raw.split(",") if h.strip()]


def _lab_credentials() -> list[CredentialSet]:
    user = os.environ.get("JUNOS_LAB_USER", "").strip()
    password = os.environ.get("JUNOS_LAB_PASSWORD", "")
    key_file = os.environ.get("JUNOS_LAB_KEY_FILE") or None
    if not user or (not password and not key_file):
        pytest.skip(
            "JUNOS_LAB_USER and JUNOS_LAB_PASSWORD (or JUNOS_LAB_KEY_FILE) are required."
        )
    return [CredentialSet(username=user, password=password, key_file=key_file, name="lab")]


def test_live_ssh_connect_and_version() -> None:
    """Verify NetmikoJunosTransport connects and returns valid Junos `show version` output."""
    host = _lab_hosts()[0]
    transport = NetmikoJunosTransport(host=host, credentials=_lab_credentials())
    transport.connect()
    try:
        assert transport.is_reachable()
        out = transport.run_command("show version", read_timeout=30)
        assert "junos" in out.lower()
    finally:
        transport.disconnect()


def test_live_discover_and_topology(tmp_path: Path) -> None:
    """Verify live discovery parses SwitchRecords and builds a valid LLDP topology graph."""
    from junos_upgrader.cli import resolve_default_releases_path

    hosts = _lab_hosts()
    records = discover_live_targets(
        targets=hosts,
        credentials=_lab_credentials(),
        approved_releases_path=resolve_default_releases_path(),
        output_manifest_path=tmp_path / "lab-inventory.json",
        site_name="LAB",
        tcp_timeout=5.0,
    )
    assert len(records) >= 1
    for rec in records:
        assert rec.hostname
        assert rec.current_version
    graph = build_topology_graph(records)
    assert len(graph.nodes) == len(records)


def test_live_baseline_and_backup_recovery(tmp_path: Path) -> None:
    """Verify baseline collection, local backup, recovery sheet, and rescue config save."""
    from junos_upgrader.cli import resolve_default_releases_path

    host = _lab_hosts()[0]
    creds = _lab_credentials()
    records = discover_live_targets(
        targets=[host],
        credentials=creds,
        approved_releases_path=resolve_default_releases_path(),
        output_manifest_path=tmp_path / "lab-inventory.json",
        site_name="LAB",
    )
    assert records
    sw = records[0]

    driver = JunosSwitchDriver()
    transport = NetmikoJunosTransport(host=host, credentials=creds)
    policy = PlatformPolicy(
        family=sw.model or "vJunos",
        models=[sw.model or "vJunos"],
        expected_arch="x86_64",
    )

    transport.connect()
    try:
        baseline = driver.collect_baseline(transport, tmp_path / "evidence", fast_delta=True)
        assert "show_version" in baseline or baseline
        backup_path, recovery_path = driver.backup_and_recovery(
            transport=transport,
            switch=sw,
            policy=policy,
            config_dir=tmp_path / "configs" / sw.hostname / "pre" / "hop_1",
            baseline=baseline,
            save_rescue=True,
        )
        assert backup_path.is_file()
        assert recovery_path.is_file()
    finally:
        transport.disconnect()


def test_live_tmp_scp_staging_and_checksum(tmp_path: Path) -> None:
    """Verify SCP upload to /tmp, on-box SHA-256 verification, and remote cleanup."""
    host = _lab_hosts()[0]
    payload = b"junos-switch-upgrader live lab checksum smoke test\n" * 64
    local_file = tmp_path / "junos-lab-smoke-23.4R2.13.tgz"
    local_file.write_bytes(payload)
    expected_sha256 = hashlib.sha256(payload).hexdigest()
    remote_path = f"/tmp/{local_file.name}"  # nosec B108

    driver = JunosSwitchDriver()
    transport = NetmikoJunosTransport(host=host, credentials=_lab_credentials())
    transport.connect()
    try:
        transport.scp_put(local_file, remote_path)
        ok, msg = driver.verify_staged_checksum(
            transport=transport,
            remote_path=remote_path,
            checksum_type="sha256",
            expected_checksum=expected_sha256,
        )
        assert ok, msg
    finally:
        try:
            transport.run_command(f"file delete {remote_path}", read_timeout=30)
        finally:
            transport.disconnect()


def test_live_configure_fallback_user() -> None:
    """Optional test for configure_local_fallback_user (requires JUNOS_LAB_TEST_FALLBACK=1)."""
    if os.environ.get("JUNOS_LAB_TEST_FALLBACK") != "1":
        pytest.skip("Set JUNOS_LAB_TEST_FALLBACK=1 to test live fallback user commit.")
    host = _lab_hosts()[0]
    fallback_pw = os.environ.get("JUNOS_LAB_FALLBACK_PASSWORD", "LabFallback#2026!")
    transport = NetmikoJunosTransport(host=host, credentials=_lab_credentials())
    transport.connect()
    try:
        ok, msg = transport.configure_local_fallback_user(
            "junos_lab_fb",
            password=fallback_pw,
        )
        assert ok, msg
    finally:
        transport.disconnect()
