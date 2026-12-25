# SPDX-License-Identifier: AGPL-3.0-or-later
"""Cross-platform post-run OPSEC cleanup and deliverable secret-leak scanner."""

from __future__ import annotations

import os
import re
import zipfile
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any

from junos_upgrader.models import ensure_within_directory

DEFAULT_WORKSPACE_SECRET_FILENAMES = (
    "credentials.json",
    ".mist_token.dpapi",
    ".mist_token",
)
DEFAULT_ENV_SECRET_KEYS = (
    "MIST_API_TOKEN",
    "JUNOS_PASSWORD",
    "JUNOS_FALLBACK_PASSWORD",
)
_SECRET_CONTENT_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("mist_auth_header", re.compile(r"Authorization\s*:\s*Token\s+[A-Za-z0-9._-]{12,}", re.I)),
    ("private_key_header", re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----")),
    ("sha512_crypt_hash", re.compile(r"\$6\$[A-Za-z0-9./$]{12,}")),
    ("junos_type9_hash", re.compile(r"\$9\$[A-Za-z0-9./$]{12,}")),
    ("env_password_assignment", re.compile(r"(?:JUNOS_PASSWORD|MIST_API_TOKEN)\s*=\s*\S+", re.I)),
)
_TEXT_EXTENSIONS = frozenset({".md", ".txt", ".json", ".yml", ".yaml", ".csv", ".log", ".conf"})
_OFF_HOST_CHECKLIST = (
    "Purge cloud-sync recycle bins / version history if workspace files ever touched synced folders.",
    "Rotate or revoke temporary API tokens (e.g., Mist, jump-host SSH keys) used during the window.",
    "Review and remove any temporary local maintenance/fallback accounts no longer required.",
)


@dataclass
class LeakFinding:
    """Metadata-only finding (NEVER stores matched secret values)."""

    source: str
    location: str
    rule_id: str


@dataclass
class OpsecScrubReport:
    """Summary of workspace cleanup, history/env audit, and deliverable leak checks."""

    executed: bool
    workspace: str
    secret_files_found: list[str] = field(default_factory=list)
    secret_files_shredded: list[str] = field(default_factory=list)
    env_keys_set: list[str] = field(default_factory=list)
    findings: list[LeakFinding] = field(default_factory=list)
    checklist: list[str] = field(default_factory=lambda: list(_OFF_HOST_CHECKLIST))

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def _shred_file(path: Path) -> None:
    """Zero-overwrite file bytes, flush to disk, and unlink."""
    size = path.stat().st_size
    with path.open("r+b") as fh:
        remaining = size
        chunk = b"\x00" * 65536
        while remaining > 0:
            to_write = min(remaining, len(chunk))
            fh.write(chunk[:to_write])
            remaining -= to_write
        fh.flush()
        os.fsync(fh.fileno())
    path.unlink()


def _scan_text(text: str, source: str, location_prefix: str) -> list[LeakFinding]:
    found: list[LeakFinding] = []
    for lineno, line in enumerate(text.splitlines(), start=1):
        for rule_id, regex in _SECRET_CONTENT_PATTERNS:
            if regex.search(line):
                found.append(
                    LeakFinding(
                        source=source,
                        location=f"{location_prefix}:{lineno}",
                        rule_id=rule_id,
                    )
                )
    return found


def default_history_paths(home: Path | None = None) -> list[Path]:
    """Return existing cross-platform shell history files (bash, zsh, fish, PowerShell)."""
    base = home if home is not None else Path.home()
    candidates = [
        base / ".bash_history",
        base / ".zsh_history",
        base / ".local" / "share" / "fish" / "fish_history",
        base
        / "AppData"
        / "Roaming"
        / "Microsoft"
        / "Windows"
        / "PowerShell"
        / "PSReadLine"
        / "ConsoleHost_history.txt",
    ]
    return [p for p in candidates if p.is_file()]


def run_opsec_scrub(
    workspace: Path,
    *,
    deliverables_dir: Path | None = None,
    history_files: list[Path] | None = None,
    env: dict[str, str] | None = None,
    execute: bool = False,
) -> OpsecScrubReport:
    """Audit workspace secrets, shell history, env vars, and deliverables (default dry-run)."""
    ws_resolved = workspace.resolve()
    report = OpsecScrubReport(executed=execute, workspace=str(ws_resolved))

    # 1. Workspace temporary credential/token files (strictly contained within workspace)
    for name in DEFAULT_WORKSPACE_SECRET_FILENAMES:
        candidate = ensure_within_directory(ws_resolved, ws_resolved / name)
        if candidate.is_file():
            report.secret_files_found.append(str(candidate))
            if execute:
                _shred_file(candidate)
                report.secret_files_shredded.append(str(candidate))

    # 2. Environment variables audit (keys only — never values)
    environ = env if env is not None else dict(os.environ)
    for key in DEFAULT_ENV_SECRET_KEYS:
        if environ.get(key):
            report.env_keys_set.append(key)

    # 3. Cross-platform shell history scan (locations & rule IDs only — never matched text)
    hist_list = history_files if history_files is not None else default_history_paths()
    for hp in hist_list:
        if not hp.is_file():
            continue
        try:
            text = hp.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        report.findings.extend(_scan_text(text, source="shell_history", location_prefix=str(hp)))

    # 4. Deliverables & .zip archive scan
    scan_root = deliverables_dir if deliverables_dir is not None else (ws_resolved / "deliverables")
    if scan_root.is_dir():
        for file_path in sorted(scan_root.rglob("*")):
            if not file_path.is_file():
                continue
            suffix = file_path.suffix.lower()
            if suffix in _TEXT_EXTENSIONS:
                try:
                    text = file_path.read_text(encoding="utf-8", errors="replace")
                except OSError:
                    continue
                report.findings.extend(
                    _scan_text(text, source="deliverable", location_prefix=str(file_path))
                )
            elif suffix == ".zip":
                try:
                    with zipfile.ZipFile(file_path, "r") as zf:
                        for member in zf.namelist():
                            if Path(member).suffix.lower() not in _TEXT_EXTENSIONS:
                                continue
                            data = zf.read(member).decode("utf-8", errors="replace")
                            report.findings.extend(
                                _scan_text(
                                    data,
                                    source="archive",
                                    location_prefix=f"{file_path}!{member}",
                                )
                            )
                except (OSError, zipfile.BadZipFile):
                    continue

    return report
