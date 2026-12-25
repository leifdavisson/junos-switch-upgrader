# SPDX-License-Identifier: AGPL-3.0-or-later
"""Phase E Juniper Mist Wired Assurance brownfield switch adoption (monitoring-only by default)."""

from __future__ import annotations

import json
import re
import shlex
import ssl
import time
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from junos_upgrader.junos_client import SwitchTransport
from junos_upgrader.models import ensure_within_directory, validate_safe_path_segment

_MIST_API_HOST_RE = re.compile(r"^api(?:\.[a-z0-9-]+)?\.mist\.com$", re.IGNORECASE)
_UUID_RE = re.compile(
    r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$",
    re.IGNORECASE,
)
_SAFE_HOSTNAME_RE = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9.-]{0,251}[A-Za-z0-9])?$")
_FORBIDDEN_CMD_CHARS_RE = re.compile(r"[;\x00\r\n`]|(?:\$\()")
_ACRONYM_STOPWORDS = frozenset({"of", "the", "and", "at", "for", "in"})


@dataclass
class MistAdoptionOptions:
    """Parameters governing brownfield Juniper Mist outbound-ssh adoption."""

    reachability_check: bool = True
    save_rescue: bool = True
    verify_tunnel: bool = True
    verify_polls: int = 3
    verify_interval_s: float = 3.0
    dry_run: bool = False


def validate_mist_api_host(host: str) -> str:
    """Validate that the Mist API host is an official `api[.<region>].mist.com` HTTPS endpoint."""
    cleaned = host.strip()
    if cleaned.lower().startswith("https://"):
        cleaned = cleaned[8:]
    elif cleaned.lower().startswith("http://"):
        raise ValueError(
            "Plaintext HTTP is prohibited for Mist API calls; use an api*.mist.com HTTPS host."
        )
    cleaned = cleaned.rstrip("/")
    if not cleaned or not _MIST_API_HOST_RE.fullmatch(cleaned):
        raise ValueError(
            f"Invalid Mist API host {host!r}: expected 'api.mist.com' or regional 'api.<region>.mist.com'."
        )
    return cleaned.lower()


def validate_org_or_site_uuid(value: str, label: str) -> str:
    """Validate a Mist Organization or Site UUID before interpolating into a URL path."""
    cleaned = value.strip()
    if not _UUID_RE.fullmatch(cleaned):
        raise ValueError(f"Invalid Mist {label} UUID {value!r}.")
    return cleaned.lower()


def normalize_mist_token(token: str) -> str:
    """Strip surrounding whitespace, matching quotes, and accidental `Authorization: Token` prefixes."""
    clean = token.strip()
    if len(clean) >= 2 and clean[0] == clean[-1] and clean[0] in ("'", '"'):
        clean = clean[1:-1].strip()
    lower = clean.lower()
    if lower.startswith("authorization:"):
        clean = clean.split(":", 1)[1].strip()
        lower = clean.lower()
    if lower.startswith("token "):
        clean = clean[6:].strip()
    if not clean or any(ch in clean for ch in ("\r", "\n", "\x00")):
        raise ValueError("Mist API token must be a non-empty single-line string.")
    return clean


class MistApiClient:
    """Minimal stdlib HTTPS client for Juniper Mist brownfield switch adoption."""

    def __init__(self, token: str, host: str = "api.mist.com", timeout_s: int = 20) -> None:
        clean_token = normalize_mist_token(token)
        self.host = validate_mist_api_host(host)
        self._token = clean_token
        self.timeout_s = timeout_s
        self._ssl_ctx = ssl.create_default_context()

    def _get_json(self, path: str, query: dict[str, str] | None = None) -> Any:
        if not path.startswith("/api/v1/"):
            raise ValueError(f"Unexpected Mist API path: {path!r}")
        qs = f"?{urllib.parse.urlencode(query)}" if query else ""
        url = f"https://{self.host}{path}{qs}"
        req = urllib.request.Request(
            url,
            method="GET",
            headers={
                "Authorization": f"Token {self._token}",
                "Accept": "application/json",
                "User-Agent": "junos-switch-upgrader-mist-adopt",
            },
        )
        try:
            # Scheme is hardcoded https:// and host is regex-allowlisted to api*.mist.com
            with urllib.request.urlopen(  # nosec B310
                req,
                timeout=self.timeout_s,
                context=self._ssl_ctx,
            ) as resp:
                raw = resp.read().decode("utf-8", errors="replace")
        except urllib.error.HTTPError as exc:
            detail = ""
            try:
                err_body = exc.read().decode("utf-8", errors="replace").strip()
                if err_body:
                    detail = f" ({err_body[:160]})"
            except Exception:  # noqa: BLE001
                detail = ""
            raise RuntimeError(f"Mist API GET {path} failed with HTTP {exc.code}{detail}") from exc
        except urllib.error.URLError as exc:
            raise RuntimeError(f"Mist API connection failed ({self.host}): {exc.reason}") from exc

        try:
            return json.loads(raw)
        except json.JSONDecodeError as exc:
            raise RuntimeError(f"Mist API GET {path} returned invalid JSON.") from exc

    def resolve_org_id(self, explicit_org_id: str | None = None) -> tuple[str, str]:
        """Resolve `(org_id, org_name)` from `--org-id` or `GET /api/v1/self` privileges."""
        self_data = self._get_json("/api/v1/self")
        if not isinstance(self_data, dict):
            raise RuntimeError("Unexpected `/api/v1/self` response format from Mist API.")

        orgs: dict[str, str] = {}
        for priv in self_data.get("privileges") or []:
            if not isinstance(priv, dict):
                continue
            oid = str(priv.get("org_id") or "").strip().lower()
            if oid and _UUID_RE.fullmatch(oid):
                orgs.setdefault(oid, str(priv.get("org_name") or priv.get("name") or oid))

        if explicit_org_id:
            clean_oid = validate_org_or_site_uuid(explicit_org_id, "Organization")
            return clean_oid, orgs.get(clean_oid, clean_oid)

        if not orgs:
            raise RuntimeError(
                "Mist API token has no organization privileges in `/api/v1/self`; check token scope or pass --org-id."
            )
        if len(orgs) > 1:
            summary = ", ".join(f"{name} ({oid})" for oid, name in sorted(orgs.items()))
            raise RuntimeError(
                f"Mist API token has access to multiple organizations ({summary}); pass --org-id <UUID>."
            )
        oid, name = next(iter(orgs.items()))
        return oid, name

    def list_sites(self, org_id: str) -> list[dict[str, Any]]:
        clean_oid = validate_org_or_site_uuid(org_id, "Organization")
        data = self._get_json(f"/api/v1/orgs/{clean_oid}/sites")
        if not isinstance(data, list):
            raise RuntimeError("Unexpected `/sites` response format from Mist API.")
        return [item for item in data if isinstance(item, dict)]

    def _put_json(self, path: str, payload: dict[str, Any]) -> Any:
        if not path.startswith("/api/v1/"):
            raise ValueError(f"Unexpected Mist API path: {path!r}")
        url = f"https://{self.host}{path}"
        body = json.dumps(payload).encode("utf-8")
        req = urllib.request.Request(
            url,
            data=body,
            method="PUT",
            headers={
                "Authorization": f"Token {self._token}",
                "Content-Type": "application/json",
                "Accept": "application/json",
                "User-Agent": "junos-switch-upgrader-mist-adopt",
            },
        )
        try:
            with urllib.request.urlopen(  # nosec B310
                req,
                timeout=self.timeout_s,
                context=self._ssl_ctx,
            ) as resp:
                raw = resp.read().decode("utf-8", errors="replace")
        except urllib.error.HTTPError as exc:
            raise RuntimeError(f"Mist API PUT {path} failed with HTTP {exc.code}") from exc
        except urllib.error.URLError as exc:
            raise RuntimeError(f"Mist API connection failed ({self.host}): {exc.reason}") from exc
        return json.loads(raw) if raw.strip() else {}

    def assign_devices_to_site(
        self,
        org_id: str,
        site_id: str,
        macs: list[str],
        *,
        managed: bool = False,
        disable_auto_config: bool = True,
    ) -> dict[str, Any]:
        """Assign claimed switches to a Mist site (defaults to safe monitor-only mode)."""
        clean_oid = validate_org_or_site_uuid(org_id, "Organization")
        clean_sid = validate_org_or_site_uuid(site_id, "Site")
        norm_macs = [_normalize_mac_hex(m) for m in macs if _normalize_mac_hex(m)]
        if not norm_macs:
            raise ValueError("At least one valid MAC address is required for site assignment.")
        payload = {
            "op": "assign",
            "site_id": clean_sid,
            "macs": norm_macs,
            "managed": bool(managed),
            "disable_auto_config": bool(disable_auto_config),
        }
        res = self._put_json(f"/api/v1/orgs/{clean_oid}/inventory", payload)
        return res if isinstance(res, dict) else {}

    def get_site_device_stats(self, org_id: str, site_id: str) -> list[dict[str, Any]]:
        """Return switch device stats for a Mist site (used to poll `status == 'connected'`)."""
        validate_org_or_site_uuid(org_id, "Organization")
        clean_sid = validate_org_or_site_uuid(site_id, "Site")
        data = self._get_json(f"/api/v1/sites/{clean_sid}/stats/devices", query={"type": "switch"})
        if not isinstance(data, list):
            raise RuntimeError("Unexpected `/stats/devices` response format from Mist API.")
        return [item for item in data if isinstance(item, dict)]

    def list_switch_inventory(self, org_id: str) -> list[dict[str, Any]]:
        clean_oid = validate_org_or_site_uuid(org_id, "Organization")
        data = self._get_json(f"/api/v1/orgs/{clean_oid}/inventory", query={"type": "switch"})
        if not isinstance(data, list):
            raise RuntimeError("Unexpected `/inventory` response format from Mist API.")
        return [item for item in data if isinstance(item, dict)]

    def fetch_outbound_ssh_cmd(self, org_id: str, site_id: str | None = None) -> str:
        clean_oid = validate_org_or_site_uuid(org_id, "Organization")
        query: dict[str, str] | None = None
        if site_id:
            query = {"site_id": validate_org_or_site_uuid(site_id, "Site")}
        data = self._get_json(f"/api/v1/orgs/{clean_oid}/ocdevices/outbound_ssh_cmd", query=query)
        if not isinstance(data, dict) or not str(data.get("cmd") or "").strip():
            raise RuntimeError(
                "Mist API `/ocdevices/outbound_ssh_cmd` did not return a non-empty `cmd` block."
            )
        return str(data["cmd"])


def _site_acronyms(site_name: str) -> set[str]:
    words = [
        w for w in re.findall(r"[A-Za-z0-9]+", site_name) if w.lower() not in _ACRONYM_STOPWORDS
    ]
    if len(words) < 2:
        return set()
    full_initials = "".join(w[0].upper() for w in words)
    candidates = {full_initials}
    # Support multi-word site names where trailing "School" is omitted in 3-letter codes
    # (e.g. "Alpha Cedar Elementary School" -> ACE)
    if len(words) >= 3 and words[-1].lower() == "school":
        candidates.add("".join(w[0].upper() for w in words[:-1]))
    # Ignore single middle-initial tokens (e.g. "Alpha B. Cedar Elementary" -> ACE)
    no_single_initials = [w for w in words if len(w) > 1]
    if len(no_single_initials) >= 2:
        candidates.add("".join(w[0].upper() for w in no_single_initials))
        if len(no_single_initials) >= 3 and no_single_initials[-1].lower() == "school":
            candidates.add("".join(w[0].upper() for w in no_single_initials[:-1]))
    return candidates


def resolve_mist_site(
    sites: list[dict[str, Any]],
    campus_code: str,
    explicit_mist_site: str | None = None,
) -> tuple[str, str]:
    """Resolve `(site_id, site_name)` from an explicit Mist site name/UUID or manifest campus code."""
    valid_sites: list[tuple[str, str]] = []
    for item in sites:
        sid = str(item.get("id") or "").strip().lower()
        sname = str(item.get("name") or "").strip()
        if sid and _UUID_RE.fullmatch(sid) and sname:
            valid_sites.append((sid, sname))

    if not valid_sites:
        raise ValueError(
            "No sites found in Mist Organization; create the Mist site first or pass --unassigned."
        )

    available_str = ", ".join(
        f"'{name}' ({sid})" for sid, name in sorted(valid_sites, key=lambda x: x[1].lower())
    )

    if explicit_mist_site:
        target = explicit_mist_site.strip()
        exact = [
            (sid, sname)
            for sid, sname in valid_sites
            if sid == target.lower() or sname.lower() == target.lower()
        ]
        if len(exact) == 1:
            return exact[0]
        if len(exact) > 1:
            raise ValueError(
                f"Multiple Mist sites matched {target!r}; pass the exact site UUID ({available_str})."
            )
        raise ValueError(
            f"Mist site {target!r} not found in Organization. Available sites: {available_str}"
        )

    code = campus_code.strip()
    if not code:
        raise ValueError(
            f"Switch has empty site code; pass --mist-site <NAME_OR_UUID> ({available_str})."
        )

    # 1. Exact case-insensitive name match
    exact_code = [(sid, sname) for sid, sname in valid_sites if sname.lower() == code.lower()]
    if len(exact_code) == 1:
        return exact_code[0]

    # 2. Explicit code token match (e.g. "NC1 - Main" or "North Campus (NC1)")
    token_re = re.compile(rf"(?:^|[\s(\[-]){re.escape(code)}(?:$|[\s)\]-])", re.IGNORECASE)
    token_matches = [(sid, sname) for sid, sname in valid_sites if token_re.search(sname)]
    if len(token_matches) == 1:
        return token_matches[0]

    # 3. Unique acronym match (e.g. "ACE" -> "Alpha B. Cedar Elementary")
    acronym_matches = [
        (sid, sname) for sid, sname in valid_sites if code.upper() in _site_acronyms(sname)
    ]
    if len(acronym_matches) == 1:
        return acronym_matches[0]

    raise ValueError(
        f"Could not uniquely map campus code {code!r} to a Mist Site. "
        f"Pass `--mist-site <NAME_OR_UUID>` using one of: {available_str}"
    )


def _normalize_mac_hex(mac: str) -> str:
    return re.sub(r"[^0-9a-fA-F]", "", mac or "").lower()


def verify_switches_monitoring_only_in_mist(
    inventory_items: list[dict[str, Any]],
    target_serials: dict[str, str],
    *,
    target_macs: dict[str, str] | None = None,
    allow_mist_managed_config: bool = False,
) -> list[str]:
    """Verify none of `target_serials` (`{SERIAL_UPPER: hostname}`) or `target_macs` have Mist config management enabled.

    Returns a list of informational/warning notes, or raises `ValueError` if a switch is marked
    `mist_configured=True` / `managed=True` / `disable_auto_config=False` and `allow_mist_managed_config` is False.
    """
    notes: list[str] = []
    dangerous: list[str] = []
    expanded_serials: dict[str, str] = {}
    for raw_sn, host_val in target_serials.items():
        for part in re.split(r"[,/\s]+", raw_sn.strip().upper()):
            if part:
                expanded_serials[part] = host_val
    norm_macs = {
        _normalize_mac_hex(k): v for k, v in (target_macs or {}).items() if _normalize_mac_hex(k)
    }

    for entry in inventory_items:
        serial = str(entry.get("serial") or "").strip().upper()
        mac_hex = _normalize_mac_hex(str(entry.get("mac") or ""))
        vc_mac_hex = _normalize_mac_hex(str(entry.get("vc_mac") or ""))
        hostname = ""
        if serial and serial in expanded_serials:
            hostname = expanded_serials[serial]
        elif mac_hex and mac_hex in norm_macs:
            hostname = norm_macs[mac_hex]
        elif vc_mac_hex and vc_mac_hex in norm_macs:
            hostname = norm_macs[vc_mac_hex]
        if not hostname:
            continue
        mist_cfg = entry.get("mist_configured")
        managed = entry.get("managed")
        disable_auto = entry.get("disable_auto_config")

        is_managed = (
            mist_cfg is True or (mist_cfg is None and managed is True) or disable_auto is False
        )
        if is_managed:
            msg = (
                f"{hostname} (S/N {serial}) already exists in Mist Inventory with configuration management "
                f"ENABLED (mist_configured={mist_cfg!r}, managed={managed!r}, disable_auto_config={disable_auto!r})"
            )
            if allow_mist_managed_config:
                notes.append(
                    f"WARN: {msg} — proceeding because --allow-mist-managed-config was passed."
                )
            else:
                dangerous.append(msg)
        else:
            notes.append(
                f"{hostname} (S/N {serial}) already present in Mist Inventory in monitoring-only mode."
            )

    if dangerous:
        joined = "; ".join(dangerous)
        raise ValueError(
            f"Refusing brownfield Mist adoption because Mist 'Manage Configuration' is ENABLED and would "
            f"overwrite local VLAN/trunk CLI configs upon TCP/2200 connection: {joined}. "
            "Disable 'Manage Configuration' in Mist first (or pass --allow-mist-managed-config if templates are 100% ready)."
        )
    return notes


def parse_and_validate_mist_commands(raw_cmd_block: str) -> list[str]:
    """Parse and strictly validate Junos CLI stanzas returned by Mist `outbound_ssh_cmd`."""
    normalized = raw_cmd_block.replace("\r\n", "\n").replace("\r", "\n")
    commands: list[str] = []

    for lineno, raw_line in enumerate(normalized.splitlines(), start=1):
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        if _FORBIDDEN_CMD_CHARS_RE.search(line) or "|" in line:
            raise ValueError(
                f"Disallowed shell/control metacharacter in Mist adoption line {lineno}: {line[:80]!r}"
            )
        try:
            tokens = shlex.split(line)
        except ValueError as exc:
            raise ValueError(f"Unbalanced quotes in Mist adoption line {lineno}: {exc}") from exc

        if len(tokens) < 3:
            raise ValueError(f"Too few tokens in Mist adoption line {lineno}: {line[:80]!r}")

        lower_tokens = [t.lower() for t in tokens]
        verb = lower_tokens[0]

        allowed = False
        if verb == "delete":
            if lower_tokens == ["delete", "chassis", "auto-image-upgrade"]:
                allowed = True
            elif lower_tokens[:5] == [
                "delete",
                "system",
                "services",
                "outbound-ssh",
                "client",
            ] and (len(lower_tokens) == 5 or lower_tokens[5] == "mist"):
                allowed = True
        elif verb == "set" and lower_tokens[1] == "system":
            sub = lower_tokens[2]
            if sub == "services" and len(lower_tokens) >= 4:
                svc = lower_tokens[3]
                if svc == "ssh":
                    # Never allow an adoption snippet to re-open root SSH login
                    if "root-login" in lower_tokens and "allow" in lower_tokens:
                        raise ValueError(
                            f"Refusing Mist adoption line {lineno} because it enables `ssh root-login allow`."
                        )
                    allowed = True
                elif svc == "netconf":
                    allowed = True
                elif (
                    svc == "outbound-ssh"
                    and len(lower_tokens) >= 6
                    and lower_tokens[4] == "client"
                    and lower_tokens[5] == "mist"
                ):
                    allowed = True
            elif (
                sub == "login"
                and len(lower_tokens) >= 6
                and lower_tokens[3] == "user"
                and lower_tokens[4] == "mist"
            ):
                allowed = True
            elif sub == "ntp" and len(lower_tokens) >= 4 and lower_tokens[3] == "server":
                allowed = True

        if not allowed:
            raise ValueError(
                f"Disallowed Junos hierarchy in Mist adoption line {lineno} (only `outbound-ssh client mist`, "
                f"`user mist`, `services netconf/ssh`, `ntp server`, and `delete chassis auto-image-upgrade` are permitted): "
                f"{redact_mist_line(line)!r}"
            )

        if line not in commands:
            commands.append(line)

    if not commands or not any("outbound-ssh client mist" in c.lower() for c in commands):
        raise ValueError(
            "Mist adoption snippet did not contain any `system services outbound-ssh client mist` stanzas."
        )
    return commands


def redact_mist_line(line: str) -> str:
    """Redact `secret` and `encrypted-password` values from a Mist Junos CLI line."""
    redacted = re.sub(
        r"(\b(?:secret|encrypted-password)\s+)(?:\"[^\"]*\"|'[^']*'|\S+)",
        r'\1"<REDACTED>"',
        line,
        flags=re.IGNORECASE,
    )
    return redacted


def redact_mist_commands(commands: list[str]) -> list[str]:
    """Return a copy of Mist Junos commands with secrets and password hashes redacted."""
    return [redact_mist_line(cmd) for cmd in commands]


def extract_oc_term_endpoints(commands: list[str]) -> list[tuple[str, int]]:
    """Extract unique `(hostname, port)` Mist cloud terminator endpoints from validated commands."""
    endpoints: list[tuple[str, int]] = []
    for line in commands:
        tokens = shlex.split(line)
        lower = [t.lower() for t in tokens]
        # Pattern: set system services outbound-ssh client mist <host> port <port>
        if (
            len(tokens) >= 9
            and lower[:6] == ["set", "system", "services", "outbound-ssh", "client", "mist"]
            and lower[7] == "port"
        ):
            host_cand = tokens[6].strip()
            if host_cand.lower() in (
                "device-id",
                "secret",
                "services",
                "keep-alive",
                "reconnect-strategy",
            ):
                continue
            if not _SAFE_HOSTNAME_RE.fullmatch(host_cand):
                raise ValueError(f"Unsafe oc-term hostname in Mist command: {host_cand!r}")
            try:
                port_num = int(tokens[8])
            except ValueError as exc:
                raise ValueError(
                    f"Invalid oc-term TCP port in Mist command: {tokens[8]!r}"
                ) from exc
            if not (1 <= port_num <= 65535):
                raise ValueError(f"Out-of-range oc-term TCP port: {port_num}")
            pair = (host_cand, port_num)
            if pair not in endpoints:
                endpoints.append(pair)
    if not endpoints:
        endpoints.append(("oc-term.mistsys.net", 2200))
    return endpoints


def probe_switch_mist_reachability(
    transport: SwitchTransport,
    endpoints: list[tuple[str, int]],
) -> tuple[bool, str]:
    """Test DNS resolution and outbound TCP/2200 reachability from the switch to Mist `oc-term`."""
    failures: list[str] = []
    for host, port in endpoints:
        if not _SAFE_HOSTNAME_RE.fullmatch(host) or not (1 <= port <= 65535):
            raise ValueError(f"Invalid endpoint {host}:{port}")
        # `cmd && echo MIST_TCP_OK` is valid in both Bourne `/bin/sh` and FreeBSD `/bin/csh`
        probe_cmd = f'start shell command "nc -z -w 4 {host} {port} && echo MIST_TCP_OK"'
        out = transport.run_command(probe_cmd, read_timeout=15)
        lower = out.lower()
        if "mist_tcp_ok" in lower or out.strip().startswith("OK: start shell"):
            return True, f"Verified switch DNS + outbound TCP/{port} reachability to {host}."

        if any(
            tok in lower
            for tok in (
                "hostname nor servname provided",
                "not known",
                "cannot resolve",
                "temporary failure in name resolution",
                "non-recoverable failure in name resolution",
            )
        ):
            failures.append(
                f"DNS lookup failed on switch for {host} (run `junos-upgrader harden --dns <IP>` first)"
            )
            continue

        if "nc: not found" in lower or "nc: command not found" in lower:
            ping_out = transport.run_command(f"ping count 1 wait 2 {host}", read_timeout=10)
            ping_lower = ping_out.lower()
            if "cannot resolve" in ping_lower or "unknown host" in ping_lower:
                failures.append(f"DNS lookup failed on switch for {host}")
                continue
            return (
                True,
                f"Verified switch DNS resolution for {host} (`nc` unavailable for pre-commit TCP/{port} probe; "
                "will verify TCP/2200 session post-commit).",
            )

        failures.append(
            f"{host}:{port} unreachable from switch ({out.strip()[:100] or 'TCP timeout/blocked'} — "
            "verify firewall outbound NAT + TCP/2200 & TCP/443 allow rule without SSL decryption)"
        )

    return False, "; ".join(failures)


def apply_mist_adoption(
    transport: SwitchTransport,
    commands: list[str],
    opts: MistAdoptionOptions,
    *,
    site_name: str = "",
    hostname: str = "",
    config_root: Path | None = None,
    evidence_dir: Path | None = None,
) -> tuple[bool, str]:
    """Validate reachability, back up config, commit Mist `outbound-ssh` stanzas, and check TCP/2200."""
    validated_cmds = parse_and_validate_mist_commands("\n".join(commands))
    endpoints = extract_oc_term_endpoints(validated_cmds)

    if evidence_dir is not None:
        evidence_dir.mkdir(parents=True, exist_ok=True)
        (evidence_dir / "mist_adoption_commands.redacted.txt").write_text(
            "\n".join(redact_mist_commands(validated_cmds)) + "\n",
            encoding="utf-8",
        )

    if opts.reachability_check:
        reach_ok, reach_msg = probe_switch_mist_reachability(transport, endpoints)
        if not reach_ok:
            return False, f"Pre-commit Mist reachability check failed: {reach_msg}"

    cfg_set = transport.run_command("show configuration | display set | no-more", read_timeout=60)
    if config_root is not None and site_name and hostname:
        site_seg = validate_safe_path_segment(site_name, "site")
        host_seg = validate_safe_path_segment(hostname, "hostname")
        pre_dir = ensure_within_directory(
            config_root, config_root / site_seg / host_seg / "pre_mist"
        )
        pre_dir.mkdir(parents=True, exist_ok=True)
        (pre_dir / "config.set.txt").write_text(cfg_set, encoding="utf-8")

    # Prepend clean removal of any stale `outbound-ssh client mist` stanza for idempotent re-adoption
    full_cmds: list[str] = []
    if "system services outbound-ssh client mist" in cfg_set.lower() and not any(
        c.lower().startswith("delete system services outbound-ssh client mist")
        for c in validated_cmds
    ):
        full_cmds.append("delete system services outbound-ssh client mist")
    full_cmds.extend(validated_cmds)

    conn = getattr(transport, "_conn", None)
    if conn is None:
        # Support test doubles without underlying Netmiko connection
        if opts.dry_run:
            return (
                True,
                f"DRY-RUN: `commit check` succeeded for {len(full_cmds)} Mist adoption command(s) (rolled back).",
            )
        for cmd in full_cmds:
            transport.run_command(cmd, read_timeout=30)
        if opts.save_rescue:
            transport.run_command("request system configuration rescue save", read_timeout=120)
        return True, f"Committed {len(full_cmds)} Mist adoption command(s) (simulated transport)."

    try:
        conn.config_mode(config_command="configure exclusive")
        for cmd in full_cmds:
            # Long wrapped ssh-rsa keys in Mist outbound-ssh exceed 80 cols; disable echo verify.
            conn.send_command(cmd, expect_string=r"#\s*$", read_timeout=30, cmd_verify=False)

        check_out = str(conn.send_command("commit check", expect_string=r"#\s*$", read_timeout=120))
        if "configuration check succeeds" not in check_out.lower() or "error:" in check_out.lower():
            conn.send_command("rollback 0", expect_string=r"#\s*$", read_timeout=30)
            conn.exit_config_mode()
            return False, f"commit check failed (rolled back): {check_out.strip()}"

        if opts.dry_run:
            conn.send_command("rollback 0", expect_string=r"#\s*$", read_timeout=30)
            conn.exit_config_mode()
            return (
                True,
                f"DRY-RUN: `commit check` succeeded for {len(full_cmds)} Mist adoption command(s) (rolled back).",
            )

        commit_out = str(
            conn.send_command(
                'commit comment "junos-upgrader: Phase E Mist Wired Assurance adoption (monitoring-only)"',
                expect_string=r"#\s*$",
                read_timeout=120,
            )
        )
        conn.exit_config_mode()
        if "commit complete" not in commit_out.lower() or "error:" in commit_out.lower():
            return False, f"commit failed: {commit_out.strip()}"

        rescue_note = ""
        if opts.save_rescue:
            rescue_out = transport.run_command(
                "request system configuration rescue save", read_timeout=120
            )
            if "error:" in rescue_out.lower():
                return (
                    False,
                    f"Committed Mist adoption, but rescue save failed: {rescue_out.strip()}",
                )
            rescue_note = " + saved rescue config"

        tunnel_note = ""
        if opts.verify_tunnel:
            established = False
            last_conn_out = ""
            polls = max(1, opts.verify_polls)
            for idx in range(polls):
                last_conn_out = transport.run_command(
                    "show system connections | match 2200", read_timeout=20
                )
                if "established" in last_conn_out.lower():
                    established = True
                    break
                if idx < polls - 1 and opts.verify_interval_s > 0:
                    time.sleep(opts.verify_interval_s)
            if evidence_dir is not None:
                (evidence_dir / "mist_tcp2200_connections.txt").write_text(
                    last_conn_out, encoding="utf-8"
                )
            if established:
                tunnel_note = "; TCP/2200 session ESTABLISHED to Mist cloud"
            else:
                jma_out = transport.run_command(
                    "show system connections | match 443", read_timeout=20
                )
                if "established" in jma_out.lower():
                    tunnel_note = "; TCP/443 HTTPS session ESTABLISHED (cloud agent/JMA transition may be active)"
                else:
                    tunnel_note = "; WARN: TCP/2200 session not yet ESTABLISHED (verify Mist UI inventory / firewall in 60s)"

        return (
            True,
            f"Committed {len(full_cmds)} Mist adoption command(s){rescue_note}{tunnel_note}.",
        )
    except Exception as exc:  # noqa: BLE001
        try:
            conn.send_command("rollback 0", expect_string=r"#\s*$", read_timeout=15)
            conn.exit_config_mode()
        except Exception:  # noqa: BLE001
            pass
        return False, f"Mist adoption failed: {redact_mist_line(str(exc))}"
