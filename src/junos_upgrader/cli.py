# SPDX-License-Identifier: AGPL-3.0-or-later
"""CLI entry point for junos-switch-upgrader."""

from __future__ import annotations

import contextlib
import importlib.resources
import ipaddress
import json
import logging
import os
import sys
import threading
import time
import urllib.error
from pathlib import Path
from typing import Any

import click
from rich.console import Console
from rich.markup import escape as rich_escape
from rich.panel import Panel
from rich.table import Table

from junos_upgrader import __version__
from junos_upgrader.checks import (
    TRIAGE_CHECKS,
    backup_configuration,
    check_local_ssh_fallback,
    collect_baseline,
    evaluate_hardware_and_fs_triage,
    generate_recovery_sheet,
    remediate_precheck_issues,
    run_prechecks,
)
from junos_upgrader.firmware_fetcher import (
    build_shopping_list,
    generate_bleeding_edge_manifest,
    interactive_portal_session,
    pull_signed_urls,
    scan_and_ingest_directory,
)
from junos_upgrader.inventory import (
    discover_live_targets,
    expand_targets,
    import_from_crawler,
    load_inventory,
    save_inventory,
    scaffold_firmware_repo,
)
from junos_upgrader.junos_client import (
    CredentialSet,
    NetmikoJunosTransport,
    SwitchTransport,
    load_credentials,
    parse_ssh_public_key,
    validate_fallback_username,
)
from junos_upgrader.models import (
    PlatformPolicy,
    SwitchRecord,
    SwitchState,
    ensure_within_directory,
    validate_safe_path_segment,
)
from junos_upgrader.orchestrator import UpgradeOptions, run_upgrade_batches
from junos_upgrader.planner import (
    compute_remaining_hops,
    load_release_catalog,
    match_platform_policy,
    refresh_switch_plan,
)
from junos_upgrader.topology import (
    build_topology_graph,
    compute_topology_waves,
    redact_topology_graph,
)
from junos_upgrader.transfer import UnifiedFirmwareServer, resolve_local_firmware_file
from junos_upgrader.web_ui import (
    export_topology_markdown,
    render_rich_topology_tree,
    render_topology_html,
)

console = Console()


def _configure_utf8_console() -> None:
    """Ensure UTF-8 stdout/stderr on Windows legacy cp1252 consoles so Rich output never crashes."""
    for stream in (sys.stdout, sys.stderr):
        reconfig = getattr(stream, "reconfigure", None)
        if callable(reconfig):
            with contextlib.suppress(OSError, ValueError):
                reconfig(encoding="utf-8", errors="replace")


@contextlib.contextmanager
def _prevent_windows_sleep() -> Any:
    """Prevent Windows idle sleep/standby during long firmware staging or reboot waits."""
    if sys.platform != "win32":
        yield
        return
    es_continuous = 0x80000000
    es_system_required = 0x00000001
    ctypes_mod = None
    try:
        import ctypes

        ctypes_mod = ctypes
        ctypes.windll.kernel32.SetThreadExecutionState(es_continuous | es_system_required)
    except (ImportError, AttributeError, OSError):
        ctypes_mod = None
    try:
        yield
    finally:
        if ctypes_mod is not None:
            with contextlib.suppress(AttributeError, OSError):
                ctypes_mod.windll.kernel32.SetThreadExecutionState(es_continuous)


def _warn_multihop_readiness(
    targets: list[SwitchRecord],
    policies: list[PlatformPolicy],
    firmware_dir: Path,
    max_hops: int | None,
    *,
    allow_unverified_checksums: bool,
) -> None:
    """Warn upfront if later planned hops are missing local .tgz files or real checksums."""
    gaps: list[str] = []
    seen: set[tuple[str, str]] = set()
    for sw in targets:
        pol = match_platform_policy(sw.model, policies)
        if not pol:
            continue
        hops = compute_remaining_hops(sw.current_version, pol)
        if max_hops is not None:
            hops = hops[:max_hops]
        for hop in hops:
            key = (pol.family_dir, hop.target_version)
            if key in seen:
                continue
            seen.add(key)
            chk = hop.checksum.strip().lower()
            if (not chk or "replace" in chk) and not allow_unverified_checksums:
                gaps.append(f"{pol.family_dir} {hop.target_version}: placeholder/missing checksum")
            if resolve_local_firmware_file(firmware_dir, pol, hop) is None:
                gaps.append(
                    f"{pol.family_dir} {hop.target_version}: missing {hop.package_filename}"
                )
    if gaps:
        console.print(
            "[bold yellow]PRE-FLIGHT READINESS WARNING:[/bold yellow] "
            "Some planned hops are missing local packages or verified checksums:"
        )
        for g in gaps[:12]:
            console.print(f"  [yellow]•[/yellow] {rich_escape(g)}")
        if len(gaps) > 12:
            console.print(f"  [yellow]... and {len(gaps) - 12} more[/yellow]")


DEFAULT_MANIFEST = Path("deliverables/site-inventory.json")
DEFAULT_RELEASES = Path("manifests/approved-releases.yml")
DEFAULT_FIRMWARE_DIR = Path("firmware")


def _progress_status(msg: str) -> None:
    """Print a calm, timestamped live progress update to the terminal."""
    ts = time.strftime("%H:%M:%S")
    console.print(f"[dim][{ts}][/dim] [cyan]•[/cyan] {rich_escape(msg)}")


def resolve_default_releases_path() -> Path:
    """Resolve approved-releases.yml: ./manifests -> repo root -> bundled package data."""
    if DEFAULT_RELEASES.is_file():
        return DEFAULT_RELEASES

    repo_candidate = Path(__file__).resolve().parents[2] / "manifests" / "approved-releases.yml"
    if repo_candidate.is_file():
        return repo_candidate

    try:
        data_ref = importlib.resources.files("junos_upgrader").joinpath(
            "data/approved-releases.yml"
        )
        if data_ref.is_file():
            if isinstance(data_ref, Path):
                return data_ref
            candidate = Path(str(data_ref))
            if candidate.is_file():
                return candidate
    except (ModuleNotFoundError, FileNotFoundError, TypeError, AttributeError):
        pass

    return DEFAULT_RELEASES


def _resolve_releases_arg(releases: Path | None) -> Path:
    resolved = releases if releases is not None else resolve_default_releases_path()
    if not resolved.is_file():
        raise click.ClickException(f"Release catalog not found: {resolved}")
    return resolved


def _resolve_default_path(path: Path, default_rel: Path) -> Path:
    """Resolve a default workspace path: ./<rel> -> $JUNOS_UPGRADER_HOME/<rel> -> repo root/<rel>."""
    if path != default_rel or path.exists():
        return path
    env_home = os.environ.get("JUNOS_UPGRADER_HOME", "").strip()
    if env_home:
        candidate = Path(env_home) / default_rel
        if candidate.exists():
            return candidate
    repo_candidate = Path(__file__).resolve().parents[2] / default_rel
    if repo_candidate.exists():
        return repo_candidate
    return path


def _manifest_callback(_ctx: click.Context, _param: click.Parameter, value: Path) -> Path:
    """Resolve DEFAULT_MANIFEST once so reads and writes always target the same file."""
    return _resolve_default_path(value, DEFAULT_MANIFEST)


def _load_inventory_or_exit(manifest: Path) -> list[SwitchRecord]:
    resolved = _resolve_default_path(manifest, DEFAULT_MANIFEST)
    try:
        return load_inventory(resolved)
    except (OSError, json.JSONDecodeError, ValueError) as exc:
        raise click.ClickException(f"Failed to load manifest {resolved}: {exc}") from exc


def _resolve_password(password: str | None, password_stdin: bool) -> str | None:
    ctx = click.get_current_context(silent=True)
    pwd_from_cli = (
        ctx is not None
        and ctx.get_parameter_source("password") == click.core.ParameterSource.COMMANDLINE
    )
    if password_stdin:
        if pwd_from_cli:
            raise click.ClickException("Cannot combine --password and --password-stdin.")
        return sys.stdin.readline().rstrip("\r\n")
    if pwd_from_cli:
        console.print(
            "[yellow]WARN:[/yellow] Passing --password on the command line may expose credentials "
            "in process lists/shell history; prefer --credentials-file, JUNOS_PASSWORD, or --password-stdin."
        )
    return password


def _load_creds_or_exit(
    credentials_file: Path | None,
    username: str | None,
    password: str | None,
    password_stdin: bool,
    key_file: str | None,
) -> list[CredentialSet]:
    resolved_password = _resolve_password(password, password_stdin)
    try:
        return load_credentials(credentials_file, username, resolved_password, key_file)
    except (ValueError, OSError, json.JSONDecodeError) as exc:
        raise click.ClickException(f"Credential error: {exc}") from exc


def _filter_switches(
    switches: list[SwitchRecord],
    site: str | None,
    model: str | None,
    hosts: tuple[str, ...],
    include_excluded: bool = False,
) -> list[SwitchRecord]:
    host_set = {part.strip().lower() for h in hosts for part in h.split(",") if part.strip()}
    selected: list[SwitchRecord] = []
    for sw in switches:
        if not include_excluded and sw.state in (
            SwitchState.EXCLUDED,
            SwitchState.COMPLETED,
            SwitchState.REPLACE_RECOMMENDED,
        ):
            continue
        if site and sw.site.upper() != site.upper():
            continue
        if model and model.lower() not in sw.model.lower():
            continue
        if (
            host_set
            and sw.hostname.lower() not in host_set
            and sw.management_ip.lower() not in host_set
        ):
            continue
        selected.append(sw)
    return selected


def _make_transport_factory(creds: list[CredentialSet]):
    def factory(sw: SwitchRecord) -> SwitchTransport:
        return NetmikoJunosTransport(host=sw.management_ip, credentials=creds)

    return factory


def _resolve_restricted_firmware_clients(targets: list[SwitchRecord]) -> set[str]:
    """Extract normalized IP addresses from targets for opt-in HTTP firmware allowlisting."""
    clients: set[str] = set()
    for sw in targets:
        raw = sw.management_ip.strip()
        if not raw:
            continue
        try:
            addr = ipaddress.ip_address(raw)
        except ValueError:
            continue
        mapped = getattr(addr, "ipv4_mapped", None)
        clients.add(str(mapped or addr))
    if not clients:
        raise click.ClickException(
            "--restrict-firmware-clients requires at least one target with a literal IP address."
        )
    return clients


def _warn_if_bleeding_edge(
    policies: list[PlatformPolicy],
    accept_bleeding_edge: bool = False,
    require_accept: bool = False,
    batch_size: int = 1,
    targets: list[SwitchRecord] | None = None,
) -> None:
    """Display bleeding-edge warning banner and enforce --accept-bleeding-edge bumper."""
    bleeding_plats: list[PlatformPolicy] = []
    if targets is not None:
        seen_patterns: set[str] = set()
        for sw in targets:
            pol = match_platform_policy(sw.model, policies)
            if pol is None or pol.model_pattern in seen_patterns:
                continue
            try:
                hops = compute_remaining_hops(sw.current_version, pol)
            except ValueError:
                hops = pol.hops
            if hops and (pol.bleeding_edge or any(h.bleeding_edge for h in hops)):
                bleeding_plats.append(pol)
                seen_patterns.add(pol.model_pattern)
    else:
        bleeding_plats = [
            p for p in policies if p.bleeding_edge or any(h.bleeding_edge for h in p.hops)
        ]

    if not bleeding_plats:
        return

    summary = ", ".join(
        f"{rich_escape(p.family_dir)}: {rich_escape(p.jtac_baseline or 'JTAC')} -> "
        f"{rich_escape(p.final_target)}"
        for p in bleeding_plats
    )
    msg = (
        f"[bold yellow]NON-JTAC BLEEDING-EDGE MANIFEST ACTIVE[/bold yellow]\n"
        f"Targets beyond JTAC-recommended baseline: {summary}\n"
        "• Lab-certify on a spare switch before any campus deployment.\n"
        "• Verify release notes, boot loader, and flash headroom for every hop."
    )
    if batch_size > 1:
        msg += (
            "\n• [bold red]WARNING:[/bold red] --batch-size > 1 with bleeding-edge firmware; "
            "prefer --batch-size 1 canary."
        )
    console.print(Panel(msg, title="BLEEDING-EDGE GUARDRAIL", border_style="yellow"))

    if require_accept and not accept_bleeding_edge:
        raise click.ClickException(
            "Bleeding-edge bumper: pass --accept-bleeding-edge to acknowledge non-JTAC firmware."
        )


@click.group()
@click.version_option(version=__version__)
@click.option(
    "-v",
    "--verbose",
    is_flag=True,
    help="Enable verbose DEBUG logging for SSH, discovery, and transfer diagnostics",
)
@click.option(
    "--log-file",
    type=click.Path(dir_okay=False, path_type=Path),
    default=None,
    help="Write structured diagnostic logs to a file",
)
def main(verbose: bool = False, log_file: Path | None = None) -> None:
    """Site-generic, topology-aware Juniper EX/QFX firmware upgrade orchestrator."""
    _configure_utf8_console()
    if verbose or log_file is not None:
        level = logging.DEBUG if verbose else logging.INFO
        handlers: list[logging.Handler] = []
        if verbose:
            handlers.append(logging.StreamHandler())
        if log_file is not None:
            log_file.parent.mkdir(parents=True, exist_ok=True)
            handlers.append(logging.FileHandler(log_file, encoding="utf-8"))
        logging.basicConfig(
            level=level,
            format="%(asctime)s %(levelname)s %(name)s: %(message)s",
            handlers=handlers,
            force=True,
        )
        # Prevent third-party SSH libraries from flooding --verbose with per-tick read_channel spam
        logging.getLogger("netmiko").setLevel(logging.WARNING)
        logging.getLogger("paramiko").setLevel(logging.WARNING)
        logging.getLogger("paramiko.transport").setLevel(logging.CRITICAL)


@main.command("init-repo")
@click.argument("repo_root", type=click.Path(path_type=Path))
def init_repo_cmd(repo_root: Path) -> None:
    """Scaffold the runbook firmware service directory structure."""
    rel = resolve_default_releases_path()
    created = scaffold_firmware_repo(repo_root, releases_path=rel if rel.is_file() else None)
    console.print(
        f"[green]Scaffolded {len(created)} directories under {rich_escape(str(repo_root))}[/green]"
    )


@main.command("discover")
@click.argument("pos_targets", nargs=-1)
@click.option(
    "--target",
    "--targets",
    "targets",
    multiple=True,
    help="Target IP, hostname, or CIDR (repeatable or comma-separated)",
)
@click.option(
    "--targets-file",
    type=click.Path(exists=True, dir_okay=False, path_type=Path),
    default=None,
)
@click.option(
    "--site", default=None, help="Site code label (inferred from hostname prefix if omitted)"
)
@click.option(
    "--releases",
    type=click.Path(exists=True, dir_okay=False, path_type=Path),
    default=None,
)
@click.option("--output", type=click.Path(path_type=Path), default=DEFAULT_MANIFEST)
@click.option(
    "--credentials-file",
    "--creds",
    "credentials_file",
    type=click.Path(exists=True, dir_okay=False, path_type=Path),
    default=None,
)
@click.option("--username", default=None)
@click.option(
    "--password",
    default=None,
    envvar="JUNOS_PASSWORD",
    help="SSH password (prefer --credentials-file, JUNOS_PASSWORD, or --password-stdin)",
)
@click.option("--password-stdin", is_flag=True, help="Read SSH password from stdin")
@click.option("--key-file", default=None)
@click.option("--ssh-port", type=click.IntRange(1, 65535), default=22, show_default=True)
@click.option("--tcp-timeout", type=click.FloatRange(min=0.1), default=3.0, show_default=True)
def discover_cmd(
    pos_targets: tuple[str, ...],
    targets: tuple[str, ...],
    targets_file: Path | None,
    site: str | None,
    releases: Path | None,
    output: Path,
    credentials_file: Path | None,
    username: str | None,
    password: str | None,
    password_stdin: bool,
    key_file: str | None,
    ssh_port: int,
    tcp_timeout: float,
) -> None:
    """Discover Juniper switches live via SSH from IPs, hostnames, CIDRs, or file."""
    releases_path = _resolve_releases_arg(releases)
    try:
        host_list = expand_targets((*pos_targets, *targets), targets_file)
    except (ValueError, OSError) as exc:
        raise click.ClickException(str(exc)) from exc
    if not host_list:
        raise click.ClickException("Specify at least one --target or --targets-file.")
    creds = _load_creds_or_exit(credentials_file, username, password, password_stdin, key_file)
    records = discover_live_targets(
        host_list,
        creds,
        releases_path,
        output,
        site_name=site or "",
        ssh_port=ssh_port,
        tcp_timeout=tcp_timeout,
        progress_cb=_progress_status,
    )
    if not records:
        raise click.ClickException(
            f"Discovered 0 switches across {len(host_list)} target(s); "
            "existing manifest (if any) was preserved."
        )
    console.print(
        f"[green]Discovered {len(records)} switch(es) -> {rich_escape(str(output))}[/green]"
    )
    for r in records:
        console.print(
            f"  {rich_escape(r.hostname)} ({rich_escape(r.management_ip)}): "
            f"{rich_escape(r.model)}, {rich_escape(r.current_version)}, "
            f"arch={rich_escape(r.kernel_arch)}, free={r.free_storage_mb}MB, "
            f"next={rich_escape(r.next_hop or 'current')}, state={rich_escape(r.state.value)}"
        )


@main.command("init-from-crawler")
@click.argument("deliverable_dir", type=click.Path(exists=True, file_okay=False, path_type=Path))
@click.option(
    "--releases",
    type=click.Path(exists=True, dir_okay=False, path_type=Path),
    default=None,
)
@click.option("--output", type=click.Path(path_type=Path), default=DEFAULT_MANIFEST)
def init_from_crawler_cmd(deliverable_dir: Path, releases: Path | None, output: Path) -> None:
    """Import net-docu-crawler asset_inventory.csv & neighbors.csv into site manifest."""
    releases_path = _resolve_releases_arg(releases)
    try:
        records = import_from_crawler(deliverable_dir, releases_path, output)
    except (FileNotFoundError, ValueError, OSError) as exc:
        raise click.ClickException(str(exc)) from exc
    by_state: dict[str, int] = {}
    for r in records:
        by_state[r.state.value] = by_state.get(r.state.value, 0) + 1
    console.print(f"[green]Imported {len(records)} switches to {rich_escape(str(output))}[/green]")
    for st, count in sorted(by_state.items()):
        console.print(f"  {rich_escape(st)}: {count}")


@main.command("topology")
@click.option(
    "--manifest",
    type=click.Path(dir_okay=False, path_type=Path),
    default=DEFAULT_MANIFEST,
    callback=_manifest_callback,
)
@click.option("--batch-size", type=click.IntRange(min=1), default=1, show_default=True)
@click.option("--include-cores", is_flag=True)
@click.option(
    "--markdown", type=click.Path(path_type=Path), default=None, help="Export Mermaid diagram"
)
@click.option("--redact", is_flag=True, help="Sanitize hostnames and IPs in topology output")
@click.option(
    "--write-manifest", is_flag=True, help="Persist recomputed topology fields back to manifest"
)
@click.option("--serve", is_flag=True, help="Start live browser topology & firmware HTTP server")
@click.option(
    "--bind-host", default="127.0.0.1", show_default=True, help="HTTP server bind address"
)
@click.option("--port", type=click.IntRange(0, 65535), default=8080, show_default=True)
@click.option(
    "--allow-remote-ui", is_flag=True, help="Allow non-loopback clients to access topology UI"
)
@click.option("--firmware-dir", type=click.Path(path_type=Path), default=DEFAULT_FIRMWARE_DIR)
def topology_cmd(
    manifest: Path,
    batch_size: int,
    include_cores: bool,
    markdown: Path | None,
    redact: bool,
    write_manifest: bool,
    serve: bool,
    bind_host: str,
    port: int,
    allow_remote_ui: bool,
    firmware_dir: Path,
) -> None:
    """Display live dependency graph, leaf-first wave order, and optional web dashboard."""
    switches = _load_inventory_or_exit(manifest)
    graph = build_topology_graph(switches)
    if write_manifest:
        save_inventory(switches, manifest)
    display_graph = redact_topology_graph(graph) if redact else graph
    render_rich_topology_tree(display_graph, console)

    waves = compute_topology_waves(
        switches, graph, batch_size=batch_size, include_cores=include_cores
    )
    name_map: dict[str, str] = {}
    if redact:
        redaction_map = getattr(display_graph, "redaction_map", None) or {}
        if redaction_map:
            name_map = dict(redaction_map)
        else:
            orig_ids = [nid for nid in graph.nodes if nid != "__runner__"]
            red_ids = [nid for nid in display_graph.nodes if nid != "__runner__"]
            name_map = dict(zip(orig_ids, red_ids))

    console.print(f"\n[bold]Leaf-First Wave Schedule ({len(waves)} wave(s)):[/bold]")
    for idx, w in enumerate(waves, start=1):
        names = ", ".join(
            f"{rich_escape(name_map.get(s.hostname, s.hostname))} (d={s.topology_depth})" for s in w
        )
        console.print(f"  Wave {idx}: {names}")

    if markdown:
        out = export_topology_markdown(display_graph, markdown)
        console.print(f"[green]Exported Mermaid topology to {rich_escape(str(out))}[/green]")

    if serve:
        last_good_api: dict[str, Any] = display_graph.to_api_dict()

        def _live_topology_provider() -> dict[str, Any]:
            nonlocal last_good_api
            try:
                fresh = build_topology_graph(load_inventory(manifest), origin=graph.origin)
                if redact:
                    fresh = redact_topology_graph(fresh)
                last_good_api = fresh.to_api_dict()
            except (OSError, json.JSONDecodeError, ValueError):
                pass
            return last_good_api

        try:
            with UnifiedFirmwareServer(
                firmware_dir=firmware_dir,
                bind_host=bind_host,
                port=port,
                topology_provider=_live_topology_provider,
                html_provider=render_topology_html,
                allow_remote_ui=allow_remote_ui,
            ) as srv:
                console.print(
                    f"[cyan]Live Topology & Firmware Server running at "
                    f"http://{rich_escape(bind_host)}:{srv.port}/ (Ctrl+C to stop)[/cyan]"
                )
                try:
                    while True:
                        time.sleep(1.0)
                except KeyboardInterrupt:
                    pass
        except OSError as exc:
            raise click.ClickException(
                f"Unable to bind HTTP server on {bind_host}:{port}: {exc}"
            ) from exc


@main.group("firmware")
def firmware_group() -> None:
    """Manage local firmware folder, portal shopping list, and package ingestion."""


@firmware_group.command("shopping-list")
@click.option(
    "--manifest",
    type=click.Path(dir_okay=False, path_type=Path),
    default=DEFAULT_MANIFEST,
    callback=_manifest_callback,
)
@click.option(
    "--releases",
    type=click.Path(exists=True, dir_okay=False, path_type=Path),
    default=None,
)
@click.option("--firmware-dir", type=click.Path(path_type=Path), default=DEFAULT_FIRMWARE_DIR)
def shopping_list_cmd(manifest: Path, releases: Path | None, firmware_dir: Path) -> None:
    """Show deduplicated Juniper packages required across all eligible switches."""
    releases_path = _resolve_releases_arg(releases)
    _, policies, _ = load_release_catalog(releases_path)
    switches = _load_inventory_or_exit(manifest)
    items = build_shopping_list(switches, policies, firmware_dir)
    table = Table(title=f"Firmware Shopping List ({len(items)} unique packages)")
    for col in ("Family", "Version", "Package", "Arch", "Switches", "Local", "Portal URL"):
        table.add_column(col)
    for it in items:
        table.add_row(
            rich_escape(it.family_dir),
            rich_escape(it.target_version),
            rich_escape(it.package_filename),
            rich_escape(it.expected_arch),
            str(it.switch_count),
            "[green]YES[/green]" if it.present_locally else "[yellow]MISSING[/yellow]",
            rich_escape(it.portal_url),
        )
    console.print(table)
    console.print(
        "[dim]Portal tip: select OS = 'Junos SR' (or 'Junos') -> 'Install Package' (.tgz). "
        "Do NOT download 'Install Media' (.gz USB images) or 'J-Web'. "
        "If an older train is pruned from the portal, open a JTAC case for archived .tgz links.[/dim]"
    )


@firmware_group.command("scan")
@click.argument("scan_dir", type=click.Path(exists=True, file_okay=False, path_type=Path))
@click.option("--firmware-dir", type=click.Path(path_type=Path), default=DEFAULT_FIRMWARE_DIR)
@click.option(
    "--releases",
    type=click.Path(exists=True, dir_okay=False, path_type=Path),
    default=None,
)
def scan_cmd(scan_dir: Path, firmware_dir: Path, releases: Path | None) -> None:
    """Scan a directory for .tgz images, validate archives, ingest, and update MD5s."""
    releases_path = _resolve_releases_arg(releases)
    _, policies, _ = load_release_catalog(releases_path)
    results = scan_and_ingest_directory(scan_dir, firmware_dir, releases_path, policies)
    for res in results:
        console.print(res)
    ingested = [r for r in results if r.get("status") == "ingested"]
    rejected = [r for r in results if r.get("status") in ("rejected", "error")]
    if not results:
        raise click.ClickException(f"No .tgz packages found in {scan_dir}.")
    if rejected and not ingested:
        raise click.ClickException(f"All {len(rejected)} scanned package(s) were rejected.")


@firmware_group.command("pull")
@click.option(
    "--url", "urls", multiple=True, required=True, help="Signed HTTPS CDN URL from Juniper portal"
)
@click.option("--firmware-dir", type=click.Path(path_type=Path), default=DEFAULT_FIRMWARE_DIR)
@click.option(
    "--releases",
    type=click.Path(exists=True, dir_okay=False, path_type=Path),
    default=None,
)
def pull_cmd(urls: tuple[str, ...], firmware_dir: Path, releases: Path | None) -> None:
    """Download signed Juniper direct-download URLs, verify .tgz integrity, and ingest."""
    releases_path = _resolve_releases_arg(releases)
    _, policies, _ = load_release_catalog(releases_path)
    try:
        results = pull_signed_urls(list(urls), firmware_dir, releases_path, policies)
    except (ValueError, OSError, urllib.error.URLError) as exc:
        raise click.ClickException(f"Download failed: {exc}") from exc
    for res in results:
        console.print(res)
    ingested = [r for r in results if r.get("status") == "ingested"]
    if not ingested:
        raise click.ClickException(
            "No valid firmware packages were ingested from the supplied URL(s)."
        )


@firmware_group.command("login")
@click.option(
    "--manifest",
    type=click.Path(dir_okay=False, path_type=Path),
    default=DEFAULT_MANIFEST,
    callback=_manifest_callback,
)
@click.option(
    "--releases",
    type=click.Path(exists=True, dir_okay=False, path_type=Path),
    default=None,
)
@click.option("--firmware-dir", type=click.Path(path_type=Path), default=DEFAULT_FIRMWARE_DIR)
@click.option("--watch-dir", type=click.Path(file_okay=False, path_type=Path), default=None)
def login_cmd(
    manifest: Path,
    releases: Path | None,
    firmware_dir: Path,
    watch_dir: Path | None,
) -> None:
    """Open Juniper/HPE Support Portal in browser for manual SSO and auto-ingest downloads."""
    releases_path = _resolve_releases_arg(releases)
    resolved_watch = watch_dir if watch_dir is not None else (Path.home() / "Downloads")
    if not resolved_watch.is_dir():
        raise click.ClickException(f"Watch directory does not exist: {resolved_watch}")
    _, policies, _ = load_release_catalog(releases_path)
    switches = _load_inventory_or_exit(manifest)
    items = build_shopping_list(switches, policies, firmware_dir)
    if not any(not it.present_locally for it in items):
        console.print("[green]All required firmware packages are already present locally.[/green]")
        return
    console.print(
        f"[cyan]Watching {rich_escape(str(resolved_watch))} for downloaded .tgz images...[/cyan]"
    )
    ingested = interactive_portal_session(
        items, firmware_dir, releases_path, policies, watch_dir=resolved_watch
    )
    console.print(f"[green]Ingested {len(ingested)} package(s).[/green]")


@firmware_group.command("create-latest")
@click.option(
    "--scan-dir",
    "scan_dirs",
    multiple=True,
    type=click.Path(exists=True, file_okay=False, path_type=Path),
    help="Directory to scan for newer .tgz images (defaults to ~/Downloads and firmware/)",
)
@click.option(
    "--base-releases",
    type=click.Path(exists=True, dir_okay=False, path_type=Path),
    default=None,
)
@click.option("--firmware-dir", type=click.Path(path_type=Path), default=DEFAULT_FIRMWARE_DIR)
@click.option(
    "--output",
    type=click.Path(path_type=Path),
    default=Path("deliverables/bleeding-edge-releases.yml"),
    show_default=True,
)
def create_latest_cmd(
    scan_dirs: tuple[Path, ...],
    base_releases: Path | None,
    firmware_dir: Path,
    output: Path,
) -> None:
    """Dynamically build a non-JTAC bleeding-edge manifest from local newer .tgz images."""
    base_releases_path = _resolve_releases_arg(base_releases)
    dirs = list(scan_dirs) if scan_dirs else [Path.home() / "Downloads", firmware_dir]
    summary = generate_bleeding_edge_manifest(dirs, base_releases_path, firmware_dir, output)

    added = summary["added_hops"]
    if not added:
        console.print("[yellow]No valid .tgz images newer than JTAC baseline were found.[/yellow]")
        return

    console.print(
        Panel(
            f"[bold yellow]Created BLEEDING-EDGE manifest:[/bold yellow] "
            f"{rich_escape(str(summary['output']))}\n"
            f"JTAC default ({rich_escape(str(base_releases_path))}) was NOT modified.\n"
            f"Use `--releases {rich_escape(str(summary['output']))}` "
            "with `--accept-bleeding-edge` to deploy.",
            title="BLEEDING-EDGE MANIFEST GENERATED",
            border_style="yellow",
        )
    )
    for item in added:
        console.print(
            f"  {rich_escape(item['platform'])}: JTAC {rich_escape(item['jtac_baseline'])} -> "
            f"[yellow]{rich_escape(item['version'])}[/yellow] "
            f"({rich_escape(item['package'])}, md5={rich_escape(item['md5'])})"
        )
    for warn in summary["gap_warnings"]:
        console.print(f"[bold red]HOP GAP WARNING:[/bold red] {rich_escape(warn)}")


@main.command("status")
@click.option(
    "--manifest",
    type=click.Path(dir_okay=False, path_type=Path),
    default=DEFAULT_MANIFEST,
    callback=_manifest_callback,
)
@click.option("--site", default=None)
@click.option("--model", default=None)
def status_cmd(manifest: Path, site: str | None, model: str | None) -> None:
    """Display current switch inventory, topology depth, triage verdict, and state."""
    switches = _load_inventory_or_exit(manifest)
    filtered = _filter_switches(switches, site, model, (), include_excluded=True)
    table = Table(title=f"Switch Upgrade Status ({len(filtered)} devices)")
    for col in (
        "Site",
        "Depth",
        "Hostname",
        "IP",
        "Model",
        "Current",
        "Next Hop",
        "FreeMB",
        "Triage",
        "State",
    ):
        table.add_column(col)
    for sw in filtered:
        table.add_row(
            rich_escape(sw.site),
            str(sw.topology_depth),
            rich_escape(sw.hostname),
            rich_escape(sw.management_ip),
            rich_escape(sw.model),
            rich_escape(sw.current_version),
            rich_escape(sw.next_hop or "-"),
            str(sw.free_storage_mb) if sw.free_storage_mb is not None else "-",
            rich_escape(sw.triage_verdict or "-"),
            rich_escape(sw.state.value),
        )
    console.print(table)


@main.command("reset-state")
@click.option(
    "--manifest",
    type=click.Path(dir_okay=False, path_type=Path),
    default=DEFAULT_MANIFEST,
    callback=_manifest_callback,
)
@click.option(
    "--releases",
    type=click.Path(exists=True, dir_okay=False, path_type=Path),
    default=None,
)
@click.option("--site", default=None)
@click.option("--model", default=None)
@click.option(
    "--host",
    "--hosts",
    "hosts",
    multiple=True,
    help="Target hostname or IP (repeatable or comma-separated)",
)
def reset_state_cmd(
    manifest: Path,
    releases: Path | None,
    site: str | None,
    model: str | None,
    hosts: tuple[str, ...],
) -> None:
    """Reset failed, quarantined (replace-recommended), or held switches back to ready."""
    releases_path = _resolve_releases_arg(releases)
    _, policies, exclusions = load_release_catalog(releases_path)
    all_switches = _load_inventory_or_exit(manifest)
    targets = _filter_switches(all_switches, site, model, hosts, include_excluded=True)
    resettable = {
        SwitchState.FAILED,
        SwitchState.REPLACE_RECOMMENDED,
        SwitchState.ANCESTOR_HOLD,
        SwitchState.STAGED,
        SwitchState.NOT_READY,
    }
    reset_count = 0
    for sw in targets:
        if sw.state not in resettable:
            continue
        prev = sw.state.value
        sw.state = SwitchState.READY
        sw.last_error = ""
        sw.triage_verdict = ""
        sw.triage_reasons = []
        sw.staged_package = ""
        sw.staged_checksum = ""
        try:
            refresh_switch_plan(sw, policies, exclusions)
        except ValueError as exc:
            sw.state = SwitchState.NOT_READY
            sw.last_error = f"Unparseable current_version {sw.current_version!r}: {exc}"
        reset_count += 1
        console.print(
            f"[green]Reset {rich_escape(sw.hostname)} ({rich_escape(prev)} -> {rich_escape(sw.state.value)}, "
            f"next={rich_escape(sw.next_hop or 'current')})[/green]"
        )
    if reset_count == 0:
        console.print(
            "[yellow]No failed, quarantined, or held switches matched your filters.[/yellow]"
        )
        return
    save_inventory(all_switches, manifest)
    console.print(
        f"[green]Saved {reset_count} reset switch(es) -> {rich_escape(str(manifest))}[/green]"
    )


@main.command("plan")
@click.option(
    "--manifest",
    type=click.Path(dir_okay=False, path_type=Path),
    default=DEFAULT_MANIFEST,
    callback=_manifest_callback,
)
@click.option(
    "--releases",
    type=click.Path(exists=True, dir_okay=False, path_type=Path),
    default=None,
)
@click.option("--site", default=None)
@click.option("--model", default=None)
@click.option(
    "--host",
    "--hosts",
    "hosts",
    multiple=True,
    help="Target hostname or IP (repeatable or comma-separated)",
)
def plan_cmd(
    manifest: Path,
    releases: Path | None,
    site: str | None,
    model: str | None,
    hosts: tuple[str, ...],
) -> None:
    """Show exact multi-hop upgrade path for targeted switches."""
    releases_path = _resolve_releases_arg(releases)
    _, policies, _ = load_release_catalog(releases_path)
    switches = _load_inventory_or_exit(manifest)
    targets = _filter_switches(switches, site, model, hosts)
    if hosts and not targets:
        raise click.ClickException("No eligible switches matched the specified --host filter(s).")
    _warn_if_bleeding_edge(policies, targets=targets)

    table = Table(title=f"Multi-Hop Upgrade Plan ({len(targets)} eligible switches)")
    table.add_column("Depth")
    table.add_column("Hostname")
    table.add_column("Model")
    table.add_column("Current")
    table.add_column("Remaining Hops")
    for sw in sorted(targets, key=lambda s: (-s.topology_depth, s.hostname)):
        policy = match_platform_policy(sw.model, policies)
        if policy is None:
            hop_str = "(no matching policy)"
        else:
            try:
                hops = compute_remaining_hops(sw.current_version, policy)
                hop_str = " -> ".join(h.target_version for h in hops) if hops else "(current)"
            except ValueError:
                hop_str = f"(unparseable version: {sw.current_version})"
        table.add_row(
            str(sw.topology_depth),
            rich_escape(sw.hostname),
            rich_escape(sw.model),
            rich_escape(sw.current_version),
            rich_escape(hop_str),
        )
    console.print(table)


@main.command("precheck")
@click.option(
    "--manifest",
    type=click.Path(dir_okay=False, path_type=Path),
    default=DEFAULT_MANIFEST,
    callback=_manifest_callback,
)
@click.option(
    "--releases",
    type=click.Path(exists=True, dir_okay=False, path_type=Path),
    default=None,
)
@click.option("--firmware-dir", type=click.Path(path_type=Path), default=DEFAULT_FIRMWARE_DIR)
@click.option("--site", default=None)
@click.option("--model", default=None)
@click.option(
    "--host",
    "--hosts",
    "hosts",
    multiple=True,
    help="Target hostname or IP (repeatable or comma-separated)",
)
@click.option(
    "--evidence-dir", type=click.Path(path_type=Path), default=Path("deliverables/evidence")
)
@click.option("--config-dir", type=click.Path(path_type=Path), default=Path("deliverables/configs"))
@click.option(
    "--credentials-file",
    "--creds",
    "credentials_file",
    type=click.Path(exists=True, dir_okay=False, path_type=Path),
    default=None,
)
@click.option("--username", default=None)
@click.option(
    "--password",
    default=None,
    envvar="JUNOS_PASSWORD",
    help="SSH password (prefer --credentials-file, JUNOS_PASSWORD, or --password-stdin)",
)
@click.option("--password-stdin", is_flag=True, help="Read SSH password from stdin")
@click.option("--key-file", default=None)
@click.option("--skip-release-notes-gate", is_flag=True)
@click.option("--ignore-old-cores", is_flag=True)
@click.option("--allow-no-console", is_flag=True, help="Allow Core precheck without console_port")
@click.option(
    "--allow-unverified-checksums",
    is_flag=True,
    help="Allow placeholder/unverified package checksums (lab use only)",
)
@click.option(
    "--allow-aaa-only-ssh",
    is_flag=True,
    help="Allow AAA-only (RADIUS/TACACS+) auth without a local super-user SSH fallback",
)
@click.option(
    "--fix",
    is_flag=True,
    default=False,
    help="Run safe non-rebooting remediations (rescue save, storage cleanup, stale /var/tmp/*.tgz purge) and re-evaluate triage",
)
@click.option(
    "--purge-previous-pkg",
    is_flag=True,
    default=False,
    help="With --fix, purge previous Junos pkg set (`pkg setop rm previous` / `pkg delete old`) on EX2300/EX3400 if storage remains below floor",
)
@click.option(
    "--create-fallback-user",
    default=None,
    help="With --fix, explicitly create a local super-user SSH fallback account on AAA-only switches (requires confirmation)",
)
@click.option(
    "--fallback-ssh-key",
    type=click.Path(exists=True, dir_okay=False, path_type=Path),
    default=None,
    help="Path to OpenSSH public key (.pub) for --create-fallback-user (if omitted, prompts for hidden password or uses JUNOS_FALLBACK_PASSWORD)",
)
@click.option(
    "--fallback-password-stdin",
    is_flag=True,
    default=False,
    help="Read password for --create-fallback-user from stdin (single line, no terminal echo).",
)
@click.option(
    "-y",
    "--yes",
    "assume_yes",
    is_flag=True,
    default=False,
    help="Skip interactive confirmation prompt for --create-fallback-user",
)
@click.option(
    "--include-cores",
    is_flag=True,
    default=False,
    help="Include Core role switches (excluded by default to match stage/upgrade).",
)
def precheck_cmd(
    manifest: Path,
    releases: Path | None,
    firmware_dir: Path,
    site: str | None,
    model: str | None,
    hosts: tuple[str, ...],
    evidence_dir: Path,
    config_dir: Path,
    credentials_file: Path | None,
    username: str | None,
    password: str | None,
    password_stdin: bool,
    key_file: str | None,
    skip_release_notes_gate: bool,
    ignore_old_cores: bool,
    allow_no_console: bool,
    allow_unverified_checksums: bool,
    allow_aaa_only_ssh: bool,
    fix: bool,
    purge_previous_pkg: bool,
    create_fallback_user: str | None,
    fallback_ssh_key: Path | None,
    fallback_password_stdin: bool,
    assume_yes: bool,
    include_cores: bool,
) -> None:
    """Run live pre-upgrade health/FS triage, landmine scan, and recovery.txt export (read-only by default; use --fix for safe remediation)."""
    if purge_previous_pkg and not fix:
        raise click.ClickException("--purge-previous-pkg requires --fix.")
    if create_fallback_user and not fix:
        raise click.ClickException("--create-fallback-user requires --fix.")
    if fallback_ssh_key and not create_fallback_user:
        raise click.ClickException("--fallback-ssh-key requires --create-fallback-user.")
    if fallback_password_stdin and not create_fallback_user:
        raise click.ClickException("--fallback-password-stdin requires --create-fallback-user.")
    if fallback_password_stdin and password_stdin:
        raise click.ClickException(
            "Cannot combine --password-stdin and --fallback-password-stdin on stdin simultaneously."
        )

    clean_fb_user: str | None = None
    fb_password: str | None = None
    fb_ssh_key_text: str | None = None
    if create_fallback_user:
        try:
            clean_fb_user = validate_fallback_username(create_fallback_user)
        except ValueError as exc:
            raise click.ClickException(str(exc)) from exc
        if fallback_ssh_key is not None:
            try:
                raw_pub = fallback_ssh_key.read_text(encoding="utf-8")
                parse_ssh_public_key(raw_pub)
                fb_ssh_key_text = raw_pub
            except (OSError, ValueError) as exc:
                raise click.ClickException(f"Invalid --fallback-ssh-key: {exc}") from exc
        if fallback_password_stdin:
            fb_password = sys.stdin.readline().rstrip("\r\n")
            if not fb_password or any(ch in fb_password for ch in ("\r", "\n")):
                raise click.ClickException(
                    "Fallback user password from stdin must be non-empty and single-line."
                )
        elif fallback_ssh_key is None:
            env_pw = os.environ.get("JUNOS_FALLBACK_PASSWORD")
            if env_pw:
                fb_password = env_pw
            else:
                fb_password = click.prompt(
                    f"Password for local fallback super-user '{clean_fb_user}'",
                    hide_input=True,
                    confirmation_prompt=True,
                )
            if not fb_password or any(ch in fb_password for ch in ("\r", "\n")):
                raise click.ClickException(
                    "Fallback user password must be non-empty and single-line."
                )

    releases_path = _resolve_releases_arg(releases)
    _, policies, exclusions = load_release_catalog(releases_path)
    switches = _load_inventory_or_exit(manifest)
    if switches:
        build_topology_graph(switches)
    targets = _filter_switches(switches, site, model, hosts)
    if not include_cores:
        skipped_cores = [sw for sw in targets if sw.role.lower() == "core"]
        if skipped_cores:
            console.print(
                f"[dim]Skipping {len(skipped_cores)} Core switch(es) by default "
                f"(pass --include-cores to include cores).[/dim]"
            )
            targets = [sw for sw in targets if sw.role.lower() != "core"]
    if not targets:
        if hosts:
            raise click.ClickException(
                "No eligible switches matched the specified --host filter(s)."
            )
        console.print("[yellow]No eligible switches matched your filters.[/yellow]")
        return

    if clean_fb_user and not assume_yes:
        auth_desc = (
            f"SSH public key ({fallback_ssh_key})" if fb_ssh_key_text else "password (hidden)"
        )
        host_preview = ", ".join(sw.hostname for sw in targets[:10])
        if len(targets) > 10:
            host_preview += f", ... (+{len(targets) - 10} more)"
        console.print(
            Panel(
                f"Local super-user to create (ONLY on AAA-only switches missing one): "
                f"[bold]{rich_escape(clean_fb_user)}[/bold]\n"
                f"Authentication method: {rich_escape(auth_desc)}\n"
                f"Target switch(es) ({len(targets)}): {rich_escape(host_preview)}\n"
                "Commands: `configure exclusive` -> `set system login user <user> class super-user` "
                "-> `commit check` -> `commit` -> `request system configuration rescue save`",
                title="EXPLICIT APPROVAL REQUIRED: LOCAL SSH FALLBACK ACCOUNT",
                border_style="yellow",
            )
        )
        if not click.confirm(
            f"Approve creating local super-user '{clean_fb_user}' on eligible AAA-only switches?",
            default=False,
        ):
            raise click.ClickException("Aborted by operator (fallback user creation not approved).")

    _warn_if_bleeding_edge(policies, targets=targets)
    creds = _load_creds_or_exit(credentials_file, username, password, password_stdin, key_file)
    factory = _make_transport_factory(creds)

    failures = 0
    checked = 0
    for sw in targets:
        policy = match_platform_policy(sw.model, policies)
        if not policy:
            console.print(
                f"[yellow]SKIP[/yellow] {rich_escape(sw.hostname)}: "
                f"no policy matched model {rich_escape(sw.model)}"
            )
            continue
        try:
            hops = compute_remaining_hops(sw.current_version, policy)
        except ValueError as exc:
            failures += 1
            sw.last_error = f"Unparseable version during precheck: {exc}"
            console.print(
                f"[red]FAIL (version)[/red] {rich_escape(sw.hostname)}: {rich_escape(str(exc))}"
            )
            save_inventory(switches, manifest)
            continue
        if not hops:
            continue

        checked += 1
        local_pkg = resolve_local_firmware_file(firmware_dir, policy, hops[0])
        _progress_status(
            f"[{sw.hostname}] Connecting SSH ({sw.management_ip}) & running pre-checks..."
        )
        transport = factory(sw)
        try:
            transport.connect()
        except Exception as exc:  # noqa: BLE001
            failures += 1
            sw.last_error = f"SSH connection failed during precheck: {exc}"
            console.print(
                f"[red]FAIL (unreachable)[/red] {rich_escape(sw.hostname)}: {rich_escape(str(exc))}"
            )
            save_inventory(switches, manifest)
            continue

        rec_path: Path | None = None
        try:
            site_seg = validate_safe_path_segment(sw.site or "SITE", "site")
            host_seg = validate_safe_path_segment(sw.hostname, "hostname")
            ev = ensure_within_directory(
                evidence_dir, evidence_dir / site_seg / "precheck" / host_seg
            )
            pre_ver = sw.current_version
            checks = run_prechecks(
                transport,
                sw,
                policy,
                hops[0],
                evidence_dir=ev,
                config_root=config_dir,
                local_pkg_file=local_pkg,
                require_release_notes=not skip_release_notes_gate,
                execute_cleanup=False,
                ignore_old_cores=ignore_old_cores,
                allow_no_console=allow_no_console,
                allow_unverified_checksums=allow_unverified_checksums,
                allow_aaa_only_ssh=allow_aaa_only_ssh,
            )
            active_hop = hops[0]
            if sw.current_version != pre_ver:
                try:
                    refresh_switch_plan(sw, policies, exclusions)
                except ValueError as exc:
                    sw.last_error = f"Version refresh plan error: {exc}"
                else:
                    try:
                        new_hops = compute_remaining_hops(sw.current_version, policy)
                    except ValueError as exc:
                        sw.last_error = f"Version refresh hop error: {exc}"
                    else:
                        if new_hops:
                            active_hop = new_hops[0]

            identity_failed = any(
                c.name == "identity_and_version" and not c.passed and c.hard_stop for c in checks
            )
            if (
                fix
                and not identity_failed
                and sw.state not in (SwitchState.REPLACE_RECOMMENDED, SwitchState.COMPLETED)
            ):
                fb_chk = next((c for c in checks if c.name == "local_ssh_fallback"), None)
                non_root_supers = (
                    list(fb_chk.details.get("non_root_superusers", []))
                    if (fb_chk and fb_chk.details)
                    else []
                )
                if clean_fb_user:
                    needs_fb = (
                        any(c.name == "local_ssh_fallback" and not c.passed for c in checks)
                        or clean_fb_user not in non_root_supers
                    )
                else:
                    needs_fb = any(c.name == "local_ssh_fallback" and not c.passed for c in checks)
                needs_clock = any(c.name == "system_clock_skew" and not c.passed for c in checks)
                needs_me0_fix = any(c.name == "me0_alarm_hygiene" and not c.passed for c in checks)
                commit_clean = not any(
                    c.name == "clean_commit_state" and not c.passed for c in checks
                )
                actions = remediate_precheck_issues(
                    transport,
                    sw,
                    policy,
                    active_hop,
                    ev,
                    purge_previous_pkg=purge_previous_pkg,
                    fallback_username=clean_fb_user,
                    fallback_password=fb_password,
                    fallback_ssh_key=fb_ssh_key_text,
                    needs_fallback_user=needs_fb,
                    commit_state_clean=commit_clean,
                    sync_clock=needs_clock,
                    ignore_me0_alarm_fix=needs_me0_fix,
                )
                for action in actions:
                    console.print(
                        f"  [cyan]FIX[/cyan] {rich_escape(sw.hostname)}: {rich_escape(action)}"
                    )
                _, triage_checks = evaluate_hardware_and_fs_triage(
                    transport,
                    sw,
                    policy,
                    evidence_dir=ev,
                    config_root=config_dir,
                    execute_cleanup=False,
                    ignore_old_cores=ignore_old_cores,
                    expected_hop_filename=active_hop.package_filename,
                )
                checks = [c for c in checks if c.name not in TRIAGE_CHECKS] + triage_checks
                if clean_fb_user and needs_fb:
                    fresh_cfg = transport.run_command("show configuration | display set | no-more")
                    fb_res = check_local_ssh_fallback(
                        fresh_cfg, allow_aaa_only_ssh=allow_aaa_only_ssh
                    )
                    checks = [c for c in checks if c.name != "local_ssh_fallback"] + [fb_res]

            if not identity_failed:
                baseline = collect_baseline(transport, ev)
                cfg_dir = ensure_within_directory(
                    config_dir, config_dir / site_seg / host_seg / "precheck"
                )
                backup_configuration(transport, cfg_dir, baseline, save_rescue=False)
                rec_target = ensure_within_directory(
                    config_dir, config_dir / site_seg / host_seg / "recovery.txt"
                )
                rec_path = generate_recovery_sheet(sw, policy, baseline, rec_target)
        except Exception as exc:  # noqa: BLE001
            failures += 1
            sw.last_error = f"Precheck command error: {exc}"
            console.print(
                f"[red]FAIL (error)[/red] {rich_escape(sw.hostname)}: {rich_escape(str(exc))}"
            )
            save_inventory(switches, manifest)
            continue
        finally:
            transport.disconnect()

        for warn_chk in [c for c in checks if not c.passed and not c.hard_stop]:
            console.print(
                f"[yellow]WARN[/yellow] {rich_escape(sw.hostname)}: {rich_escape(warn_chk.message)}"
            )

        bad = [c for c in checks if not c.passed and c.hard_stop]
        if bad:
            failures += 1
            sw.last_error = "; ".join(c.message for c in bad)
            console.print(
                f"[red]FAIL ({rich_escape(sw.triage_verdict or 'blocked')})[/red] "
                f"{rich_escape(sw.hostname)}: " + rich_escape("; ".join(c.message for c in bad))
            )
        else:
            if sw.state in (SwitchState.FAILED, SwitchState.NOT_READY):
                sw.state = SwitchState.READY
            sw.last_error = ""
            next_label = sw.next_hop or active_hop.target_version
            mode_hint = "http-stream (no-copy)" if policy.prefer_http_stream else "http/scp"
            console.print(
                f"[green]PASS[/green] {rich_escape(sw.hostname)} "
                f"[{rich_escape(sw.triage_verdict)}] "
                f"(free={sw.free_storage_mb}MB, snap={rich_escape(sw.recovery_snapshot or 'none')}, "
                f"next={rich_escape(next_label)}, transfer={mode_hint}, "
                f"recovery={rich_escape(str(rec_path or '-'))})"
            )
        save_inventory(switches, manifest)

    save_inventory(switches, manifest)
    if hosts and checked == 0 and failures == 0:
        raise click.ClickException(
            "0 targeted switches required precheck (no policy or already current)."
        )
    if failures:
        raise click.ClickException(f"{failures} switch(es) failed pre-checks.")


@main.command("stage")
@click.option(
    "--manifest",
    type=click.Path(dir_okay=False, path_type=Path),
    default=DEFAULT_MANIFEST,
    callback=_manifest_callback,
)
@click.option(
    "--releases",
    type=click.Path(exists=True, dir_okay=False, path_type=Path),
    default=None,
)
@click.option("--firmware-dir", type=click.Path(path_type=Path), default=DEFAULT_FIRMWARE_DIR)
@click.option("--site", default=None)
@click.option("--model", default=None)
@click.option(
    "--host",
    "--hosts",
    "hosts",
    multiple=True,
    help="Target hostname or IP (repeatable or comma-separated)",
)
@click.option("--batch-size", type=click.IntRange(min=1), default=2, show_default=True)
@click.option("--include-cores", is_flag=True)
@click.option("--auto-cleanup/--no-auto-cleanup", default=True, show_default=True)
@click.option("--ignore-old-cores", is_flag=True)
@click.option(
    "--transfer-mode",
    type=click.Choice(["auto", "http", "http-stream", "scp"]),
    default="auto",
)
@click.option(
    "--bind-host",
    default="0.0.0.0",  # nosec B104
    show_default=True,
    help="HTTP server bind address",
)
@click.option("--http-port", type=click.IntRange(0, 65535), default=8080, show_default=True)
@click.option(
    "--allow-remote-ui", is_flag=True, help="Allow non-loopback clients to access topology UI"
)
@click.option(
    "--restrict-firmware-clients",
    is_flag=True,
    help="Restrict HTTP /firmware/ fetches strictly to targeted switches' literal management IPs",
)
@click.option("--change-number", default="PRE-STAGE", show_default=True)
@click.option("--operator", default="netops", show_default=True)
@click.option(
    "--evidence-dir", type=click.Path(path_type=Path), default=Path("deliverables/evidence")
)
@click.option("--config-dir", type=click.Path(path_type=Path), default=Path("deliverables/configs"))
@click.option(
    "--credentials-file",
    "--creds",
    "credentials_file",
    type=click.Path(exists=True, dir_okay=False, path_type=Path),
    default=None,
)
@click.option("--username", default=None)
@click.option(
    "--password",
    default=None,
    envvar="JUNOS_PASSWORD",
    help="SSH password (prefer --credentials-file, JUNOS_PASSWORD, or --password-stdin)",
)
@click.option("--password-stdin", is_flag=True, help="Read SSH password from stdin")
@click.option("--key-file", default=None)
@click.option("--allow-no-console", is_flag=True)
@click.option(
    "--accept-bleeding-edge", is_flag=True, help="Acknowledge non-JTAC bleeding-edge firmware"
)
@click.option("--skip-release-notes-gate", is_flag=True)
@click.option(
    "--allow-unverified-checksums",
    is_flag=True,
    help="Allow placeholder/unverified package checksums (lab use only)",
)
@click.option(
    "--allow-aaa-only-ssh",
    is_flag=True,
    help="Allow AAA-only (RADIUS/TACACS+) auth without a local super-user SSH fallback",
)
def stage_cmd(
    manifest: Path,
    releases: Path | None,
    firmware_dir: Path,
    site: str | None,
    model: str | None,
    hosts: tuple[str, ...],
    batch_size: int,
    include_cores: bool,
    auto_cleanup: bool,
    ignore_old_cores: bool,
    transfer_mode: str,
    bind_host: str,
    http_port: int,
    allow_remote_ui: bool,
    restrict_firmware_clients: bool,
    change_number: str,
    operator: str,
    evidence_dir: Path,
    config_dir: Path,
    credentials_file: Path | None,
    username: str | None,
    password: str | None,
    password_stdin: bool,
    key_file: str | None,
    allow_no_console: bool,
    accept_bleeding_edge: bool,
    skip_release_notes_gate: bool,
    allow_unverified_checksums: bool,
    allow_aaa_only_ssh: bool,
) -> None:
    """Two-phase business-hours staging: copy & verify next hop without rebooting."""
    try:
        safe_change_num = validate_safe_path_segment(change_number, "--change-number")
    except ValueError as exc:
        raise click.ClickException(str(exc)) from exc

    releases_path = _resolve_releases_arg(releases)
    base_url, policies, exclusions = load_release_catalog(releases_path)
    all_switches = _load_inventory_or_exit(manifest)
    graph = build_topology_graph(all_switches)
    targets = _filter_switches(all_switches, site, model, hosts)
    if not targets:
        if hosts:
            raise click.ClickException(
                "No eligible switches matched the specified --host filter(s)."
            )
        console.print("[yellow]No eligible switches matched your filters.[/yellow]")
        return

    _warn_if_bleeding_edge(
        policies,
        accept_bleeding_edge=accept_bleeding_edge,
        require_accept=True,
        batch_size=batch_size,
        targets=targets,
    )

    creds = _load_creds_or_exit(credentials_file, username, password, password_stdin, key_file)
    factory = _make_transport_factory(creds)
    state_lock = threading.Lock()
    opts = UpgradeOptions(
        firmware_base_url=base_url,
        firmware_dir=firmware_dir,
        evidence_root=evidence_dir,
        config_root=config_dir,
        manifest_path=manifest,
        change_number=safe_change_num,
        operator=operator,
        batch_size=batch_size,
        max_hops=1,
        include_cores=include_cores,
        auto_cleanup=auto_cleanup,
        ignore_old_cores=ignore_old_cores,
        transfer_mode=transfer_mode,
        require_release_notes=not skip_release_notes_gate,
        stage_only=True,
        allow_no_console=allow_no_console,
        accept_bleeding_edge=accept_bleeding_edge,
        allow_unverified_checksums=allow_unverified_checksums,
        allow_aaa_only_ssh=allow_aaa_only_ssh,
        state_lock=state_lock,
        progress_cb=_progress_status,
    )

    def _snapshot_topology() -> dict[str, Any]:
        with state_lock:
            snap = [SwitchRecord.from_dict(s.to_dict()) for s in list(all_switches)]
        return build_topology_graph(snap, origin=graph.origin).to_api_dict()

    need_http = transfer_mode != "scp"
    allowed_fw_clients = (
        _resolve_restricted_firmware_clients(targets)
        if (need_http and restrict_firmware_clients)
        else None
    )
    with contextlib.ExitStack() as stack:
        srv: UnifiedFirmwareServer | None = None
        if need_http:
            try:
                srv = stack.enter_context(
                    UnifiedFirmwareServer(
                        firmware_dir=firmware_dir,
                        bind_host=bind_host,
                        port=http_port,
                        topology_provider=_snapshot_topology,
                        html_provider=render_topology_html,
                        allow_remote_ui=allow_remote_ui,
                        allowed_clients=allowed_fw_clients,
                    )
                )
            except OSError as exc:
                raise click.ClickException(
                    f"Unable to bind HTTP server on {bind_host}:{http_port}: {exc}"
                ) from exc
            console.print(
                f"[cyan]Unified HTTP+SCP firmware server & live topology UI at "
                f"http://{rich_escape(bind_host)}:{srv.port}/[/cyan]"
            )
        with _prevent_windows_sleep():
            processed, ok = run_upgrade_batches(
                all_switches, targets, policies, exclusions, factory, opts, server=srv, graph=graph
            )
    save_inventory(all_switches, manifest)

    if not processed and targets:
        console.print(
            "[yellow]0 switches processed (Core switches require --include-cores, "
            "or remaining targets are failed/held/excluded).[/yellow]"
        )
        raise click.ClickException("0 switches processed during staging.")

    for sw in processed:
        if sw.state == SwitchState.COMPLETED:
            style = "green"
        elif sw.state == SwitchState.STAGED:
            style = "cyan"
        else:
            style = "red"
        console.print(
            f"[{style}]{rich_escape(sw.hostname)}: {rich_escape(sw.state.value)} "
            f"({rich_escape(sw.staged_package or '-')})[/{style}]"
        )
        if sw.last_error:
            console.print(f"  [red]Error:[/red] {rich_escape(sw.last_error)}")
    if not ok:
        raise click.ClickException("Staging halted due to switch pre-check or transfer failure.")


@main.command("upgrade")
@click.option(
    "--manifest",
    type=click.Path(dir_okay=False, path_type=Path),
    default=DEFAULT_MANIFEST,
    callback=_manifest_callback,
)
@click.option(
    "--releases",
    type=click.Path(exists=True, dir_okay=False, path_type=Path),
    default=None,
)
@click.option("--firmware-dir", type=click.Path(path_type=Path), default=DEFAULT_FIRMWARE_DIR)
@click.option("--site", default=None)
@click.option("--model", default=None)
@click.option(
    "--host",
    "--hosts",
    "hosts",
    multiple=True,
    help="Target hostname or IP (repeatable or comma-separated)",
)
@click.option("--batch-size", type=click.IntRange(min=1), default=1, show_default=True)
@click.option("--max-hops", type=click.IntRange(min=1), default=None)
@click.option("--include-cores", is_flag=True, help="Allow upgrading Core role switches")
@click.option("--auto-cleanup/--no-auto-cleanup", default=True, show_default=True)
@click.option("--ignore-old-cores", is_flag=True)
@click.option(
    "--transfer-mode",
    type=click.Choice(["auto", "http", "http-stream", "scp"]),
    default="auto",
)
@click.option(
    "--bind-host",
    default="0.0.0.0",  # nosec B104
    show_default=True,
    help="HTTP server bind address",
)
@click.option("--http-port", type=click.IntRange(0, 65535), default=8080, show_default=True)
@click.option(
    "--allow-remote-ui", is_flag=True, help="Allow non-loopback clients to access topology UI"
)
@click.option(
    "--restrict-firmware-clients",
    is_flag=True,
    help="Restrict HTTP /firmware/ fetches strictly to targeted switches' literal management IPs",
)
@click.option("--fast-intermediate/--full-all-hops", default=True, show_default=True)
@click.option(
    "--post-settle-seconds",
    type=click.FloatRange(min=0.0),
    default=60.0,
    show_default=True,
)
@click.option(
    "--allow-access-port-down-count",
    type=click.IntRange(min=0),
    default=0,
    show_default=True,
    help="Warn instead of failing if up to N non-uplink edge access ports (without LLDP neighbors) stay down after reboot.",
)
@click.option("--allow-no-console", is_flag=True)
@click.option(
    "--refresh-snapshot",
    is_flag=True,
    help="Refresh OAM/VMHost recovery snapshot after final hop",
)
@click.option("--change-number", required=True)
@click.option("--operator", required=True)
@click.option(
    "--evidence-dir", type=click.Path(path_type=Path), default=Path("deliverables/evidence")
)
@click.option("--config-dir", type=click.Path(path_type=Path), default=Path("deliverables/configs"))
@click.option(
    "--credentials-file",
    "--creds",
    "credentials_file",
    type=click.Path(exists=True, dir_okay=False, path_type=Path),
    default=None,
)
@click.option("--username", default=None)
@click.option(
    "--password",
    default=None,
    envvar="JUNOS_PASSWORD",
    help="SSH password (prefer --credentials-file, JUNOS_PASSWORD, or --password-stdin)",
)
@click.option("--password-stdin", is_flag=True, help="Read SSH password from stdin")
@click.option("--key-file", default=None)
@click.option("--skip-release-notes-gate", is_flag=True)
@click.option(
    "--accept-bleeding-edge", is_flag=True, help="Acknowledge non-JTAC bleeding-edge firmware"
)
@click.option(
    "--allow-unverified-checksums",
    is_flag=True,
    help="Allow placeholder/unverified package checksums (lab use only)",
)
@click.option(
    "--allow-aaa-only-ssh",
    is_flag=True,
    help="Allow AAA-only (RADIUS/TACACS+) auth without a local super-user SSH fallback",
)
@click.option(
    "--dry-run",
    is_flag=True,
    help="Live SSH triage, cleanup preview & backup; skip software add & reboot",
)
def upgrade_cmd(
    manifest: Path,
    releases: Path | None,
    firmware_dir: Path,
    site: str | None,
    model: str | None,
    hosts: tuple[str, ...],
    batch_size: int,
    max_hops: int | None,
    include_cores: bool,
    auto_cleanup: bool,
    ignore_old_cores: bool,
    transfer_mode: str,
    bind_host: str,
    http_port: int,
    allow_remote_ui: bool,
    restrict_firmware_clients: bool,
    fast_intermediate: bool,
    post_settle_seconds: float,
    allow_access_port_down_count: int,
    allow_no_console: bool,
    refresh_snapshot: bool,
    change_number: str,
    operator: str,
    evidence_dir: Path,
    config_dir: Path,
    credentials_file: Path | None,
    username: str | None,
    password: str | None,
    password_stdin: bool,
    key_file: str | None,
    skip_release_notes_gate: bool,
    accept_bleeding_edge: bool,
    allow_unverified_checksums: bool,
    allow_aaa_only_ssh: bool,
    dry_run: bool,
) -> None:
    """Target switches leaf-first across topology waves and upgrade hop-by-hop until current."""
    try:
        safe_change_num = validate_safe_path_segment(change_number, "--change-number")
    except ValueError as exc:
        raise click.ClickException(str(exc)) from exc

    releases_path = _resolve_releases_arg(releases)
    base_url, policies, exclusions = load_release_catalog(releases_path)
    all_switches = _load_inventory_or_exit(manifest)
    graph = build_topology_graph(all_switches)
    targets = _filter_switches(all_switches, site, model, hosts)
    if not targets:
        if hosts:
            raise click.ClickException(
                "No eligible switches matched the specified --host filter(s)."
            )
        console.print("[yellow]No eligible switches matched your filters.[/yellow]")
        return

    _warn_if_bleeding_edge(
        policies,
        accept_bleeding_edge=accept_bleeding_edge,
        require_accept=(not dry_run),
        batch_size=batch_size,
        targets=targets,
    )

    creds = _load_creds_or_exit(credentials_file, username, password, password_stdin, key_file)
    factory = _make_transport_factory(creds)
    state_lock = threading.Lock()
    opts = UpgradeOptions(
        firmware_base_url=base_url,
        firmware_dir=firmware_dir,
        evidence_root=evidence_dir,
        config_root=config_dir,
        manifest_path=manifest,
        change_number=safe_change_num,
        operator=operator,
        batch_size=batch_size,
        max_hops=max_hops,
        include_cores=include_cores,
        auto_cleanup=auto_cleanup,
        ignore_old_cores=ignore_old_cores,
        transfer_mode=transfer_mode,
        require_release_notes=not skip_release_notes_gate,
        fast_intermediate_hops=fast_intermediate,
        post_settle_seconds=post_settle_seconds,
        allow_access_port_down_count=allow_access_port_down_count,
        allow_no_console=allow_no_console,
        refresh_snapshot=refresh_snapshot,
        accept_bleeding_edge=accept_bleeding_edge,
        allow_unverified_checksums=allow_unverified_checksums,
        allow_aaa_only_ssh=allow_aaa_only_ssh,
        state_lock=state_lock,
        dry_run=dry_run,
        progress_cb=_progress_status,
    )

    def _snapshot_topology() -> dict[str, Any]:
        with state_lock:
            snap = [SwitchRecord.from_dict(s.to_dict()) for s in list(all_switches)]
        return build_topology_graph(snap, origin=graph.origin).to_api_dict()

    need_http = (not dry_run) and (transfer_mode != "scp")
    allowed_fw_clients = (
        _resolve_restricted_firmware_clients(targets)
        if (need_http and restrict_firmware_clients)
        else None
    )
    if not dry_run:
        _warn_multihop_readiness(
            targets,
            policies,
            firmware_dir,
            max_hops,
            allow_unverified_checksums=allow_unverified_checksums,
        )

    with contextlib.ExitStack() as stack:
        srv: UnifiedFirmwareServer | None = None
        if need_http:
            try:
                srv = stack.enter_context(
                    UnifiedFirmwareServer(
                        firmware_dir=firmware_dir,
                        bind_host=bind_host,
                        port=http_port,
                        topology_provider=_snapshot_topology,
                        html_provider=render_topology_html,
                        allow_remote_ui=allow_remote_ui,
                        allowed_clients=allowed_fw_clients,
                    )
                )
            except OSError as exc:
                raise click.ClickException(
                    f"Unable to bind HTTP server on {bind_host}:{http_port}: {exc}"
                ) from exc
            console.print(
                f"[cyan]Unified HTTP+SCP firmware server & live topology UI at "
                f"http://{rich_escape(bind_host)}:{srv.port}/[/cyan]"
            )
        with _prevent_windows_sleep():
            processed, wave_ok = run_upgrade_batches(
                all_switches,
                targets,
                policies,
                exclusions,
                factory,
                opts,
                server=srv,
                graph=graph,
            )
    if not dry_run:
        save_inventory(all_switches, manifest)

    if not processed and targets:
        console.print(
            "[yellow]0 switches processed (Core switches require --include-cores, "
            "or remaining targets are failed/held/excluded).[/yellow]"
        )
        raise click.ClickException("0 switches processed during upgrade.")

    for sw in processed:
        if sw.state in (SwitchState.COMPLETED, SwitchState.VALIDATED, SwitchState.READY):
            style = "green"
        elif sw.state == SwitchState.STAGED:
            style = "cyan"
        else:
            style = "red"
        console.print(
            f"[{style}]{rich_escape(sw.hostname)}: {rich_escape(sw.state.value)} @ "
            f"{rich_escape(sw.current_version)}[/{style}]"
        )
        if sw.last_error:
            console.print(f"  [red]Error:[/red] {rich_escape(sw.last_error)}")

    if not wave_ok:
        raise click.ClickException(
            "Wave halted due to switch failure or hardware triage quarantine."
        )


@main.command("recover-password")
@click.option(
    "--port",
    required=True,
    help="Serial console device (e.g. /dev/ttyUSB0 on Linux, COM3 on Windows).",
)
@click.option("--baud", default=9600, show_default=True, type=int, help="Serial console baud rate.")
@click.option(
    "--admin-user",
    default=None,
    help="Optional local super-user account to create/update alongside root (e.g. admin).",
)
@click.option(
    "--me0-dhcp",
    is_flag=True,
    default=False,
    help="Configure `interfaces me0 unit 0 family inet dhcp` during recovery.",
)
@click.option(
    "--me0-ip",
    default=None,
    help="Configure a static CIDR on `me0.0` during recovery (e.g. 192.0.2.10/24).",
)
@click.option(
    "--password-stdin",
    is_flag=True,
    default=False,
    help="Read the new recovery password from stdin instead of prompting interactively.",
)
@click.option(
    "--reboot/--no-reboot",
    default=True,
    show_default=True,
    help="Automatically reboot into normal multi-user Junos after committing.",
)
@click.option(
    "--boot-timeout",
    default=300,
    show_default=True,
    type=int,
    help="Seconds to wait for the switch boot loader after power-cycling.",
)
@click.option(
    "--cli-timeout",
    default=360,
    show_default=True,
    type=int,
    help="Seconds to wait for the Junos recovery CLI prompt.",
)
@click.option(
    "--log-file",
    type=click.Path(path_type=Path),
    default=None,
    help="Optional sanitized serial console log path (defaults to deliverables/evidence/).",
)
def recover_password_cmd(
    port: str,
    baud: int,
    admin_user: str | None,
    me0_dhcp: bool,
    me0_ip: str | None,
    password_stdin: bool,
    reboot: bool,
    boot_timeout: int,
    cli_timeout: int,
    log_file: Path | None,
) -> None:
    """Recover root/admin password over serial console (EX2300/EX3400/EX4100/EX4300/EX4600/QFX)."""
    from junos_upgrader.console_recovery import (
        RecoveryOptions,
        open_serial_transport,
        recover_junos_password,
        validate_me0_cidr,
    )

    if me0_dhcp and me0_ip:
        raise click.ClickException("Specify either --me0-dhcp or --me0-ip, not both.")
    if admin_user:
        try:
            admin_user = validate_fallback_username(admin_user)
        except ValueError as exc:
            raise click.ClickException(str(exc)) from exc
    if me0_ip:
        try:
            me0_ip = validate_me0_cidr(me0_ip)
        except ValueError as exc:
            raise click.ClickException(str(exc)) from exc

    if password_stdin:
        raw_pw = sys.stdin.readline().rstrip("\r\n")
    else:
        raw_pw = os.environ.get("JUNOS_RECOVERY_PASSWORD", "")
        if not raw_pw:
            raw_pw = click.prompt(
                "New root/admin password",
                hide_input=True,
                confirmation_prompt=True,
            )
    if not raw_pw or any(ch in raw_pw for ch in ("\r", "\n")):
        raise click.ClickException("Recovery password must be non-empty and single-line.")

    resolved_log = log_file
    if resolved_log is None:
        stamp = time.strftime("%Y%m%d-%H%M%S", time.gmtime())
        resolved_log = Path("deliverables/evidence") / f"console-recovery-{stamp}.log"

    try:
        transport = open_serial_transport(port=port, baudrate=baud)
    except (OSError, RuntimeError, ValueError) as exc:
        raise click.ClickException(f"Unable to open serial console {port}: {exc}") from exc

    opts = RecoveryOptions(
        new_password=raw_pw,
        admin_user=admin_user,
        me0_dhcp=me0_dhcp,
        me0_ip=me0_ip,
        reboot_after=reboot,
        boot_timeout_seconds=float(boot_timeout),
        cli_timeout_seconds=float(cli_timeout),
        log_path=resolved_log,
        status_cb=_progress_status,
    )
    try:
        result = recover_junos_password(transport, opts)
    finally:
        transport.close()

    if result.success:
        console.print(f"[green]{rich_escape(result.message)}[/green]")
        if result.log_path:
            console.print(f"[dim]Sanitized console log: {rich_escape(str(result.log_path))}[/dim]")
    else:
        raise click.ClickException(result.message)


@main.command("harden")
@click.option(
    "--manifest",
    type=click.Path(path_type=Path),
    default=DEFAULT_MANIFEST,
    show_default=True,
    callback=_manifest_callback,
)
@click.option("--site", default=None, help="Filter by site name.")
@click.option("--host", "hosts", multiple=True, help="Target specific hostname(s) or IP(s).")
@click.option("--credentials-file", type=click.Path(path_type=Path), default=None)
@click.option("--username", default=None)
@click.option("--password", default=None)
@click.option("--password-stdin", is_flag=True, default=False)
@click.option("--key-file", default=None)
@click.option(
    "--dns",
    "dns_servers",
    multiple=True,
    help="DNS server IPv4/IPv6 (repeatable; e.g. 1 internal + 1 external).",
)
@click.option(
    "--ntp",
    "ntp_servers",
    multiple=True,
    help="NTP server IP/hostname (repeatable; first is marked prefer + boot-server).",
)
@click.option(
    "--syslog-host",
    "syslog_hosts",
    multiple=True,
    help="Optional central syslog server IP/hostname (`any notice`).",
)
@click.option(
    "--harden-ssh/--no-harden-ssh",
    default=True,
    show_default=True,
    help="Enforce SSHv2, root-login deny, connection-limit 10, rate-limit 5.",
)
@click.option(
    "--remove-radius",
    is_flag=True,
    default=False,
    help=(
        "Delete `system radius-server`, set `authentication-order password`, and remove "
        "uncredentialed `remote` template user (gated by verified non-root super-user + fresh SSH check)."
    ),
)
@click.option(
    "--disable-jweb",
    is_flag=True,
    default=False,
    help="Remove `system services web-management` (reduces EX3400 attack surface & flash overhead).",
)
@click.option(
    "--clean-debug-traceoptions/--no-clean-debug-traceoptions",
    default=True,
    show_default=True,
    help="Delete verbose `system processes dhcp-service traceoptions`.",
)
@click.option(
    "--syslog-archive/--no-syslog-archive",
    default=True,
    show_default=True,
    help="Set `system syslog file messages archive size 1m files 5`.",
)
@click.option(
    "--auto-snapshot/--no-auto-snapshot",
    default=True,
    show_default=True,
    help="Ensure `system auto-snapshot` is enabled.",
)
@click.option(
    "--ignore-me0-alarm",
    is_flag=True,
    default=False,
    help="Set `chassis alarm management-ethernet link-down ignore` (for unplugged closet me0).",
)
@click.option(
    "--enable-lldp/--no-enable-lldp",
    default=True,
    show_default=True,
    help="Ensure `protocols lldp interface all` is enabled.",
)
@click.option(
    "--save-rescue/--no-save-rescue",
    default=True,
    show_default=True,
    help="Save Junos rescue configuration after committing.",
)
@click.option(
    "--ssh-kex",
    "ssh_kex",
    multiple=True,
    help="Optional SSH key-exchange override (default leaves platform KEX untouched to preserve PQC).",
)
@click.option(
    "--ssh-macs",
    "ssh_macs",
    multiple=True,
    help="Optional SSH MAC algorithm(s) to pin (repeatable).",
)
@click.option(
    "--batch-size",
    type=click.IntRange(min=1),
    default=1,
    show_default=True,
    help="Number of switches to harden concurrently.",
)
@click.option(
    "--time-zone",
    default="",
    help="Optional IANA time zone (e.g. UTC, America/New_York).",
)
@click.option(
    "--login-banner",
    default="",
    help="Optional single-line legal login banner message.",
)
@click.option(
    "--strip-factory-irb-dhcp",
    is_flag=True,
    default=False,
    help="Remove factory `interfaces irb unit 0 family inet dhcp`.",
)
@click.option(
    "--strip-phone-home",
    is_flag=True,
    default=False,
    help="Remove factory `system phone-home` stanza.",
)
@click.option(
    "--rstp-bridge-priority",
    default="",
    help="Optional RSTP bridge priority (e.g. 4k, 8k) applied only to Core-role switches.",
)
@click.option(
    "--dry-run",
    is_flag=True,
    default=False,
    help="Run `commit check` and rollback without committing.",
)
@click.option(
    "--include-cores",
    is_flag=True,
    default=False,
    help="Include Core role switches (excluded by default to match stage/upgrade).",
)
def harden_cmd(
    manifest: Path,
    site: str | None,
    hosts: tuple[str, ...],
    credentials_file: Path | None,
    username: str | None,
    password: str | None,
    password_stdin: bool,
    key_file: str | None,
    dns_servers: tuple[str, ...],
    ntp_servers: tuple[str, ...],
    syslog_hosts: tuple[str, ...],
    harden_ssh: bool,
    remove_radius: bool,
    disable_jweb: bool,
    clean_debug_traceoptions: bool,
    syslog_archive: bool,
    auto_snapshot: bool,
    ignore_me0_alarm: bool,
    enable_lldp: bool,
    save_rescue: bool,
    ssh_kex: tuple[str, ...],
    ssh_macs: tuple[str, ...],
    batch_size: int,
    time_zone: str,
    login_banner: str,
    strip_factory_irb_dhcp: bool,
    strip_phone_home: bool,
    rstp_bridge_priority: str,
    dry_run: bool,
    include_cores: bool,
) -> None:
    """Apply site-generic post-upgrade baseline hardening (DNS/NTP, SSH, syslog, rescue)."""
    from concurrent.futures import ThreadPoolExecutor, as_completed

    from junos_upgrader.hardening import (
        BaselineHardeningOptions,
        apply_baseline_hardening,
        build_hardening_commands,
    )

    opts = BaselineHardeningOptions(
        dns_servers=list(dns_servers),
        ntp_servers=list(ntp_servers),
        harden_ssh=harden_ssh,
        ssh_kex=list(ssh_kex),
        ssh_macs=list(ssh_macs),
        remove_radius=remove_radius,
        disable_jweb=disable_jweb,
        clean_debug_traceoptions=clean_debug_traceoptions,
        syslog_archive=syslog_archive,
        syslog_hosts=list(syslog_hosts),
        auto_snapshot=auto_snapshot,
        ignore_me0_alarm=ignore_me0_alarm,
        enable_lldp=enable_lldp,
        time_zone=time_zone,
        login_banner=login_banner,
        strip_factory_irb_dhcp=strip_factory_irb_dhcp,
        strip_phone_home=strip_phone_home,
        rstp_bridge_priority=rstp_bridge_priority,
        save_rescue=save_rescue,
        dry_run=dry_run,
    )
    try:
        preview_cmds = build_hardening_commands(opts)
    except ValueError as exc:
        raise click.ClickException(str(exc)) from exc

    all_switches = _load_inventory_or_exit(manifest)
    targets = [
        sw
        for sw in _filter_switches(
            all_switches, site=site, model=None, hosts=hosts, include_excluded=True
        )
        if sw.state not in (SwitchState.EXCLUDED, SwitchState.REPLACE_RECOMMENDED)
    ]
    if not include_cores:
        skipped_cores = [sw for sw in targets if sw.role.lower() == "core"]
        if skipped_cores:
            console.print(
                f"[dim]Skipping {len(skipped_cores)} Core switch(es) by default "
                f"(pass --include-cores to include cores).[/dim]"
            )
            targets = [sw for sw in targets if sw.role.lower() != "core"]
    if not targets:
        raise click.ClickException("No switches matched the requested filters.")

    creds = _load_creds_or_exit(credentials_file, username, password, password_stdin, key_file)
    factory = _make_transport_factory(creds)

    console.print(
        f"[cyan]Prepared {len(preview_cmds)} baseline hardening command(s) for "
        f"{len(targets)} switch(es){' (DRY-RUN)' if dry_run else ''}.[/cyan]"
    )

    def _harden_one(sw: SwitchRecord) -> tuple[str, bool, str]:
        _progress_status(f"[{sw.hostname}] Applying baseline hardening ({sw.management_ip})...")
        sw_opts = (
            opts
            if (sw.role.lower() == "core" or not opts.rstp_bridge_priority)
            else BaselineHardeningOptions(
                dns_servers=list(opts.dns_servers),
                ntp_servers=list(opts.ntp_servers),
                set_ntp_boot_server=opts.set_ntp_boot_server,
                harden_ssh=opts.harden_ssh,
                ssh_kex=list(opts.ssh_kex),
                ssh_macs=list(opts.ssh_macs),
                remove_radius=opts.remove_radius,
                disable_jweb=opts.disable_jweb,
                clean_debug_traceoptions=opts.clean_debug_traceoptions,
                syslog_archive=opts.syslog_archive,
                syslog_hosts=list(opts.syslog_hosts),
                auto_snapshot=opts.auto_snapshot,
                ignore_me0_alarm=opts.ignore_me0_alarm,
                enable_lldp=opts.enable_lldp,
                time_zone=opts.time_zone,
                login_banner=opts.login_banner,
                strip_factory_irb_dhcp=opts.strip_factory_irb_dhcp,
                strip_phone_home=opts.strip_phone_home,
                rstp_bridge_priority="",
                save_rescue=opts.save_rescue,
                commit_confirmed_minutes=opts.commit_confirmed_minutes,
                verify_login_retries=opts.verify_login_retries,
                verify_login_backoff_s=opts.verify_login_backoff_s,
                dry_run=opts.dry_run,
            )
        )
        transport = factory(sw)

        def _verify_fresh_ssh(
            target_sw: SwitchRecord = sw,
            primary_transport: Any = transport,
        ) -> tuple[bool, str]:
            probe = factory(target_sw)
            if probe is primary_transport:
                return True, "singleton mock transport verified"
            try:
                probe.connect()
                ver_out = probe.run_command("show version", read_timeout=30)
                if not ver_out or "error:" in ver_out.lower():
                    return False, "empty or error response from `show version`"
                return True, "fresh SSH login verified"
            except Exception as verify_exc:  # noqa: BLE001
                return False, str(verify_exc)
            finally:
                probe.disconnect()

        verify_cb = _verify_fresh_ssh if ((harden_ssh or remove_radius) and not dry_run) else None
        try:
            transport.connect()
            ok, msg, _ = apply_baseline_hardening(
                transport,
                sw_opts,
                verify_login_fn=verify_cb,
            )
        except Exception as exc:  # noqa: BLE001
            ok = False
            msg = str(exc)
        finally:
            transport.disconnect()
        return sw.hostname, ok, msg

    outcomes: list[tuple[str, bool, str]] = []
    if batch_size > 1 and len(targets) > 1:
        with ThreadPoolExecutor(max_workers=batch_size) as pool:
            futs = [pool.submit(_harden_one, sw) for sw in targets]
            for fut in as_completed(futs):
                outcomes.append(fut.result())
    else:
        for sw in targets:
            outcomes.append(_harden_one(sw))

    failures = 0
    for hostname, ok, msg in sorted(outcomes, key=lambda item: item[0]):
        if ok:
            console.print(f"[green]PASS[/green] {rich_escape(hostname)}: {rich_escape(msg)}")
        else:
            failures += 1
            console.print(f"[red]FAIL[/red] {rich_escape(hostname)}: {rich_escape(msg)}")

    if failures:
        raise click.ClickException(f"{failures} switch(es) failed baseline hardening.")


@main.command("verify")
@click.option(
    "--manifest",
    type=click.Path(path_type=Path),
    default=DEFAULT_MANIFEST,
    show_default=True,
    callback=_manifest_callback,
)
@click.option(
    "--releases",
    type=click.Path(exists=True, dir_okay=False, path_type=Path),
    default=None,
)
@click.option("--site", default=None, help="Filter by site/campus code.")
@click.option("--host", "hosts", multiple=True, help="Target specific hostname(s) or IP(s).")
@click.option("--credentials-file", type=click.Path(path_type=Path), default=None)
@click.option("--username", default=None)
@click.option("--password", default=None, envvar="JUNOS_PASSWORD")
@click.option("--password-stdin", is_flag=True, default=False)
@click.option("--key-file", default=None)
@click.option("--batch-size", type=click.IntRange(min=1), default=4, show_default=True)
@click.option(
    "--output-dir",
    type=click.Path(path_type=Path),
    default=Path("deliverables/configs/verify"),
    show_default=True,
)
@click.option(
    "--json-report",
    type=click.Path(path_type=Path),
    default=None,
    help="Optional path to write JSON verification report.",
)
@click.option("--expect-no-radius", is_flag=True, default=False)
@click.option("--expect-no-jweb", is_flag=True, default=False)
@click.option("--expect-no-traceoptions", is_flag=True, default=False)
@click.option("--expect-lldp", is_flag=True, default=False)
@click.option("--save-backups/--no-save-backups", default=True, show_default=True)
def verify_cmd(
    manifest: Path,
    releases: Path | None,
    site: str | None,
    hosts: tuple[str, ...],
    credentials_file: Path | None,
    username: str | None,
    password: str | None,
    password_stdin: bool,
    key_file: str | None,
    batch_size: int,
    output_dir: Path,
    json_report: Path | None,
    expect_no_radius: bool,
    expect_no_jweb: bool,
    expect_no_traceoptions: bool,
    expect_lldp: bool,
    save_backups: bool,
) -> None:
    """Read-only parallel fleet verification ('Victory Lap') and backup capture."""
    from junos_upgrader.verify import VerifyOptions, run_fleet_verify

    releases_path = _resolve_releases_arg(releases)
    _, policies, _ = load_release_catalog(releases_path)
    all_switches = _load_inventory_or_exit(manifest)
    targets = [
        sw
        for sw in _filter_switches(
            all_switches, site=site, model=None, hosts=hosts, include_excluded=True
        )
        if sw.state not in (SwitchState.EXCLUDED, SwitchState.REPLACE_RECOMMENDED)
    ]
    if not targets:
        raise click.ClickException("No switches matched the requested filters.")

    creds = _load_creds_or_exit(credentials_file, username, password, password_stdin, key_file)
    factory = _make_transport_factory(creds)
    opts = VerifyOptions(
        batch_size=batch_size,
        output_dir=_resolve_default_path(output_dir, Path("deliverables/configs/verify")),
        expect_no_radius=expect_no_radius,
        expect_no_jweb=expect_no_jweb,
        expect_no_traceoptions=expect_no_traceoptions,
        expect_lldp=expect_lldp,
        save_backups=save_backups,
    )
    results = run_fleet_verify(targets, policies, factory, opts)

    table = Table(title=f"Fleet Verification ({len(results)} switch(es))")
    for col in ("Hostname", "Model", "Live", "Target", "Snapshot", "Alarms", "Status", "Notes"):
        table.add_column(col)
    failures = 0
    for r in results:
        if not r.passed:
            failures += 1
        table.add_row(
            rich_escape(r.hostname),
            rich_escape(r.model),
            rich_escape(r.live_version or "-"),
            rich_escape(r.target_version or "-"),
            rich_escape(r.snapshot_version or "-"),
            str(r.active_alarms),
            "[green]PASS[/green]" if r.passed else "[red]FAIL[/red]",
            rich_escape("; ".join(r.messages) if r.messages else "ok"),
        )
    console.print(table)

    if json_report is not None:
        json_report.parent.mkdir(parents=True, exist_ok=True)
        json_report.write_text(
            json.dumps([r.to_dict() for r in results], indent=2) + "\n", encoding="utf-8"
        )
        console.print(f"[cyan]Saved JSON report to {rich_escape(str(json_report))}[/cyan]")

    if failures:
        raise click.ClickException(f"{failures} switch(es) failed fleet verification.")


@main.command("adopt-mist")
@click.option(
    "--manifest",
    type=click.Path(path_type=Path),
    default=DEFAULT_MANIFEST,
    show_default=True,
    callback=_manifest_callback,
)
@click.option("--site", default=None, help="Filter by site/campus code.")
@click.option("--host", "hosts", multiple=True, help="Target specific hostname(s) or IP(s).")
@click.option("--credentials-file", type=click.Path(path_type=Path), default=None)
@click.option("--username", default=None)
@click.option(
    "--password",
    default=None,
    envvar="JUNOS_PASSWORD",
    help="SSH password (prefer --credentials-file, JUNOS_PASSWORD, or --password-stdin).",
)
@click.option("--password-stdin", is_flag=True, default=False)
@click.option("--key-file", default=None)
@click.option(
    "--mist-host",
    default="api.mist.com",
    envvar="MIST_HOST",
    show_default=True,
    help="Juniper Mist regional API host (e.g. api.mist.com, api.gc1.mist.com, api.ac2.mist.com).",
)
@click.option(
    "--org-id",
    default=None,
    envvar="MIST_ORG_ID",
    help="Mist Organization UUID (auto-resolved via `/api/v1/self` when token spans one org).",
)
@click.option(
    "--mist-site",
    default=None,
    help="Explicit Mist Site name or UUID (auto-mapped from switch campus code when omitted).",
)
@click.option(
    "--unassigned",
    is_flag=True,
    default=False,
    help="Adopt into Mist Organization Inventory unassigned (do not bind a site_id).",
)
@click.option(
    "--mist-token-stdin",
    is_flag=True,
    default=False,
    help="Read scoped Mist API token (`MIST_API_TOKEN`) from stdin (single line, no terminal echo).",
)
@click.option(
    "--cmd-file",
    type=click.Path(exists=True, dir_okay=False, path_type=Path),
    default=None,
    help="Optional offline file containing Mist `outbound_ssh_cmd` CLI stanzas (skips Mist API calls).",
)
@click.option(
    "--allow-mist-managed-config",
    is_flag=True,
    default=False,
    help="Allow adoption even if Mist Inventory already has 'Manage Configuration' enabled on target serials.",
)
@click.option(
    "--skip-reachability-check",
    is_flag=True,
    default=False,
    help="Skip switch-side DNS + outbound TCP/2200 reachability probe to Mist oc-term.",
)
@click.option(
    "--verify-tunnel/--no-verify-tunnel",
    default=True,
    show_default=True,
    help="Verify `show system connections | match 2200` reaches ESTABLISHED after commit.",
)
@click.option(
    "--save-rescue/--no-save-rescue",
    default=True,
    show_default=True,
    help="Save Junos rescue configuration after committing Mist adoption.",
)
@click.option(
    "--config-dir",
    type=click.Path(path_type=Path),
    default=Path("deliverables/configs"),
    show_default=True,
)
@click.option(
    "--evidence-dir",
    type=click.Path(path_type=Path),
    default=Path("deliverables/evidence"),
    show_default=True,
)
@click.option(
    "--dry-run",
    is_flag=True,
    default=False,
    help="Verify Mist monitoring-only safety, switch TCP/2200 reachability, and `commit check` (rolls back).",
)
def adopt_mist_cmd(
    manifest: Path,
    site: str | None,
    hosts: tuple[str, ...],
    credentials_file: Path | None,
    username: str | None,
    password: str | None,
    password_stdin: bool,
    key_file: str | None,
    mist_host: str,
    org_id: str | None,
    mist_site: str | None,
    unassigned: bool,
    mist_token_stdin: bool,
    cmd_file: Path | None,
    allow_mist_managed_config: bool,
    skip_reachability_check: bool,
    verify_tunnel: bool,
    save_rescue: bool,
    config_dir: Path,
    evidence_dir: Path,
    dry_run: bool,
) -> None:
    """Phase E: Adopt switches into Juniper Mist Wired Assurance (monitoring-only safety check + TCP/2200 verify)."""
    from junos_upgrader.mist import (
        MistAdoptionOptions,
        MistApiClient,
        apply_mist_adoption,
        parse_and_validate_mist_commands,
        redact_mist_commands,
        resolve_mist_site,
        verify_switches_monitoring_only_in_mist,
    )

    if mist_token_stdin and password_stdin:
        raise click.ClickException(
            "Cannot combine --password-stdin and --mist-token-stdin on stdin simultaneously."
        )
    if unassigned and mist_site:
        raise click.ClickException("Cannot combine --unassigned and --mist-site.")

    all_switches = _load_inventory_or_exit(manifest)
    targets = [
        sw
        for sw in _filter_switches(
            all_switches, site=site, model=None, hosts=hosts, include_excluded=True
        )
        if sw.state not in (SwitchState.EXCLUDED, SwitchState.REPLACE_RECOMMENDED)
    ]
    if not targets:
        raise click.ClickException("No switches matched the requested filters.")

    resolved_config_dir = _resolve_default_path(config_dir, Path("deliverables/configs"))
    resolved_evidence_dir = _resolve_default_path(evidence_dir, Path("deliverables/evidence"))

    cmds_by_campus: dict[str, list[str]] = {}
    site_label_by_campus: dict[str, str] = {}

    if cmd_file is not None:
        try:
            offline_cmds = parse_and_validate_mist_commands(cmd_file.read_text(encoding="utf-8"))
        except (OSError, ValueError) as exc:
            raise click.ClickException(f"Invalid --cmd-file {cmd_file}: {exc}") from exc
        for sw in targets:
            cmds_by_campus[sw.site] = offline_cmds
            site_label_by_campus[sw.site] = f"offline ({cmd_file.name})"
    else:
        if mist_token_stdin:
            token = sys.stdin.readline().rstrip("\r\n")
        else:
            token = os.environ.get("MIST_API_TOKEN", "").strip()
            if not token:
                token = click.prompt("Scoped Juniper Mist API Token", hide_input=True).strip()
        if not token:
            raise click.ClickException(
                "Mist API token is required (set MIST_API_TOKEN, pass --mist-token-stdin, or use --cmd-file)."
            )

        distinct_campuses = sorted({sw.site for sw in targets})
        if mist_site and len(distinct_campuses) > 1:
            raise click.ClickException(
                f"--mist-site {mist_site!r} cannot be applied across multiple campus codes "
                f"({', '.join(distinct_campuses)}); pass --site <CAMPUS>."
            )

        try:
            client = MistApiClient(token=token, host=mist_host)
            resolved_org_id, resolved_org_name = client.resolve_org_id(org_id)
            console.print(
                f"[cyan]Mist Org verified:[/cyan] {rich_escape(resolved_org_name)} "
                f"({rich_escape(resolved_org_id)}) via {rich_escape(client.host)}"
            )

            serial_map = {
                sw.serial_number.strip().upper(): sw.hostname
                for sw in targets
                if sw.serial_number and sw.serial_number.strip()
            }
            mac_map = {
                sw.mac_address.strip(): sw.hostname
                for sw in targets
                if sw.mac_address and sw.mac_address.strip()
            }
            if serial_map or mac_map:
                inv_items = client.list_switch_inventory(resolved_org_id)
                inv_notes = verify_switches_monitoring_only_in_mist(
                    inv_items,
                    serial_map,
                    target_macs=mac_map,
                    allow_mist_managed_config=allow_mist_managed_config,
                )
                for note in inv_notes:
                    console.print(f"  [dim]{rich_escape(note)}[/dim]")

            if unassigned:
                raw_cmd = client.fetch_outbound_ssh_cmd(resolved_org_id, site_id=None)
                parsed_cmds = parse_and_validate_mist_commands(raw_cmd)
                for camp in distinct_campuses:
                    cmds_by_campus[camp] = parsed_cmds
                    site_label_by_campus[camp] = "Org Inventory (unassigned)"
            else:
                mist_sites = client.list_sites(resolved_org_id)
                for camp in distinct_campuses:
                    m_sid, m_sname = resolve_mist_site(
                        mist_sites, camp, explicit_mist_site=mist_site
                    )
                    raw_cmd = client.fetch_outbound_ssh_cmd(resolved_org_id, site_id=m_sid)
                    cmds_by_campus[camp] = parse_and_validate_mist_commands(raw_cmd)
                    site_label_by_campus[camp] = f"{m_sname} ({m_sid})"
                    console.print(
                        f"  [cyan]Mapped campus[/cyan] {rich_escape(camp or '<default>')} -> "
                        f"Mist Site [bold]{rich_escape(m_sname)}[/bold] ({rich_escape(m_sid)})"
                    )
        except (ValueError, RuntimeError) as exc:
            raise click.ClickException(str(exc)) from exc

    creds = _load_creds_or_exit(credentials_file, username, password, password_stdin, key_file)
    factory = _make_transport_factory(creds)
    opts = MistAdoptionOptions(
        reachability_check=not skip_reachability_check,
        save_rescue=save_rescue,
        verify_tunnel=verify_tunnel,
        dry_run=dry_run,
    )

    sample_cmds = next(iter(cmds_by_campus.values()))
    console.print(
        f"[cyan]Prepared {len(sample_cmds)} validated Mist outbound-ssh command(s) for "
        f"{len(targets)} switch(es){' (DRY-RUN)' if dry_run else ''}.[/cyan]"
    )
    for red_line in redact_mist_commands(sample_cmds)[:4]:
        console.print(f"  [dim]{rich_escape(red_line)}[/dim]")

    failures = 0
    for sw in targets:
        campus_cmds = cmds_by_campus[sw.site]
        site_lbl = site_label_by_campus[sw.site]
        _progress_status(
            f"[{sw.hostname}] Adopting into Mist -> {site_lbl} ({sw.management_ip})..."
        )
        site_seg = validate_safe_path_segment(sw.site or "default", "site")
        host_seg = validate_safe_path_segment(sw.hostname, "hostname")
        sw_ev_dir = ensure_within_directory(
            resolved_evidence_dir, resolved_evidence_dir / site_seg / host_seg / "mist"
        )

        transport = factory(sw)
        try:
            transport.connect()
            ok, msg = apply_mist_adoption(
                transport,
                campus_cmds,
                opts,
                site_name=sw.site or "default",
                hostname=sw.hostname,
                config_root=resolved_config_dir,
                evidence_dir=sw_ev_dir,
            )
        except Exception as exc:  # noqa: BLE001
            ok = False
            msg = str(exc)
        finally:
            transport.disconnect()

        if ok:
            console.print(f"[green]PASS[/green] {rich_escape(sw.hostname)}: {rich_escape(msg)}")
        else:
            failures += 1
            console.print(f"[red]FAIL[/red] {rich_escape(sw.hostname)}: {rich_escape(msg)}")

    if failures:
        raise click.ClickException(f"{failures} switch(es) failed Mist adoption.")


@main.command("audit-config-jump")
@click.argument("config_file", type=click.Path(exists=True, dir_okay=False, path_type=Path))
@click.option(
    "--rules",
    type=click.Path(exists=True, dir_okay=False, path_type=Path),
    default=None,
    help="Optional YAML file with custom config-jump rules.",
)
@click.option(
    "--write-clean",
    type=click.Path(dir_okay=False, path_type=Path),
    default=None,
    help="Optional output path for sanitized display-set lines.",
)
@click.option(
    "--json-report",
    type=click.Path(dir_okay=False, path_type=Path),
    default=None,
    help="Optional output path for structured JSON audit report.",
)
def audit_config_jump_cmd(
    config_file: Path,
    rules: Path | None,
    write_clean: Path | None,
    json_report: Path | None,
) -> None:
    """Audit a backed-up display-set config for major-version transition hazards and VC commit-sync."""
    from junos_upgrader.config_audit import audit_config_jump, load_config_jump_rules

    loaded_rules = load_config_jump_rules(rules) if rules is not None else None
    report = audit_config_jump(config_file.read_text(encoding="utf-8"), rules=loaded_rules)

    console.print(
        f"[cyan]Config-jump audit:[/cyan] {len(report.findings)} finding(s); "
        f"commit synchronize={'ENABLED (use configure exclusive)' if report.commit_synchronize_enabled else 'disabled'}"
    )
    for finding in report.findings:
        color = "yellow" if finding.severity == "warn" else "dim"
        console.print(
            f"  [{color}]{rich_escape(finding.rule_id)}[/{color}] "
            f"(L{finding.line_number}): {rich_escape(finding.message)}"
        )

    if write_clean is not None:
        write_clean.parent.mkdir(parents=True, exist_ok=True)
        write_clean.write_text("\n".join(report.clean_set_lines) + "\n", encoding="utf-8")
        console.print(f"[green]Wrote clean config lines to {rich_escape(str(write_clean))}[/green]")

    if json_report is not None:
        json_report.parent.mkdir(parents=True, exist_ok=True)
        json_report.write_text(json.dumps(report.to_dict(), indent=2) + "\n", encoding="utf-8")
        console.print(f"[cyan]Saved JSON report to {rich_escape(str(json_report))}[/cyan]")


@main.command("opsec-scrub")
@click.option(
    "--workspace",
    type=click.Path(file_okay=False, path_type=Path),
    default=None,
    help="Workspace root containing temporary credentials (defaults to JUNOS_UPGRADER_HOME or cwd).",
)
@click.option(
    "--deliverables-dir",
    type=click.Path(file_okay=False, path_type=Path),
    default=None,
    help="Directory of shareable reports/archives to scan for leaked secrets or password hashes.",
)
@click.option(
    "--execute",
    is_flag=True,
    default=False,
    help="Zero-overwrite and unlink detected workspace secret files (default is read-only dry-run).",
)
def opsec_scrub_cmd(
    workspace: Path | None,
    deliverables_dir: Path | None,
    execute: bool,
) -> None:
    """Audit workspace, shell history, env vars, and deliverables for secret leaks (default dry-run)."""
    from junos_upgrader.opsec_scrub import run_opsec_scrub

    ws_root = workspace or Path(os.environ.get("JUNOS_UPGRADER_HOME") or Path.cwd())
    report = run_opsec_scrub(
        ws_root,
        deliverables_dir=deliverables_dir,
        execute=execute,
    )

    mode_lbl = "EXECUTE" if execute else "DRY-RUN"
    console.print(f"[cyan]OPSEC Scrub ({mode_lbl}) on {rich_escape(report.workspace)}[/cyan]")
    console.print(f"  Secret files found: {len(report.secret_files_found)}")
    for fp in report.secret_files_found:
        action = "SHREDDED" if fp in report.secret_files_shredded else "WOULD SHRED"
        console.print(f"    [{('red' if execute else 'yellow')}]{action}[/] {rich_escape(fp)}")
    if report.env_keys_set:
        console.print(
            f"  [yellow]Active secret env var(s):[/yellow] {', '.join(report.env_keys_set)}"
        )
    if report.findings:
        console.print(f"  [red]Leak finding(s): {len(report.findings)}[/red]")
        for f in report.findings[:25]:
            console.print(
                f"    [{rich_escape(f.source)}] {rich_escape(f.location)} -> {rich_escape(f.rule_id)}"
            )
    else:
        console.print(
            "  [green]Zero secret/hash leaks detected in scanned history/deliverables.[/green]"
        )

    console.print("[bold]Off-host cleanup checklist:[/bold]")
    for item in report.checklist:
        console.print(f"  - {rich_escape(item)}")


if __name__ == "__main__":
    main()
