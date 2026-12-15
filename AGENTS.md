# AGENTS.md — junos-switch-upgrader

This file is the authoritative engineering guide for autonomous and interactive coding agents (Jules, Antigravity, etc.) working on `junos-switch-upgrader`.

## 1. Project Purpose & Scope
`junos-switch-upgrader` is a site-generic, topology-aware Juniper EX/QFX firmware upgrade orchestrator (Python 3.10+, licensed under **GNU AGPLv3**). It discovers Junos switches over SSH, builds a leaf-first LLDP topology graph, validates hardware/storage/firmware/checksums, stages packages over HTTP/SCP (including `/tmp` tmpfs on storage-constrained EX2300/EX3400 switches), performs multi-hop upgrades with post-reboot telemetry & config diffs, and enforces strict safety holds so a failed leaf never takes down an upstream core/distribution switch.

## 2. Repository Map
All production code lives under `src/junos_upgrader/`:

| Module | Responsibility |
| --- | --- |
| `cli.py` | Click CLI entry points (`init-repo`, `discover`, `precheck`, `stage`, `upgrade`, `harden`, `recover-password`, `reset-state`, `firmware`, etc.) & Rich live progress output |
| `orchestrator.py` | Leaf-first wave execution (`run_upgrade_batches`), single-switch multi-hop state machine (`upgrade_single_switch`), reboot/reconnect polling |
| `drivers/base.py` & `drivers/junos.py` | `SwitchDriver` abstraction and Junos implementation (precheck, baseline, backup/rescue, staging, checksum verification, `install_and_reboot`, postcheck, `600s` recovery snapshot) |
| `junos_client.py` | `SwitchTransport` interface & `NetmikoJunosTransport` (SSH, `run_interactive_yes`, SCP, `configure_local_fallback_user`, TCP reachability) |
| `checks.py` | Pre-upgrade health/storage/alarm/SSH/AAA/clock-skew/checksum/triage checks, baseline capture, post-upgrade validation & config diffing |
| `hardening.py` | Site-generic post-upgrade baseline hardening (`apply_baseline_hardening`: DNS/NTP, SSHv2, J-Web, debug traceoptions, syslog archive, auto-snapshot, `me0` alarm, LLDP, `--dry-run`) |
| `console_recovery.py` | Automated serial console root/admin password recovery (POSIX `termios` + Windows `pyserial`; supports both EX `FreeBSD/armv6 U-Boot loader` `Ctrl-C -> 5 -> 2` and legacy `Space -> boot -s -> recovery`) |
| `transfer.py` | Unified HTTP + SCP staging (`UnifiedFirmwareServer`), `/tmp` tmpfs vs `/var/tmp` selection, CLI target & filename sanitization |
| `inventory.py` | Subnet/host SSH discovery, `site-inventory.json` load/save, credential handling |
| `topology.py` | LLDP topology graph, leaf-first wave calculation, ancestor hold propagation (`mark_ancestor_holds`) |
| `planner.py` | Release catalog (`manifests/approved-releases.yml`), platform matching, multi-hop path computation |
| `packages.py` & `firmware_fetcher.py` | Local `.tgz` inspection, architecture matching, checksum scanning, firmware manifest helpers |
| `models.py` | Dataclasses (`SwitchRecord`, `SwitchState`, `PlatformPolicy`, `HopSpec`, `CheckResult`) & safe path segment validation |
| `web_ui.py` | Optional local status dashboard |

Tests live under `tests/` (`test_orchestrator.py`, `test_bug_regressions.py`, `test_cli_and_client_coverage.py`, `test_console_recovery.py`, `test_hardening_and_clock.py`, `test_core_fixes.py`, `test_device_and_transfer.py`, `test_opsec_hygiene.py`, `test_packages_and_fetcher.py`, `test_planner_and_inventory.py`, `test_topology_and_triage.py`, `test_improvements.py`, `test_live_lab.py`). Windows helper scripts live at the repo root (`setup-windows.ps1`, `recover-switch.ps1`). Lab topologies live under `lab/` (`lab/vjunos-smoke.clab.yml`, `lab/vqfx18-smoke.clab.yml`).

## 3. Environment Setup & Verification Commands
Install editable package with dev dependencies:
```bash
python3 -m venv .venv
.venv/bin/pip install -e ".[dev]"
```

**Required checks before opening or updating any PR:**
```bash
# 1. Full test suite (must pass 100%, no live switches required)
.venv/bin/pytest -q

# 2. Coverage check on modified modules
.venv/bin/pytest -q --cov=junos_upgrader --cov-report=term-missing

# 3. Linter, Formatter & Static Security (matches .github/workflows/ci.yml & security.yml)
.venv/bin/ruff check .
.venv/bin/ruff format --check .
bandit -r src/junos_upgrader -ll -ii
```

## 4. Non-Negotiable Safety Invariants
This tool operates on live production network switches. **Never violate these invariants:**
1. **No blind shell/CLI interpolation:** Every remote path, filename, username, or install option sent to Junos CLI MUST be validated via `validate_cli_target`, `validate_package_filename`, `validate_fallback_username`, or `_ALLOWED_INSTALL_OPTIONS`.
2. **Rescue config protection:** Never overwrite a switch's Junos rescue configuration (`save_rescue=True`) when post-upgrade checks fail. Pre-upgrade backup & `recovery.txt` must always be written before any install/reboot.
3. **Checksum enforcement by default:** Never bypass staged or local firmware checksum verification unless `allow_unverified_checksums=True` is explicitly passed by the operator.
4. **Leaf-first & ancestor holds:** If any switch enters `FAILED` or `REPLACE_RECOMMENDED`, all ancestor switches in the topology MUST be marked `ANCESTOR_HOLD` and subsequent waves MUST stop (`wave_ok = False`).
5. **Dry-run isolation:** `dry_run=True` must operate on an isolated copy of `SwitchRecord` and must never mutate persisted `site-inventory.json` state, execute cleanup, save rescue config, or stage/reboot.
6. **No secrets in repo or logs:** Never commit `credentials.json`, switch configs under `deliverables/`, or print plaintext passwords/keys in logs, exceptions, or test fixtures.
7. **Thread safety:** Mutations to shared `SwitchRecord` objects and `save_inventory()` calls inside `run_upgrade_batches` must hold `state_lock` / `manifest_lock`.

## 5. Testing Conventions
* Unit tests must be **100% offline and deterministic**—mock `SwitchTransport` / Netmiko connections and use `tmp_path` for all file I/O.
* Every bug fix or hardening change MUST include regression tests in `tests/` that fail before the fix and pass after.
* Avoid broad `except Exception:` without `# noqa: BLE001` and an explicit reason; prefer specific exception types (`OSError`, `ValueError`, `RuntimeError`, `NetmikoBaseException`, `SSHException`).
* **Optional local live-lab testing (not in CI/Jules):** Maintainers may run live SSH/CLI integration tests against local Containerlab `vJunos-switch` nodes (`kind: juniper_vjunosswitch`, packaged via `srl-labs/vrnetlab`). Keep live-lab tests strictly opt-in (e.g., marked with `@pytest.mark.live_lab` or gated by env var) so default `pytest` remains fast and offline.

## 6. Preferred PR Style
* Keep PRs tightly scoped to one issue or hardening target.
* Do not reformat unrelated files or touch `deliverables/`, `firmware/`, or `credentials.json`.
* Include exact `pytest` and `ruff check` results in the PR description.

## 7. Active Rollout Goals, Model Routing & Stop Conditions
When preparing for a production rollout using Containerlab (`vJunos-switch` and local `lab/junos-sim/`), route work by complexity and enforce explicit stop conditions:

### Jobs & Model / Effort Routing
1. **Real Junos OS (`vJunos-switch`) Verification & Config Compatibility** *(Pro / High–XHigh)*
   - Run `pytest -m live_lab -v` against healthy `vJunos-switch` Containerlab nodes (`lab/vjunos-smoke.clab.yml`).
   - Non-destructively test `commit check` (always `rollback 0`, never `commit`) of sanitized production EX config stanzas on real Junos `mgd` (e.g., `native-vlan-id` + `vlan members all` ELS overlap, `system ntp boot-server`, `authentication-order` + local fallback super-user).
   - Fix any real-Junos Netmiko/CLI/JSON parsing issues discovered and add offline unit regression tests.
2. **Multi-Tier Edge-First CLI E2E Validation (`lab/junos-sim/`)** *(Medium / Medium)*
   - Validate 3-tier topologies (Core -> Intermediate -> Edge) alongside parallel disjoint edge leaves using the real `junos-upgrader` CLI (`discover`, `precheck --fix`, `stage`, `upgrade`, `reset-state`, `status`).
   - Verify edge-first wave ordering, `ANCESTOR_HOLD` isolation on leaf failure, and zero unexpected config drift.
3. **Codebase Hardening & Coverage Expansion** *(Medium–High / Medium)*
   - Enforce path-segment validation (`firmware_fetcher.py`, `inventory.py`) and maintain `>=85%` coverage on `junos_client.py`, `orchestrator.py`, and `cli.py`.
4. **Pre-Flight Readiness & Shopping List** *(Flash / Low)*
   - Run `junos-upgrader firmware shopping-list`, `pytest -q --cov=junos_upgrader --cov-report=term-missing`, and `ruff check src tests`.

### Stop Conditions
1. **Success Stop:** `pytest -m live_lab -v` passes (or `vJunos` config findings are documented/fixed), local `junos-sim` CLI E2E passes 100%, `pytest -q` passes 100% with `junos_client.py`/`orchestrator.py`/`cli.py` `>=85%` coverage, and `ruff check` exits 0.
2. **Failure / Escalation Stop:** Stop immediately if any `vJunos` container fails to boot healthy within 10 minutes or any change would violate Section 4 (Non-Negotiable Safety Invariants).
3. **Hard Hardware Boundary:** Once the above pass, stop simulator tuning. Do **not** attempt to simulate EX3400 ARM-32 `request system software add`, eMMC `/var/tmp` flash wear, or physical PoE controller firmware bounces — validate those on physical EX3400 hardware.
