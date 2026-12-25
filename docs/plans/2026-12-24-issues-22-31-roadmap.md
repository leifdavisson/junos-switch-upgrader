# Issues #22–#31 & Discussion #32 Generic Implementation Plan

> **Status:** Draft plan — generalized for a broader multi-site, multi-platform user base.

**Goal:** Implement the improvements tracked in open issues **#22–#31** and **Discussion #32** as **site-generic, capability-driven, cross-platform** features suitable for any Juniper EX/QFX environment — without hardcoding site-specific version trains, timezones, STP priorities, vendor-portal assumptions, or single-OS tooling.

**Architecture:** Deliver changes in four prioritized waves (**P0 → P1 → P2 → P3**): first fix platform/safety edge cases (**#22, #25, #26**), extract a shared `safe_commit_with_verify()` primitive (**Discussion #32**), evaluate optional/deprecated surface (**#27**), add configurable rollout and verification commands (**#23, #29, #28, #30, #24**), and finish with cross-platform workspace hygiene (**#31**).

**Tech Stack:** Python 3.10+, Click, Rich, Netmiko, Paramiko, pytest, ruff, bandit (licensed under **GNU AGPLv3**).

---

## Baseline Compatibility, Supersedence & Dependency Audit

### 1. Baseline & Already-Shipped Capabilities
- Local `main` (`origin/main`) is at `96a6bb1`.
- Commits `723f4cc` and `96a6bb1` **already implemented** portions of several open issues — do not duplicate them:
  - `checks.py` already includes J-Web landmine detection, `_cleanup_non_recovery_snapshots_if_needed()`, per-port PoE power preservation (`show poe interface`), PoE microcode `DEVICE_FAIL` vs `DOWNLOAD_REQUIRED` checks, and `pkg setop rm previous` / `pkg delete old`.
  - `hardening.py` already includes `--ignore-me0-alarm`, `configure exclusive`, `commit confirmed`, and `verify_login_fn()` callback plumbing.
  - Before closing Wave 0, also confirm whether the remaining 4 baseline fixes from **#18–#21** (`transfer.py` 1200s HTTP timeout + SSH reconnect on failed `file copy`, `checks.py` admin-down unused SFP optics filtering, `setup-windows.ps1` firewall `RemoteAddress` reconciliation, and `--include-cores` gating on `precheck`/`harden`) are merged on your target branch.

### 2. Version, Package & Issue Supersedence Rules
- **Junos version suffix & hop supersedence (`planner.py`, `packages.py`, `checks.py`):**
  - Version parsing and post-check comparisons must treat edition suffixes (`-limited`, `-domestic`, `-export`, e.g. `20.4R3-S1.3-limited`) as equivalent to their canonical release key.
  - `compute_remaining_hops()` skips intermediate hops already superseded by a newer patch in the same train (`cur_key >= hop_key`) and marks switches `COMPLETED` when `cur_key >= final_key`.
- **Firmware ingestion supersedence (`firmware scan`):**
  - Scanning an older `.tgz` whose version key is strictly lower than the catalog's configured target in that train must report `status: "superseded"` and **must not** copy the older tarball into the newer target directory.
  - Updating `manifests/approved-releases.yml` must also sync `src/junos_upgrader/data/approved-releases.yml` (enforced by CI `cmp -s`).
- **On-device `/packages/db/` dependency & supersedence rules (`checks.py`):**
  - Never mark a `/packages/db/<dir>` orphaned if it is mounted or referenced in `/packages/sets/{active,previous,pending}`.
  - Match directory components **exactly** (never substring prefix matching such as `23.4R2` inside `23.4R2-S8.13`), and detect already-dangling `/packages/sets/active/optional/*` symlinks whose `/packages/db/` target was previously removed.
- **Cross-issue supersedence:**
  - **#25 partially supersedes #24:** 2-hop CLI upgrades (`17.3 → 20.4 → 21.4` via direct SCP + `force-host no-validate`) work without USB clean-load when `20.4` is available; `#24`'s `audit-config-jump` remains useful as a general major-version config linter when stepping-stone images are unavailable.
  - **#29 + #26/#30 supersede root campus wrapper scripts:** Once `harden --batch-size` and `adopt-mist --assign-sites` land, `prepare-campus-auth.{ps1,sh}` and `adopt-campus-mist.{ps1,sh}` are fully superseded.

### 3. Module, Packaging & CI Dependencies
- **Core wheel dependency invariant (`.github/workflows/ci.yml`):** CI tests wheel installation with **only** `click`, `netmiko`, `paramiko`, `pyyaml`, and `rich`. Optional libraries (`pyserial` for `console_recovery.py`, `keyring` for `#30` token vault, `bandit` for `dev`) belong under `[project.optional-dependencies]` in `pyproject.toml` with lazy imports and graceful runtime fallbacks.
- **Internal module dependency before #27:** `cli.py` currently imports `build_shopping_list` and `scan_and_ingest_directory` from `firmware_fetcher.py`. Those two core functions **must** be moved to `packages.py` before `firmware_fetcher.py` can be deprecated or made optional.
- **CI PowerShell lint dependency before #27:** `.github/workflows/ci.yml` (`powershell-check`) explicitly parses `prepare-campus-auth.ps1` and `adopt-campus-mist.ps1`; update `ci.yml` in the same PR if those wrappers are removed.
- **Cross-task implementation dependencies:**
  - `#30` (`--assign-sites` & token vault) depends on `#26` (`normalize_mist_token`, VC multi-serial + `vc_mac` matching, `cmd_verify=False`).
  - `#28` (`verify`) reuses `#25`'s `extract_host_software_version` (JSON + text) and `#22`'s `me0`/snapshot checks.
  - `#29` (`harden`) and `#24` (VC `commit synchronize`) share Task 4's `safe_commit_with_verify()` primitive.

---

## Prioritized Issue Matrix (Generalized)

| Priority | Issue | Generalized Scope | Primary Files | Est. Effort |
| --- | --- | --- | --- | --- |
| **P0** | [#22](https://github.com/leifdavisson/junos-switch-upgrader/issues/22) | Storage & alarm pre-upgrade hygiene: unmounted/unreferenced legacy `/packages/db/` cleanup, dangling optional symlinks, unplugged `me0` alarm check, harmless `realpath` warning filter | `src/junos_upgrader/checks.py`, `src/junos_upgrader/drivers/junos.py` | Small |
| **P0** | [#25](https://github.com/leifdavisson/junos-switch-upgrader/issues/25) | Space- and policy-driven transfer fallback (direct SCP to `/var/tmp` when staging FS lacks headroom), optional unused-package cleanup, host-OS disk/lockstep checks on `jinstall-host-*` platforms | `src/junos_upgrader/transfer.py`, `src/junos_upgrader/checks.py`, `src/junos_upgrader/orchestrator.py` | Medium |
| **P0** | [#26](https://github.com/leifdavisson/junos-switch-upgrader/issues/26) | Capability-aware SSH hardening (preserve platform default PQC KEX unless explicitly overridden), `ssh rate-limit` retry backoff, `cmd_verify=False` for wrapped keys, token normalization, VC serial+MAC matching, cloud-agent transition grace window | `src/junos_upgrader/hardening.py`, `src/junos_upgrader/mist.py` | Small–Med |
| **P1** | [#23](https://github.com/leifdavisson/junos-switch-upgrader/issues/23) | Dynamic PoE/LLDP post-reboot settle polling (configurable max timeout) & opt-in role-aware edge-port down tolerance | `src/junos_upgrader/orchestrator.py`, `src/junos_upgrader/checks.py`, `src/junos_upgrader/cli.py` | Small |
| **P1** | [#29](https://github.com/leifdavisson/junos-switch-upgrader/issues/29) | Parallel `harden --batch-size N`, opt-in parameterized hygiene flags, lockout-safe `commit confirmed` auth cutover | `src/junos_upgrader/hardening.py`, `src/junos_upgrader/cli.py` | Medium |
| **P1** | [#28](https://github.com/leifdavisson/junos-switch-upgrader/issues/28) | `junos-upgrader verify` parallel read-only fleet health check, policy assertions, and backup capture | `src/junos_upgrader/verify.py` *(new)*, `src/junos_upgrader/cli.py` | Medium |
| **P1** | [#30](https://github.com/leifdavisson/junos-switch-upgrader/issues/30) | Cross-platform encrypted API token vault (OS `keyring` + optional DPAPI fallback) & opt-in `adopt-mist --assign-sites` | `src/junos_upgrader/token_vault.py` *(new)*, `src/junos_upgrader/mist.py`, `src/junos_upgrader/cli.py` | Medium |
| **P2** | [#27](https://github.com/leifdavisson/junos-switch-upgrader/issues/27) | Modularize/trim low-value or duplicate surface (optional extras for portal fetcher/UI, consolidate duplicate shell wrappers, clarify transfer modes) while preserving general-purpose entry points (`discover`, `--stage-only`) | `pyproject.toml`, `cli.py`, `transfer.py`, root `.ps1`/`.sh` | Medium |
| **P2** | [#24](https://github.com/leifdavisson/junos-switch-upgrader/issues/24) | Generic Virtual Chassis `configure exclusive` + `commit synchronize` detection & rule-driven `audit-config-jump` helper | `src/junos_upgrader/junos_client.py`, `src/junos_upgrader/checks.py`, `src/junos_upgrader/cli.py` | Medium |
| **P3** | [#31](https://github.com/leifdavisson/junos-switch-upgrader/issues/31) | Cross-platform `junos-upgrader opsec-scrub` workspace cleanup & deliverable secret-leak scanner | `src/junos_upgrader/opsec_scrub.py` *(new)*, `src/junos_upgrader/cli.py` | Small–Med |

---

## Execution Flow

```mermaid
flowchart TD
    Sync["0. Confirm baseline fixes (#18-#21) on target branch"] --> P0A["P0: #22 Flash/symlink/me0/realpath"]
    Sync --> P0B["P0: #25 Space-aware SCP & Host OS lockstep"]
    Sync --> P0C["P0: #26 Capability-aware SSH & Mist robustness"]
    P0A & P0B & P0C --> Shared["Extract safe_commit_with_verify() (Disc. #32)"]
    Shared --> P2A["P2: #27 Optional extras / soft-deprecation"]
    P2A --> P1A["P1: #23 Dynamic settle polling & edge-port tolerance"]
    P2A --> P1B["P1: #29 Parallel harden + opt-in hygiene + auth cutover"]
    P2A --> P1C["P1: #28 verify (fleet health & backups)"]
    P2A --> P1D["P1: #30 Cross-platform token vault + --assign-sites"]
    P1B & P1C --> P2B["P2: #24 VC commit-sync + rule-driven audit-config-jump"]
    P1D & P2B --> P3["P3: #31 Cross-platform opsec-scrub"]
```

---

## Wave 0 — P0 Reliability & Safety Fixes

### Task 1: Generic Pre-Upgrade Storage, Symlink, `me0` Alarm & `realpath` Hygiene (Issue #22)

**Files:**
- Modify: `src/junos_upgrader/drivers/junos.py:302-319`
- Modify: `src/junos_upgrader/checks.py`
- Test: `tests/test_bug_regressions.py`

**Design Principles (Generic):**
- Do not hardcode a single legacy release string (e.g., `15.1X53`). Instead, detect **any** `/packages/db/` directory that is simultaneously **unmounted** and **unreferenced** by `/packages/sets/*`, and any dangling symlink under `/packages/sets/active/optional/`.
- Make free-flash thresholds configurable via `PlatformPolicy` (with sensible defaults per platform family).

**Steps:**
1. **Tighten `install_and_reboot()` success parsing** in `src/junos_upgrader/drivers/junos.py`:
   - When `notice: 'pending' set will be activated at next reboot` is present in `lower_out`, filter out `veriexec:` lines and harmless `realpath:` warnings mentioning `no such file or directory` under `/packages/sets/active/optional/`.
   - Continue failing on genuine install errors (`error:`, `no space left on device`, missing `pending` notice).
2. **Add precheck detection and opt-in `precheck --fix` remediation** in `src/junos_upgrader/checks.py`:
   - Check unplugged management interface (`me0` / platform mgmt port) lacking `chassis alarm management-ethernet link-down ignore` when upgrading to releases known to raise link-down alarms.
   - Detect low flash against policy threshold, orphaned unmounted/unreferenced `/packages/db/*` directories, and dangling optional symlinks.
   - **Safety invariant:** Never remove any `/packages/db/` directory that is mounted or referenced under `/packages/sets/*`; validate all paths strictly.
3. **Tests:** Offline unit tests covering `realpath` tolerance vs genuine errors, unmounted/unreferenced orphan detection, refusal to touch referenced dirs, and `me0` alarm detection/fix.
4. **Verify:** `.venv/bin/pytest tests/test_bug_regressions.py -q && .venv/bin/ruff check src/junos_upgrader/drivers/junos.py src/junos_upgrader/checks.py`

---

### Task 2: Space- & Policy-Aware Direct SCP, Optional Package Cleanup & Host-OS Lockstep (Issue #25)

**Files:**
- Modify: `src/junos_upgrader/transfer.py`
- Modify: `src/junos_upgrader/checks.py`
- Modify: `src/junos_upgrader/orchestrator.py`
- Modify: `src/junos_upgrader/models.py` (optional `PlatformPolicy` fields if needed)
- Test: `tests/test_device_and_transfer.py`, `tests/test_bug_regressions.py`

**Design Principles (Generic):**
- Avoid hardcoding a specific model + version cutoff (e.g., `ex4600 < 18.x`). Drive transfer selection from **live free space on the staging filesystem** plus an optional `PlatformPolicy` flag (e.g., `prefer_direct_scp`).
- Drive optional pre-upgrade package removal from a configurable list (with `jweb-ex-app` as a built-in example when J-Web removal is requested).

**Steps:**
1. **Automatic direct-SCP fallback to `/var/tmp/`:**
   - When the HTTP staging filesystem (e.g., `/var` or user home) has less free space than the package size plus safety headroom, or when `policy` requests direct SCP, bypass `file copy http://` and stream directly to `/var/tmp/` via SCP.
   - Enforce one-hop-at-a-time staging when `/var/tmp/` lacks space for two packages concurrently (clean Hop 1's archive before staging Hop 2).
2. **Host-OS & optional package pre-checks:**
   - On `jinstall-host-*` / hypervisor-backed platforms, inspect host disk free space (e.g., `request app-engine host-cmd "df -h"`) and system clock sanity (required for signing cert validation).
   - Add opt-in precheck remediation to remove explicitly configured conflicting add-on packages (e.g., `jweb-ex-app`) when present.
3. **Post-upgrade dual-OS lockstep verification:**
   - Whenever `show version` reports both `Junos:` and `JUNOS Host Software` (or equivalent host OS line on dual-OS platforms), assert **both** match the target release.
4. **Tests:** Offline unit tests for space-driven SCP fallback, one-hop cleanup, host `df -h` parsing, optional package cleanup, and dual-OS lockstep mismatch vs match.
5. **Verify:** `.venv/bin/pytest tests/test_device_and_transfer.py tests/test_bug_regressions.py -q`

---

### Task 3: Capability-Aware SSH Hardening & Robust Cloud Adoption (Issue #26)

**Files:**
- Modify: `src/junos_upgrader/hardening.py:104-114`
- Modify: `src/junos_upgrader/mist.py:71-118`, `src/junos_upgrader/mist.py:555-635`
- Test: `tests/test_hardening_and_clock.py`, `tests/test_mist_adoption.py`

**Design Principles (Generic):**
- Do not hardcode release-specific crypto lists. Preserve the device's **default SSH key-exchange algorithms** (so newer OpenSSH builds keep hybrid post-quantum KEX such as `sntrup761x25519-sha512`) unless an operator explicitly opts into pinning via config/flag.
- Treat wrapped public keys, token prefix cleanup, Virtual Chassis serial+MAC matching, and cloud-agent takeover grace periods as general protocol hygiene.

**Steps:**
1. **Hardening (`src/junos_upgrader/hardening.py`):**
   - Leave `system services ssh key-exchange` unpinned by default; add optional `--ssh-kex` / `--ssh-macs` parameters for operators with specific compliance baselines (e.g., ETM MACs).
   - Add bounded exponential retry backoff on follow-up SSH/SCP connections after committing `ssh rate-limit` / `connection-limit` changes (handles transient `sshd` reload / banner `EOFError`).
2. **Mist adoption (`src/junos_upgrader/mist.py`):**
   - Normalize API tokens in `MistClient.__init__` (strip whitespace, quotes, and accidental `Authorization:` / `Token ` prefixes; never log tokens).
   - Pass `cmd_verify=False` when sending long wrapped `outbound-ssh` commands in `apply_mist_adoption()` to avoid Netmiko `ReadTimeout`.
   - Match cloud org inventory by **both chassis serial number and MAC address** (supports Virtual Chassis and stacked switches with virtual MACs).
   - Allow a configurable agent-transition grace window (e.g., when a cloud agent migrates from `TCP/2200` `outbound-ssh` to WebSocket `TCP/443`).
3. **Tests:** Offline unit tests for default KEX preservation, explicit KEX/MAC overrides, retry backoff, token normalization, `cmd_verify=False`, serial+MAC matching, and transitional cloud status handling.
4. **Verify:** `.venv/bin/pytest tests/test_hardening_and_clock.py tests/test_mist_adoption.py -q`

---

## Wave 1 — Shared Commit Primitive & Modularization Review (Discussion #32)

### Task 4: Extract Shared `safe_commit_with_verify()` Helper

**Files:**
- Create: `src/junos_upgrader/commit.py` (or add to `src/junos_upgrader/junos_client.py`)
- Test: `tests/test_core_fixes.py`

**Steps:**
1. Provide one reusable commit helper shared by `hardening.py`, `mist.py`, `checks.py --fix`, and VC workflows:
   - Auto-select `configure exclusive` when `system commit synchronize` / VC mode is active or required; use `configure private` for read-only `commit check` where supported.
   - Support optional `commit synchronize`.
   - Support `commit confirmed <minutes>` + optional `verify_login_fn()` fresh-session verification + confirm commit, with guaranteed `rollback 0` on error.
   - Support retry backoff after SSH daemon parameter changes.
2. **Verify:** `.venv/bin/pytest tests/test_core_fixes.py -q`

---

### Task 5: Surface Cleanup & Optional Extras (Issue #27)

**Design Principles (Generic):**
- Avoid breaking broader users who rely on standalone SSH discovery (`discover`), pre-staging (`--stage-only`), or the local dashboard (`web_ui.py`).
- Prefer **optional extras** and **soft deprecation** over abrupt removal where a feature has legitimate external use cases:
  - Move portal scraping (`firmware_fetcher.py` / Playwright) into an optional extra or soft-deprecate (`deprecated=True`), keeping `firmware shopping-list` and `firmware scan` in core.
  - Keep `web_ui.py` opt-in (bound to `127.0.0.1` by default, or optional extra) and keep `topology --markdown` in core.
  - Collapse standalone `stage` into `upgrade --stage-only` (keeping a deprecated alias during transition).
  - Keep both `discover` (standalone SSH/LLDP) and `init-from-crawler` (external inventory import) as co-equal entry points.
  - Deprecate redundant campus-specific wrapper scripts in favor of parameterized Python CLI commands; keep OS bootstrap/serial helpers (`setup-windows.ps1`, `recover-switch.ps1`).
  - Standardize default transfer documentation on `http-tmpfs` and `scp`, while keeping `external-http` / `http-stream` clearly documented as legacy/opt-in before deciding on removal.
  - Consolidate lab-only override flags cautiously (never weaken default checksum enforcement per `AGENTS.md` §4).

**Verify:** `.venv/bin/pytest -q && .venv/bin/ruff check . && bandit -r src/junos_upgrader -ll -ii`

---

## Wave 2 — P1 Configurable Rollout & Verification Commands

### Task 6: Dynamic Post-Upgrade Settle Polling & Edge-Port Tolerance (Issue #23)

**Files:**
- Modify: `src/junos_upgrader/orchestrator.py:570-574`
- Modify: `src/junos_upgrader/checks.py`
- Modify: `src/junos_upgrader/cli.py`
- Test: `tests/test_orchestrator.py`, `tests/test_topology_and_triage.py`

**Steps:**
1. Replace fixed blind sleep with **dynamic settle polling** up to `--post-settle-seconds` (configurable max ceiling, default suitable for PoE endpoints, with `--settle-poll-interval` and early exit once LLDP switch neighbors and PoE loads match pre-upgrade baseline).
2. Add opt-in `--allow-access-port-down-count N` (default `0`):
   - Always fail on down uplinks, missing LLDP switch neighbors, missing PoE loads (when configured/baselined), or active alarms.
   - Downgrade to `WARN` when `<= N` non-uplink edge ports stay down after reboot.
3. **Verify:** `.venv/bin/pytest tests/test_orchestrator.py tests/test_topology_and_triage.py -q`

---

### Task 7: Parallel `harden` + Parameterized Hygiene Flags + Auth Cutover (Issue #29)

**Files:**
- Modify: `src/junos_upgrader/hardening.py`
- Modify: `src/junos_upgrader/cli.py`
- Test: `tests/test_hardening_and_clock.py`

**Steps:**
1. Add `--batch-size N` parallel execution (`ThreadPoolExecutor`) with thread-safe inventory/report writes, per-switch `commit check`, optional `rescue save`, and `0 alarms` post-check.
2. Add **strictly opt-in, site-agnostic** hygiene flags (no hardcoded regional or topology defaults):
   - `--time-zone <IANA_TZ>` (validated charset)
   - `--login-banner <TEXT>` or `--login-banner-file <PATH>`
   - `--strip-factory-irb-dhcp`
   - `--strip-phone-home`
   - `--rstp-bridge-priority <PRIO>` (applied only to explicitly filtered roles, e.g., `--role core` / `--include-cores`)
3. Add lockout-safe auth cutover using `safe_commit_with_verify()` (`configure exclusive` + `commit confirmed` + fresh SSH verification using the target admin account before confirming).
4. **Verify:** `.venv/bin/pytest tests/test_hardening_and_clock.py -q`

---

### Task 8: `junos-upgrader verify` Parallel Fleet Health Check & Backup (Issue #28)

**Files:**
- Create: `src/junos_upgrader/verify.py`
- Modify: `src/junos_upgrader/cli.py`
- Test: `tests/test_verify.py` *(new)*

**Steps:**
1. Implement read-only parallel (`--batch-size N`) verification emitting JSON + Rich summary table:
   - Live `Junos:` version (and host OS version on dual-OS platforms) matches target manifest.
   - `commit check` succeeds (using `configure private` where supported, exiting without committing).
   - `show system alarms` and `show chassis alarms` report zero active alarms.
   - Recovery snapshot parity (`show system snapshot media internal` or platform equivalent).
   - Rescue configuration presence (`show system configuration rescue | count`).
   - Free flash headroom against platform policy threshold.
   - Optional compliance assertions driven by flags/policy file (e.g., `--expect-no-radius`, `--expect-no-jweb`, `--expect-no-traceoptions`, `--expect-lldp`, `--expect-dns-count`, `--expect-ntp-count`).
   - Captures `.set.txt` and `.conf` backups under configurable `--output-dir` (defaulting under active workspace `deliverables/configs/verify/<SITE>/`, validated via `validate_safe_path_segment`).
2. **Verify:** `.venv/bin/pytest tests/test_verify.py -q`

---

### Task 9: Cross-Platform Encrypted Token Vault & `adopt-mist --assign-sites` (Issue #30)

**Files:**
- Create: `src/junos_upgrader/token_vault.py`
- Modify: `src/junos_upgrader/mist.py`
- Modify: `src/junos_upgrader/cli.py`
- Test: `tests/test_mist_adoption.py`, `tests/test_opsec_hygiene.py`

**Steps:**
1. Build a **cross-platform** secret backend abstraction in `token_vault.py`:
   - Primary: OS `keyring` (Linux Secret Service, macOS Keychain, Windows Credential Manager).
   - Optional fallback: Windows DPAPI (`ConvertFrom-SecureString` with user-only ACL) when `keyring` is unavailable on Windows, plus existing `--mist-token-stdin`.
   - Decrypt strictly in memory; never echo, log, or write plaintext to disk.
2. Extend `MistClient` with opt-in `--assign-sites`:
   - Poll `GET /orgs/{org_id}/inventory` (matching by serial + MAC).
   - Assign claimed devices with explicit monitor-only defaults (`managed=false`, `disable_auto_config=true`).
   - Poll site device stats until `connected` (configurable timeout) and emit a redacted per-site JSON report.
3. **Verify:** `.venv/bin/pytest tests/test_mist_adoption.py tests/test_opsec_hygiene.py -q`

---

## Wave 3 — P2 Virtual Chassis & P3 Cross-Platform Workspace Scrub

### Task 10: Generic Virtual Chassis Commit Sync & Rule-Driven `audit-config-jump` (Issue #24)

**Files:**
- Modify: `src/junos_upgrader/junos_client.py`
- Modify: `src/junos_upgrader/checks.py`
- Modify: `src/junos_upgrader/cli.py`
- Test: `tests/test_bug_regressions.py`

**Steps:**
1. Auto-detect `system commit synchronize` / Virtual Chassis mode across any Junos stack and route commits through `configure exclusive` + `commit synchronize` (with configurable timeouts for multi-FPC operations).
2. Implement read-only `audit-config-jump` backed by **configurable YAML/JSON rule definitions** (deprecated syntax, ELS VLAN overlaps, legacy AAA, J-Web, debug traceoptions, optional STP policy checks) so operators can audit any major-version jump (e.g., `17.x → 21.4`, `20.4 → 23.4`) and export clean `.set.txt` files.
3. **Verify:** `.venv/bin/pytest tests/test_bug_regressions.py -q`

---

### Task 11: Cross-Platform `junos-upgrader opsec-scrub` (Issue #31)

**Files:**
- Create: `src/junos_upgrader/opsec_scrub.py`
- Modify: `src/junos_upgrader/cli.py` (default `--dry-run`, opt-in `--execute`)
- Test: `tests/test_opsec_hygiene.py`

**Steps:**
1. **Workspace file shredding:** Zero-overwrite + flush + unlink known temporary secret/token files strictly inside the configured workspace (`JUNOS_UPGRADER_HOME` or `--workspace`).
2. **Cross-platform shell history & env audit:** Scan bash, zsh, fish, and PowerShell PSReadLine history files plus environment variables for configurable secret patterns (report locations/keys only — **never echo matched values**).
3. **Deliverable & archive leak scan:** Scan generated reports, Markdown docs, and `.zip` archives for plaintext credentials, API tokens, or `$6$`/`$9$` password hashes.
4. **Checklist output:** Print a concise generic post-run checklist (recycle bin / cloud-sync purge, temporary token rotation, temporary local account review).
5. **Verify:** `.venv/bin/pytest tests/test_opsec_hygiene.py -q`

---

## Optional Backlog Items (Generalized from Discussion #32)

1. **Auto-detect operator workstation's own switch:** Compare local active NIC MAC(s) against discovered MAC/LLDP tables during `precheck`/`plan` and automatically defer the switch/core carrying the controller to the final wave (with an opt-out flag).
2. **Modularize `cli.py` (2,568 LOC) & `checks.py` (2,447 LOC):** After Task 5, split `cli.py` into per-command modules (`cli/`) and `checks.py` into `triage.py`, `prechecks.py`, and `postchecks.py`.
3. **Consolidated run summary:** Auto-emit a single resume-safe Markdown + JSON summary after `verify` / `adopt-mist` with configurable output location.

---

## Open Decisions to Confirm Before Executing

1. **Scope of #27:** Keep optional features behind extras/flags (recommended for a wider user base) or remove unused modules outright?
2. **#23 Settle behavior:** Dynamic PoE/LLDP polling up to a configurable cap (recommended) vs static sleep?
3. **Workstation self-switch detection:** Include in P1 `plan`/`topology` or leave in backlog?
4. **Baseline check:** Confirm `#18–#21` fixes on the target branch before starting Wave 0.

---

## Final Verification Gate (Required After Every PR)

```bash
.venv/bin/pytest -q
.venv/bin/pytest -q --cov=junos_upgrader --cov-report=term-missing
.venv/bin/ruff check .
.venv/bin/ruff format --check .
bandit -r src/junos_upgrader -ll -ii
```
