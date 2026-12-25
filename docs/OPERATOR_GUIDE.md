# Junos Switch Upgrader — Operator Guide

> **Audience:** Junior and mid-level network engineers running Juniper EX/QFX upgrades with `junos-switch-upgrader`.  
> **Goal:** Walk you through the normal workflow, explain *why* each flag exists, and show you how to handle the most common real-world situations without locking yourself out of a switch.

Back to [README.md](../README.md) · Licensed under **GNU AGPLv3** ([LICENSE](../LICENSE)).

---

## 1. The Big Picture (5-Step Workflow)

Every upgrade follows the same safe, repeatable sequence. You never jump straight to rebooting switches:

```mermaid
flowchart LR
    S1["1. Discover\n(`discover` or `init-from-crawler`)"] --> S2["2. Firmware\n(`shopping-list` -> `scan`)"]
    S2 --> S3["3. Precheck\n(`precheck` or `precheck --fix`)"]
    S3 --> S4["4. Stage (Optional)\n(`stage` during business hours)"]
    S4 --> S5["5. Upgrade\n(`upgrade --dry-run` -> `upgrade`)"]
```

| Step | Command | Modifies Switch? | Reboots Switch? | When to Run |
| --- | --- | --- | --- | --- |
| **1. Discover** | `discover` / `init-from-crawler` | No (read-only) | No | Anytime |
| **2. Firmware** | `firmware shopping-list` / `scan` | No (local only) | No | Anytime |
| **3. Precheck** | `precheck` | No (read-only) | No | Business hours |
| **3b. Remediate** | `precheck --fix` | Safe cleanup / rescue save only | No | Business hours |
| **4. Stage** | `stage` | Copies `.tgz` + verifies MD5 | No | Business hours |
| **5a. Dry-Run** | `upgrade --dry-run` | No (read-only) | No | Before window |
| **5b. Upgrade** | `upgrade` | Installs + reboots + verifies | **Yes** | Maintenance window |

---

## 2. Handling Passwords & Credentials Safely

Never type `--password MySecretPassword` directly on the command line in production. Why?
1. **Shell history:** Bash, Zsh, and PowerShell save commands to history files on disk (`~/.bash_history`, `ConsoleHost_history.txt`), where anyone with access to the jumpbox can read your password later.
2. **Process lists:** Command-line arguments are visible to other users/monitoring tools via `ps aux` or Task Manager while the command runs.
3. **Screen sharing / screenshots:** It stays in your terminal scrollback.

### Recommended Pattern A: Hidden Prompt → Environment Variable (Linux / macOS)

For one-off sessions or lab tests where you don't want to put a password in a file:

```bash
# 1. Prompt without echoing characters (-s), then export for this shell session only
read -s -p "Root password: " JUNOS_PASSWORD; echo; export JUNOS_PASSWORD

# 2. Run your junos-upgrader commands (it reads JUNOS_PASSWORD automatically)
junos-upgrader precheck --username root --manifest deliverables/site-inventory.json

# 3. Clear the password from memory as soon as you're done
unset JUNOS_PASSWORD
```

- `read -s -p "..." JUNOS_PASSWORD` reads your password silently so it never appears on screen or in `.bash_history`.
- `export JUNOS_PASSWORD` makes it available to `junos-upgrader` in the current terminal without passing it as a CLI argument.
- `unset JUNOS_PASSWORD` wipes it from the shell environment when you finish.

### Recommended Pattern B: Hidden Prompt → Environment Variable (Windows PowerShell)

```powershell
# 1. Prompt securely in Windows and store only in this PowerShell session
$cred = Get-Credential -UserName root -Message "Junos SSH password"
$env:JUNOS_PASSWORD = $cred.GetNetworkCredential().Password

# 2. Run your commands
.\.venv\Scripts\junos-upgrader.exe precheck --username root --manifest deliverables/site-inventory.json

# 3. Clear from session when done
Remove-Item Env:JUNOS_PASSWORD
```

### Recommended Pattern C: `credentials.json` + `ssh-agent` (Multi-Switch Sites)

For recurring campus runs, copy [credentials.example.json](../credentials.example.json) to `credentials.json` (which is gitignored) and pass `--credentials-file credentials.json`.
- If you use a **passphrase-protected SSH key** (`~/.ssh/id_ed25519`), unlock it once in `ssh-agent` (`eval "$(ssh-agent -s)" && ssh-add ~/.ssh/id_ed25519`). `junos-upgrader` automatically falls back to `ssh-agent` when the key file on disk is encrypted.

---

## 3. Common Real-World Scenarios

### Scenario 1: Your First Single-Switch Canary Test
Always test on **one non-critical leaf switch** (an access switch with no downstream switches) before touching a whole building.

```bash
# 1. Discover just one switch (RFC 5737 documentation IP example)
junos-upgrader discover --target 192.0.2.10 --site CAMPUS --credentials-file credentials.json

# 2. Review its multi-hop plan and required .tgz files
junos-upgrader plan
junos-upgrader firmware shopping-list

# 3. Ingest downloaded .tgz packages (copies into firmware/ and records real MD5s)
junos-upgrader firmware scan ~/Downloads --firmware-dir firmware

# 4. Run read-only precheck
junos-upgrader precheck --credentials-file credentials.json

# 5. Run live dry-run (verifies everything except install/reboot)
junos-upgrader upgrade --dry-run --credentials-file credentials.json \
  --change-number CHG001-TEST --operator netops --max-hops 1

# 6. Maintenance window: upgrade 1 switch, 1 hop first
junos-upgrader upgrade --credentials-file credentials.json \
  --change-number CHG001 --operator netops --batch-size 1 --max-hops 1
```

Once Hop 1 succeeds and you've checked the evidence in `deliverables/evidence/`, remove `--max-hops 1` and add `--refresh-snapshot` to finish the remaining hops and update the switch's OAM recovery snapshot.

---

### Scenario 2: Downloading the Right Files from the Juniper Support Portal
When downloading from the [Juniper Support Portal](https://support.juniper.net/support/downloads/):
- **OS Dropdown:** Look under **`Junos SR`** (Service Releases, where most JTAC-recommended `-S` builds live) or **`Junos`**.
- **Section:** Download the **Install Package** (`.tgz`, e.g., `junos-arm-32-*.tgz` for EX2300/EX3400, `junos-install-ex-arm-64-*.tgz` for EX4100, `jinstall-host-ex-4600-*-signed.tgz` for EX4600).
- **Do NOT download:**
  - **Install Media** (`.gz` / `.img.gz` USB recovery images — `firmware scan` will reject them).
  - **J-Web** (`jweb-ex-*.tgz` — optional web GUI, wastes flash space on EX switches).
- **Older trains missing from the portal?** Juniper prunes End-of-Support trains (like `18.4`, `19.3`, `21.2`) from the dropdown. Either open a JTAC case with your switch serial numbers to request archived `.tgz` links, or update the platform's `hops` in [manifests/approved-releases.yml](../manifests/approved-releases.yml) (remembering `no-validate` when crossing the `21.2` FreeBSD 10→12 boundary) and re-run `firmware scan`.

---

### Scenario 3: Low Flash or Missing Rescue Config (`precheck --fix`)
EX2300 and EX3400 switches have a tight **1.3 GB `/.mount`** flash partition. It is very common for `precheck` to flag:
- `Minor: Rescue configuration is not set` (warning)
- Stale logs or old `.tgz` files in `/var/tmp`

Instead of SSHing into every switch manually, run **`precheck --fix`**:

```bash
junos-upgrader precheck --fix --credentials-file credentials.json
```

What `precheck --fix` does (safely, **without rebooting**):
1. Runs `request system storage cleanup no-confirm` and deletes stale `/var/tmp/*.tgz` files (while protecting any matching pre-staged package).
2. If `/.mount` is *still* below the platform storage floor after `storage cleanup`, automatically deletes non-recovery user snapshots (`request system snapshot delete snap.*`) while **never** touching the OAM `recovery.ufs` partition.
3. Syncs skewed switch clocks (`set date`) so modern `veriexec` ECDSA package signing certificates do not fail with `certificate is not yet valid`.
4. Saves the rescue config (`request system configuration rescue save`) if unset.
5. Re-runs triage in-place and updates your manifest.

**How `/tmp` (`tmpfs`) protects EX2300/EX3400 automatically:**  
Even after cleanup, an EX3400 often has ~400–700 MB free on `/.mount`, while `/.mount/tmp` (`/tmp`) is a **RAM disk (`tmpfs`)** with 500–900 MB free. During `stage`/`upgrade`, `junos-upgrader` automatically detects `tmpfs` headroom and stages the `.tgz` into `/tmp/` (with `no-copy unlink`) so `/.mount` keeps its full free space for unpacking.

**If `/.mount` is still below the floor and you are logged in as `root`:**  
Add `--purge-previous-pkg` alongside `--fix` to run `pkg setop rm previous` + `pkg delete old` (note: this requires root shell privileges and removes rollback to the previous Junos version).

---

### Scenario 4: RADIUS/TACACS+-Only Switches (`--create-fallback-user`)
If a switch uses `authentication-order radius` (or `tacplus`) and has **no local `super-user` account with a password or SSH key** (only a template user like `remote`), a RADIUS/uplink hiccup after a major upgrade can lock out remote SSH management until someone walks over with a serial console cable.

By default, `junos-upgrader` **hard-stops** on AAA-only switches. You have two explicit choices:

1. **Recommended — Create a local SSH fallback `super-user` with explicit approval:**
   ```bash
   # Prompts for a hidden password (or pass --fallback-ssh-key ~/.ssh/id_ed25519.pub)
   # and displays an interactive [y/N] confirmation panel before committing anything:
   junos-upgrader precheck --fix --create-fallback-user localadmin \
     --credentials-file credentials.json
   ```
   - Only touches switches that actually fail `local_ssh_fallback` and have a clean commit state.
   - Uses `configure exclusive` → `commit check` (auto-rolls back on any error) → `commit` → `request system configuration rescue save`.

2. **Override (only if you have verified out-of-band console access):**
   Pass `--allow-aaa-only-ssh` to `precheck`, `stage`, or `upgrade`.

---

### Scenario 5: Resetting a Switch After Fixing a Blocker (`reset-state`)
If a switch was marked `failed`, `replace-recommended`, `ancestor-hold`, or `staged` and you have fixed the underlying issue (e.g., freed storage or updated `approved-releases.yml`), you don't need to re-run `discover` or edit JSON by hand:

```bash
# Reset one switch (or omit --host to reset all failed/held/quarantined switches)
junos-upgrader reset-state --host IDF-SW-01 --manifest deliverables/site-inventory.json
```
*(Switches marked `excluded`, such as non-Juniper HP/ProCurve gear, are never reset.)*

---

### Scenario 6: Business-Hours Staging & Campus Rollout
When upgrading a multi-switch building or campus:
1. **Import full topology** from [net-docu-crawler](https://github.com/leifdavisson/net-docu-crawler) (`init-from-crawler`) or `discover --target 192.0.2.0/24`.
2. **Visualize the upgrade waves** before touching anything:
   ```bash
   junos-upgrader topology --markdown deliverables/topology.md
   junos-upgrader topology --serve --port 8080   # dark-mode SVG map on http://127.0.0.1:8080/
   ```
   `junos-upgrader` always upgrades **deepest leaves first** so you never reboot an upstream switch while downstream switches are upgrading. If a switch fails, its upstream ancestors are automatically placed in `ancestor-hold`.
3. **Stage during business hours** (copies `.tgz` & checks MD5, zero downtime):
   ```bash
   junos-upgrader stage --credentials-file credentials.json
   ```
4. **Upgrade in the maintenance window** (start with `--batch-size 1` or `2`):
   ```bash
   junos-upgrader upgrade --credentials-file credentials.json \
     --change-number CHG002 --operator netops --batch-size 2 --refresh-snapshot
   ```
5. **Core switches last:** Switches with `role: Core` are skipped by default. Only upgrade them once access switches are healthy, with `--include-cores` and a documented `console_port` (or `--allow-no-console` if local console is physically on-site).

---

### Scenario 7: Troubleshooting & Gathering Logs
If something fails, re-run with `-v` / `--verbose` and `--log-file`:

```bash
junos-upgrader --verbose --log-file deliverables/debug.log precheck \
  --host IDF-SW-01 --credentials-file credentials.json
```

Key files to inspect:
- `deliverables/site-inventory.json` — `state`, `triage_verdict`, `triage_reasons`, and `last_error`.
- `deliverables/evidence/<site>/<change>/<hostname>/<hop>/pre/` and `post/` — raw Junos CLI captures (`show_system_storage.txt`, `config_landmines.txt`, `config_diff.txt`, `show_poe_controller.txt`, `show_poe_interface.txt`, `high_cpu_processes.txt`).
- `deliverables/configs/<site>/<hostname>/recovery.txt` — exact IP, netmask, gateway, OAM snapshot version, and loader/USB recovery steps.

---

### Scenario 8: Post-Upgrade Hardening & Juniper Mist Adoption (Phases D & E)
After all access switches at a campus reach `completed`, standardize baseline security hygiene (`harden`) and optionally onboard brownfield switches into **Juniper Mist Wired Assurance** in monitoring-only mode (`adopt-mist`):

```bash
# Phase D: Dry-run commit check first, then commit baseline hardening & disable J-Web
junos-upgrader harden --manifest deliverables/site-inventory.json --site CAMPUS \
  --credentials-file credentials.json --dns 192.0.2.53 --dns 1.1.1.1 \
  --ntp 192.0.2.123 --ntp time.cloudflare.com --harden-ssh --disable-jweb --save-rescue --dry-run

junos-upgrader harden --manifest deliverables/site-inventory.json --site CAMPUS \
  --credentials-file credentials.json --dns 192.0.2.53 --dns 1.1.1.1 \
  --ntp 192.0.2.123 --ntp time.cloudflare.com --harden-ssh --disable-jweb --save-rescue

# Phase E: Brownfield Juniper Mist adoption (verifies Mist 'Manage Configuration' is OFF,
# probes switch DNS + outbound TCP/2200 reachability, commits outbound-ssh, and checks ESTABLISHED)
./adopt-campus-mist.sh --site CAMPUS --manifest deliverables/site-inventory.json
```
*(On Windows PowerShell, use `.\prepare-campus-auth.ps1` for 3-step RADIUS-to-local auth cutover and `.\adopt-campus-mist.ps1` for Phase E Mist onboarding.)*

---

### Scenario 9: Field Gotchas & Manual Procedures (EX2300 / EX3400 / EX4100 `23.4R2-Sx`)

`junos-switch-upgrader` automates **read-only detection** for the 4 field conditions below, while keeping the destructive or hardware-altering actions **intentionally manual**:

1. **Severely Fragmented EX2300/EX3400 Flash (U-Boot Bare-Metal USB Format Install)**:
   - `precheck --fix` automatically purges `/var/tmp/*.tgz`, runs `storage cleanup`, and deletes non-recovery `snap.*` user snapshots—**never** the OAM `recovery.ufs` snapshot.
   - If a 2 GB eMMC flash partition remains hopelessly full or corrupted, do **not** delete OAM recovery remotely without local console access. Instead, flash Juniper's `junos-install-media-usb-ex-arm-32-*.img.gz` recovery image onto a FAT32 USB drive, connect a serial console (`9600 8N1`), boot the U-Boot USB installer, and restore `deliverables/configs/<site>/<hostname>/config.set.txt` (or `recovery.txt`).
2. **Single PoE Device Dark After `23.4R2-S4+` Upgrade (`legacy-pd` Capacitive Detection)**:
   - Starting in **Junos `23.4R2-S4`**, legacy capacitive Powered Device (PD) detection is **disabled by default**. Standard IEEE 802.3af/at phones, APs, and cameras negotiate normally, but pre-standard legacy PDs (older IP wall clocks, intercom speakers, legacy door boards) may remain off.
   - `postchecks` automatically compares `show poe interface` pre vs. post (`poe_ports_preserved`) and prints a `WARN` listing every exact port (`ge-0/0/<x>`) that stopped drawing power.
   - **Manual Fix**: Physically verify that `ge-0/0/<x>` feeds a legacy PD (not an unplugged device), then enable `legacy-pd` **on that single port only** (never on `interface all`):
     ```text
     configure
     set poe interface ge-0/0/<x> legacy-pd
     commit and-quit
     ```
3. **PoE Controller Microcode (`DOWNLOAD_REQUIRED` / `DEVICE_FAIL` in `show poe controller`)**:
   - Junos OS upgrades do **not** automatically flash the PoE microcontroller. `postchecks` (`poe_controller_firmware`) warns when `show poe controller` reports `DOWNLOAD_REQUIRED` or `**New PoE software upgrade available`, and fails on `DEVICE_FAIL`.
   - **Manual Fix (Dedicated Window Only)**: Flashing PoE controller firmware cuts PoE power to all attached phones/APs for **10–12 minutes**, and interrupting power mid-flash locks the controller in `DEVICE_FAIL`. Run only in a dedicated maintenance window:
     ```text
     request system firmware upgrade poe fpc-slot 0
     ```
   - **`DEVICE_FAIL` Recovery**: Unplug AC power for 30 seconds (cold boot—a warm CLI reboot will not reset the PoE MCU), then run:
     ```text
     request system firmware upgrade poe fpc-slot 0 file /usr/libdata/poe_latest.s19
     ```
4. **Cosmetic `WARNING: loader version: 1.2 should be >= 2.0` & Multi-Member Virtual Chassis (`all-members`)**:
   - **Cosmetic U-Boot Loader Warning**: On EX2300/EX3400 running `23.4R2-Sx`, `show chassis firmware` often prints `WARNING: loader version: 1.2 should be >= 2.0`. Per JTAC, this is purely cosmetic on `arm-32` switches—ignore it.
   - **Multi-Member Virtual Chassis**: `precheck` (`no_virtual_chassis`) intentionally hard-stops when `vc_members > 1` because multi-member stacks require `request system storage cleanup all-members`, `request system snapshot delete * all-members`, and `request system reboot all-members` (or NSSU) to prevent version-mismatch split-brain. Upgrade multi-member Virtual Chassis stacks using Juniper's dedicated VC procedure.

---

## 4. Quick Flag Cheat-Sheet

| Flag | Commands | When to Use It |
| --- | --- | --- |
| `--verbose` / `-v`, `--log-file <path>` | Global (before subcommand) | Troubleshooting SSH, discovery, or transfer issues |
| `--fix` | `precheck` | Safely clean storage & save rescue config without rebooting |
| `--create-fallback-user <user>` | `precheck --fix` | Explicitly add a local `super-user` SSH fallback on AAA-only switches (requires `[y/N]` approval) |
| `--fallback-ssh-key <file.pub>` | `precheck --fix` | Use an SSH public key instead of a password for `--create-fallback-user` |
| `--purge-previous-pkg` | `precheck --fix` | Purge `/packages/sets/previous` on EX2300/EX3400 when `/.mount` is still below floor (requires root shell) |
| `--allow-aaa-only-ssh` | `precheck`, `stage`, `upgrade` | Override the AAA-only SSH lockout gate when OOB console is verified |
| `--skip-release-notes-gate` | `precheck`, `stage`, `upgrade` | Bypass `release_notes_reviewed: false` after manual release-notes review |
| `--allow-unverified-checksums` | `precheck`, `stage`, `upgrade` | **Lab only** — allow placeholder checksums before running `firmware scan` |
| `--dry-run` | `upgrade` | Full live SSH precheck + backup without installing or rebooting |
| `--max-hops 1` | `upgrade` | Limit to 1 hop at a time (ideal for your first canary switch) |
| `--batch-size N` | `stage`, `upgrade` | Parallel branch-disjoint switches per wave (start with `1` or `2`) |
| `--refresh-snapshot` | `upgrade` | Refresh OAM/VMHost recovery snapshot after reaching the final target |
| `--include-cores` | `precheck`, `stage`, `upgrade`, `harden` | Include `Core` role switches (excluded by default for safety) |

---

## End-to-End Production Rollout Workflow (Step-by-Step Field Sequence)

This is the exact, battle-tested 8-phase sequence validated across a 50+ switch multi-campus rollout (EX3400 access switches, EX4100 Virtual Chassis, and EX4600 MDF cores):

### Phase 0 — Workstation Bootstrap & Scope Isolation
1. **Isolate client workspace outside the repo:** Set `$env:JUNOS_UPGRADER_HOME = "C:\Ops-Runs\<client>"` (never store client credentials or manifests inside the Git repo or cloud-synced folders).
2. **Bootstrap Windows jump host on wired Ethernet (`1 Gbps`):**
   ```powershell
   powershell -ExecutionPolicy Bypass -File .\setup-windows.ps1 -Fix -FirewallRule `
     -FirewallRemoteAddress "192.0.2.0/24,198.51.100.0/24,LocalSubnet"
   ```
3. **Import inventory & topology:** Run `junos-upgrader init-from-crawler` to build `site-inventory.json` with LLDP topology and automatic exclusion of non-Juniper switches.
4. **Map your own jump host before touching anything:** Locate your laptop's active NIC MAC(s) across switch MAC/LLDP tables and trace your L3 gateway (`tracert -d`) so the switch and core carrying your jump host are scheduled **dead last**.

### Phase 1 — Firmware Staging & Checksum Verification
1. Run `junos-upgrader firmware shopping-list --manifest <manifest>` to list exact required packages.
2. Download signed `.tgz` bundles manually from the vendor portal into `firmware/juniper/<platform>/` and run `junos-upgrader firmware scan` to populate verified MD5 checksums.

### Phase 2 — Pre-Flight & Zero-Reboot Prep (Access Switches, Campus by Campus)
1. Run read-only `junos-upgrader precheck --manifest <manifest> --site <SITE>` (`Core` switches are skipped automatically by default).
2. **Eliminate AAA/RADIUS lockout risk (pre-Hop-1):** Push a local `super-user` fallback account + unified `root` password and strip legacy RADIUS using `configure exclusive` → `commit confirmed 3` → test fresh SSH login with the local account → confirm commit → `request system configuration rescue save`.
3. **Eliminate Hop-1 `me0` alarm halts:** Commit `set chassis alarm management-ethernet link-down ignore` prior to Hop 1.
4. **Clear EX2300/EX3400 flash headroom (`750+ MB` target):** Clear `dhcp_logfile`, run `request system storage cleanup no-confirm`, purge old `previous` packages (`pkg setop rm previous; pkg delete old`), and remove unmounted orphaned `15.1X53` `/packages/db/*` dirs + dangling `/packages/sets/active/optional/` symlinks so `23.4R2` OAM recovery snapshots succeed cleanly.

### Phase 3 — Access Switch Waves (`EX3400`: `18.x → 21.4R3 → 23.4R2`, Leaf-First)
1. Run a 1-switch canary (`--batch-size 1`), then scale to `--batch-size 4` campus-by-campus (saving the jump-host's site and switch for last):
   ```powershell
   junos-upgrader upgrade --manifest <manifest> --site <SITE> `
     --credentials-file <creds.json> --change-number CHG-001 --operator <op> `
     --batch-size 4 --post-settle-seconds 360 --refresh-snapshot
   ```
2. If a switch pauses post-check solely on 1–2 sleeping edge workstation ports (`0` alarms, uplink `up/up`, PoE normal, expected version running), verify `pre` vs `post` LLDP/interfaces and safely advance.

### Phase 4 — Virtual Chassis (`EX4100` / `EX4400`)
1. Remove any conflicting ZTP preprovision groups; standardize `virtual-chassis preprovisioned` + `no-split-detection` + `commit synchronize`.
2. Use `configure exclusive` + `commit synchronize` for config edits; upgrade all VC members together, refresh OAM recovery snapshots on every FPC, and save rescue.

### Phase 5 — Fleet Hardening & Victory Lap Verification
1. Apply baseline hardening across upgraded access switches (dual DNS/NTP, timezone, J-Web & debug `traceoptions` removal, stray factory `irb.0` DHCP & `phone-home` removal, syslog rotation, `ssh root-login deny`, legal login banner, LLDP, `auto-snapshot`) — **leave `ssh key-exchange` unset on `23.4R2` to preserve OpenSSH 9.7 hybrid PQC (`sntrup761x25519-sha512`)**.
2. Run a full parallel **Victory Lap** across every upgraded switch: live `commit check`, `0` active alarms, OAM snapshot version parity, rescue config saved, free flash check, and fresh `.set.txt` + `.conf` backups.

### Phase 6 — Campus MDF Cores (`EX4600`: `17.3R3 → 20.4R3 → 21.4R3-S12.5`, One Core at a Time)
1. Confirm hub-and-spoke L3 routing (`tracert`) and run **1 canary core first**, keeping the jump-host's core dead last (or onsite with serial console attached).
2. Pre-check KVM host disk (`request app-engine host-cmd "df -h"`) and NTP clock (`show system uptime`); apply lockout-safe auth prep (`configure exclusive` + `commit confirmed 3`), strip J-Web/traceoptions, commit **`set protocols rstp bridge-priority 4k`** + `me0` alarm ignore + rescue save, and run `request system software delete jweb-ex-app` (zero reboot).
3. **Hop 1 (`20.4R3`):** Direct SCP `jinstall-host-ex-4600-20.4R3-*.tgz` to `/var/tmp/` (avoids `17.3R3`'s `443 MB` `/var` HTTP staging limit), verify MD5, run `request system software add /var/tmp/<pkg> force-host no-validate` → reboot (~10 min) → verify **both** `Junos:` and `JUNOS Host Software` match + `0` alarms + STP Root `4096` + uplinks `up/up` → delete Hop 1 tarball to restore `1.8 GB` free in `/var/tmp`.
4. **Hop 2 (`21.4R3-S12.5`):** Direct SCP `jinstall-host-ex-4600-21.4R3-S12.5-signed.tgz` to `/var/tmp/`, verify MD5, run `force-host no-validate` → reboot (~10 min) → verify lockstep `Junos:` + `JUNOS Host Software`, `commit check`, rescue save, clean `/var/tmp`, and save backups.

### Phase 7 — Monitor-Only Cloud Onboarding (Juniper Mist, Pilot Site First)
1. Store API token in an encrypted local store (Windows DPAPI / OS keyring — never plaintext on disk) and verify monitor-only safety gates across all sites (`no networktemplate_id`, `auto_upgrade=false`, `persist_config_on_device=true`).
2. Push `outbound-ssh` (`cmd_verify=False` for wrapped `ssh-rsa` lines), save rescue, verify `TCP/2200 ESTABLISHED`, match claimed inventory by **serial + MAC** (essential for Virtual Chassis), assign with `managed=false, disable_auto_config=true`, and verify `status: connected` (allowing ~2–3 min for JMA `TCP/443` WebSocket takeover on `23.4R2`).

### Phase 8 — Post-Engagement OPSEC Scrub & Handoff
1. Zero-overwrite shred temporary local/cloud credential files and encrypted API token files.
2. Scan shell command history and persistent environment variables for leaked secrets, and verify exported handoff archives contain zero credentials, API tokens, or password hashes.
3. Rotate/revoke temporary cloud API tokens, verify cloud Admin MFA/SSO, and hand off runbooks for any offline console recoveries and future managed-config migration.

---

## Field-Tested Playbook & Lessons Learned (50+ Switch Production Rollouts)

These generic operational guardrails come directly from multi-campus K–12 / enterprise EX3400, EX4100 VC, and EX4600 upgrade and Mist onboarding campaigns:

### 1. EX2300 / EX3400 (`18.x → 21.4R3 → 23.4R2`) Flash & OAM Snapshot Guardrails
- **Pre-Hop-1 Flash Cutoff (`~439 MB`):** Switches under ~439 MB free on `/.mount` can fail Hop 1 (`insufficient space for junos-runtime.tgz`) or boot with `/var` >90% full. Before Hop 1, clear `dhcp_logfile` (`clear log dhcp_logfile`), run `request system storage cleanup no-confirm`, and purge factory `previous` packages via root shell (`pkg setop rm previous; pkg delete old` — frees ~300 MB without touching the OAM recovery snapshot).
- **Orphaned `15.1X53` `/packages/db/` Dirs Block `23.4R2` Recovery Snapshots:** Even after `pkg delete old`, switches originally upgraded from factory `15.1X53` retain ~65 MB of unmounted `/packages/db/*15.1*` directories that cause `request system snapshot recovery` on `23.4R2` to fail with `mkuzip: No space left on device`. Verify `15.1` is neither mounted nor referenced in `/packages/sets/*`, remove the orphaned directories, **and unlink their dangling optional symlinks under `/packages/sets/active/optional/`** (otherwise `realpath` emits `No such file or directory` during `request system software add`).
- **Commit `me0` Alarm Ignore BEFORE Hop 1:** Switches on `18.1R3` with unplugged `me0` raise a new `Major: FPC Management0 Ethernet Link Down` alarm immediately upon booting `21.4R3`, halting post-upgrade alarm checks unless `set chassis alarm management-ethernet link-down ignore` is committed prior to Hop 1.
- **PoE AP / DECT Phone Settle Time:** Pass `--post-settle-seconds 360` (6 min) for classrooms/offices with PoE Wi-Fi APs or DECT VoIP bases; 60 seconds is often too short for APs to finish booting and re-advertising LLDP.
- **Map Your Controller Laptop First:** Before running a wave on the site hosting your jump laptop, locate your laptop's Ethernet and Wi-Fi MACs across switch MAC/LLDP tables and schedule that switch dead last (or patch into an already-upgraded peer switch).

### 2. EX4600 (`17.3R3 → 20.4R3 → 21.4R3-S12.5`) Host OS + Junos 2-Hop Cookbook
- **Inspect KVM Host First:** Run `request app-engine host-cmd "df -h"` and `request app-engine host-cmd "uname -a"` (verify `/junos` & `/var` headroom + NTP clock accuracy via `show system uptime` so package signing certs validate cleanly).
- **Delete Stale `jweb-ex-app` Before Hop 1:** Remove J-Web config (`delete system services web-management`), flash-wearing `dhcp-service traceoptions`, and `request system software delete jweb-ex-app` (zero reboot) before upgrading.
- **Avoid the `17.3` HTTP `/var` Staging Trap (`443 MB` Limit):** On `17.3R3`, `file copy http://... /var/tmp/<pkg>.tgz` downloads into the login user's staging directory on the `443 MB` `/var` partition first and aborts on `590+ MB` EX4600 bundles. Use **direct SCP** straight to `/var/tmp/` (`1.8 GB` free) and stage **one hop at a time** (keeps `1.2 GB` free in `/var/tmp` during unpack; delete Hop 1 tarball after reboot before SCPing Hop 2).
- **Mandatory `force-host no-validate`:** Always install with `request system software add /var/tmp/<jinstall-host-ex-4600-*.tgz> force-host no-validate`, then verify **both** `Junos:` **and** `JUNOS Host Software [...]` match in `show version` after the ~9–10 min Host OS + VM reboot. *(Note: Juniper `-limited` packages only remove data-plane IPsec/MACsec — SSH works at full strength, so a `-limited` intermediate hop is safe as a stepping stone to the full standard target release.)*
- **Fix Deterministic Core STP Root Priority:** Confirm `show spanning-tree bridge` — if access switches won Root at default `32768`, commit `set protocols rstp bridge-priority 4k` on every campus core.

### 3. Virtual Chassis (`EX4100` / `EX4400`) & Mist Cloud Onboarding Notes
- **VC Config Locking:** When `system commit synchronize` is enabled on a Virtual Chassis, use `configure exclusive` + `commit synchronize` (Junos `configure private` rejects `commit confirmed` on synced VCs). Always configure `virtual-chassis preprovisioned` + `no-split-detection` on 2-member VCs.
- **Mist VC Virtual MAC & JMA Transition:** Mist assigns a Virtual Chassis a virtual VC MAC (not `fpc0`'s physical MAC) — match inventory by **chassis serial number** as well as MAC. On `23.4R2`, after initial `outbound-ssh` (`TCP/2200`) claim, Mist installs the JMA WebSocket agent (`TCP/443`) and intentionally deactivates `outbound-ssh` (~2–3 min handshake before flipping `connected`).
- **Long `ssh-rsa` Keys & SSH Rate-Limit:** Use `cmd_verify=False` when pushing Mist's ~500-char `ssh-rsa` public key line (80-column terminal wrap breaks Netmiko echo verification), and add a short retry backoff after committing `system services ssh rate-limit 5` (which briefly restarts `sshd`).
- **Preserve Post-Quantum SSH on Junos `23.4R2` (`OpenSSH_9.7`):** `23.4R2` already negotiates hybrid post-quantum **`sntrup761x25519-sha512`** (OpenSSH hybrid PQC) as its #1 KEX algorithm by default, while Junos `23.4R2` CLI does not expose `sntrup761x25519-sha512` as a selectable CLI keyword yet (added in `25.4R1`). **Do NOT pin `system services ssh key-exchange` on `23.4R2`** or you will disable PQC — pin OpenSSH ETM `macs` (`hmac-sha2-512-etm`, `hmac-sha2-256-etm`, `umac-128-etm`) instead!

---

## References
- [Juniper Junos OS Documentation](https://www.juniper.net/documentation/product/us/en/junos-os/)
- [net-docu-crawler](https://github.com/leifdavisson/net-docu-crawler)
- [Netmiko](https://github.com/ktbyers/netmiko) · [Paramiko](https://github.com/paramiko/paramiko)
