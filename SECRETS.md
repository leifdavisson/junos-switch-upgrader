# Secrets & Operational OPSEC Guide (`junos-switch-upgrader`)

Licensed under **GNU AGPLv3** ([LICENSE](LICENSE)).

## 1. Secret Storage Policy (Bitwarden / `bw-env`)

Never commit or store plaintext passwords, private keys, or operational site inventories inside the git repository working tree.

- **Vault Item Path**: `env/junos-switch-upgrader`
- **Inspect Configured Keys**:
  ```bash
  bw-env keys "env/junos-switch-upgrader"
  ```
- **Supported Environment Variables**:
  - `JUNOS_PASSWORD` — Primary SSH password injected into process memory at runtime
  - `JUNOS_FALLBACK_PASSWORD` — Local fallback `super-user` password used by `precheck --fix --create-fallback-user`
  - `JUNOS_UPGRADER_HOME` — External operational workspace directory (keeps all inventories, switch configs, and evidence outside the git repository)
  - `MIST_API_TOKEN` — Scoped Juniper Mist Organization API token used by Phase E `adopt-mist` (never passed on CLI arguments or saved to disk)
  - `MIST_HOST` — Optional Mist regional API endpoint (defaults to `api.mist.com`; e.g., `api.gc1.mist.com`, `api.ac2.mist.com`, `api.eu.mist.com`)
  - `MIST_ORG_ID` — Optional Mist Organization UUID (auto-resolved via `/api/v1/self` when the token belongs to a single org)

## 2. Runtime Execution From an External Operational Directory

Keep live site runs in a restricted operational directory (`chmod 700` on Linux/macOS, or an unsynced local folder outside OneDrive on Windows):

```bash
mkdir -p ~/Ops-Runs/junos-switch-upgrader/deliverables
chmod 700 ~/Ops-Runs/junos-switch-upgrader
cd ~/Ops-Runs/junos-switch-upgrader

# Run read-only precheck with secrets injected strictly into child process memory
bw-env run "env/junos-switch-upgrader" -- \
  junos-upgrader precheck \
  --manifest deliverables/site-inventory.json \
  --username netops_local

# Phase E: Adopt a campus into Juniper Mist Wired Assurance (monitoring-only safety check + TCP/2200 verify)
bw-env run "env/junos-switch-upgrader" -- \
  junos-upgrader adopt-mist \
  --manifest deliverables/site-inventory.json \
  --site CAMPUS_A \
  --username netops_local
```

When multi-credential fallback is required (for example, legacy AAA credential + local break-glass `super-user` during a campus auth migration), store `credentials.json` inside the restricted operational folder with `chmod 600` permissions rather than inside the git repository directory.
