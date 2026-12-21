#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-or-later
# Phase E brownfield Juniper Mist Wired Assurance campus adoption wrapper (monitoring-only safety).
# Supports runtime secret injection via `bw-env run "env/junos-switch-upgrader" -- ./adopt-campus-mist.sh ...`
# or interactive hidden token prompt when MIST_API_TOKEN is unset.

set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
SITE=""
HOSTS=()
MANIFEST="deliverables/site-inventory.json"
CREDS_FILE="credentials.json"
MIST_HOST_VAL="${MIST_HOST:-api.mist.com}"
ORG_ID_VAL="${MIST_ORG_ID:-}"
MIST_SITE_VAL=""
UNASSIGNED=0
SKIP_REACHABILITY=0
DRY_RUN_ONLY=0

usage() {
  cat <<'EOF'
Usage: ./adopt-campus-mist.sh --site <CAMPUS> [options]

Options:
  --site <CAMPUS>            Target campus code in manifest (repeatable --host also supported)
  --host <HOST_OR_IP>        Target specific switch hostname or IP (repeatable)
  --manifest <PATH>          Path to site-inventory.json (default: deliverables/site-inventory.json)
  --credentials-file <PATH>  Path to credentials.json (default: credentials.json)
  --mist-host <HOST>         Mist API cloud host (default: $MIST_HOST or api.mist.com)
  --org-id <UUID>            Mist Organization UUID (default: $MIST_ORG_ID or auto-resolved)
  --mist-site <NAME_OR_ID>   Explicit Mist Site name or UUID (auto-mapped from --site if omitted)
  --unassigned               Adopt into Mist Org Inventory unassigned
  --skip-reachability-check  Skip switch-side DNS + TCP/2200 reachability pre-check
  --dry-run-only             Run Stage 1 safety + reachability + commit-check dry-run only
  -h, --help                 Show this help text
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --site) SITE="$2"; shift 2 ;;
    --host) HOSTS+=("$2"); shift 2 ;;
    --manifest) MANIFEST="$2"; shift 2 ;;
    --credentials-file) CREDS_FILE="$2"; shift 2 ;;
    --mist-host) MIST_HOST_VAL="$2"; shift 2 ;;
    --org-id) ORG_ID_VAL="$2"; shift 2 ;;
    --mist-site) MIST_SITE_VAL="$2"; shift 2 ;;
    --unassigned) UNASSIGNED=1; shift ;;
    --skip-reachability-check) SKIP_REACHABILITY=1; shift ;;
    --dry-run-only) DRY_RUN_ONLY=1; shift ;;
    -h|--help) usage; exit 0 ;;
    *) echo "Unknown argument: $1" >&2; usage >&2; exit 2 ;;
  esac
done

if [[ -z "$SITE" && ${#HOSTS[@]} -eq 0 ]]; then
  echo "Error: Specify --site <CAMPUS> and/or --host <SWITCH> so you adopt one wave at a time." >&2
  exit 1
fi

resolve_path() {
  local cand="$1"
  if [[ "$cand" = /* ]]; then
    printf '%s\n' "$cand"
  elif [[ -e "$PWD/$cand" ]]; then
    printf '%s\n' "$PWD/$cand"
  else
    printf '%s\n' "$REPO_ROOT/$cand"
  fi
}

MANIFEST_PATH="$(resolve_path "$MANIFEST")"
CREDS_PATH="$(resolve_path "$CREDS_FILE")"

[[ -f "$MANIFEST_PATH" ]] || { echo "Error: Manifest not found: $MANIFEST_PATH" >&2; exit 1; }
[[ -f "$CREDS_PATH" ]] || { echo "Error: Credentials file not found: $CREDS_PATH" >&2; exit 1; }

if [[ -x "$REPO_ROOT/.venv/bin/python" ]]; then
  PYTHON_BIN="$REPO_ROOT/.venv/bin/python"
elif command -v python3 >/dev/null 2>&1; then
  PYTHON_BIN="$(command -v python3)"
else
  echo "Error: python3 not found." >&2
  exit 1
fi

TOKEN_VAL="${MIST_API_TOKEN:-}"
if [[ -z "$TOKEN_VAL" ]]; then
  read -rsp "Enter scoped Juniper Mist API Token: " TOKEN_VAL
  echo >&2
fi
if [[ -z "$TOKEN_VAL" ]]; then
  echo "Error: Mist API token cannot be empty." >&2
  exit 1
fi

CMD_ARGS=(
  -m junos_upgrader.cli adopt-mist
  --manifest "$MANIFEST_PATH"
  --credentials-file "$CREDS_PATH"
  --mist-host "$MIST_HOST_VAL"
  --mist-token-stdin
)
[[ -n "$SITE" ]] && CMD_ARGS+=(--site "$SITE")
for h in "${HOSTS[@]}"; do
  [[ -n "$h" ]] && CMD_ARGS+=(--host "$h")
done
[[ -n "$ORG_ID_VAL" ]] && CMD_ARGS+=(--org-id "$ORG_ID_VAL")
[[ -n "$MIST_SITE_VAL" ]] && CMD_ARGS+=(--mist-site "$MIST_SITE_VAL")
[[ "$UNASSIGNED" -eq 1 ]] && CMD_ARGS+=(--unassigned)
[[ "$SKIP_REACHABILITY" -eq 1 ]] && CMD_ARGS+=(--skip-reachability-check)

echo "[Stage 1/2] Running Mist monitoring-only check, switch TCP/2200 probe & commit-check DRY-RUN..."
printf '%s\n' "$TOKEN_VAL" | "$PYTHON_BIN" "${CMD_ARGS[@]}" --dry-run

if [[ "$DRY_RUN_ONLY" -eq 1 ]]; then
  echo "[Stage 2/2 SKIPPED] --dry-run-only specified; zero persistent changes made."
  unset TOKEN_VAL
  exit 0
fi

echo "[Stage 2/2] Committing Mist outbound-ssh stanzas & verifying TCP/2200 session ESTABLISHED..."
printf '%s\n' "$TOKEN_VAL" | "$PYTHON_BIN" "${CMD_ARGS[@]}"
unset TOKEN_VAL
echo "[Stage 2/2 PASS] Phase E Mist Wired Assurance adoption completed."
