#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-or-later
# Safe 3-step business-hours campus authentication cutover wrapper (RADIUS -> Local Super-User).
#
# Usage:
#   ./prepare-campus-auth.sh --site CAMPUS_A --fallback-user netops_local \
#     --manifest deliverables/site-inventory.json [--remove-radius]

set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
SITE=""
HOSTS=()
FALLBACK_USER="netops_local"
MANIFEST="deliverables/site-inventory.json"
CREDENTIALS_FILE="credentials.json"
RELEASES=""
FALLBACK_SSH_KEY=""
PURGE_PREVIOUS_PKG=0
REMOVE_RADIUS=0

usage() {
  cat <<'EOF'
Usage: ./prepare-campus-auth.sh [options]

Options:
  --site <SITE>               Target site/campus code (required unless --host is set)
  --host <HOST>               Target switch hostname or IP (repeatable)
  --fallback-user <USER>      Non-root local super-user to create & verify (default: netops_local)
  --manifest <PATH>           Inventory manifest path (default: deliverables/site-inventory.json)
  --credentials-file <PATH>   Existing credentials JSON for Step 1 (default: credentials.json)
  --releases <PATH>           Optional release catalog YAML override
  --fallback-ssh-key <PATH>   Optional SSH public key (.pub) to install alongside password
  --purge-previous-pkg        Also purge /packages/sets/previous if /.mount < floor (requires root)
  --remove-radius             Execute Step 3 (remove system radius-server & enforce root-login deny)
  -h, --help                  Show this help message
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --site) SITE="${2:-}"; shift 2 ;;
    --host) HOSTS+=("${2:-}"); shift 2 ;;
    --fallback-user) FALLBACK_USER="${2:-}"; shift 2 ;;
    --manifest) MANIFEST="${2:-}"; shift 2 ;;
    --credentials-file) CREDENTIALS_FILE="${2:-}"; shift 2 ;;
    --releases) RELEASES="${2:-}"; shift 2 ;;
    --fallback-ssh-key) FALLBACK_SSH_KEY="${2:-}"; shift 2 ;;
    --purge-previous-pkg) PURGE_PREVIOUS_PKG=1; shift ;;
    --remove-radius) REMOVE_RADIUS=1; shift ;;
    -h|--help) usage; exit 0 ;;
    *) echo "ERROR: Unknown argument: $1" >&2; usage >&2; exit 2 ;;
  esac
done

if [[ -z "$SITE" && ${#HOSTS[@]} -eq 0 ]]; then
  echo "ERROR: Specify --site <CAMPUS> and/or --host <SWITCH> so you target one wave at a time." >&2
  exit 1
fi

if [[ "${FALLBACK_USER,,}" == "root" ]]; then
  echo "ERROR: --fallback-user must be a dedicated non-root super-user (e.g. netops_local), not 'root'." >&2
  exit 1
fi

if [[ -x "${REPO_ROOT}/.venv/bin/python" ]]; then
  PYTHON_EXE="${REPO_ROOT}/.venv/bin/python"
elif command -v python3 >/dev/null 2>&1; then
  PYTHON_EXE="$(command -v python3)"
else
  echo "ERROR: python3 not found." >&2
  exit 1
fi

resolve_input_path() {
  local candidate="$1"
  if [[ "$candidate" = /* ]]; then
    printf '%s\n' "$candidate"
  elif [[ -e "${PWD}/${candidate}" ]]; then
    printf '%s\n' "${PWD}/${candidate}"
  else
    printf '%s\n' "${REPO_ROOT}/${candidate}"
  fi
}

MANIFEST="$(resolve_input_path "$MANIFEST")"
CREDENTIALS_FILE="$(resolve_input_path "$CREDENTIALS_FILE")"

[[ -f "$MANIFEST" ]] || { echo "ERROR: Manifest not found: $MANIFEST" >&2; exit 1; }
[[ -f "$CREDENTIALS_FILE" ]] || { echo "ERROR: Credentials file not found: $CREDENTIALS_FILE" >&2; exit 1; }

FILTER_ARGS=()
[[ -n "$SITE" ]] && FILTER_ARGS+=(--site "$SITE")
for h in "${HOSTS[@]}"; do
  [[ -n "$h" ]] && FILTER_ARGS+=(--host "$h")
done

RELEASES_ARGS=()
if [[ -n "$RELEASES" ]]; then
  RELEASES="$(resolve_input_path "$RELEASES")"
  [[ -f "$RELEASES" ]] || { echo "ERROR: Releases catalog not found: $RELEASES" >&2; exit 1; }
  RELEASES_ARGS+=(--releases "$RELEASES")
fi

cleanup() {
  unset JUNOS_PASSWORD PW1 PW2
}
trap cleanup EXIT

echo ""
echo "======================================================================"
echo "  Junos Safe 3-Step Campus Authentication Prep (Zero Reboots)"
echo "======================================================================"
echo "  Manifest       : ${MANIFEST}"
[[ -n "$SITE" ]] && echo "  Target Site    : ${SITE}"
[[ ${#HOSTS[@]} -gt 0 ]] && echo "  Target Host(s) : ${HOSTS[*]}"
echo "  Local Admin    : ${FALLBACK_USER} (class super-user)"
if [[ "$REMOVE_RADIUS" -eq 1 ]]; then
  echo "  Step 3 Cutover : ENABLED (remove RADIUS + ssh root-login deny after Step 2 proof)"
else
  echo "  Step 3 Cutover : SKIPPED (add & prove ${FALLBACK_USER} only; pass --remove-radius to cut over)"
fi
echo ""

read -r -s -p "Enter password for local super-user '${FALLBACK_USER}': " PW1; echo
read -r -s -p "Confirm password for local super-user '${FALLBACK_USER}': " PW2; echo

if [[ -z "$PW1" || "$PW1" != "$PW2" ]]; then
  echo "ERROR: Passwords did not match or were empty. Aborting before touching any switch." >&2
  exit 1
fi
unset PW2

echo ""
echo "[Step 1/3] Adding '${FALLBACK_USER}' via existing credentials (RADIUS left intact)..."
STEP1_ARGS=(
  -m junos_upgrader.cli precheck
  --manifest "$MANIFEST"
  --credentials-file "$CREDENTIALS_FILE"
  --fix
  --create-fallback-user "$FALLBACK_USER"
  --fallback-password-stdin
  --yes
  "${RELEASES_ARGS[@]}"
  "${FILTER_ARGS[@]}"
)
[[ -n "$FALLBACK_SSH_KEY" ]] && STEP1_ARGS+=(--fallback-ssh-key "$FALLBACK_SSH_KEY")
[[ "$PURGE_PREVIOUS_PKG" -eq 1 ]] && STEP1_ARGS+=(--purge-previous-pkg)

printf '%s\n' "$PW1" | "$PYTHON_EXE" "${STEP1_ARGS[@]}"
echo "[Step 1/3 PASS] '${FALLBACK_USER}' provisioned and rescue configs saved."

echo ""
echo "[Step 2/3] Proving fresh SSH login using ONLY '${FALLBACK_USER}' (credentials.json bypassed)..."
export JUNOS_PASSWORD="$PW1"
"$PYTHON_EXE" -m junos_upgrader.cli precheck \
  --manifest "$MANIFEST" \
  --username "$FALLBACK_USER" \
  "${RELEASES_ARGS[@]}" \
  "${FILTER_ARGS[@]}"
echo "[Step 2/3 PASS] Every targeted switch authenticated a brand-new SSH session as '${FALLBACK_USER}'."

if [[ "$REMOVE_RADIUS" -eq 0 ]]; then
  echo ""
  echo "[Step 3/3 SKIPPED] Pass --remove-radius when ready to delete system radius-server and enforce ssh root-login deny."
  echo "REMINDER: Add '${FALLBACK_USER}' to Bitwarden and credentials.json before running stage/upgrade."
  exit 0
fi

HARDEN_ARGS=(
  -m junos_upgrader.cli harden
  --manifest "$MANIFEST"
  --username "$FALLBACK_USER"
  --remove-radius
  --harden-ssh
  --no-clean-debug-traceoptions
  --no-syslog-archive
  --no-auto-snapshot
  --no-enable-lldp
  --save-rescue
  "${FILTER_ARGS[@]}"
)

echo ""
echo "[Step 3a/3] Running 'commit check' dry-run for RADIUS removal & SSH root-login deny..."
"$PYTHON_EXE" "${HARDEN_ARGS[@]}" --dry-run

echo ""
echo "[Step 3b/3] Committing RADIUS removal via 'commit confirmed 3' + live fresh-SSH verification..."
"$PYTHON_EXE" "${HARDEN_ARGS[@]}"

echo ""
echo "======================================================================"
echo "  SUCCESS: All 3 steps passed. Local super-user '${FALLBACK_USER}' is"
echo "  verified live, RADIUS is removed, and rescue configs are updated."
echo "======================================================================"
