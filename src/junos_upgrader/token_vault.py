# SPDX-License-Identifier: AGPL-3.0-or-later
"""Cross-platform encrypted secret vault helper (OS keyring with strict in-memory access)."""

from __future__ import annotations

DEFAULT_SERVICE_NAME = "junos-switch-upgrader"


def _load_keyring():
    try:
        import keyring  # type: ignore[import-not-found]
    except ImportError as exc:
        raise RuntimeError(
            "OS keyring backend not installed. Install with "
            "`pip install 'junos-switch-upgrader[vault]'` or supply the token via "
            "`--mist-token-stdin` / `MIST_API_TOKEN`."
        ) from exc
    return keyring


def store_secret(account: str, secret: str, *, service: str = DEFAULT_SERVICE_NAME) -> None:
    """Persist a secret in the OS keyring without writing plaintext files."""
    clean_account = account.strip()
    clean_secret = secret.strip()
    if not clean_account or not clean_secret:
        raise ValueError("Vault account and secret must both be non-empty.")
    if any(ch in clean_secret for ch in ("\r", "\n", "\x00")):
        raise ValueError("Secret must be a single-line string.")
    kr = _load_keyring()
    kr.set_password(service, clean_account, clean_secret)


def load_secret(account: str, *, service: str = DEFAULT_SERVICE_NAME) -> str | None:
    """Retrieve a secret from the OS keyring strictly in memory (returns None if missing)."""
    clean_account = account.strip()
    if not clean_account:
        raise ValueError("Vault account must not be empty.")
    kr = _load_keyring()
    return kr.get_password(service, clean_account)


def delete_secret(account: str, *, service: str = DEFAULT_SERVICE_NAME) -> None:
    """Delete a stored secret from the OS keyring."""
    clean_account = account.strip()
    if not clean_account:
        raise ValueError("Vault account must not be empty.")
    kr = _load_keyring()
    kr.delete_password(service, clean_account)
