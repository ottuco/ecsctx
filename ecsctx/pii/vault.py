"""Vault AppRole keyset provider.

Authenticates to HashiCorp Vault using AppRole and fetches PII keysets
from KV v2 secrets. Caches keysets in memory. Once they are cached, every
refresh runs on a background thread, so no caller waits for Vault, and a
failed refresh keeps the cache. The logging path (``token_keyset_if_ready``)
never waits at all, not even for the first load: it runs in the background
and is retried, at most once per FAILURE_BACKOFF_SECONDS, on the next
masked value, until it succeeds. Direct callers (``get_token_keyset``,
``get_reveal_keyset``) wait for the first load and see its error.
"""

from __future__ import annotations

import json
import logging
import ssl
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from typing import NamedTuple

from ecsctx.pii.keyset import Keyset, parse_keyset

logger = logging.getLogger(__name__)

# Plain http is accepted only for a Vault on this machine (local development).
_LOCAL_HOSTS = frozenset({"localhost", "127.0.0.1", "::1"})

# How long after a failed refresh the next one is tried. Independent of
# refresh_seconds, so PII_REFRESH_SECONDS=0 cannot turn a Vault outage into a
# refresh (and a warning) on every masked value.
FAILURE_BACKOFF_SECONDS = 30.0


class _Keysets(NamedTuple):
    """Both keysets from one refresh, swapped in as one object.

    A refresh that fetched the token keyset and then failed on the reveal
    keyset commits nothing, so the two never come from different refreshes.
    """

    token: Keyset
    reveal: Keyset | None


def _check_vault_addr(vault_addr: str) -> None:
    """Refuse a Vault address that would send credentials in clear.

    The AppRole role_id and secret_id, and later the Vault token, travel to
    this address, so it must be https. Plain http is allowed only for
    localhost, and any other scheme (``file:``, ``ftp:``) is refused, as
    ``urlopen`` would follow it.
    """
    parts = urllib.parse.urlsplit(vault_addr)
    scheme = parts.scheme.lower()
    host = parts.hostname or ""
    if scheme == "https" and host:
        return
    if scheme == "http" and host in _LOCAL_HOSTS:
        return
    # Name only the scheme and host: the address may carry user info.
    raise ValueError(
        "The Vault address (PII_VAULT_ADDR) must be an https:// URL (http:// is allowed only for "
        f"localhost), got scheme {scheme or '(none)'!r} and host {host or '(none)'!r}."
    )


class VaultKeysetProvider:
    """Fetches keysets from Vault KV v2 via AppRole authentication.

    Args:
        vault_addr: Vault server URL (e.g. "https://vault.example.com").
            Must be https; http is accepted only for localhost, 127.0.0.1
            or ::1. Anything else raises ``ValueError``.
        role_id_path: File path containing the AppRole role_id.
        secret_id_path: File path containing the AppRole secret_id.
        token_keyset_mount_path: Vault KV path for token keyset
            (e.g. "secret/data/platform/pii/token-keyset").
        reveal_keyset_mount_path: Vault KV path for reveal keyset, or None
            for tokenize-only access.
        cacert_path: Path to CA certificate for Vault TLS, or None for
            system default trust store.
        env: Environment name for HMAC/AAD context.
        access_mode: "tokenize" or "full".
        refresh_seconds: How often to re-fetch keysets from Vault; 0 means
            continuously. A failed refresh is retried after
            FAILURE_BACKOFF_SECONDS instead.
        timeout: HTTP request timeout in seconds for Vault calls.
    """

    def __init__(
        self,
        *,
        vault_addr: str,
        role_id_path: str,
        secret_id_path: str,
        token_keyset_mount_path: str,
        reveal_keyset_mount_path: str | None = None,
        cacert_path: str | None = None,
        env: str,
        access_mode: str = "tokenize",
        refresh_seconds: float = 300.0,
        timeout: float = 10.0,
    ) -> None:
        _check_vault_addr(vault_addr)
        self._vault_addr = vault_addr.rstrip("/")
        self._role_id_path = role_id_path
        self._secret_id_path = secret_id_path
        self._token_keyset_mount_path = token_keyset_mount_path
        self._reveal_keyset_mount_path = reveal_keyset_mount_path
        self._env = env
        self._access_mode = access_mode
        self._refresh_seconds = refresh_seconds
        self._timeout = timeout

        # SSL context
        self._ssl_context: ssl.SSLContext | None = None
        if cacert_path:
            self._ssl_context = ssl.create_default_context(cafile=cacert_path)

        # Vault token state
        self._vault_token: str | None = None
        self._vault_token_expiry: float = 0.0

        # Cached keysets, read without the lock: one attribute, swapped whole.
        self._keysets: _Keysets | None = None
        # time.monotonic() before which no refresh is tried: refresh_seconds
        # after a success, FAILURE_BACKOFF_SECONDS after a failure.
        self._next_try: float = 0.0
        self._refresher: threading.Thread | None = None

        # Held across Vault I/O only for a blocking first load (a direct
        # caller, when no keyset exists and it must wait anyway). Never held
        # while logging: a log record is masked, masking tokenizes, and
        # tokenizing comes back here.
        self._lock = threading.Lock()

    @property
    def env(self) -> str:
        return self._env

    @property
    def access_mode(self) -> str:
        return self._access_mode

    def _read_file(self, path: str) -> str:
        """Read and strip a credential file."""
        with open(path) as f:
            return f.read().strip()

    def _vault_request(
        self,
        method: str,
        path: str,
        data: dict | None = None,
        token: str | None = None,
    ) -> dict:
        """Make an HTTP request to Vault and return parsed JSON."""
        url = f"{self._vault_addr}/v1/{path}"
        body = json.dumps(data).encode() if data else None
        req = urllib.request.Request(
            url,
            data=body,
            method=method,
            headers={"Content-Type": "application/json"},
        )
        if token:
            req.add_header("X-Vault-Token", token)

        response = urllib.request.urlopen(
            req, timeout=self._timeout, context=self._ssl_context
        )
        return json.loads(response.read().decode())

    def _authenticate(self) -> None:
        """Authenticate to Vault via AppRole and cache the token."""
        role_id = self._read_file(self._role_id_path)
        secret_id = self._read_file(self._secret_id_path)

        result = self._vault_request(
            "POST",
            "auth/approle/login",
            data={"role_id": role_id, "secret_id": secret_id},
        )

        auth = result["auth"]
        self._vault_token = auth["client_token"]
        lease_duration = auth.get("lease_duration", 3600)
        # Renew 60s before expiry to avoid using an expired token
        self._vault_token_expiry = time.monotonic() + max(lease_duration - 60, 60)

    def _fetch_keyset(self, mount_path: str) -> Keyset:
        """Fetch a keyset from Vault KV v2."""
        result = self._vault_request("GET", mount_path, token=self._vault_token)
        keyset_json = result["data"]["data"]["keyset"]
        return parse_keyset(keyset_json)

    def _is_token_expired(self) -> bool:
        return (
            self._vault_token is None
            or time.monotonic() >= self._vault_token_expiry
        )

    def _fetch_keysets(self) -> _Keysets:
        """Authenticate if needed and fetch both keysets. Mutates no cache."""
        if self._is_token_expired():
            self._authenticate()
        token = self._fetch_keyset(self._token_keyset_mount_path)
        reveal = None
        if self._access_mode == "full" and self._reveal_keyset_mount_path:
            reveal = self._fetch_keyset(self._reveal_keyset_mount_path)
        return _Keysets(token, reveal)

    def refresh_if_needed(self) -> None:
        """Re-authenticate and re-fetch keysets if stale.

        At startup (no keysets loaded yet) the caller waits for the fetch,
        and a failure propagates; FAILURE_BACKOFF_SECONDS does not apply, as
        this caller has no cache to fall back on. After that, a stale caller
        starts one background refresh and returns at once with the cached
        keysets; a failed refresh is logged and the last-good keysets are kept.
        """
        if self._keysets is None:
            self._load_first_keysets()
        elif time.monotonic() >= self._next_try:
            self._start_background_refresh()

    def token_keyset_if_ready(self) -> Keyset | None:
        """Return the cached token keyset, or None until the first load succeeds.

        Never waits for Vault and never raises for a Vault reason: a stale or
        missing keyset starts a background load, and the caller (a log record
        being masked) writes a label until it lands.
        """
        keysets = self._keysets
        if time.monotonic() >= self._next_try:
            self._start_background_refresh()
        return keysets.token if keysets is not None else None

    def _load_first_keysets(self) -> None:
        # Nothing is cached, so there is nothing to give a caller but the
        # fetch's result: callers queue on the lock, and nothing in the fetch
        # logs while it is held. A background first load may be in flight too
        # (it does not take the lock while it fetches): both fetch, and the
        # atomic swap of _keysets keeps the cache consistent.
        with self._lock:
            if self._keysets is not None:
                return
            self._keysets = self._fetch_keysets()
            self._next_try = time.monotonic() + self._refresh_seconds

    def _start_background_refresh(self) -> None:
        # Never blocks: a caller that finds the lock taken, or a refresh
        # already running, keeps the cached keysets. is_alive() rather than a
        # flag: in a forked child the parent's refresher reads as not alive,
        # so the child starts its own instead of waiting for one that is gone.
        if not self._lock.acquire(blocking=False):
            return
        try:
            # The refresher first: one that has finished has already written
            # its _next_try, so reading _next_try after it sees that value.
            if self._refresher is not None and self._refresher.is_alive():
                return
            if time.monotonic() < self._next_try:
                return
            refresher = threading.Thread(
                target=self._refresh_in_background,
                name="ecsctx-vault-keyset-refresh",
                daemon=True,
            )
            try:
                refresher.start()
            except RuntimeError:
                # No thread to be had (the process is out of them, or the
                # interpreter is shutting down): callers keep the cached
                # keysets, or the label while none is loaded, and a later
                # call tries again.
                return
            self._refresher = refresher
        finally:
            self._lock.release()

    def _refresh_in_background(self) -> None:
        try:
            keysets = self._fetch_keysets()
        except Exception as err:
            # Set before the log call, so the next try is already scheduled
            # the moment this thread ends. (Masking the warning tokenizes and
            # comes back here; while this thread is alive, the is_alive()
            # check in _start_background_refresh is what turns that away.)
            self._next_try = time.monotonic() + FAILURE_BACKOFF_SECONDS
            if self._keysets is None:
                logger.warning(
                    "Vault keyset load failed; masking writes labels until it loads",
                    exc_info=err,
                )
            else:
                logger.warning(
                    "Vault keyset refresh failed, using cached keysets",
                    exc_info=err,
                )
            return
        self._keysets = keysets
        self._next_try = time.monotonic() + self._refresh_seconds

    def get_token_keyset(self) -> Keyset:
        self.refresh_if_needed()
        keysets = self._keysets
        if keysets is None:
            raise RuntimeError("Token keyset not loaded from Vault.")
        return keysets.token

    def get_reveal_keyset(self) -> Keyset:
        if self._access_mode == "tokenize":
            from ecsctx.pii import PIIAccessDeniedError  # noqa: PLC0415 - Delayed import to prevent circular dependency with ecsctx.pii.__init__

            raise PIIAccessDeniedError(
                "Reveal keyset not available. "
                "Set PII_ACCESS=full to enable reveal operations."
            )
        self.refresh_if_needed()
        keysets = self._keysets
        if keysets is None or keysets.reveal is None:
            raise RuntimeError("Reveal keyset not loaded from Vault.")
        return keysets.reveal
