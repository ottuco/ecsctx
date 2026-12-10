"""Abstract keyset provider interface for PII operations."""

from abc import ABC, abstractmethod

from ecsctx.pii.keyset import Keyset


class KeysetProvider(ABC):
    """Base class for keyset providers.

    Providers fetch and cache token/reveal keysets from a backing store
    (mounted files, Vault, etc.) and enforce access mode restrictions.
    """

    @property
    @abstractmethod
    def env(self) -> str:
        """Environment name (e.g. 'dev', 'prod') used in HMAC/AAD context."""
        ...

    @property
    @abstractmethod
    def access_mode(self) -> str:
        """Return 'tokenize' or 'full'."""
        ...

    @abstractmethod
    def get_token_keyset(self) -> Keyset:
        """Return the current token keyset, refreshing if stale.

        Called while a log record is being masked: an implementation must
        never hold a lock while it logs (the log call masks, and masking
        comes back here), and once it has a keyset it should not make the
        caller wait on another thread's I/O. A stale keyset may be returned
        while a refresh runs elsewhere (the Vault provider does).
        """
        ...

    def token_keyset_if_ready(self) -> Keyset | None:
        """The non-blocking variant of ``get_token_keyset`` the logging path uses.

        Return None when no keyset is loaded yet, rather than wait on another
        thread's I/O. The default suits a provider that reads locally.
        """
        return self.get_token_keyset()

    @abstractmethod
    def get_reveal_keyset(self) -> Keyset:
        """Return the current reveal keyset, refreshing if stale.

        Raises PIIAccessDeniedError if access_mode is 'tokenize'.
        """
        ...

    @abstractmethod
    def refresh_if_needed(self) -> None:
        """Check and reload keysets if stale. Called lazily."""
        ...
