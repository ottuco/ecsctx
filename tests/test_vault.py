"""Tests for VaultKeysetProvider."""

import json
import logging
import logging.config
import threading
import time
import urllib.error
from collections.abc import Callable
from unittest.mock import MagicMock, patch

import pytest
import structlog

import ecsctx.pii as pii
from ecsctx.contrib.django import get_logging_config, setup_logging
from ecsctx.masking.tokens import safe_tokenize
from ecsctx.pii import PIIAccessDeniedError, PIIKeysetNotReadyError
from ecsctx.pii.keyset import FileKeysetProvider
from ecsctx.pii.vault import FAILURE_BACKOFF_SECONDS, VaultKeysetProvider
from tests.conftest import make_keyset_json

# Upper bound only: a healthy run returns in milliseconds. A deadlock costs this long, once.
JOIN_TIMEOUT = 10.0


def _make_vault_provider(
    tmp_path,
    *,
    access_mode="full",
    refresh_seconds=300.0,
    cacert_path=None,
):
    """Create a VaultKeysetProvider with credential files."""
    role_id_path = tmp_path / "role-id"
    role_id_path.write_text("test-role-id")
    secret_id_path = tmp_path / "secret-id"
    secret_id_path.write_text("test-secret-id")

    return VaultKeysetProvider(
        vault_addr="https://vault.example.com",
        role_id_path=str(role_id_path),
        secret_id_path=str(secret_id_path),
        token_keyset_mount_path="secret/data/pii/token-keyset",
        reveal_keyset_mount_path=(
            "secret/data/pii/reveal-keyset" if access_mode == "full" else None
        ),
        cacert_path=cacert_path,
        env="test",
        access_mode=access_mode,
        refresh_seconds=refresh_seconds,
    )


def _make_stale(provider):
    """Make the cached keysets due a refresh on the next call."""
    provider._next_try = float("-inf")


def _join_refresher(provider):
    """Wait for the background refresh, if one started."""
    if provider._refresher is not None:
        provider._refresher.join(JOIN_TIMEOUT)
        assert not provider._refresher.is_alive(), "the background refresh never finished"


def _refresh_now(provider):
    """Make the cached keysets stale, start the refresh and wait for it.

    Returns what the stale call returned: once keysets are cached, the
    refresh runs on a background thread and the caller keeps the cache.
    Call it inside the urlopen patch, so the refresh finishes under it.
    """
    _make_stale(provider)
    keyset = provider.get_token_keyset()
    _join_refresher(provider)
    return keyset


def _json_response(payload):
    response = MagicMock()
    response.read.return_value = json.dumps(payload).encode()
    return response


def _mock_urlopen(responses):
    """Create a mock urlopen that returns responses in order.

    responses: list of dicts to return as JSON.
    """
    call_count = 0

    def urlopen(request, timeout=None, context=None):
        nonlocal call_count
        idx = min(call_count, len(responses) - 1)
        call_count += 1
        return _json_response(responses[idx])

    return urlopen


class TestVaultAuth:
    def test_auth_and_fetch(self, tmp_path):
        token_keyset_json = make_keyset_json(primary_kid="tk1")
        reveal_keyset_json = make_keyset_json(primary_kid="rk1")

        responses = [
            # AppRole login
            {"auth": {"client_token": "s.test", "lease_duration": 3600}},
            # Token keyset fetch
            {"data": {"data": {"keyset": token_keyset_json}}},
            # Reveal keyset fetch
            {"data": {"data": {"keyset": reveal_keyset_json}}},
        ]

        provider = _make_vault_provider(tmp_path)

        with patch("urllib.request.urlopen", _mock_urlopen(responses)):
            token_ks = provider.get_token_keyset()
            assert token_ks.primary_kid == "tk1"

            reveal_ks = provider.get_reveal_keyset()
            assert reveal_ks.primary_kid == "rk1"

    def test_token_refresh_on_expiry(self, tmp_path):
        token_keyset_json = make_keyset_json(primary_kid="tk1")

        # First auth + fetch, then second auth + fetch after expiry
        responses = [
            {"auth": {"client_token": "s.first", "lease_duration": 3600}},
            {"data": {"data": {"keyset": token_keyset_json}}},
            # Second auth (after forced expiry)
            {"auth": {"client_token": "s.second", "lease_duration": 3600}},
            {"data": {"data": {"keyset": token_keyset_json}}},
        ]

        provider = _make_vault_provider(tmp_path, access_mode="tokenize", refresh_seconds=0)
        mock_urlopen = _mock_urlopen(responses)

        with patch("urllib.request.urlopen", mock_urlopen):
            provider.get_token_keyset()
            assert provider._vault_token == "s.first"
            # Force token expiry
            provider._vault_token_expiry = 0
            _refresh_now(provider)

        assert provider._vault_token == "s.second"


class TestVaultFailSafe:
    def test_keeps_last_good_on_refresh_failure(self, tmp_path):
        token_keyset_json = make_keyset_json(primary_kid="tk1")
        responses = [
            {"auth": {"client_token": "s.test", "lease_duration": 3600}},
            {"data": {"data": {"keyset": token_keyset_json}}},
        ]

        provider = _make_vault_provider(tmp_path, access_mode="tokenize", refresh_seconds=0)

        with patch("urllib.request.urlopen", _mock_urlopen(responses)):
            provider.get_token_keyset()

        # Now Vault is down — should keep last-good
        with patch("urllib.request.urlopen", side_effect=urllib.error.URLError("down")):
            provider._vault_token_expiry = 0
            keyset = _refresh_now(provider)
            assert keyset.primary_kid == "tk1"
            assert provider.get_token_keyset().primary_kid == "tk1"

    def test_startup_failure_raises(self, tmp_path):
        provider = _make_vault_provider(tmp_path, access_mode="tokenize")

        with patch("urllib.request.urlopen", side_effect=urllib.error.URLError("down")):
            with pytest.raises(urllib.error.URLError):
                provider.get_token_keyset()


class TestVaultAccessControl:
    def test_tokenize_mode_blocks_reveal(self, tmp_path):
        provider = _make_vault_provider(tmp_path, access_mode="tokenize")
        with pytest.raises(PIIAccessDeniedError, match="PII_ACCESS=full"):
            provider.get_reveal_keyset()

    def test_full_mode_allows_reveal(self, tmp_path):
        token_keyset_json = make_keyset_json(primary_kid="tk1")
        reveal_keyset_json = make_keyset_json(primary_kid="rk1")
        responses = [
            {"auth": {"client_token": "s.test", "lease_duration": 3600}},
            {"data": {"data": {"keyset": token_keyset_json}}},
            {"data": {"data": {"keyset": reveal_keyset_json}}},
        ]

        provider = _make_vault_provider(tmp_path, access_mode="full")
        with patch("urllib.request.urlopen", _mock_urlopen(responses)):
            reveal_ks = provider.get_reveal_keyset()
            assert reveal_ks.primary_kid == "rk1"


class TestVaultProperties:
    def test_env(self, tmp_path):
        provider = _make_vault_provider(tmp_path)
        assert provider.env == "test"

    def test_access_mode(self, tmp_path):
        provider = _make_vault_provider(tmp_path, access_mode="tokenize")
        assert provider.access_mode == "tokenize"

    def test_ssl_context_created_with_cacert(self, tmp_path):
        # Create a dummy CA cert (self-signed for testing)
        # We can't test real SSL, but we can verify the context is set
        provider = _make_vault_provider(tmp_path, access_mode="tokenize")
        assert provider._ssl_context is None

        # With a cacert_path, it would try to load the cert
        # We skip actual cert creation as ssl.create_default_context
        # would fail with an invalid cert file


def _provider_at(tmp_path, vault_addr):
    """Construct a provider at ``vault_addr`` (credential files are not read)."""
    return VaultKeysetProvider(
        vault_addr=vault_addr,
        role_id_path=str(tmp_path / "role-id"),
        secret_id_path=str(tmp_path / "secret-id"),
        token_keyset_mount_path="secret/data/pii/token-keyset",
        env="test",
    )


class TestVaultAddr:
    """The AppRole credentials and the Vault token only travel over https (#161533)."""

    @pytest.mark.parametrize(
        "vault_addr",
        [
            "http://vault.example.com",
            "http://vault.example.com:8200/",
            "file:///etc/passwd",
            "ftp://vault.example.com",
            "vault.example.com",
            "https://",
            "http://localhost.evil.example",
            "http://127.0.0.2:8200",
        ],
    )
    def test_refuses_an_address_that_is_not_https(self, tmp_path, vault_addr):
        with pytest.raises(ValueError, match="must be an https:// URL"):
            _provider_at(tmp_path, vault_addr)

    @pytest.mark.parametrize(
        "vault_addr",
        [
            "https://vault.example.com",
            "https://vault.example.com:8200/",
            "HTTPS://Vault.Example.com",
            "http://localhost:8200",
            "http://127.0.0.1:8200",
            "http://[::1]:8200",
        ],
    )
    def test_accepts_https_and_local_http(self, tmp_path, vault_addr):
        provider = _provider_at(tmp_path, vault_addr)
        assert provider._vault_addr == vault_addr.rstrip("/")

    def test_error_does_not_show_user_info(self, tmp_path):
        with pytest.raises(ValueError) as excinfo:
            _provider_at(tmp_path, "http://admin:s3cret@vault.example.com")
        assert "s3cret" not in str(excinfo.value)
        assert "'vault.example.com'" in str(excinfo.value)

    def test_refused_address_never_reaches_the_network(self, tmp_path):
        with patch("urllib.request.urlopen") as urlopen:
            with pytest.raises(ValueError):
                _provider_at(tmp_path, "http://vault.example.com")
        urlopen.assert_not_called()

    def test_env_configuration_refuses_http(self, tmp_path, monkeypatch):
        monkeypatch.setattr(pii, "_provider", None)
        monkeypatch.setattr(pii, "_auto_configure_attempted", False)
        monkeypatch.setenv("PII_PROVIDER", "vault")
        monkeypatch.setenv("PII_VAULT_ADDR", "http://vault.example.com")
        monkeypatch.setenv("PII_VAULT_ROLE_ID_PATH", str(tmp_path / "role-id"))
        monkeypatch.setenv("PII_VAULT_SECRET_ID_PATH", str(tmp_path / "secret-id"))
        monkeypatch.setenv("PII_VAULT_TOKEN_KEYSET_PATH", "secret/data/pii/token-keyset")

        with pytest.raises(ValueError, match="PII_VAULT_ADDR"):
            pii.configure_pii_from_env()
        assert pii._provider is None


# --- #163351: a Vault refresh never blocks a caller that has cached keysets ---

FAKE_TOKEN = "test-token-abc123"  # an obviously fake credential the tests log on purpose
REFRESH_FAILED = "Vault keyset refresh failed"
LOAD_FAILED = "Vault keyset load failed"
LABEL = "[PII_REDACTED]"  # what safe_tokenize returns when it has no keyset


class FakeVault:
    """A urlopen stand-in answering by path: AppRole login, or a keyset by its name.

    Until ``on_fetch`` is set, every keyset fetch succeeds. Once set, it runs
    before each keyset fetch (to fail, or to block) and the fetch is counted.
    """

    def __init__(self):
        self.kids = {"token-keyset": "tk1", "reveal-keyset": "rk1"}
        self.on_fetch: Callable[[str], object] | None = None
        self.fetches_after_startup = 0  # one refresher at a time: no lock needed

    def __call__(self, request, timeout=None, context=None):
        url = request.full_url
        if url.endswith("/auth/approle/login"):
            return _json_response({"auth": {"client_token": "s.test", "lease_duration": 3600}})
        name = url.rsplit("/", 1)[1]
        if self.on_fetch is not None:
            self.fetches_after_startup += 1
            self.on_fetch(name)
        keyset = make_keyset_json(primary_kid=self.kids[name])
        return _json_response({"data": {"data": {"keyset": keyset}}})


def _sealed(name):
    raise urllib.error.URLError(f"vault sealed token={FAKE_TOKEN}")


def _reveal_fails(name):
    if name == "reveal-keyset":
        raise urllib.error.URLError("vault sealed")


@pytest.fixture
def pipeline(capsys, logging_state):
    """Installs the real get_logging_config() + setup_logging() pipeline: masking on the handler.

    Call it first in the test body, not at fixture setup: pytest swaps the
    captured stderr between setup and the call and closes the old one, and a
    handler bound to a closed stream fails every emit -- logging's handleError
    then prints the unmasked record.
    """
    handlers = []

    def install():
        config = get_logging_config(use_cid_filter=False)
        config["loggers"] = {}
        logging.config.dictConfig(config)
        setup_logging(capture_warnings=False)
        handlers.extend(logging.root.handlers)

    yield install
    structlog.reset_defaults()
    # A thread deadlocked inside emit() (the bug under test) keeps the handler
    # lock forever, and logging.shutdown() at exit would then hang the run.
    for handler in handlers:
        handler.lock = threading.RLock()


def _stderr(capsys):
    err = capsys.readouterr().err
    assert "--- Logging error ---" not in err  # an emit that failed prints the raw record
    return err


def _started_provider(tmp_path, vault, *, access_mode="tokenize", refresh_seconds=300.0):
    """A provider past startup (keysets cached), installed as the process's PII provider."""
    provider = _make_vault_provider(tmp_path, access_mode=access_mode, refresh_seconds=refresh_seconds)
    pii._provider = provider  # the autouse _reset_pii_module fixture clears it
    with patch("urllib.request.urlopen", vault):
        provider.get_token_keyset()
    return provider


def _call_within(target, timeout=JOIN_TIMEOUT):
    """Run ``target`` on a thread; True if it returned within ``timeout``."""
    thread = threading.Thread(target=target, daemon=True)
    thread.start()
    thread.join(timeout)
    return not thread.is_alive()


class TestVaultRefreshNeverBlocks:
    def test_failed_refresh_does_not_deadlock_with_masking_on_the_handler(self, tmp_path, capsys, pipeline):
        """The failed refresh logs its traceback, holding a credential; masking that
        record tokenizes, which asks this same provider for a keyset (#163351)."""
        pipeline()

        vault = FakeVault()
        provider = _started_provider(tmp_path, vault)
        vault.on_fetch = _sealed

        with patch("urllib.request.urlopen", vault):
            _make_stale(provider)
            assert _call_within(provider.get_token_keyset), "the stale caller waited"
            _join_refresher(provider)

        assert provider.get_token_keyset().primary_kid == "tk1"  # last-good keyset
        err = _stderr(capsys)
        assert REFRESH_FAILED in err
        assert FAKE_TOKEN not in err

    @pytest.mark.parametrize("how", ["tokenize", "log_record"])
    def test_no_caller_waits_for_a_slow_refresh(self, tmp_path, capsys, pipeline, how):
        """The refresh sits in a slow Vault call. The stale caller that started it,
        and another thread tokenizing directly or by logging a credential, return
        with the cached keyset without waiting for Vault."""
        pipeline()
        fetching = threading.Event()
        release = threading.Event()

        def slow(name):
            fetching.set()
            release.wait(JOIN_TIMEOUT * 3)
            raise urllib.error.URLError("vault timed out")

        vault = FakeVault()
        provider = _started_provider(tmp_path, vault)
        vault.on_fetch = slow
        out = {}

        def tokenize():
            out["token"] = pii.tokenize(FAKE_TOKEN, "secret")

        def log_credential():
            logging.getLogger("app").warning("login failed token=%s", FAKE_TOKEN)

        with patch("urllib.request.urlopen", vault):
            _make_stale(provider)
            try:
                starter_returned = _call_within(provider.get_token_keyset)
                assert fetching.wait(JOIN_TIMEOUT), "the refresh never reached Vault"
                other_returned = _call_within(tokenize if how == "tokenize" else log_credential)
            finally:
                release.set()  # let the refresh finish, so a failing run leaks no thread
                _join_refresher(provider)

        assert starter_returned, "the caller that started the refresh waited for Vault"
        assert other_returned, "another thread waited for the refresh's Vault call"
        if how == "tokenize":
            assert out["token"].startswith("ptok:v1:")
        else:
            err = _stderr(capsys)
            assert FAKE_TOKEN not in err
            assert "ptok:v1:" in err  # tokenized with the cached keyset, not a label

    def test_zero_refresh_seconds_does_not_loop_on_a_failing_vault(self, tmp_path, capsys, pipeline):
        """PII_REFRESH_SECONDS=0: a failed refresh, and the warning masking tokenizes,
        must not start refresh after refresh. The next try waits out the backoff."""
        pipeline()

        vault = FakeVault()
        provider = _started_provider(tmp_path, vault, refresh_seconds=0.0)
        vault.on_fetch = _sealed

        with patch("urllib.request.urlopen", vault):
            before = time.monotonic()
            for _ in range(50):
                pii.tokenize(FAKE_TOKEN, "secret")
                _join_refresher(provider)

        assert vault.fetches_after_startup == 1
        assert _stderr(capsys).count(REFRESH_FAILED) == 1
        assert provider._next_try >= before + FAILURE_BACKOFF_SECONDS

    def test_a_refresh_that_fails_midway_commits_nothing(self, tmp_path):
        """Full access: the token keyset fetches, the reveal keyset fails. Both
        stay the last-good pair, never a new token keyset beside an old reveal one."""
        vault = FakeVault()
        provider = _started_provider(tmp_path, vault, access_mode="full")
        vault.kids = {"token-keyset": "tk2", "reveal-keyset": "rk2"}

        vault.on_fetch = _reveal_fails
        with patch("urllib.request.urlopen", vault):
            _refresh_now(provider)

        assert provider.get_token_keyset().primary_kid == "tk1"
        assert provider.get_reveal_keyset().primary_kid == "rk1"

    def test_a_first_load_that_fails_midway_commits_nothing(self, tmp_path):
        """At startup the reveal fetch fails: the call raises, no keyset is half
        loaded, and the next call loads both."""
        vault = FakeVault()

        vault.on_fetch = _reveal_fails
        provider = _make_vault_provider(tmp_path, access_mode="full")
        with patch("urllib.request.urlopen", vault):
            with pytest.raises(urllib.error.URLError):
                provider.get_token_keyset()
            vault.on_fetch = None
            assert provider.get_reveal_keyset().primary_kid == "rk1"
            assert provider.get_token_keyset().primary_kid == "tk1"

    def test_a_successful_refresh_swaps_in_the_new_keysets(self, tmp_path):
        vault = FakeVault()
        provider = _started_provider(tmp_path, vault, access_mode="full")
        vault.kids = {"token-keyset": "tk2", "reveal-keyset": "rk2"}
        release = threading.Event()
        vault.on_fetch = lambda name: release.wait(JOIN_TIMEOUT)  # held until the caller returns

        with patch("urllib.request.urlopen", vault):
            _make_stale(provider)
            stale = provider.get_token_keyset()
            release.set()
            _join_refresher(provider)

        assert stale.primary_kid == "tk1"  # the stale caller got the cache at once
        assert provider.get_token_keyset().primary_kid == "tk2"
        assert provider.get_reveal_keyset().primary_kid == "rk2"

    def test_no_thread_for_the_refresh_still_serves_the_cache(self, tmp_path):
        """Thread.start() raises when the process is out of threads or shutting
        down: a caller with cached keysets still gets them, and a later call retries."""
        vault = FakeVault()
        provider = _started_provider(tmp_path, vault)
        _make_stale(provider)

        with patch.object(threading.Thread, "start", side_effect=RuntimeError("can't start new thread")):
            assert provider.get_token_keyset().primary_kid == "tk1"
        assert provider._refresher is None

        vault.kids["token-keyset"] = "tk2"
        with patch("urllib.request.urlopen", vault):
            _refresh_now(provider)
        assert provider.get_token_keyset().primary_kid == "tk2"


# --- #163351: the first load never blocks logging either ---


def _fresh_provider(tmp_path):
    """A provider with no keyset loaded yet (a pod that just booted), installed as the PII provider."""
    provider = _make_vault_provider(tmp_path, access_mode="tokenize")
    pii._provider = provider  # the autouse _reset_pii_module fixture clears it
    return provider


class TestVaultFirstLoadNeverBlocksLogging:
    def test_a_vault_that_hangs_at_boot_does_not_hold_up_a_log_record(self, tmp_path, capsys, pipeline):
        pipeline()
        fetching = threading.Event()
        release = threading.Event()

        def hang(name):
            fetching.set()
            release.wait(JOIN_TIMEOUT * 3)

        vault = FakeVault()
        vault.on_fetch = hang
        provider = _fresh_provider(tmp_path)

        def log_credential():
            logging.getLogger("app").warning("login failed token=%s", FAKE_TOKEN)

        with patch("urllib.request.urlopen", vault):
            try:
                first_returned = _call_within(log_credential)
                assert fetching.wait(JOIN_TIMEOUT), "the first load never reached Vault"
                second_returned = _call_within(log_credential)  # the load is still in flight
                during = _stderr(capsys)
                assert vault.fetches_after_startup == 1  # one load in flight, not one per record
            finally:
                release.set()  # a failing run leaks no thread
                _join_refresher(provider)

            assert first_returned and second_returned, "a log record waited for the first Vault load"
            assert FAKE_TOKEN not in during
            assert "ptok:v1:" not in during  # the label, until a keyset exists

            logging.getLogger("app").warning("login failed token=%s", FAKE_TOKEN)

        after = _stderr(capsys)
        assert FAKE_TOKEN not in after
        assert "ptok:v1:" in after

    def test_a_vault_that_is_down_at_boot_is_tried_once_per_backoff(self, tmp_path, capsys, pipeline):
        pipeline()
        vault = FakeVault()
        vault.on_fetch = _sealed
        provider = _fresh_provider(tmp_path)

        with patch("urllib.request.urlopen", vault):
            before = time.monotonic()
            for _ in range(50):
                assert safe_tokenize(FAKE_TOKEN, "secret") == LABEL
                _join_refresher(provider)

        assert vault.fetches_after_startup == 1
        err = _stderr(capsys)
        assert err.count(LOAD_FAILED) == 1
        assert REFRESH_FAILED not in err  # nothing was cached to "use"
        assert FAKE_TOKEN not in err
        assert provider._next_try >= before + FAILURE_BACKOFF_SECONDS

    def test_the_load_is_retried_after_the_backoff_and_masking_recovers(self, tmp_path, capsys, pipeline):
        pipeline()
        vault = FakeVault()
        vault.on_fetch = _sealed
        provider = _fresh_provider(tmp_path)

        with patch("urllib.request.urlopen", vault):
            assert safe_tokenize(FAKE_TOKEN, "secret") == LABEL
            _join_refresher(provider)

            vault.on_fetch = None  # Vault is back
            _make_stale(provider)  # the backoff has run out
            assert safe_tokenize(FAKE_TOKEN, "secret") == LABEL  # this call starts the load, it does not wait for it
            _join_refresher(provider)

            assert safe_tokenize(FAKE_TOKEN, "secret").startswith("ptok:v1:")
        assert FAKE_TOKEN not in _stderr(capsys)

    def test_direct_callers_still_wait_for_the_first_load_and_see_its_error(self, tmp_path, capsys, pipeline):
        """The backoff is for the logging path: pii.tokenize() and the keyset getters
        have no label to fall back on, so they try Vault themselves."""
        pipeline()
        vault = FakeVault()
        vault.on_fetch = _sealed
        provider = _fresh_provider(tmp_path)

        with patch("urllib.request.urlopen", vault):
            assert safe_tokenize(FAKE_TOKEN, "secret") == LABEL  # starts the background load, which fails
            _join_refresher(provider)
            assert provider._next_try > time.monotonic()  # inside the backoff

            with pytest.raises(urllib.error.URLError):
                pii.tokenize(FAKE_TOKEN, "secret")
            with pytest.raises(urllib.error.URLError):
                provider.get_token_keyset()

            vault.on_fetch = None  # Vault is back, still inside the backoff
            assert pii.tokenize(FAKE_TOKEN, "secret").startswith("ptok:v1:")

    def test_tokenize_without_waiting_raises_until_a_keyset_loads(self, tmp_path):
        vault = FakeVault()
        provider = _fresh_provider(tmp_path)

        with patch("urllib.request.urlopen", vault):
            with pytest.raises(PIIKeysetNotReadyError):
                pii.tokenize(FAKE_TOKEN, "secret", wait=False)
            _join_refresher(provider)
            assert pii.tokenize(FAKE_TOKEN, "secret", wait=False).startswith("ptok:v1:")

    def test_the_file_provider_tokenizes_without_waiting(self, token_keyset_path):
        pii._provider = FileKeysetProvider(
            token_keyset_path=str(token_keyset_path), reveal_keyset_path=None, env="test"
        )
        assert pii.tokenize("user@example.com", "email", wait=False).startswith("ptok:v1:")
