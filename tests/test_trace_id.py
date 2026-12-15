"""Trace id handling: what ``get_trace_id()`` returns and what may go on the wire."""

import os
import re
import subprocess
import sys

import pytest
from cid.locals.context import correlation_id
from django.test import override_settings

import ecsctx.context
from ecsctx.context import (
    LoggingContext,
    build_traceparent,
    get_trace_flags,
    get_trace_id,
    new_trace_id,
    peek_trace_id,
    reset_trace_id,
    set_logging_context,
    set_trace_id,
)

HEX32 = re.compile(r"[0-9a-f]{32}")
TRACE = "0af7651916cd43dd8448eb211c80319c"


@pytest.fixture(autouse=True)
def clean_trace_state():
    correlation_id.set(None)
    ecsctx.context._logging_context.set(None)
    yield
    correlation_id.set(None)
    ecsctx.context._logging_context.set(None)


class TestGetTraceId:
    def test_dashed_uuid_gives_32_lowercase_hex(self):
        set_trace_id("0af76519-16cd-43dd-8448-eb211c80319c")

        assert get_trace_id() == TRACE

    def test_uppercase_dashed_uuid_gives_32_lowercase_hex(self):
        set_trace_id("0AF76519-16CD-43DD-8448-EB211C80319C")

        assert get_trace_id() == TRACE

    def test_traceparent_gives_its_trace_segment(self):
        set_trace_id(f"00-{TRACE}-b7ad6b7169203331-01")

        assert get_trace_id() == TRACE

    def test_arbitrary_string_is_returned_unchanged(self):
        set_trace_id("order-42/retry")

        assert get_trace_id() == "order-42/retry"

    def test_nothing_set_gives_none(self):
        assert get_trace_id() is None


class TestBuildTraceparent:
    @pytest.mark.parametrize(
        "cid",
        [
            "order-42/retry",
            "0" * 32,
            TRACE.upper(),
            TRACE[:-1],
            f"00-{TRACE.upper()}-b7ad6b7169203331-01",
        ],
        ids=["arbitrary", "all-zeros", "uppercase-hex", "31-hex", "uppercase-traceparent"],
    )
    def test_none_for_a_trace_id_that_is_not_w3c(self, cid):
        set_trace_id(cid)
        set_logging_context(LoggingContext(span_id="b7ad6b71-6920-3331-aaaa-bbbbbbbbbbbb"))

        assert build_traceparent() is None

    def test_valid_for_32_hex_with_a_span(self):
        set_trace_id(TRACE)
        set_logging_context(LoggingContext(span_id="b7ad6b71-6920-3331-aaaa-bbbbbbbbbbbb"))

        assert build_traceparent() == f"00-{TRACE}-b7ad6b7169203331-01"

    def test_valid_for_a_dashed_uuid_cid(self):
        set_trace_id("0af76519-16cd-43dd-8448-eb211c80319c")
        set_logging_context(LoggingContext(span_id="b7ad6b71-6920-3331-aaaa-bbbbbbbbbbbb"))

        assert build_traceparent() == f"00-{TRACE}-b7ad6b7169203331-01"

    def test_none_without_a_span(self):
        set_trace_id(TRACE)

        assert build_traceparent() is None


class TestGetTraceFlags:
    def test_dashed_uuid_cid_gives_the_default_sampled_flags(self):
        # The fourth dash segment of a uuid4 is 4 hex digits, not flags.
        set_trace_id("0af76519-16cd-43dd-8448-eb211c80319c")

        assert get_trace_flags() == "01"

    def test_traceparent_cid_gives_its_flags(self):
        set_trace_id(f"00-{TRACE}-b7ad6b7169203331-00")

        assert get_trace_flags() == "00"

    def test_traceparent_with_malformed_flags_gives_the_default(self):
        set_trace_id(f"00-{TRACE}-b7ad6b7169203331-zz")

        assert get_trace_flags() == "01"

    def test_no_cid_gives_the_default(self):
        assert get_trace_flags() == "01"


class TestNewTraceId:
    def test_is_32_lowercase_hex(self):
        assert HEX32.fullmatch(new_trace_id())

    def test_two_calls_differ(self):
        assert new_trace_id() != new_trace_id()

    @override_settings(CID_GENERATE=True, CID_GENERATOR=new_trace_id)
    def test_as_cid_generator_get_trace_id_yields_32_hex(self):
        trace = get_trace_id()

        assert HEX32.fullmatch(trace)
        assert correlation_id.get() == trace


class TestSetAndPeekTraceId:
    def test_set_then_reset_restores_the_previous_value(self):
        set_trace_id(TRACE)

        token = set_trace_id(new_trace_id())
        reset_trace_id(token)

        assert correlation_id.get() == TRACE

    def test_reset_with_a_used_token_does_not_raise(self):
        token = set_trace_id(TRACE)
        reset_trace_id(token)

        reset_trace_id(token)

        assert correlation_id.get() is None

    @override_settings(CID_GENERATE=True)
    def test_peek_never_makes_a_trace(self):
        assert peek_trace_id() is None
        assert correlation_id.get() is None

    def test_peek_reads_the_trace_in_its_32_hex_form(self):
        set_trace_id("0af76519-16cd-43dd-8448-eb211c80319c")

        assert peek_trace_id() == TRACE


class TestBuildTraceparentOutsideAUnitOfWork:
    @override_settings(CID_GENERATE=True)
    def test_no_span_gives_no_header_and_makes_no_trace(self):
        # Beat or a shell: no request or task span. Asking for a header must not
        # make a cid django-cid would keep for the whole process.
        assert build_traceparent() is None
        assert correlation_id.get() is None

    @override_settings(CID_GENERATE=True, CID_GENERATOR=new_trace_id)
    def test_span_with_no_cid_still_gets_the_generated_trace(self):
        # A request that arrived without a traceparent: the middleware set a span,
        # django-cid makes the trace on the first read, as before the reorder.
        set_logging_context(LoggingContext(span_id="b7ad6b71-6920-3331-aaaa-bbbbccccdddd"))

        header = build_traceparent()

        assert header == f"00-{correlation_id.get()}-b7ad6b7169203331-01"


class TestImportWithoutDjangoSettings:
    def test_new_trace_id_imports_before_django_is_configured(self):
        # A service's settings.py imports it, so no settings exist yet.
        env = {k: v for k, v in os.environ.items() if k != "DJANGO_SETTINGS_MODULE"}
        code = "import ecsctx; from ecsctx import new_trace_id; print(new_trace_id())"

        result = subprocess.run(
            [sys.executable, "-c", code],
            env=env, capture_output=True, text=True, timeout=60, check=False,
        )

        assert result.returncode == 0, result.stderr
        assert HEX32.fullmatch(result.stdout.strip())
