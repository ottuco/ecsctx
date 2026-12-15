"""Tests for ecsctx.contrib.rq.log_context.

Focus: structlog contextvars isolation around job execution. Long-lived
(non-forking) workers reuse one execution context for many jobs, so anything a
job binds onto structlog contextvars (e.g. via LogContextBinder) would leak
into every later job's logs unless the wrapper isolates it.
"""

import re
from types import SimpleNamespace
from unittest.mock import patch

import pytest
import structlog
from cid.locals import set_cid
from fakeredis import FakeServer, FakeStrictRedis
from rq import Queue

from ecsctx.context import (
    LoggingContext,
    _logging_context,
    build_traceparent,
    get_logging_context,
    logging_context,
    peek_trace_id,
)
from ecsctx.contrib.rq.log_context import (
    LOG_CONTEXT_KEY,
    capture_log_context,
    with_log_context,
)

HEX32 = re.compile(r"[0-9a-f]{32}")
TRACEPARENT = re.compile(r"00-(?P<trace>[0-9a-f]{32})-(?P<parent>[0-9a-f]{16})-01")
REQUEST_TRACE = "5bae1ad50d267873b39c6e86c44ff011"


@pytest.fixture()
def clean_logging_state():
    """Start and leave with both context stores empty, whatever ran before."""
    structlog.contextvars.clear_contextvars()
    _logging_context.set(None)
    yield
    structlog.contextvars.clear_contextvars()
    _logging_context.set(None)


def _propagated_context(**ctx):
    return {LOG_CONTEXT_KEY: {"ctx": ctx, "trace_id": None}}


class TestJobWithPropagatedContext:
    def test_job_starts_with_clean_logging_state(
        self, clean_logging_state
    ):
        structlog.contextvars.bind_contextvars(session_id="previous-job-session")
        seen = {"sentinel": True}

        @with_log_context
        def job():
            seen.clear()
            seen.update(structlog.contextvars.get_contextvars())

        job(**_propagated_context(session_id="my-session"))

        assert seen == {}

    def test_job_structlog_binds_do_not_leak_to_caller(
        self, clean_logging_state
    ):
        @with_log_context
        def job():
            structlog.contextvars.bind_contextvars(session_id="job-bound-session")

        job(**_propagated_context())

        assert structlog.contextvars.get_contextvars() == {}

    def test_inline_call_restores_caller_structlog_context(
        self, clean_logging_state
    ):
        # Eager/inline execution (tests, is_async=False queues) must hand the
        # caller's structlog context back untouched.
        structlog.contextvars.bind_contextvars(session_id="caller-session")

        @with_log_context
        def job():
            structlog.contextvars.bind_contextvars(session_id="job-session")

        job(**_propagated_context())

        assert structlog.contextvars.get_contextvars() == {
            "session_id": "caller-session"
        }

    def test_propagated_ecsctx_context_restored_inside_job(
        self, clean_logging_state
    ):
        captured = {}

        @with_log_context
        def job():
            captured["ctx"] = get_logging_context()

        fake_job = SimpleNamespace(id="rq-job-1")
        with patch(
            "ecsctx.contrib.rq.log_context.get_current_job", return_value=fake_job
        ):
            job(**_propagated_context(session_id="my-session"))

        assert captured["ctx"].session_id == "my-session"
        assert captured["ctx"].extra["rq_job"] == {"id": "rq-job-1"}
        assert get_logging_context() == LoggingContext()


class TestJobInsideWorker:
    def test_worker_job_without_propagated_context_starts_clean(
        self, clean_logging_state
    ):
        structlog.contextvars.bind_contextvars(session_id="previous-job-session")
        seen = {"sentinel": True}

        @with_log_context
        def job():
            seen.clear()
            seen.update(structlog.contextvars.get_contextvars())

        fake_job = SimpleNamespace(id="rq-job-1")
        with patch(
            "ecsctx.contrib.rq.log_context.get_current_job", return_value=fake_job
        ):
            job()

        assert seen == {}

    def test_worker_job_gets_rq_job_extra(self, clean_logging_state):
        captured = {}

        @with_log_context
        def job():
            captured["ctx"] = get_logging_context()

        fake_job = SimpleNamespace(id="rq-job-1")
        with patch(
            "ecsctx.contrib.rq.log_context.get_current_job", return_value=fake_job
        ):
            job()

        assert captured["ctx"].extra["rq_job"] == {"id": "rq-job-1"}
        # A job queued with no trace runs in a fresh one (#160121).
        assert HEX32.fullmatch(captured["ctx"].extra["trace"]["id"])
        assert get_logging_context() == LoggingContext()


class TestDirectCall:
    def test_plain_call_is_passthrough(self, clean_logging_state):
        # No job, no propagated context: plain function-call semantics, the
        # caller's structlog context stays visible and intact.
        structlog.contextvars.bind_contextvars(session_id="caller-session")

        @with_log_context
        def fn():
            return structlog.contextvars.get_contextvars()

        assert fn() == {"session_id": "caller-session"}
        assert structlog.contextvars.get_contextvars() == {
            "session_id": "caller-session"
        }


@pytest.fixture()
def clean_trace(clean_logging_state):
    """No django-cid trace before or after: a job must leave none behind."""
    set_cid(None)
    yield
    set_cid(None)


@with_log_context
def probe():
    """What a job sees: its trace, and the header a call from it would send."""
    return {"trace": peek_trace_id(), "traceparent": build_traceparent()}


def _queued_from_a_request() -> dict:
    set_cid(f"00-{REQUEST_TRACE}-b7ad6b7169203331-01")
    try:
        with logging_context(span_id="request-span", session_id="request-session"):
            return capture_log_context()
    finally:
        set_cid(None)


class TestTraceInsideTheJob:
    def test_a_call_from_the_job_sends_the_request_trace(self, clean_trace):
        seen = probe(**{LOG_CONTEXT_KEY: _queued_from_a_request()})

        assert seen["trace"] == REQUEST_TRACE
        sent = TRACEPARENT.fullmatch(seen["traceparent"])
        assert sent["trace"] == REQUEST_TRACE

    def test_the_job_sends_a_span_of_its_own(self, clean_trace):
        captured = _queued_from_a_request()

        first = TRACEPARENT.fullmatch(probe(**{LOG_CONTEXT_KEY: captured})["traceparent"])
        second = TRACEPARENT.fullmatch(probe(**{LOG_CONTEXT_KEY: captured})["traceparent"])

        assert first["parent"] != second["parent"]

    def test_the_job_leaves_the_callers_trace_as_it_was(self, clean_trace):
        captured = _queued_from_a_request()
        set_cid("caller-trace")

        probe(**{LOG_CONTEXT_KEY: captured})

        assert peek_trace_id() == "caller-trace"

    def test_the_job_leaves_no_trace_behind(self, clean_trace):
        probe(**{LOG_CONTEXT_KEY: _queued_from_a_request()})

        assert peek_trace_id() is None

    def test_a_job_queued_with_no_trace_starts_a_fresh_one_each_run(self, clean_trace):
        # What a scheduler or a shell queues: a context, no trace.
        captured = {"ctx": {"session_id": "scheduled"}, "trace_id": None}

        first = probe(**{LOG_CONTEXT_KEY: captured})
        second = probe(**{LOG_CONTEXT_KEY: captured})

        assert HEX32.fullmatch(first["trace"])
        assert first["trace"] != second["trace"]
        assert TRACEPARENT.fullmatch(first["traceparent"])["trace"] == first["trace"]

    def test_a_job_queued_by_an_older_ecsctx_reads_its_dashed_uuid(self, clean_trace):
        captured = {
            "ctx": {"session_id": "old"},
            "trace_id": "5bae1ad5-0d26-7873-b39c-6e86c44ff011",
        }

        assert probe(**{LOG_CONTEXT_KEY: captured})["trace"] == REQUEST_TRACE


class TestWhatQueuingSends:
    def test_a_request_sends_its_trace(self, clean_trace):
        assert _queued_from_a_request()["trace_id"] == REQUEST_TRACE

    def test_a_process_with_a_trace_but_no_unit_of_work_sends_none(self, clean_trace):
        # A scheduler that logged a line: django-cid made one trace for the
        # process. Sending it would give every job it queues that trace.
        set_cid("process-trace")

        assert capture_log_context() is None

    def test_a_context_without_a_span_sends_no_trace(self, clean_trace):
        set_cid("process-trace")

        with logging_context(session_id="shell"):
            captured = capture_log_context()

        assert captured["trace_id"] is None


class TestInlineJobQueuedInARequest:
    """A sync queue (django_rq ``ASYNC: False``) runs the job inside the request."""

    def _queue(self):
        return Queue(
            "sync", is_async=False, connection=FakeStrictRedis(server=FakeServer())
        )

    def test_a_job_enqueued_with_no_captured_context_keeps_the_requests_trace(
        self, clean_trace
    ):
        # An enqueue site that never calls capture_log_context(), as an eager
        # Celery task with no headers does not need to: it runs in its caller.
        set_cid(f"00-{REQUEST_TRACE}-b7ad6b7169203331-01")
        with logging_context(span_id="request-span"):
            job = self._queue().enqueue(probe)
            request_span = get_logging_context().span_id

        assert job.return_value()["trace"] == REQUEST_TRACE
        sent = TRACEPARENT.fullmatch(job.return_value()["traceparent"])
        assert sent["trace"] == REQUEST_TRACE
        assert request_span == "request-span"

    def test_the_request_has_its_own_trace_back_after_the_job(self, clean_trace):
        set_cid(f"00-{REQUEST_TRACE}-b7ad6b7169203331-01")
        with logging_context(span_id="request-span"):
            self._queue().enqueue(probe)
            after = peek_trace_id()

        assert after == REQUEST_TRACE

    def test_a_sync_job_outside_a_request_starts_a_fresh_trace(self, clean_trace):
        job = self._queue().enqueue(probe)

        assert HEX32.fullmatch(job.return_value()["trace"])
