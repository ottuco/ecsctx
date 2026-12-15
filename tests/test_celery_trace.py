"""A Celery task runs in its caller's trace, or in a fresh one of its own.

Real Celery app, real signals, no patching. A worker runs a message through
``celery.app.trace.trace_task`` with the message headers as the request dict
(custom headers become attributes of ``task.request``). That is the same call
a worker process makes, so it is how these tests deliver a published message.
``task.apply()`` is the eager path: it runs inside its caller and gets no
message headers as attributes (Celery keeps them under ``request.headers``).
"""

import re

import pytest
import structlog
from celery import Celery, signals
from celery.app.trace import trace_task
from celery.utils import uuid
from cid.locals.context import correlation_id
from django.test import override_settings

import ecsctx.context
from ecsctx.context import (
    LoggingContext,
    build_traceparent,
    get_logging_context,
    get_trace_id,
    new_trace_id,
    set_logging_context,
    set_trace_id,
)
from ecsctx.processors import contextvars_injector
from ecsctx.contrib.celery.log_context import (
    LOG_CONTEXT_KEY,
    _capture_context_on_publish,
    _cleanup_context_on_postrun,
    _restore_context_on_prerun,
    install_celery_hooks,
)

HEX32 = re.compile(r"[0-9a-f]{32}")
TRACEPARENT = re.compile(r"00-(?P<trace>[0-9a-f]{32})-(?P<parent>[0-9a-f]{16})-01")

app = Celery("tests", broker="memory://", backend="cache+memory://")


@app.task(bind=True)
def probe(self):
    """Report what the task sees: trace, outbound header, span, logged trace."""
    ctx = get_logging_context()
    return {
        "trace": get_trace_id(),
        "traceparent": build_traceparent(),
        "span_id": ctx.span_id,
        "logged_trace": ctx.extra["trace"]["id"],
        "session_id": ctx.session_id,
    }


@app.task(bind=True)
def failing(self):
    raise ValueError("task body failed")


def run_as_worker(task, headers=None):
    """Run ``task`` as a worker does a delivered message: not eager, headers as
    request attributes. Returns what the task returned."""
    task_id = uuid()
    request = {"id": task_id, "task": task.name, **(headers or {})}
    return trace_task(task, task_id, (), {}, request, app=app).retval


def published(trace_id, **ctx):
    """The header ``before_task_publish`` writes, as it reaches the worker."""
    return {LOG_CONTEXT_KEY: {"ctx": ctx, "trace_id": trace_id}}


@pytest.fixture(autouse=True)
def clean_trace_state():
    """Both stores and the cid empty before and after, hooks connected."""

    def reset():
        correlation_id.set(None)
        ecsctx.context._logging_context.set(None)
        structlog.contextvars.clear_contextvars()

    reset()
    install_celery_hooks()
    yield
    signals.before_task_publish.disconnect(_capture_context_on_publish)
    signals.task_prerun.disconnect(_restore_context_on_prerun)
    signals.task_postrun.disconnect(_cleanup_context_on_postrun)
    reset()


class TestTaskRunsInCapturedTrace:
    def test_traceparent_carries_the_captured_trace_and_the_task_span(self):
        captured = new_trace_id()

        seen = run_as_worker(probe, published(captured, session_id="s-1"))

        match = TRACEPARENT.fullmatch(seen["traceparent"])
        assert match, seen["traceparent"]
        assert match["trace"] == captured
        assert seen["trace"] == captured
        assert seen["logged_trace"] == captured
        assert match["parent"] == seen["span_id"].replace("-", "")[:16]
        assert seen["session_id"] == "s-1"

    def test_dashed_uuid_trace_from_an_older_publisher_becomes_32_hex(self):
        dashed = "0AF76519-16cd-43dd-8448-eb211c80319c"

        seen = run_as_worker(probe, published(dashed))

        assert seen["trace"] == "0af7651916cd43dd8448eb211c80319c"
        assert seen["logged_trace"] == "0af7651916cd43dd8448eb211c80319c"
        assert TRACEPARENT.fullmatch(seen["traceparent"])

    def test_traceparent_trace_from_a_publisher_gives_its_trace_segment(self):
        trace = "0af7651916cd43dd8448eb211c80319c"

        seen = run_as_worker(probe, published(f"00-{trace}-b7ad6b7169203331-01"))

        assert seen["trace"] == trace
        assert TRACEPARENT.fullmatch(seen["traceparent"])["trace"] == trace

    def test_task_span_is_not_the_publishers_span(self):
        seen = run_as_worker(
            probe, published(new_trace_id(), span_id="publisher-span")
        )

        assert seen["span_id"] != "publisher-span"


class TestTaskWithoutCapturedTrace:
    def test_beat_run_gets_a_fresh_w3c_trace_and_a_valid_traceparent(self):
        seen = run_as_worker(probe)

        assert HEX32.fullmatch(seen["trace"])
        assert seen["logged_trace"] == seen["trace"]
        assert TRACEPARENT.fullmatch(seen["traceparent"])["trace"] == seen["trace"]
        assert correlation_id.get() is None

    def test_consecutive_runs_get_different_traces(self):
        first = run_as_worker(probe)
        second = run_as_worker(probe)

        assert first["trace"] != second["trace"]
        assert correlation_id.get() is None

    def test_header_with_no_trace_starts_a_fresh_one(self):
        seen = run_as_worker(probe, published(None, session_id="s-1"))

        assert HEX32.fullmatch(seen["trace"])
        assert seen["session_id"] == "s-1"

    @override_settings(CID_GENERATE=True)
    def test_task_does_not_take_the_worker_process_trace(self):
        # A worker that logged outside a task made a process-level cid.
        process_trace = get_trace_id()
        assert correlation_id.get() is not None

        first = run_as_worker(probe)
        second = run_as_worker(probe)

        assert first["trace"] != process_trace
        assert second["trace"] != process_trace
        assert first["trace"] != second["trace"]
        assert HEX32.fullmatch(first["trace"])
        assert get_trace_id() == process_trace


class TestEagerTaskInsideACaller:
    def test_keeps_the_callers_trace_with_its_own_span(self):
        caller_trace = new_trace_id()
        caller_ctx = LoggingContext(span_id="caller-span", session_id="s-req")
        set_trace_id(caller_trace)
        set_logging_context(caller_ctx)

        seen = probe.apply().result

        assert seen["trace"] == caller_trace
        assert seen["logged_trace"] == caller_trace
        assert TRACEPARENT.fullmatch(seen["traceparent"])["trace"] == caller_trace
        assert seen["span_id"] != "caller-span"
        assert seen["session_id"] == "s-req"

    def test_callers_trace_and_context_are_unchanged_after_the_run(self):
        caller_trace = new_trace_id()
        caller_ctx = LoggingContext(span_id="caller-span", session_id="s-req")
        set_trace_id(caller_trace)
        set_logging_context(caller_ctx)
        structlog.contextvars.bind_contextvars(request_id="r-1")

        probe.apply()

        assert correlation_id.get() == caller_trace
        assert get_logging_context() == caller_ctx
        assert structlog.contextvars.get_contextvars() == {"request_id": "r-1"}

    def test_eager_task_with_no_caller_trace_gets_a_fresh_one(self):
        seen = probe.apply().result

        assert HEX32.fullmatch(seen["trace"])
        assert correlation_id.get() is None


class TestPublishSide:
    def test_publish_from_a_request_captures_its_trace(self):
        # CidMiddleware sets the cid, LoggingContextMiddleware the span.
        trace = new_trace_id()
        set_trace_id(trace)
        set_logging_context(LoggingContext(span_id="request-span"))
        headers = {}

        _capture_context_on_publish(headers=headers)

        assert headers[LOG_CONTEXT_KEY]["trace_id"] == trace

    @override_settings(CID_GENERATE=True)
    def test_publish_with_no_trace_captures_nothing_and_makes_none(self):
        headers = {}

        _capture_context_on_publish(headers=headers)

        assert LOG_CONTEXT_KEY not in headers
        assert correlation_id.get() is None

    @override_settings(CID_GENERATE=True)
    def test_publish_with_only_a_logging_context_sends_no_trace(self):
        set_logging_context(LoggingContext(session_id="s-1"))
        headers = {}

        _capture_context_on_publish(headers=headers)

        assert headers[LOG_CONTEXT_KEY]["trace_id"] is None
        assert headers[LOG_CONTEXT_KEY]["ctx"]["session_id"] == "s-1"
        assert correlation_id.get() is None


    @override_settings(CID_GENERATE=True)
    def test_beat_publishes_after_logging_send_no_trace(self):
        # Beat logs "Scheduler: Sending due task" before each publish. The log
        # processor asks django-cid for the trace, which makes one and keeps it
        # for the process; sending it would give every run one trace.
        captured = []
        for _ in range(3):
            logged = contextvars_injector(None, "info", {"event": "Sending due task"})
            headers = {}
            _capture_context_on_publish(headers=headers)
            captured.append(headers.get(LOG_CONTEXT_KEY))

        assert HEX32.fullmatch(logged["trace"]["id"])
        assert captured == [None, None, None]

    @override_settings(CID_GENERATE=True)
    def test_beat_runs_after_logging_get_different_traces(self):
        traces = []
        for _ in range(2):
            contextvars_injector(None, "info", {"event": "Sending due task"})
            headers = {}
            _capture_context_on_publish(headers=headers)
            traces.append(run_as_worker(probe, headers)["trace"])

        assert traces[0] != traces[1]


class TestContextResetAfterTask:
    def test_eager_task_that_raises_restores_the_callers_context(self):
        caller_trace = new_trace_id()
        caller_ctx = LoggingContext(span_id="caller-span")
        set_trace_id(caller_trace)
        set_logging_context(caller_ctx)

        result = failing.apply()

        assert isinstance(result.result, ValueError)
        assert correlation_id.get() == caller_trace
        assert get_logging_context() == caller_ctx

    def test_worker_task_that_raises_leaves_no_trace_behind(self):
        outcome = run_as_worker(failing)

        assert isinstance(outcome.exception, ValueError)
        assert correlation_id.get() is None
        assert get_logging_context() == LoggingContext()

    def test_task_after_a_failed_one_does_not_inherit_its_trace(self):
        task_id = uuid()
        trace_task(
            failing, task_id, (), {},
            {"id": task_id, "task": failing.name, **published(new_trace_id())},
            app=app,
        )

        seen = run_as_worker(probe)

        assert HEX32.fullmatch(seen["trace"])
        assert correlation_id.get() is None


class TestOverlappingRunsOfOneTask:
    def test_each_run_resets_its_own_trace(self):
        # A thread or gevent pool runs two calls of one task at once: one task
        # object, a request of each run's own, a context per thread.
        import contextvars
        from types import SimpleNamespace

        task = SimpleNamespace(name="tests.overlap")
        run_a = SimpleNamespace(id="a", is_eager=False)
        run_b = SimpleNamespace(id="b", is_eager=False)
        thread_a, thread_b = contextvars.copy_context(), contextvars.copy_context()

        def prerun(request):
            task.request = request
            _restore_context_on_prerun(task=task)

        def postrun(request):
            task.request = request
            _cleanup_context_on_postrun(task=task)
            return correlation_id.get()

        thread_a.run(prerun, run_a)
        thread_b.run(prerun, run_b)

        assert thread_a.run(postrun, run_a) is None
        assert thread_b.run(postrun, run_b) is None
