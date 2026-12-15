"""Tests for ecsctx.contrib.rq.LogContextWorker.

Each test runs a real RQ worker over fakeredis and reads its lines as the
console handler writes them (the `rendered` fixture: the real
get_logging_config() and setup_logging()). The worker is LogContextWorker on
SimpleWorker, which runs the job in-process: a forked work horse logs where the
test cannot read it.
"""

import json
import signal

import pytest
import structlog
from cid.locals import set_cid
from fakeredis import FakeServer, FakeStrictRedis
from rq import Queue, SimpleWorker
from rq.job import Job, JobStatus

from ecsctx.context import (
    LoggingContext,
    _logging_context,
    get_logging_context,
    logging_context,
)
from ecsctx.contrib.rq import (
    LOG_CONTEXT_KEY,
    LogContextWorker,
    capture_log_context,
    with_log_context,
)

REQUEST_TRACE = "5bae1ad50d267873b39c6e86c44ff011"
REQUEST_SPAN = "request-span"
# A worker's own trace is a UUID, as on pg.staging.
WORKER_CID = "97e039f1-1c4b-4c4e-9a3e-2f1f2c3d4e5f"


@with_log_context
def logged_job():
    structlog.get_logger("tests.rq_job").info("job ran")


class InProcessLogContextWorker(LogContextWorker, SimpleWorker):
    pass


@pytest.fixture(autouse=True)
def clean_state():
    """Both context stores empty, no CID, and RQ's signal handlers taken back."""
    handlers = {sig: signal.getsignal(sig) for sig in (signal.SIGINT, signal.SIGTERM)}
    structlog.contextvars.clear_contextvars()
    _logging_context.set(None)
    yield
    structlog.contextvars.clear_contextvars()
    _logging_context.set(None)
    set_cid(None)
    for sig, handler in handlers.items():
        signal.signal(sig, handler)


def _request_context() -> dict:
    """What a job queued from a request carries, as capture_log_context() takes it."""
    set_cid(f"00-{REQUEST_TRACE}-b7ad6b7169203331-01")
    try:
        with logging_context(span_id=REQUEST_SPAN, session_id="request-session"):
            return capture_log_context()
    finally:
        set_cid(None)


def _connection() -> FakeStrictRedis:
    # A server of its own: fakeredis clients share one by default.
    return FakeStrictRedis(server=FakeServer())


def _run(worker_class, jobs, connection=None):
    """Queue `jobs` ({job_id: captured context or None}) and work them off."""
    connection = connection or _connection()
    queue = Queue("default", connection=connection)
    for job_id, captured in jobs.items():
        kwargs = {LOG_CONTEXT_KEY: captured} if captured else {}
        queue.enqueue(logged_job, job_id=job_id, **kwargs)

    def work():
        set_cid(WORKER_CID)
        try:
            worker_class([queue], connection=connection).work(burst=True)
        finally:
            set_cid(None)

    return work


def _lines(output: str) -> list[dict]:
    return [json.loads(line) for line in output.splitlines() if line.strip()]


def _job_lines(lines: list[dict], job_id: str) -> dict[str, dict]:
    """A job's four lines, in the order RQ writes them: its dequeue line, the
    job's own line, then RQ's Job OK and result lines. RQ may colour the queue
    name and "Job OK", so they are matched by substring."""
    found = {}
    for line in lines:
        message = line["message"]
        if "dequeue" not in found:
            if f"({job_id})" in message:
                found["dequeue"] = line
        elif "job" not in found:
            if message == "job ran":
                found["job"] = line
        elif "job_ok" not in found:
            if "Job OK" in message and job_id in message:
                found["job_ok"] = line
        elif message.startswith("Result is kept"):
            found["result_kept"] = line
            break
    assert set(found) == {"dequeue", "job", "job_ok", "result_kept"}, found
    return found


def _trace(line: dict) -> str | None:
    return (line.get("trace") or {}).get("id")


def _span(line: dict) -> str | None:
    return (line.get("span") or {}).get("id")


def _rq_job(line: dict) -> str | None:
    rq_job = line.get("rq_job") or (line.get("extra") or {}).get("rq_job") or {}
    return rq_job.get("id")


class TestJobQueuedFromARequest:
    def test_rq_lines_and_job_lines_carry_the_request_trace(self, rendered):
        output = rendered(
            _run(InProcessLogContextWorker, {"job-1": _request_context()})
        )

        lines = _job_lines(_lines(output), "job-1")

        assert {name: _trace(line) for name, line in lines.items()} == {
            "dequeue": REQUEST_TRACE,
            "job": REQUEST_TRACE,
            "job_ok": REQUEST_TRACE,
            "result_kept": REQUEST_TRACE,
        }

    def test_rq_lines_and_job_lines_share_one_new_span(self, rendered):
        output = rendered(
            _run(InProcessLogContextWorker, {"job-1": _request_context()})
        )

        spans = {_span(line) for line in _job_lines(_lines(output), "job-1").values()}

        assert len(spans) == 1
        assert spans.pop() not in (None, REQUEST_SPAN)

    def test_each_job_gets_its_own_span(self, rendered):
        output = rendered(
            _run(
                InProcessLogContextWorker,
                {"job-1": _request_context(), "job-2": _request_context()},
            )
        )

        lines = _lines(output)
        first = _span(_job_lines(lines, "job-1")["job"])
        second = _span(_job_lines(lines, "job-2")["job"])

        assert first != second


class TestJobQueuedWithoutARequestContext:
    def test_lines_log_as_on_a_plain_worker(self, rendered):
        def fields(worker_class):
            output = rendered(_run(worker_class, {"job-1": None}))
            return {
                name: (_trace(line), _span(line), _rq_job(line))
                for name, line in _job_lines(_lines(output), "job-1").items()
            }

        assert fields(InProcessLogContextWorker) == fields(SimpleWorker)


class TestWorkerKeepsRunning:
    def test_job_rq_cannot_read_fails_and_the_next_job_runs(self, rendered):
        connection = _connection()
        Queue("default", connection=connection).enqueue(logged_job, job_id="job-bad")
        connection.hset(Job.key_for("job-bad"), "data", b"not a pickle")

        output = rendered(
            _run(
                InProcessLogContextWorker,
                {"job-1": _request_context()},
                connection=connection,
            )
        )

        bad = Job.fetch("job-bad", connection=connection)
        assert bad.get_status() == JobStatus.FAILED
        assert _trace(_job_lines(_lines(output), "job-1")["job_ok"]) == REQUEST_TRACE

    def test_context_is_cleared_after_the_job(self, rendered):
        output = rendered(
            _run(InProcessLogContextWorker, {"job-1": _request_context()})
        )

        done = next(line for line in _lines(output) if "done, quitting" in line["message"])
        # get_trace_id() reads a dashed UUID cid as its 32 hex digits (#160121).
        assert (_trace(done), _span(done)) == (WORKER_CID.replace("-", ""), None)
        assert get_logging_context() == LoggingContext()
