"""
RQ context propagation utilities.

This module provides decorators and helpers to propagate logging context
from web requests to RQ background jobs.
"""

from contextlib import contextmanager
from dataclasses import asdict
from functools import wraps
import uuid

import structlog
from rq import get_current_job

from ecsctx.context import (
    LoggingContext,
    _trace_id_from_cid,
    get_logging_context,
    new_trace_id,
    peek_trace_id,
    reset_logging_context,
    reset_trace_id,
    set_logging_context,
    set_trace_id,
)


# Reserved kwarg for passing full log context to RQ jobs
LOG_CONTEXT_KEY = "_rq_log_context"


@contextmanager
def _isolated_structlog_contextvars():
    """Run the job on a clean structlog slate, restoring the caller's bindings.

    Non-forking workers (SimpleWorker, gevent) reuse one execution context for
    many jobs, and integrations like LogContextBinder bind structlog
    contextvars with no reset — job N's bindings would leak into job N+1's
    logs. Snapshot-and-restore (rather than a bare clear) keeps inline/eager
    execution safe too: the enclosing request gets its own context back.
    """
    saved = structlog.contextvars.get_contextvars()
    structlog.contextvars.clear_contextvars()
    try:
        yield
    finally:
        structlog.contextvars.clear_contextvars()
        if saved:
            structlog.contextvars.bind_contextvars(**saved)


def _job_log_context(job_id: str | None, captured: dict) -> LoggingContext:
    """The context a job logs with: the request's, under a trace and span of its own.

    The request's context and the job id, under a span of the job's own. The
    trace is the request's, or a fresh one for a job queued with none (a
    scheduler, a shell).
    """
    ctx_dict = dict(captured.get("ctx") or {})
    # new span id for job as it will be in different container/service/space.
    ctx_dict["span_id"] = str(uuid.uuid4())

    extra = dict(ctx_dict.get("extra") or {})
    # A header from a publisher on an older ecsctx carries a dashed UUID: it is
    # read as get_trace_id() reads a cid.
    trace_id = _trace_id_from_cid(captured.get("trace_id")) or new_trace_id()
    extra["trace"] = {"id": trace_id}
    if job_id:
        extra["rq_job"] = {"id": job_id}
    ctx_dict["extra"] = extra

    return LoggingContext(**ctx_dict)


def capture_log_context() -> dict | None:
    """Capture current logging context + trace_id for RQ job propagation.

    A trace is sent only from inside a unit of work: a request (whose
    ``LoggingContextMiddleware`` sets a span) or a job (whose wrapper does).
    Outside one -- a scheduler, a shell -- the cid is one django-cid made for a
    log line (``get_trace_id()`` with ``CID_GENERATE`` makes one and keeps it
    for the process), and sending it would give every job that process queues
    one trace. A job queued with no trace gets a fresh one when it runs.
    """
    ctx = get_logging_context()
    trace_id = peek_trace_id() if ctx.span_id else None

    if not trace_id and ctx == LoggingContext():
        return None

    return {
        "ctx": asdict(ctx),
        "trace_id": trace_id,
    }


def with_log_context(func):
    """
    Decorator for RQ jobs to restore logging context from enqueue time.

    Propagates the full LoggingContext (span_id, user_id, ip, session_id, etc.)
    plus trace_id and rq_job.id so all logs within the job can be correlated
    with the original request. The job also runs in that trace for
    django-cid, so ``build_traceparent()`` inside it sends the request's trace.
    A job queued with no trace starts a fresh one for each run.

    Usage:
        @with_log_context
        def my_task(session_id, amount):
            logger.info("Processing payment")  # Has full context
    """
    @wraps(func)
    def wrapper(*args, **kwargs):
        log_context_data = kwargs.pop(LOG_CONTEXT_KEY, None)

        current_job = get_current_job()
        job_id = current_job.id if current_job else None

        if not log_context_data and not job_id:
            return func(*args, **kwargs)

        # LogContextWorker already set this job's context: keep it whole, so
        # RQ's own lines and the job's share one span.id and trace.id.
        bound = get_logging_context()
        rq_job = bound.extra.get("rq_job")
        if job_id and isinstance(rq_job, dict) and rq_job.get("id") == job_id:
            ctx = bound
        else:
            # Enqueued with no captured context: a job that runs inside its caller
            # (a sync queue) keeps the caller's trace, as an eager Celery task does.
            # In a worker there is no span, so capture returns None and the job
            # starts a trace of its own.
            ctx = _job_log_context(
                job_id, log_context_data or capture_log_context() or {}
            )
        trace_id = ctx.extra["trace"]["id"]

        with _isolated_structlog_contextvars():
            token = set_logging_context(ctx)
            trace_token = set_trace_id(trace_id)
            try:
                return func(*args, **kwargs)
            finally:
                reset_trace_id(trace_token)
                reset_logging_context(token)

    return wrapper


__all__ = ["capture_log_context", "with_log_context", "LOG_CONTEXT_KEY"]