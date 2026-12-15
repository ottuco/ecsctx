"""
Celery context propagation utilities.

Propagates ecsctx's LoggingContext and trace across Celery task boundaries using
signals. When a task is published, the current logging context and trace id are
captured into the task headers. When a worker executes the task, they are
restored, so the task's logs carry the original request's trace.id, session_id,
etc., and ``build_traceparent()`` inside the task sends that trace onward.

Signal-based: no decorators needed on task functions. Just call
``install_celery_hooks()`` once during Celery app setup.

Usage:
    # In your celery app config (e.g., config/celery.py):
    from ecsctx.contrib.celery import install_celery_hooks
    install_celery_hooks()
"""

import uuid
from dataclasses import asdict

import structlog
from celery import signals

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

LOG_CONTEXT_KEY = "_celery_log_context"


def capture_log_context() -> dict | None:
    """Capture current logging context + trace_id for Celery task propagation.

    Returns a serializable dict containing the full LoggingContext and trace_id,
    or None if no meaningful context exists.

    A trace is sent only from inside a unit of work: a request (whose
    ``LoggingContextMiddleware`` sets a span) or a task (whose prerun does).
    Outside one -- a beat scheduler, a shell -- the cid is one django-cid made
    for a log line (``get_cid()`` with ``CID_GENERATE`` makes one and keeps it
    for the process), and sending it would give every task that process
    publishes one trace. A task published with no trace gets a fresh one when it
    runs. The id is never made here either.

    This is called automatically by the ``before_task_publish`` signal handler,
    but can also be used manually for custom propagation scenarios.
    """
    ctx = get_logging_context()
    trace_id = peek_trace_id() if ctx.span_id else None

    if not trace_id and ctx == LoggingContext():
        return None

    return {
        "ctx": asdict(ctx),
        "trace_id": trace_id,
    }


def _capture_context_on_publish(headers=None, **kwargs):
    """Capture logging context into task headers before publishing."""
    if headers is None:
        return
    log_context = capture_log_context()
    if log_context:
        headers[LOG_CONTEXT_KEY] = log_context


def _restore_context_on_prerun(task=None, **kwargs):
    """Start the task in its caller's trace, or in a fresh one.

    Sets the logging context and django-cid's trace id for the task's run, with
    a span of the task's own, so its log lines and ``build_traceparent()`` agree.
    """
    if task is None:
        return

    # State for postrun lives on task.request, not the task: Celery has one task
    # object per name, shared by every thread or greenlet of a pool, but gives
    # each run its own request, from before prerun until after postrun.
    #
    # Prefork children are long-lived and run many tasks, and integrations
    # like LogContextBinder bind structlog contextvars with no reset — the
    # previous task's bindings would leak into this task's logs. Snapshot so
    # postrun can hand an eager (in-request) caller its own context back, then
    # start the task from a clean structlog slate. Must happen even when no
    # context was propagated.
    task.request._structlog_saved_contextvars = structlog.contextvars.get_contextvars()
    structlog.contextvars.clear_contextvars()

    log_context_data = getattr(task.request, LOG_CONTEXT_KEY, None)
    if not log_context_data and getattr(task.request, "is_eager", False):
        # Eager: no message was published, so no headers. The task runs inside
        # its caller (a request, another task) and belongs to its trace.
        log_context_data = capture_log_context()
    log_context_data = log_context_data or {}

    ctx_dict = dict(log_context_data.get("ctx") or {})
    # A task with no captured trace (a beat run, a publish from a shell)
    # starts its own: one trace per run, never the worker process's.
    # The header may come from a publisher on an older ecsctx, which sent the
    # cid as it was (a dashed UUID): read it as get_trace_id() reads a cid.
    trace_id = _trace_id_from_cid(log_context_data.get("trace_id")) or new_trace_id()

    # New span for the task: it runs in a different process/container.
    ctx_dict["span_id"] = str(uuid.uuid4())

    extra = dict(ctx_dict.get("extra") or {})
    extra["trace"] = {"id": trace_id}
    extra["celery_task"] = {"id": task.request.id, "name": task.name}
    ctx_dict["extra"] = extra

    task.request._trace_id_token = set_trace_id(trace_id)
    task.request._log_context_token = set_logging_context(LoggingContext(**ctx_dict))


def _cleanup_context_on_postrun(task=None, **kwargs):
    """Reset the task's context and trace, so the next task starts clean."""
    if task is None:
        return
    token = getattr(task.request, "_log_context_token", None)
    if token is not None:
        reset_logging_context(token)
    task.request._log_context_token = None

    # A prefork child runs many tasks: without this, the next task's lines and
    # outbound calls would carry this task's trace.
    trace_token = getattr(task.request, "_trace_id_token", None)
    if trace_token is not None:
        reset_trace_id(trace_token)
    task.request._trace_id_token = None

    # Drop whatever the task bound onto structlog contextvars and restore the
    # prerun snapshot (empty in a worker; the caller's bindings when eager).
    saved = getattr(task.request, "_structlog_saved_contextvars", None)
    structlog.contextvars.clear_contextvars()
    if saved:
        structlog.contextvars.bind_contextvars(**saved)
    task.request._structlog_saved_contextvars = None


def install_celery_hooks():
    """Connect Celery signal handlers for logging context propagation.

    Call this once during Celery app setup (e.g., in ``config/celery.py`` after
    ``app.autodiscover_tasks()``). Connecting the same handler multiple times
    is safe — Celery deduplicates signal receivers.

    Three signals are connected:

    - ``before_task_publish``: Captures the current ``LoggingContext`` and
      trace id into the task message headers (publisher side). Only a request
      or a task (a context with a span) sends its trace; beat or a shell
      sends none.
    - ``task_prerun``: Restores the ``LoggingContext`` from headers, sets
      django-cid's trace id to the captured one (or a fresh W3C id when none
      was captured, e.g. a beat run), generates a new ``span_id``, and injects
      ``celery_task.id`` and ``celery_task.name`` into ``extra`` (worker side).
      ``build_traceparent()`` inside the task then returns the task's trace.
    - ``task_postrun``: Resets the logging context and the trace id to prevent
      leakage between tasks (worker side).

    Usage::

        from ecsctx.contrib.celery import install_celery_hooks
        install_celery_hooks()
    """
    signals.before_task_publish.connect(_capture_context_on_publish)
    signals.task_prerun.connect(_restore_context_on_prerun)
    signals.task_postrun.connect(_cleanup_context_on_postrun)


__all__ = ["capture_log_context", "install_celery_hooks", "LOG_CONTEXT_KEY"]
