"""
An RQ worker that logs a job's own lines with the request's context.

`with_log_context` sets the request's context only while the job function runs.
RQ logs a job's dequeue line before that, and its "Job OK" and "Result is kept"
lines after it, so on a plain worker those lines carry the worker's own trace.

Start the worker with this class to give them the request's context too:

    python manage.py rqworker default --worker-class ecsctx.contrib.rq.LogContextWorker
    rq worker default --worker-class ecsctx.contrib.rq.LogContextWorker
"""

from contextvars import Token

from rq import Worker

from ecsctx.context import reset_logging_context, set_logging_context
from ecsctx.contrib.rq.log_context import LOG_CONTEXT_KEY, _job_log_context


class LogContextWorker(Worker):
    """Sets a job's request context from its dequeue line to its result line.

    A job queued with no captured context gets nothing set, so its lines log as
    on a plain worker. The work horse is forked inside that span, so it inherits
    the context, and `with_log_context` keeps its span: RQ's lines and the job's
    share one `span.id`.
    """

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self._log_context_token: Token | None = None
        # RQ logs the dequeue line right after `queue_class.dequeue_any()` returns,
        # so that is the last point to set the context. Subclassing the class the
        # worker was given keeps the service's own (django_rq's DjangoRQ).
        # Done after `super().__init__()`, which checks the queues' class.
        self.queue_class = _set_context_on_dequeue(self.queue_class, self)

    def work(self, *args, **kwargs):
        try:
            return super().work(*args, **kwargs)
        finally:
            # RQ can stop the worker after taking a job and before running it.
            self._reset_job_context()

    def execute_job(self, job, queue):
        try:
            super().execute_job(job, queue)
        finally:
            self._reset_job_context()

    def _reset_job_context(self) -> None:
        if self._log_context_token is not None:
            reset_logging_context(self._log_context_token)
            self._log_context_token = None

    def _set_job_context(self, job) -> None:
        # RQ retries the dequeue after a Redis connection error, without running
        # the job it already took: that job's context must not stay set.
        self._reset_job_context()
        try:
            captured = job.kwargs.get(LOG_CONTEXT_KEY)
            if not captured:
                return
            ctx = _job_log_context(job.id, captured)
        except Exception:
            # A job RQ cannot read, or a captured context this version cannot
            # build: RQ fails the job itself, and the worker must keep running.
            return
        self._log_context_token = set_logging_context(ctx)


def _set_context_on_dequeue(queue_class: type, worker: LogContextWorker) -> type:
    class _SetsContextOnDequeue(queue_class):
        @classmethod
        def dequeue_any(cls, *args, **kwargs):
            result = super().dequeue_any(*args, **kwargs)
            if result is not None:
                worker._set_job_context(result[0])
            return result

    return _SetsContextOnDequeue


__all__ = ["LogContextWorker"]
