"""
Log the requests a django-ninja API receives and the responses it sends.

The django-ninja counterpart of the DRF ``api_logging`` decorator: the same
``api.request_received``, ``api.response_sent`` and ``api.request_rejected``
events, fields and masking, for every operation of a ``NinjaAPI``::

    # api.py
    from ninja import NinjaAPI
    from ecsctx.contrib.django.ninja_logging import ninja_api_logging

    api = NinjaAPI()
    ninja_api_logging(api)  # before api.urls is built

Import this module where the API is built, never from settings: django-ninja
reads Django settings when it is imported. Install ``ecsctx[django,ninja]``:
the ``django`` extra for the package it lives in, ``ninja`` for django-ninja
1.6 or later: on 1.5, ``add_decorator`` skips routers added before the call,
which then log nothing.
"""

from __future__ import annotations

import inspect
import json
from functools import wraps

import structlog
from django.http import HttpRequest, HttpResponseBase
from ipware import get_client_ip
from ninja import NinjaAPI
from ninja.errors import Throttled, ValidationError

from ecsctx.contrib.django.routes import log_user, loggable_path, route_of
from ecsctx.events.http import (
    API_REQUEST_RECEIVED,
    API_REQUEST_REJECTED,
    API_RESPONSE_SENT,
    ApiRejection,
)
from ecsctx.events.spec import Outcome
from ecsctx.events.timing import Timer

logger = structlog.get_logger(__name__)

# The exception ninja turned into this request's response, set by the API's
# on_exception (see ninja_api_logging).
_HANDLED_EXCEPTION = "_ecsctx_handled_exception"
# Set once the request line is written, so it is written once.
_REQUEST_LOGGED = "_ecsctx_request_logged"
_FORM = "application/x-www-form-urlencoded"
# Set on an API once its logging is installed, so a second call adds nothing.
_INSTALLED = "_ecsctx_api_logging"


def ninja_api_logging(api: NinjaAPI) -> None:
    """Log every operation of ``api``: one line when a request arrives, one
    when its response leaves.

    Call it once, before ``api.urls`` is built. As DRF's ``api_logging`` does,
    the request line is written once authentication has run, so it names the
    user ninja's auth resolved: just before the view for an accepted request,
    and just before the response line for one refused earlier (authentication,
    throttling, validation). The response line wraps ninja's whole handling of
    the operation, so every request gets both.
    """
    if getattr(api, _INSTALLED, False):
        return
    setattr(api, _INSTALLED, True)
    on_exception = api.on_exception

    # ninja calls ``self.api.on_exception(request, exc)`` for every refusal and
    # error (Operation._run_checks, Operation.run): replacing it on the instance
    # sees them all. tests/test_django_ninja_logging.py's refusal tests fail if a
    # ninja upgrade stops calling it.
    #
    # ninja turns a refusal into a response inside the operation, so the
    # wrapper below sees only a status code. Recording the exception here is
    # the one place it is still an object: a throttled or invalid request is
    # named by its type, as DRF's handle_exception lets api_logging do, not
    # guessed from a status a service's own handler may have changed.
    @wraps(on_exception)
    def recording_on_exception(request, exc):
        setattr(request, _HANDLED_EXCEPTION, exc)
        return on_exception(request, exc)

    api.on_exception = recording_on_exception
    # "operation" wraps the view function, after authentication and validation;
    # "view" wraps all of ninja's handling, refusals included.
    api.add_decorator(_log_accepted_request, mode="operation")
    api.add_decorator(_logged, mode="view")


def _log_accepted_request(view_func):
    """Write the request line just before the view runs.

    One wrapper for sync and async views: ninja decides an operation is async
    from the function it was given, and awaits what this returns, the view's
    coroutine. The line is written when the view is called.
    """
    view = view_func.__name__

    @wraps(view_func)
    def entered(request, *args, **kwargs):
        _log_request_received(request, view)
        return view_func(request, *args, **kwargs)

    return entered


def _logged(run):
    """Wrap one operation's ``run`` (sync or async) with the response line, and
    the request line of a request refused before the view."""
    view = _view_name(run)

    def close(request, response, exc, duration_ns):
        if not getattr(request, _REQUEST_LOGGED, False):
            _log_request_received(request, view)
        _log_response_sent(request, view, response, exc, duration_ns)

    if inspect.iscoroutinefunction(run):

        @wraps(run)
        async def logged_async(request, *args, **kwargs):
            timer = Timer()
            response = exc = None
            try:
                response = await run(request, *args, **kwargs)
            except Exception as e:
                exc = e
                raise
            finally:
                close(request, response, exc, timer.ns)
            return response

        return logged_async

    @wraps(run)
    def logged(request, *args, **kwargs):
        timer = Timer()
        response = exc = None
        try:
            response = run(request, *args, **kwargs)
        except Exception as e:
            exc = e
            raise
        finally:
            close(request, response, exc, timer.ns)
        return response

    return logged


def _view_name(run) -> str | None:
    """The operation's function name, as DRF's line names the view class."""
    view_func = getattr(getattr(run, "__self__", None), "view_func", None)
    return getattr(view_func, "__name__", None)


def _user_fields(request: HttpRequest) -> dict | None:
    """``user.*`` for the user ninja's auth returned, else for the user Django
    already resolved for this request.

    Never resolves one itself: ``request.user`` is lazy, and reading it runs a
    session and database lookup, which Django refuses on an async view's event
    loop (SynchronousOnlyOperation). Django caches the user it resolved
    (``_cached_user`` sync, ``_acached_user`` from ``auser()``);
    ``LoggingContextMiddleware`` resolves it for every request it sees.
    """
    try:
        auth = getattr(request, "auth", None)
        if getattr(auth, "is_authenticated", False):
            return log_user(auth)
        cached = vars(request)
        return log_user(cached.get("_cached_user") or cached.get("_acached_user"))
    except Exception:  # noqa: BLE001 - a user that cannot be read is left out, not the line
        return None


def _request_body(request: HttpRequest):
    """A JSON or form body as data, else ``None`` (a file upload is not logged).

    Read without changing the answer: the body is cached for ninja, and one that
    cannot be read or parsed (over ``DATA_UPLOAD_MAX_MEMORY_SIZE``, not JSON) is
    logged as ``None`` and left for ninja to refuse; the line itself is still
    written.
    """
    content_type = request.content_type or ""
    try:
        if content_type == "application/json" or content_type.endswith("+json"):
            return json.loads(request.body) or None
        if content_type == _FORM:
            return request.POST.dict() or None
    except Exception:  # noqa: BLE001 - an unreadable body is logged as None
        return None
    return None


def _response_body(response: HttpResponseBase | None):
    if response is None or getattr(response, "streaming", False):
        return None
    if "json" not in response.get("Content-Type", "").split(";")[0]:
        return None
    try:
        return json.loads(response.content)
    except ValueError:
        return None


def _log_request_received(request: HttpRequest, view: str | None) -> None:
    setattr(request, _REQUEST_LOGGED, True)
    # A logging failure must never replace the answer.
    try:
        fields = {
            "view": view,
            "ecs_event": API_REQUEST_RECEIVED.ecs(),
            "http": {
                "request": {
                    "method": request.method,
                    "headers": dict(request.headers),
                    "body": _request_body(request),
                }
            },
            "url": {"path": loggable_path(request)},
        }
        client_ip, _ = get_client_ip(request)
        if client_ip:
            fields["client"] = {"ip": str(client_ip)}
        if user_agent := request.META.get("HTTP_USER_AGENT", ""):
            fields["user_agent"] = {"original": user_agent}
        if user_fields := _user_fields(request):
            fields["user"] = user_fields
        logger.info(
            "api request received: %s %s", request.method, route_of(request), **fields
        )
    except Exception:  # noqa: BLE001, S110 - logging never alters request handling
        pass


def _boundary_event(handled, status_code: int, duration_ns: int):
    """response_sent, or request_rejected if the request never reached the view."""
    if isinstance(handled, Throttled):
        return API_REQUEST_REJECTED.ecs(
            outcome=Outcome.FAILURE, reason=ApiRejection.THROTTLED, duration_ns=duration_ns
        )
    if isinstance(handled, ValidationError):
        return API_REQUEST_REJECTED.ecs(
            outcome=Outcome.FAILURE,
            reason=ApiRejection.VALIDATION_FAILED,
            duration_ns=duration_ns,
        )
    outcome = Outcome.SUCCESS if status_code < 400 else Outcome.FAILURE
    return API_RESPONSE_SENT.ecs(outcome=outcome, duration_ns=duration_ns)


def _log_response_sent(request, view, response, exc, duration_ns) -> None:
    try:
        # An exception that escaped ninja (its default handler re-raises outside
        # DEBUG) reaches Django as a 500.
        status_code = response.status_code if response is not None else 500
        handled = None if exc is not None else getattr(request, _HANDLED_EXCEPTION, None)
        fields = {
            "view": view,
            "ecs_event": _boundary_event(handled, status_code, duration_ns),
            "http": {
                "request": {"method": request.method},
                "response": {
                    "status_code": status_code,
                    "headers": dict(response.items()) if response is not None else {},
                    "body": _response_body(response),
                },
            },
            "url": {"path": loggable_path(request)},
        }
        # Only an exception that escaped: a refusal ninja answered is the API
        # working as designed, and event.reason already names it.
        if exc is not None:
            fields["error"] = {"type": exc.__class__.__name__}
        if user_fields := _user_fields(request):
            fields["user"] = user_fields

        log = logger.info if status_code < 400 else logger.warning
        if status_code >= 500:
            log = logger.error
        log(
            "api response sent: %s %s (%s)",
            request.method,
            route_of(request),
            status_code,
            **fields,
        )
    except Exception:  # noqa: BLE001, S110 - logging never alters request handling
        pass


__all__ = ["ninja_api_logging"]
