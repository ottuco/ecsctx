import structlog
from ipware import get_client_ip
from rest_framework.exceptions import APIException, Throttled, ValidationError
from rest_framework.response import Response

from ecsctx.contrib.django.routes import loggable_path
from ecsctx.events.http import (
    API_REQUEST_RECEIVED,
    API_REQUEST_REJECTED,
    API_RESPONSE_SENT,
    ApiRejection,
)
from ecsctx.events.spec import Outcome
from ecsctx.events.timing import Timer

logger = structlog.get_logger(__name__)


def _log_user(user):
    """ECS ``user.*`` fields for an authenticated user, or ``None``.

    Emits ``user.id`` (stable identifier — int pk or SSO uuid) and ``user.name``
    (the username — ``user.name`` is the ECS field for it, see
    https://www.elastic.co/docs/reference/ecs/ecs-user). The root ``user`` block is
    not touched by ``mask_sensitive_data`` (which only scrubs headers/body/payload
    containers), so these values are logged as-is.
    """
    if not (user and getattr(user, "is_authenticated", False)):
        return None

    fields = {"id": str(user.pk)}
    name = user.get_username()
    if name:
        fields["name"] = name
    return fields


def _resolved_user(request):
    """The user DRF's authentication resolved for ``request``, or ``None``.

    Never ``request.user``: before authentication has run (a request refused
    earlier, by content negotiation or versioning) that property authenticates,
    and a refusal raised from a logging line would replace the response.
    """
    return vars(request).get("_user") if request is not None else None


def _route(request):
    """The URL pattern the request matched, e.g. ``/v1/cards/<str:token>/``.

    The path put whatever the URL carries into the message -- a card token, a
    payment id -- so no two lines grouped, and a token is a credential. Every
    request to a view matches the same route. A view called without URL
    resolution (``APIRequestFactory`` in a test) has no match, and names its
    path.
    """
    if (match := request.resolver_match) is None:
        return request.path
    return f"/{match.route}"


def api_logging(view_cls):
    """
    Log the request this service received and the response it sent, for DRF views.

    - request received: logged in initial() with request headers, body, client IP,
      user agent
    - response sent: logged in dispatch() with response status, headers, body
    - Both messages name the route, not the path (_route); url.path is the path
      with its classified route parameters masked (loggable_path)
    - Masking/tokenization handled by mask_sensitive_data processor
    - Field explosion prevented by ES flattened type mapping

    Neither message says "inbound" or "outbound". A service that logs this
    boundary also calls out to third parties, and those calls are outbound too —
    one word for both leaves a reader with no way to tell "we answered a caller"
    from "a gateway answered us".
    """

    exception_status_map = {
        "ValidationError": 400,
        "ParseError": 400,
        "AuthenticationFailed": 401,
        "NotAuthenticated": 401,
        "PermissionDenied": 403,
        "DoesNotExist": 404,
        "ObjectDoesNotExist": 404,
        "MethodNotAllowed": 405,
        "Conflict": 409,
    }

    def _resolve_status_code(response, exception):
        """
        Determine the most accurate HTTP status code.
        """
        if response is not None:
            return response.status_code

        if exception is not None:
            if hasattr(exception, "status_code"):
                return exception.status_code

            exc_name = exception.__class__.__name__
            if exc_name in exception_status_map:
                return exception_status_map[exc_name]
        return 500

    def _boundary_event(exc, status_code, duration_ns):
        """The closing event: response_sent, or request_rejected if the request
        never reached the view.

        A throttled or invalid request was refused at the boundary, not answered
        by the view, and separating the two makes "why are requests being
        refused?" one aggregation instead of a scan of status codes.
        """
        if isinstance(exc, Throttled):
            return API_REQUEST_REJECTED.ecs(
                outcome=Outcome.FAILURE, reason=ApiRejection.THROTTLED, duration_ns=duration_ns
            )
        if isinstance(exc, ValidationError):
            return API_REQUEST_REJECTED.ecs(
                outcome=Outcome.FAILURE,
                reason=ApiRejection.VALIDATION_FAILED,
                duration_ns=duration_ns,
            )
        outcome = Outcome.SUCCESS if status_code < 400 else Outcome.FAILURE
        return API_RESPONSE_SENT.ecs(outcome=outcome, duration_ns=duration_ns)

    class LoggedView(view_cls):
        # DRF's handle_exception turns Throttled/ValidationError into ordinary
        # responses inside dispatch, so they never reach the except clause
        # below. Capturing here is the only place the refusal is still an
        # exception object rather than a status code we would have to guess at.
        _handled_exception = None

        def handle_exception(self, exc):
            self._handled_exception = exc
            return super().handle_exception(exc)

        def initial(self, request, *args, **kwargs):
            if request.method == "OPTIONS":
                return super().initial(request, *args, **kwargs)

            client_ip, _ = get_client_ip(request)
            user_agent = request.META.get("HTTP_USER_AGENT", "")

            # Log INBOUND
            log_kwargs = {
                "view": view_cls.__name__,
                "ecs_event": API_REQUEST_RECEIVED.ecs(),
                "http": {
                    "request": {
                        "method": request.method,
                        "headers": dict(request.headers),
                    }
                },
                "url": {"path": loggable_path(request)},
            }
            if client_ip:
                log_kwargs["client"] = {"ip": str(client_ip)}
            if user_agent:
                log_kwargs["user_agent"] = {"original": user_agent}

            # Logging must not change how a request is answered, so DRF
            # authenticates in its own order (content negotiation, versioning,
            # then authentication) and the line names the user it resolved.
            # Reading `request.user` up front ran authentication first and
            # swallowed its refusal: DRF then answered NotAuthenticated instead of
            # the authenticator's reason (#162363).
            #
            # The body is read only once DRF accepted the request: read first, a
            # malformed body answered 400 to a caller whose token was refused,
            # where an undecorated view answers 401. A refused request is logged
            # without its body. A body that fails to parse after acceptance still
            # raises, as before, once the line is written.
            accepted = False
            parse_error = None
            try:
                super().initial(request, *args, **kwargs)
                accepted = True
            finally:
                body = None
                if accepted:
                    try:
                        body = request.data or None
                    except APIException as exc:
                        parse_error = exc
                log_kwargs["http"]["request"]["body"] = body
                if fields := _log_user(_resolved_user(request)):
                    log_kwargs["user"] = fields
                # A logging failure must never replace the answer, least of all
                # an exception DRF is about to turn into a 401 or a 406.
                try:
                    logger.info(
                        "api request received: %s %s",
                        request.method,
                        _route(request),
                        **log_kwargs,
                    )
                except Exception:  # noqa: BLE001, S110 - logging never alters request handling
                    pass
            if parse_error is not None:
                raise parse_error

        def dispatch(self, request, *args, **kwargs):
            if request.method == "OPTIONS":
                return super().dispatch(request, *args, **kwargs)

            response = None
            exc = None
            timer = Timer()

            try:
                response = super().dispatch(request, *args, **kwargs)
            except Exception as e:
                exc = e
                raise
            finally:
                # This block runs regardless of whether the view succeeded or crashed
                # Deliberately from `exc` only, not from the DRF-handled
                # exception. A throttled or invalid request is the system
                # working as designed, not an error condition — populating
                # error.type for it would make every "count the errors"
                # dashboard include successful rate limiting. The bounded
                # event.reason already says which refusal it was, from a
                # vocabulary we control, which error.type is not.
                exception_type = exc.__class__.__name__ if exc else None
                status_code = _resolve_status_code(response, exc)
                self._log_response_sent(
                    request,
                    response,
                    status_code,
                    exception_type,
                    exc or self._handled_exception,
                    timer.ns,
                )

            return response

        def _log_response_sent(
            self,
            request,
            response,
            status_code,
            exception_type=None,
            exc=None,
            duration_ns=None,
        ):
            # Extract response details safely
            response_headers = (
                dict(response.items())
                if response and hasattr(response, "items")
                else {}
            )

            response_body = None
            if (
                response
                and isinstance(response, Response)
                and hasattr(response, "data")
            ):
                response_body = response.data
                # Exclude specific keys to protect PII or avoid huge blobs
                ignore_keys = getattr(self, "logging_ignore_response_keys", None)
                if ignore_keys and isinstance(response_body, dict):
                    response_body = {
                        k: v for k, v in response_body.items() if k not in ignore_keys
                    }

            log_payload = {
                "view": view_cls.__name__,
                "ecs_event": _boundary_event(exc, status_code, duration_ns),
                "http": {
                    "request": {"method": request.method},
                    "response": {
                        "status_code": status_code,
                        "headers": response_headers,
                        "body": response_body,
                    },
                },
                "url": {"path": loggable_path(request)},
            }

            if exception_type:
                log_payload["error"] = {"type": exception_type}

            # The DRF request (self.request) carries the user authentication
            # resolved during dispatch; the raw Django `request.user` is not
            # updated for token/JWT auth. Read without authenticating: a request
            # refused before authentication ran must keep that answer.
            user = _resolved_user(getattr(self, "request", None))
            if fields := _log_user(user):
                log_payload["user"] = fields

            log_level = logger.info if status_code < 400 else logger.warning
            if status_code >= 500:
                log_level = logger.error

            log_level(
                "api response sent: %s %s (%s)",
                request.method,
                _route(request),
                status_code,
                **log_payload,
            )

    LoggedView.__name__ = view_cls.__name__
    LoggedView.__module__ = view_cls.__module__
    LoggedView.__doc__ = view_cls.__doc__
    return LoggedView
