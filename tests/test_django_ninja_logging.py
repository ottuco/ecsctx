"""django-ninja request/response logging (#163591).

A real NinjaAPI, routed through Django's test client and the real logging
config (masking included), with django-cid reading the inbound traceparent.
No patching: each test reads the JSON lines the console handler wrote.
"""

import json

import pytest
from django.http import JsonResponse
from django.test import Client, override_settings
from django.urls import path
from ninja import NinjaAPI, Router, Schema
from ninja.errors import ValidationError
from ninja.security import HttpBearer
from ninja.throttling import AnonRateThrottle

from ecsctx.contrib.django.ninja_logging import ninja_api_logging

TRACE = "0af7651916cd43dd8448eb211c80319c"
TRACEPARENT = f"00-{TRACE}-b7ad6b7169203331-01"


class Payment(Schema):
    amount: int
    card_number: str | None = None
    password: str | None = None


class Bearer(HttpBearer):
    def authenticate(self, request, token):
        return token if token == "good-token" else None


api = NinjaAPI(urls_namespace="ecsctx-ninja-test")
ninja_api_logging(api)
ninja_api_logging(api)  # a second call adds nothing: one line each way (TestOneLineEachWay)


@api.get("/items/{item_id}")
def get_item(request, item_id: int):
    return {"id": item_id}


@api.post("/payments")
def create_payment(request, payment: Payment):
    return {"ok": True, "card_number": payment.card_number}


@api.get("/async/ping")
async def async_ping(request):
    return {"pong": True}


@api.get("/private", auth=Bearer())
def private(request):
    return {"secret": "s3cret-value"}


class _TokenUser:
    pk = 42
    is_authenticated = True

    def get_username(self):
        return "token-user"


class UserBearer(HttpBearer):
    def authenticate(self, request, token):
        return _TokenUser() if token == "good-token" else None


@api.get("/me", auth=UserBearer())
def me(request):
    return {"ok": True}


@api.get("/limited", throttle=AnonRateThrottle("1/m"))
def limited(request):
    return {"ok": True}


@api.get("/broken")
def broken(request):
    raise RuntimeError("kaboom")


# A service that answers a validation failure with 400, not ninja's 422.
strict_api = NinjaAPI(urls_namespace="ecsctx-ninja-test-strict")
ninja_api_logging(strict_api)


@strict_api.exception_handler(ValidationError)
def as_bad_request(request, exc):
    return JsonResponse({"detail": "bad"}, status=400)


@strict_api.post("/payments")
def strict_payment(request, payment: Payment):
    return {"ok": True}


# A service that adds its routers first and installs the logging after: ninja
# 1.5 applied add_decorator only to routers added later, so these logged
# nothing; the floor is 1.6.
routers_first_api = NinjaAPI(urls_namespace="ecsctx-ninja-test-routers-first")
early_router = Router()


@early_router.get("/ping")
def early_ping(request):
    return {"pong": True}


routers_first_api.add_router("/early", early_router)
ninja_api_logging(routers_first_api)


urlpatterns = [
    path("api/", api.urls),
    path("strict/", strict_api.urls),
    path("first/", routers_first_api.urls),
]

MIDDLEWARE = [
    "cid.middleware.CidMiddleware",
    "django.contrib.sessions.middleware.SessionMiddleware",
    "django.contrib.auth.middleware.AuthenticationMiddleware",
    "ecsctx.contrib.django.LoggingContextMiddleware",
]

pytestmark = [
    pytest.mark.urls(__name__),
    pytest.mark.django_db,
]


@pytest.fixture(autouse=True)
def _cid_settings():
    with override_settings(
        MIDDLEWARE=MIDDLEWARE,
        CID_GENERATE=True,
        CID_HEADER="HTTP_TRACEPARENT",
        CACHES={"default": {"BACKEND": "django.core.cache.backends.locmem.LocMemCache"}},
        DEBUG=False,
    ):
        from django.core.cache import cache

        cache.clear()  # throttle counters
        yield


def _api_lines(output):
    docs = [json.loads(line) for line in output.splitlines() if line.strip()]
    return [doc for doc in docs if doc.get("event", {}).get("action", "").startswith("api.")]


def _call(rendered, method, url, **kwargs):
    client = Client(raise_request_exception=False)
    responses = []
    output = rendered(
        lambda: responses.append(
            getattr(client, method)(url, HTTP_TRACEPARENT=TRACEPARENT, **kwargs)
        )
    )
    return responses[0], _api_lines(output)


class TestOneLineEachWay:
    def test_a_call_logs_one_received_and_one_sent_line_with_the_trace(self, rendered):
        response, lines = _call(rendered, "get", "/api/items/7")

        assert response.status_code == 200
        assert [line["event"]["action"] for line in lines] == [
            "api.request_received",
            "api.response_sent",
        ]
        assert [line["trace"]["id"] for line in lines] == [TRACE, TRACE]
        assert [line["message"] for line in lines] == [
            "api request received: GET /api/items/<item_id>",
            "api response sent: GET /api/items/<item_id> (200)",
        ]
        received, sent = lines
        assert received["view"] == sent["view"] == "get_item"
        assert sent["event"]["outcome"] == "success"
        assert sent["http"]["response"]["status_code"] == 200
        assert sent["http"]["response"]["body"] == {"id": 7}

    def test_a_router_added_before_the_call_is_logged_too(self, rendered):
        response, lines = _call(rendered, "get", "/first/early/ping")

        assert response.status_code == 200
        assert [line["event"]["action"] for line in lines] == [
            "api.request_received",
            "api.response_sent",
        ]

    def test_an_async_operation_is_logged_too(self, rendered):
        response, lines = _call(rendered, "get", "/api/async/ping")

        assert response.status_code == 200
        assert [line["event"]["action"] for line in lines] == [
            "api.request_received",
            "api.response_sent",
        ]
        assert lines[1]["http"]["response"]["body"] == {"pong": True}


class TestMasking:
    def test_request_and_response_bodies_are_masked(self, rendered):
        body = {"amount": 5, "card_number": "4111111111111111", "password": "hunter2"}
        response, lines = _call(
            rendered, "post", "/api/payments", data=body, content_type="application/json"
        )

        assert response.status_code == 200
        received, sent = lines
        logged = received["http"]["request"]["body"]
        assert logged["amount"] == 5
        assert logged["card_number"] == "411111******1111"
        assert "hunter2" not in json.dumps(lines)
        assert "4111111111111111" not in json.dumps(lines)
        assert sent["http"]["response"]["body"]["card_number"] == "411111******1111"

    def test_the_authorization_header_is_masked(self, rendered):
        _, lines = _call(rendered, "get", "/api/private", HTTP_AUTHORIZATION="Bearer good-token")

        assert "good-token" not in json.dumps(lines)


class TestUser:
    def test_both_lines_name_the_user_ninja_auth_returned(self, rendered):
        _, lines = _call(rendered, "get", "/api/me", HTTP_AUTHORIZATION="Bearer good-token")

        assert [line["event"]["action"] for line in lines] == [
            "api.request_received",
            "api.response_sent",
        ]
        assert [line.get("user", {}).get("id") for line in lines] == ["42", "42"]
        assert lines[0]["view"] == "me"

    def test_a_refused_request_still_logs_its_request_line_first(self, rendered):
        _, lines = _call(rendered, "get", "/api/me", HTTP_AUTHORIZATION="Bearer bad")

        assert [line["event"]["action"] for line in lines] == [
            "api.request_received",
            "api.response_sent",
        ]
        assert "user" not in lines[0]


class TestRefusals:
    def test_an_invalid_body_is_a_rejected_request(self, rendered):
        response, lines = _call(
            rendered, "post", "/api/payments", data={"amount": "x"}, content_type="application/json"
        )

        assert response.status_code == 422
        sent = lines[-1]
        assert sent["event"]["action"] == "api.request_rejected"
        assert sent["event"]["reason"] == "validation_failed"
        assert "error" not in sent

    def test_a_service_status_for_validation_is_still_named_by_the_exception(self, rendered):
        response, lines = _call(
            rendered, "post", "/strict/payments", data={"amount": "x"}, content_type="application/json"
        )

        assert response.status_code == 400
        assert lines[-1]["event"]["action"] == "api.request_rejected"
        assert lines[-1]["event"]["reason"] == "validation_failed"

    def test_a_throttled_request_is_a_rejected_request(self, rendered):
        _call(rendered, "get", "/api/limited")
        response, lines = _call(rendered, "get", "/api/limited")

        assert response.status_code == 429
        assert lines[-1]["event"]["action"] == "api.request_rejected"
        assert lines[-1]["event"]["reason"] == "throttled"

    def test_a_refused_token_is_a_failed_response(self, rendered):
        response, lines = _call(rendered, "get", "/api/private", HTTP_AUTHORIZATION="Bearer bad")

        assert response.status_code == 401
        assert lines[-1]["event"]["action"] == "api.response_sent"
        assert lines[-1]["event"]["outcome"] == "failure"
        assert lines[-1]["log.level"] == "warning"

    def test_an_exception_that_escapes_is_an_error_line_and_still_raises(self, rendered):
        response, lines = _call(rendered, "get", "/api/broken")

        assert response.status_code == 500
        sent = lines[-1]
        assert sent["event"]["action"] == "api.response_sent"
        assert sent["error"]["type"] == "RuntimeError"
        assert sent["log.level"] == "error"
        assert sent["http"]["response"]["status_code"] == 500


class TestUnreadableBody:
    def test_an_oversized_body_still_logs_its_request_line(self, rendered):
        body = {"amount": 5, "note": "x" * 200}
        with override_settings(DATA_UPLOAD_MAX_MEMORY_SIZE=50):
            _, lines = _call(
                rendered, "post", "/api/payments", data=body, content_type="application/json"
            )

        received = [line for line in lines if line["event"]["action"] == "api.request_received"]
        assert len(received) == 1
        assert received[0]["http"]["request"]["body"] is None
        assert received[0]["trace"]["id"] == TRACE


class TestSessionUser:
    """A session user, logged in with Django's auth, on sync and async views."""

    @pytest.fixture
    def logged_in(self, django_user_model):
        user = django_user_model.objects.create_user("session-user", password="x")
        with override_settings(SESSION_ENGINE="django.contrib.sessions.backends.signed_cookies"):
            client = Client(raise_request_exception=False)
            client.force_login(user)
            yield client, str(user.pk)

    def _lines(self, rendered, client, url):
        responses = []
        output = rendered(lambda: responses.append(client.get(url, HTTP_TRACEPARENT=TRACEPARENT)))
        return responses[0], _api_lines(output)

    @pytest.mark.parametrize("url", ["/api/items/7", "/api/async/ping"], ids=["sync", "async"])
    def test_both_lines_name_the_session_user(self, rendered, logged_in, url):
        client, user_id = logged_in

        response, lines = self._lines(rendered, client, url)

        assert response.status_code == 200
        assert [line["event"]["action"] for line in lines] == [
            "api.request_received",
            "api.response_sent",
        ]
        assert [line.get("user", {}).get("id") for line in lines] == [user_id, user_id]

    def test_async_view_with_an_unresolved_session_user_still_logs_both_lines(
        self, rendered, logged_in
    ):
        # Without LoggingContextMiddleware nothing resolved request.user; the
        # logger must not resolve it on the event loop.
        client, _ = logged_in
        middleware = [m for m in MIDDLEWARE if "LoggingContextMiddleware" not in m]

        with override_settings(MIDDLEWARE=middleware):
            response, lines = self._lines(rendered, client, "/api/async/ping")

        assert response.status_code == 200
        assert [line["event"]["action"] for line in lines] == [
            "api.request_received",
            "api.response_sent",
        ]
