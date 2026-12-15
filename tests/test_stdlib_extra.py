"""A stdlib library's `extra=` ECS fields reach the JSON, allow-listed (#163593).

ottu-py logs with the stdlib logger, not structlog, and passes its ECS fields
as `extra=`. The line goes through get_logging_config()'s real
foreign_pre_chain, masking included; each test reads what the console handler
wrote.
"""

import json
import logging

import structlog

from ecsctx import logging_context

BEARER_HEADER = "Bearer test_token_not_a_secret"
CARD = "4111111111111111"


def _log_net_response(**more):
    logging.getLogger("ottu-py").info(
        "net response received",
        extra={
            "ecs_event": {
                "action": "net.response_received",
                "outcome": "success",
                "duration": 1_200_000,
            },
            "http": {
                "request": {"method": "POST", "headers": {"Authorization": BEARER_HEADER}},
                "response": {"status_code": 201},
            },
            "url": {"full": "https://pg.ottu.net/b/checkout/v1/pymt-txn/"},
            "labels": {"gateway": "knet"},
            **more,
        },
    )


def _line(output, message="net response received"):
    lines = [json.loads(line) for line in output.splitlines() if line.startswith("{")]
    return next(line for line in lines if line.get("message") == message)


class TestListedFieldsShip:
    def test_event_http_url_and_labels_render(self, rendered):
        line = _line(rendered(_log_net_response))

        assert line["event"]["action"] == "net.response_received"
        assert line["event"]["outcome"] == "success"
        assert line["event"]["duration"] == 1_200_000
        assert line["http"]["response"]["status_code"] == 201
        assert line["http"]["request"]["method"] == "POST"
        assert line["url"]["full"] == "https://pg.ottu.net/b/checkout/v1/pymt-txn/"
        assert line["labels"] == {"gateway": "knet"}

    def test_an_error_object_renders(self, rendered):
        output = rendered(
            lambda: _log_net_response(error={"type": "ConnectTimeout", "message": "timed out"})
        )

        assert _line(output)["error"]["type"] == "ConnectTimeout"


class TestMaskingAndTheAllowList:
    def test_the_authorization_header_ships_masked(self, rendered):
        output = rendered(_log_net_response)

        assert "test_token_not_a_secret" not in output
        shipped = _line(output)["http"]["request"]["headers"]["Authorization"]
        assert shipped.startswith("ptok:") or shipped == "[SECRET-MASKED]"

    def test_an_unlisted_key_does_not_ship(self, rendered):
        output = rendered(lambda: _log_net_response(card_number=CARD, request_body={"a": 1}))

        line = _line(output)
        assert "card_number" not in line
        assert "request_body" not in line
        assert CARD not in output


class TestOnlyObjectsShip:
    def test_a_listed_key_with_a_flat_value_does_not_ship(self, rendered):
        output = rendered(
            lambda: logging.getLogger("ottu-py").info(
                "flat fields",
                extra={"url": "https://pg.ottu.net/x", "error": "boom", "http": "POST", "labels": "x"},
            )
        )

        line = _line(output, "flat fields")
        assert "url" not in line
        assert "error" not in line
        assert "http" not in line
        assert "labels" not in line

    def test_a_flat_value_bound_through_contextvars_is_left_as_it_was(self, rendered):
        def log():
            structlog.contextvars.bind_contextvars(url="https://bound.example/x")
            try:
                logging.getLogger("thirdparty.client").warning("a third-party line")
            finally:
                structlog.contextvars.clear_contextvars()

        assert "https://bound.example/x" in json.dumps(_line(rendered(log), "a third-party line"))


class TestAnExceptionLine:
    def test_an_error_from_extra_keeps_the_exceptions_stack_trace(self, rendered):
        def log():
            try:
                raise TimeoutError("read timed out")
            except TimeoutError:
                logging.getLogger("ottu-py").exception(
                    "net request failed",
                    extra={"error": {"type": "ReadTimeout"}, "url": {"full": "https://pg.ottu.net/x"}},
                )

        line = _line(rendered(log), "net request failed")
        assert line["error"]["type"] == "ReadTimeout"
        assert "TimeoutError: read timed out" in line["error"]["stack_trace"]


class TestPrecedenceAndTheCallersDict:
    def test_extra_labels_win_over_the_logging_contexts(self, rendered):
        def log():
            with logging_context(labels={"merchant": "m-1"}):
                _log_net_response()

        assert _line(rendered(log))["labels"] == {"gateway": "knet"}

    def test_the_callers_extra_dict_is_not_changed(self, rendered):
        http = {"request": {"headers": {"Authorization": BEARER_HEADER}}}
        error = {"type": "ReadTimeout"}

        def log():
            try:
                raise TimeoutError("read timed out")
            except TimeoutError:
                logging.getLogger("ottu-py").exception(
                    "reused dicts", extra={"http": http, "error": error}
                )

        rendered(log)

        assert http == {"request": {"headers": {"Authorization": BEARER_HEADER}}}
        assert error == {"type": "ReadTimeout"}


class TestTheChainStillApplies:
    def test_event_contract_flags_a_failure_logged_below_warning(self, rendered):
        def log():
            logging.getLogger("ottu-py").info(
                "net request failed quietly",
                extra={"ecs_event": {"action": "net.request_failed", "outcome": "failure"}},
            )

        line = _line(rendered(log), "net request failed quietly")
        assert "log_contract" in line["labels"]

    def test_the_contract_never_writes_into_the_callers_dicts(self, rendered):
        labels = {"gateway": "knet"}
        ecs_event = {"action": "net.request_failed", "outcome": "failure"}

        def log():
            logging.getLogger("ottu-py").info(
                "reused event", extra={"ecs_event": ecs_event, "labels": labels}
            )

        line = _line(rendered(log), "reused event")
        assert "log_contract" in line["labels"]
        assert labels == {"gateway": "knet"}
        assert ecs_event == {"action": "net.request_failed", "outcome": "failure"}

    def test_the_logging_context_still_fills_what_extra_leaves_out(self, rendered):
        def log():
            with logging_context(session_id="sess-1", labels={"merchant": "m-1"}):
                logging.getLogger("ottu-py").info(
                    "in a request", extra={"url": {"full": "https://pg.ottu.net/x"}}
                )

        line = _line(rendered(log), "in a request")
        assert line["url"]["full"] == "https://pg.ottu.net/x"
        assert line["session_id"] == "sess-1"
        assert line["labels"] == {"merchant": "m-1"}
