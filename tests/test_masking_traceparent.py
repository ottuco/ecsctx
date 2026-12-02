"""A W3C traceparent is never a card number (#162406)."""

import logging
import random

import pytest

from ecsctx.masking.config import configure_masking_packs
from ecsctx.masking.filters import MaskPIIFilter
from ecsctx.masking.patterns import ALL_PACKS, holds_pan_run, mask_by_patterns, rules_for
from ecsctx.masking.tokens import make_label
from ecsctx.pii import configure_pii, tokenize
from ecsctx.processors import mask_sensitive_data

# The three QA samples from #154532 note-26.
QA_SAMPLES = [
    "00-96432853384ce6cd5344973cf197ece2-2b10a3d6f3bb4e87-01",
    "00-253255519454e4f954555c8f4c745935-9652a42399c603d0-01",
    "00-37432420939425c7fbd084b98003b3a0-cb61efd0e6ab6bb5-01",
]
PAN = "4111111111111111"
# An all-digit trace id, with a card number in the parent id.
ALL_DIGITS = f"00-{'1' * 32}-{PAN}-01"
ALL = rules_for(ALL_PACKS)


@pytest.fixture(autouse=True)
def _pci():
    configure_masking_packs(["pci", "financial_ids"])


def _masked_twice(text: str) -> str:
    once = mask_by_patterns(text, ALL)
    assert mask_by_patterns(once, ALL) == once
    return once


class TestTheQaSamples:
    @pytest.mark.parametrize("traceparent", QA_SAMPLES)
    def test_a_logged_header_is_left_as_sent(self, traceparent):
        event = {"event": "headers", "headers": {"traceparent": traceparent}}
        masked = mask_sensitive_data(None, "info", event)
        assert masked["headers"] == {"traceparent": traceparent}

    @pytest.mark.parametrize("text", ["traceparent={}", "traceparent: {}", '{{"traceparent": "{}"}}', "{}"])
    @pytest.mark.parametrize("traceparent", QA_SAMPLES)
    def test_it_is_left_whole_in_free_text(self, text, traceparent):
        assert _masked_twice(text.format(traceparent)) == text.format(traceparent)

    @pytest.mark.parametrize("traceparent", QA_SAMPLES)
    def test_it_holds_no_card_number(self, traceparent):
        assert not holds_pan_run(traceparent)

    @pytest.mark.parametrize("traceparent", QA_SAMPLES)
    def test_it_is_left_whole_in_uppercase(self, traceparent):
        text = f"traceparent={traceparent.upper()}"
        assert _masked_twice(text) == text
        assert not holds_pan_run(traceparent.upper())

    @pytest.mark.parametrize(("key", "field_type"), [("payment_id", "payment_id"), ("client_secret", "secret")])
    @pytest.mark.parametrize("traceparent", QA_SAMPLES)
    def test_under_a_pii_key_it_is_its_token(self, token_keyset_path, key, field_type, traceparent):
        configure_pii(token_keyset_path=token_keyset_path, env="test")
        assert MaskPIIFilter()._mask_dict({key: traceparent}) == {key: tokenize(traceparent, field_type)}

    @pytest.mark.parametrize("version", ["01", "12", "62", "99", "0a", "a1", "fe", "ff"])
    @pytest.mark.parametrize("traceparent", QA_SAMPLES)
    def test_any_version_is_left_whole(self, version, traceparent):
        traceparent = f"{version}{traceparent[2:]}"
        assert _masked_twice(f"traceparent={traceparent}") == f"traceparent={traceparent}"
        masked = mask_sensitive_data(None, "info", {"headers": {"traceparent": traceparent}})
        assert masked["headers"] == {"traceparent": traceparent}
        assert not holds_pan_run(traceparent)

    @pytest.mark.parametrize("traceparent", QA_SAMPLES)
    def test_a_real_log_call_keeps_it(self, rendered, traceparent):
        output = rendered(lambda: logging.getLogger("utils").warning("traceparent=%s card=%s", traceparent, PAN))
        assert traceparent in output
        assert PAN not in output
        assert "411111******1111" in output


class TestStillMasked:
    @pytest.mark.parametrize(
        ("text", "masked"),
        [
            (f"card {PAN} {QA_SAMPLES[2]}", f"card 411111******1111 {QA_SAMPLES[2]}"),
            (f"{QA_SAMPLES[2]} {PAN}", f"{QA_SAMPLES[2]} 411111******1111"),
            (f"{PAN}-{QA_SAMPLES[2]}", f"411111******1111-{QA_SAMPLES[2]}"),
            (f"{QA_SAMPLES[2]}-{PAN}", f"{QA_SAMPLES[2]}-411111******1111"),
            (f"{QA_SAMPLES[0]},{PAN}", f"{QA_SAMPLES[0]},411111******1111"),
        ],
    )
    def test_a_card_number_beside_a_traceparent(self, text, masked):
        assert _masked_twice(text) == masked

    def test_an_all_digit_trace_id(self):
        assert holds_pan_run(ALL_DIGITS)
        masked = _masked_twice(f"traceparent={ALL_DIGITS}")
        assert PAN not in masked
        assert "*" in masked

    def test_an_all_digit_trace_id_in_a_logged_header(self):
        masked = mask_sensitive_data(None, "info", {"headers": {"traceparent": ALL_DIGITS}})
        assert PAN not in masked["headers"]["traceparent"]

    @pytest.mark.parametrize(("key", "field_type"), [("payment_id", "payment_id"), ("client_secret", "secret")])
    @pytest.mark.parametrize("traceparent", QA_SAMPLES)
    def test_inside_a_longer_value_under_a_pii_key_it_is_the_label(
        self, token_keyset_path, key, field_type, traceparent
    ):
        configure_pii(token_keyset_path=token_keyset_path, env="test")
        masked = MaskPIIFilter()._mask_dict({key: f"trace {traceparent}"})
        assert masked == {key: f"[{make_label(field_type)}]"}


def test_ten_thousand_traceparents_are_left_as_sent():
    rng = random.Random(162406)
    traceparents = []
    while len(traceparents) < 10_000:
        trace_id = f"{rng.getrandbits(128):032x}"
        if trace_id.isdigit():
            continue
        traceparents.append(f"{rng.getrandbits(8):02x}-{trace_id}-{rng.getrandbits(64):016x}-01")
    assert [value for value in traceparents if holds_pan_run(value)] == []
    for context in ("traceparent={}", "headers {}", '{{"traceparent": "{}"}}'):
        lines = [context.format(value) for value in traceparents]
        masked = mask_by_patterns("\n".join(lines), ALL).split("\n")
        assert [line for line, out in zip(lines, masked, strict=True) if out != line] == []
