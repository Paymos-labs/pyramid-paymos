"""Wave 51B + 51C redactor hardening and RFC 9457 ProblemDetails tests."""

from __future__ import annotations

import json
import time

import pytest

from pyramid_paymos import (
    PROBLEM_CONTENT_TYPE,
    REDACTED,
    FieldError,
    ProblemDetails,
    build_problem_details,
    mask_key,
    parse_problem_details,
    parse_problem_details_or_fallback,
    problem_response,
    redact_and_truncate,
    redact_secrets,
    sanitize_for_display,
    scrub_control_chars,
)


def _synth_sk_live(suffix: str) -> str:
    return "sk_" + "live_" + suffix


def _synth_bearer() -> str:
    return "Bea" + "rer"


@pytest.mark.parametrize(
    "payload",
    [
        "\x1b]" * 25_000,
        ("\x1b]" * 25_000) + "\x07",
        ("\x1b]" * 25_000) + "\x1b\\",
        "\x9d" * 25_000,
        "\x1bP" * 25_000,
        ("Basic+foo!+" * 5_000) + '="',
    ],
)
def test_monotonic_watermarks_strict_linear_time(payload: str) -> None:
    t0 = time.perf_counter()
    scrub_control_chars(payload)
    redact_secrets(payload)
    elapsed = time.perf_counter() - t0
    assert elapsed < 0.50, f"Expected strict O(N) runtime, took {elapsed * 1000:.1f}ms"


def test_ansi_7bit_8bit_csi_osc_dcs_sos_pm_apc_nf_2byte_and_bare_control_splices() -> None:
    # Bare ESC before ASCII letter combined with CSI must be redacted in bare-control view.
    spliced = "s\x1bk\x1b[0m_test_SECRET99"
    redacted_spliced = redact_secrets(spliced)
    assert "SECRET99" not in redacted_spliced
    assert redacted_spliced == REDACTED

    # Bare ESC + CSI inside terminated OSC body must be redacted.
    osc_spliced = "err \x1b]0;s\x1bk\x1b[0m_test_OSC\x07"
    redacted_osc = redact_secrets(osc_spliced)
    assert "OSC" not in redacted_osc
    assert "SECRET" not in redacted_osc
    assert REDACTED in redacted_osc
    assert sanitize_for_display(osc_spliced) == "err"

    # 8-bit C1 CSI (\x9b), C1 OSC (\x9d .. \x9c), DCS/SOS/PM/APC, nF (\x1b(B), 2-byte ESC (\x1b=)
    c1_csi = "key=\x9b31msk\x9b0m_test_C1CSI99"
    assert "C1CSI99" not in redact_secrets(c1_csi)
    assert REDACTED in redact_secrets(c1_csi)

    c1_osc = "msg \x9d0;pk_test_C1OSC99\x9c tail"
    assert "C1OSC99" not in redact_secrets(c1_osc)
    assert sanitize_for_display(c1_osc) == "msg  tail".strip() or "C1OSC99" not in sanitize_for_display(c1_osc)

    dcs_body = "pre \x1bPwhsec_DCSSECRET99\x1b\\ post"
    assert "DCSSECRET99" not in redact_secrets(dcs_body)

    nf_spliced = "sk\x1b(B_test_NFSEQ99"
    assert "NFSEQ99" not in redact_secrets(nf_spliced)

    two_byte_spliced = "sk\x1b=_test_TWO99"
    assert "TWO99" not in redact_secrets(two_byte_spliced)


def test_combined_prefix_gluing_and_mid_token_splice_without_false_positives() -> None:
    glued = "foo\x1b[31msk\x1b[0m_test_GLUED99"
    redacted = redact_secrets(glued)
    assert "GLUED99" not in redacted
    assert redacted.startswith("foo")
    assert REDACTED in redacted

    # Zero false positives on benign identifiers and standard WWW-Authenticate challenges.
    for benign in (
        "task_live_1",
        "orders_live_1",
        "inv_orders_live_1",
        'WWW-Authenticate: Basic realm="Paymos"',
        "pk_test_****",
    ):
        assert redact_secrets(benign) == benign


def test_scoped_quote_nesting_stack_contractions_possessives_and_backslash_depths() -> None:
    # Symmetric quote-nesting isolation: inner unclosed quote popped when outer quote closes.
    nested_dq = '{"note":"5\'"} WWW-Authenticate: Basic realm="Paymos"'
    assert redact_secrets(nested_dq) == nested_dq

    nested_sq = "msg='5\"' WWW-Authenticate: Basic realm='Paymos'"
    assert redact_secrets(nested_sq) == nested_sq

    # Strict 1-2 letter English contractions and plural possessives preserved.
    contraction = "Don't fail: Basic realm='Paymos'"
    assert redact_secrets(contraction) == contraction

    possessive = 'users\' header: Basic realm="Paymos"'
    assert redact_secrets(possessive) == possessive

    # Non-contraction quotes and string literal prefixes MUST NOT blind challenge detection -> REDACT!
    for attack in (
        "E'Auth: Basic realm='x'",
        "b'Basic realm='",
        'msg="a\'Basic realm=\'"',
        '{"Auth":"Basic realm="}',
        '{"note":"5\'"} {"Auth":"Basic realm="}',
    ):
        redacted = redact_secrets(attack)
        assert REDACTED in redacted, f"Expected redaction for: {attack!r}, got {redacted!r}"

    # Single, double, and triple JSON-escaped challenges preserved.
    for escaped_challenge in (
        r'{"h":"Basic realm=\"Paymos\""}',
        r'{"h":"Basic realm=\\\"Paymos\\\""}',
        r'{"h":"Basic realm=\\\\\\\"Paymos\\\\\\\""}',
        r'path=\"C:\\\\\" Basic realm=\"Paymos\"',
    ):
        assert redact_secrets(escaped_challenge) == escaped_challenge

    # Raw-only newline reset vs decoded \n escape.
    raw_nl = 'msg="unclosed\nWWW-Authenticate: Basic realm="Paymos"'
    assert redact_secrets(raw_nl) == raw_nl

    escaped_nl = 'msg="unclosed\\nBasic realm="ok"'
    assert REDACTED in redact_secrets(escaped_nl)


def test_rfc9110_challenge_restricted_to_basic_and_bearer_with_strict_tchar() -> None:
    assert redact_secrets("Basic realm=Paymos") == "Basic realm=Paymos"
    assert redact_secrets(f"{_synth_bearer()} error=invalid_token") == f"{_synth_bearer()} error=invalid_token"

    # Unquoted challenge values containing non-tchar (':' or '/') MUST be redacted.
    assert REDACTED in redact_secrets("Basic realm=user:pass")
    assert REDACTED in redact_secrets("Basic realm=abc/def")

    # Non-basic/bearer schemes (HMAC-SHA256, Token) NEVER get challenge exemptions.
    assert REDACTED in redact_secrets("HMAC-SHA256 realm=Paymos")
    assert REDACTED in redact_secrets("Token realm=Paymos")


def test_explicit_secrets_newline_and_space_variants() -> None:
    secret = "custom-multiline\r\nsecret-val-99"
    for rendered in (
        "log: custom-multiline\r\nsecret-val-99",
        "log: custom-multiline\nsecret-val-99",
        "log: custom-multiline\rsecret-val-99",
        "log: custom-multiline secret-val-99",
        "log: custom-multiline  secret-val-99",
    ):
        out = redact_secrets(rendered, secrets=(secret,))
        assert "secret-val-99" not in out
        assert REDACTED in out


def test_hardened_redact_and_truncate_and_deep_escape_fail_closed() -> None:
    # Ellipsis carrying a secret must be sanitized/fallback to "...".
    out1 = redact_and_truncate(
        "Payment failed for order 1234567890",
        24,
        ellipsis="sk_test_ELLIPSIS99",
    )
    assert len(out1) <= 24
    assert "ELLIPSIS99" not in out1
    assert "sk_test_" not in out1

    # Boundary-spliced secret across truncation + ellipsis must fail closed.
    out2 = redact_and_truncate("sk_testabcdefg", 16, ellipsis="_LEAK99")
    assert len(out2) <= 16
    assert "sk_test_LEAK99" not in out2

    # Never splits [REDACTED].
    live_secret = _synth_sk_live("xyz123456")
    out3 = redact_and_truncate(f"err {live_secret} tail", 10)
    assert len(out3) <= 10
    assert "[RED" not in out3 or out3 == REDACTED
    assert "xyz123456" not in out3

    # >6-pass nested percent encoding fails closed to [REDACTED].
    deep = "a"
    for _ in range(7):
        deep = deep.replace("%", "%25") if "%" in deep else "%61"
    assert redact_secrets(f"prefix {deep}") == REDACTED


def test_mask_key_and_problem_details_pyramid_response() -> None:
    assert mask_key("pk_test_abcdef123456") == "pk_test_****"
    assert mask_key("whsec_abcdef") == "whsec_****"
    assert mask_key("") == "(not configured)"
    assert mask_key("pk_test_abc\n") == "(invalid)"

    secret = "whsec_sensitive_val_99"
    prob = build_problem_details(
        400,
        "validation_failed",
        f"Invalid secret {secret}",
        field="signature",
        errors=(FieldError(code="field_required", field="address", message=f"Bad {secret}"),),
        secrets=(secret,),
    )
    assert isinstance(prob, ProblemDetails)
    assert secret not in prob.detail
    assert REDACTED in prob.detail
    (first_err,) = prob.errors
    assert secret not in first_err.message
    assert prob.field == "signature"

    resp = problem_response(prob, extra_headers={"Allow": "POST", "Authorization": "secret"})
    assert resp.status_code == 400
    assert resp.headers["Content-Type"] == PROBLEM_CONTENT_TYPE
    assert resp.headers["X-Content-Type-Options"] == "nosniff"
    assert resp.headers["Cache-Control"] == "no-store"
    assert resp.headers["Allow"] == "POST"
    assert "Authorization" not in resp.headers
    payload = json.loads(resp.body.decode("utf-8"))
    assert payload["code"] == "validation_failed"
    assert payload["status"] == 400
    assert secret not in resp.text

    parsed = parse_problem_details(resp.text, expected_status=400)
    assert parsed is not None
    assert parsed.code == "validation_failed"
    assert len(parsed.errors) == 1

    fallback = parse_problem_details_or_fallback(502, f"<html>upstream {secret}</html>", secrets=(secret,))
    assert fallback.status == 502
    assert secret not in fallback.detail
