"""Regression tests covering all 19 Round-1 hostile audit findings (CRIT-01..LOW-03)."""

from __future__ import annotations

import io
import json
import time
from typing import Any

import pytest
from pyramid.config import Configurator
from pyramid.httpexceptions import HTTPException
from pyramid.request import Request
from pyramid.response import Response
from pyramid.tweens import EXCVIEW

from pyramid_paymos import (
    MAX_EVENT_ID_LENGTH,
    InMemoryPaymosReplayStore,
    NoopPaymosReplayStore,
    PaymosPyramidConfig,
    WebhookHeaderError,
    WebhookPayloadError,
    WebhookUnsupportedMediaTypeError,
    build_webhook_signature_header,
    contains_anchored_secret_prefix,
    decode_and_validate_payload,
    extract_webhook_signature_header,
    get_paymos_event,
    has_comma_joined_duplicate_signature,
    is_unsigned_route,
    parse_problem_details,
    parse_problem_details_or_fallback,
    redact_secrets,
    sanitize_for_display,
    sign_request,
    validate_content_encoding_values,
    verify_webhook_signature_detailed,
)

PRIMARY_SECRET = "whsec_round1_primary_secret_01"
PREVIOUS_SECRET = "whsec_round1_previous_secret_02"
NOW_TS = 1_760_100_000
_ALIAS_VENDOR = "paymos"


def _event_bytes(event_id: str = "evt_round1_1", event_type: str = "invoice.paid") -> bytes:
    payload = {
        "event_id": event_id,
        "event_type": event_type,
        "version": 1,
        "occurred_at": NOW_TS,
        "data": {"invoice_id": "inv_round1_1", "status": "Paid"},
    }
    return json.dumps(payload, separators=(",", ":")).encode("utf-8")


def _call_wsgi(
    app: Any,
    path: str,
    *,
    method: str = "POST",
    body: bytes = b"",
    headers: dict[str, str] | None = None,
    extra_environ: dict[str, Any] | None = None,
) -> tuple[int, dict[str, str], bytes]:
    req = Request.blank(path, POST=None)
    req.method = method
    req.environ["REQUEST_METHOD"] = method
    req.environ["wsgi.input"] = io.BytesIO(body)
    req.environ["CONTENT_LENGTH"] = str(len(body))
    req.environ["CONTENT_TYPE"] = "application/json"
    if headers:
        for name, val in headers.items():
            lower = name.lower()
            if lower == "content-length":
                req.environ["CONTENT_LENGTH"] = val
            elif lower == "content-type":
                req.environ["CONTENT_TYPE"] = val
            else:
                req.environ["HTTP_" + name.upper().replace("-", "_")] = val
    if extra_environ:
        req.environ.update(extra_environ)

    captured: dict[str, Any] = {}

    def start_response(status: str, response_headers: list[tuple[str, str]], exc_info: Any = None) -> Any:
        captured["status"] = int(status.split(" ", 1)[0])
        captured["headers"] = {k.lower(): v for k, v in response_headers}
        return lambda _chunk: None

    chunks = app(req.environ, start_response)
    try:
        raw_out = b"".join(chunks)
    finally:
        close = getattr(chunks, "close", None)
        if callable(close):
            close()
    return captured["status"], captured["headers"], raw_out


def _make_basic_app(
    *,
    path: str = "/api/webhooks/paymos",
    secret: Any = PRIMARY_SECRET,
    extra_settings: dict[str, Any] | None = None,
) -> Any:
    settings: dict[str, Any] = {
        "paymos.webhook_paths": path,
        "paymos.webhook_secret": secret,
        "paymos.webhook_now_provider": lambda: NOW_TS,
    }
    if extra_settings:
        settings.update(extra_settings)

    def ok_view(request: Request) -> Response:
        ev = request.paymos_event
        return Response(json_body={"ok": True, "event_id": ev.event_id})

    with Configurator(settings=settings) as config:
        config.include("pyramid_paymos")
        config.add_route("hook", path)
        config.add_view(ok_view, route_name="hook")
        return config.make_wsgi_app()


# ---------------------------------------------------------------------------
# CRIT-01 & LOW-02: O(N) comma-joined duplicate detection + \u2028/\u2029 headers
# ---------------------------------------------------------------------------


def test_crit01_linear_time_duplicate_signature_check_and_nospace_rejection() -> None:
    for count in (3_000, 16_000):  # ~12 KB and ~64 KB
        adversarial = "t=1700000000," + ("x=1," * count)
        start = time.perf_counter()
        assert has_comma_joined_duplicate_signature(adversarial) is False
        elapsed_ms = (time.perf_counter() - start) * 1000.0
        assert elapsed_ms < 50.0, f"Duplicate scan took {elapsed_ms:.1f}ms for {len(adversarial)}B"

    app = _make_basic_app()
    raw = _event_bytes("evt_crit01_perf")
    long_bad_hdr = "t=1700000000," + ("x=1," * 3_000)
    t0 = time.perf_counter()
    status, _, body = _call_wsgi(
        app,
        "/api/webhooks/paymos",
        body=raw,
        headers={"X-Webhook-Signature": long_bad_hdr},
    )
    elapsed_ms = (time.perf_counter() - t0) * 1000.0
    assert status == 401
    assert elapsed_ms < 50.0, f"Tween took {elapsed_ms:.1f}ms on 12KB header"

    # No-space comma-joined duplicate rejected uniformly across WSGI, explicit raw_headers, and helper.
    sig = build_webhook_signature_header(PRIMARY_SECRET, NOW_TS, raw)
    joined_nospace = f"{sig},{sig}"
    assert has_comma_joined_duplicate_signature(joined_nospace) is True

    with pytest.raises(WebhookHeaderError) as exc_info:
        extract_webhook_signature_header({"X-Webhook-Signature": joined_nospace})
    assert exc_info.value.problem_code == "duplicate_signature_header"

    st_wsgi, _, b_wsgi = _call_wsgi(
        app,
        "/api/webhooks/paymos",
        body=raw,
        headers={"X-Webhook-Signature": joined_nospace},
    )
    assert st_wsgi == 400
    assert json.loads(b_wsgi)["code"] == "duplicate_signature_header"

    st_raw, _, b_raw = _call_wsgi(
        app,
        "/api/webhooks/paymos",
        body=raw,
        extra_environ={
            "paymos.raw_headers": [
                ("Content-Length", str(len(raw))),
                ("X-Webhook-Signature", joined_nospace),
            ]
        },
    )
    assert st_raw == 400
    assert json.loads(b_raw)["code"] == "duplicate_signature_header"


@pytest.mark.parametrize("sep_char", ["\u2028", "\u2029"])
def test_low02_line_and_paragraph_separators_rejected_in_headers(sep_char: str) -> None:
    raw = _event_bytes("evt_low02")
    sig = build_webhook_signature_header(PRIMARY_SECRET, NOW_TS, raw)
    with pytest.raises(WebhookHeaderError) as exc_info:
        extract_webhook_signature_header({"X-Webhook-Signature": sig, "X-Custom": f"a{sep_char}b"})
    assert exc_info.value.problem_code == "invalid_header"

    app = _make_basic_app()
    status, _, body = _call_wsgi(
        app,
        "/api/webhooks/paymos",
        body=raw,
        extra_environ={
            "paymos.raw_headers": [
                ("Content-Length", str(len(raw))),
                ("X-Webhook-Signature", sig),
                ("X-Custom", f"a{sep_char}b"),
            ]
        },
    )
    assert status == 400
    assert json.loads(body)["code"] == "invalid_header"


# ---------------------------------------------------------------------------
# CRIT-02: config.route_prefix_context & config.include(..., route_prefix=...)
# ---------------------------------------------------------------------------


def test_crit02_add_paymos_webhook_route_honors_route_prefix_context_and_include() -> None:
    def hook_view(request: Request) -> Response:
        return Response(json_body={"ok": True, "event_id": request.paymos_event.event_id})

    # 1. config.route_prefix_context("/api")
    with Configurator(
        settings={
            "paymos.webhook_secret": PRIMARY_SECRET,
            "paymos.webhook_now_provider": lambda: NOW_TS,
        }
    ) as config:
        config.include("pyramid_paymos")
        with config.route_prefix_context("/api"):
            config.add_paymos_webhook_route("api_hook", "/webhooks/paymos")
            config.add_view(hook_view, route_name="api_hook")
        app_ctx = config.make_wsgi_app()

    raw = _event_bytes("evt_crit02_ctx")
    sig = build_webhook_signature_header(PRIMARY_SECRET, NOW_TS, raw)
    st_unsigned, _, _ = _call_wsgi(app_ctx, "/api/webhooks/paymos", body=raw)
    assert st_unsigned == 401
    st_signed, _, body_signed = _call_wsgi(
        app_ctx, "/api/webhooks/paymos", body=raw, headers={"X-Webhook-Signature": sig}
    )
    assert st_signed == 200
    assert json.loads(body_signed)["event_id"] == "evt_crit02_ctx"

    # 2. config.include(sub_include, route_prefix="/api")
    def sub_include(cfg: Configurator) -> None:
        cfg.add_paymos_webhook_route("inc_hook", "/webhooks/paymos")
        cfg.add_view(hook_view, route_name="inc_hook")

    with Configurator(
        settings={
            "paymos.webhook_secret": PRIMARY_SECRET,
            "paymos.webhook_now_provider": lambda: NOW_TS,
        }
    ) as config:
        config.include("pyramid_paymos")
        config.include(sub_include, route_prefix="/api")
        app_inc = config.make_wsgi_app()

    raw2 = _event_bytes("evt_crit02_inc")
    sig2 = build_webhook_signature_header(PRIMARY_SECRET, NOW_TS, raw2)
    st_u2, _, _ = _call_wsgi(app_inc, "/api/webhooks/paymos", body=raw2)
    assert st_u2 == 401
    st_s2, _, b_s2 = _call_wsgi(
        app_inc, "/api/webhooks/paymos", body=raw2, headers={"X-Webhook-Signature": sig2}
    )
    assert st_s2 == 200
    assert json.loads(b_s2)["event_id"] == "evt_crit02_inc"

    # 3. Parameterized route_prefix + pattern="/" and pattern="/webhooks/paymos"
    def tenant_view(request: Request) -> Response:
        return Response(
            json_body={
                "tenant": request.matchdict["tenant_id"],
                "event_id": request.paymos_event.event_id,
            }
        )

    with Configurator(
        settings={
            "paymos.webhook_secret": PRIMARY_SECRET,
            "paymos.webhook_now_provider": lambda: NOW_TS,
        }
    ) as config:
        config.include("pyramid_paymos")
        with config.route_prefix_context("/tenants/{tenant_id}"):
            config.add_paymos_webhook_route("tenant_root_hook", "/")
            config.add_view(tenant_view, route_name="tenant_root_hook")
            config.add_paymos_webhook_route("tenant_sub_hook", "/webhooks/paymos")
            config.add_view(tenant_view, route_name="tenant_sub_hook")
        app_param = config.make_wsgi_app()

    raw3 = _event_bytes("evt_crit02_param")
    sig3 = build_webhook_signature_header(PRIMARY_SECRET, NOW_TS, raw3)
    assert _call_wsgi(app_param, "/tenants/acme/", body=raw3)[0] == 401
    assert _call_wsgi(app_param, "/tenants/acme", body=raw3)[0] == 401
    st_p, _, b_p = _call_wsgi(
        app_param, "/tenants/acme/", body=raw3, headers={"X-Webhook-Signature": sig3}
    )
    assert st_p == 200
    assert json.loads(b_p) == {"tenant": "acme", "event_id": "evt_crit02_param"}

    raw4 = _event_bytes("evt_crit02_param_sub")
    sig4 = build_webhook_signature_header(PRIMARY_SECRET, NOW_TS, raw4)
    assert _call_wsgi(app_param, "/tenants/acme/webhooks/paymos", body=raw4)[0] == 401
    st_p2, _, b_p2 = _call_wsgi(
        app_param,
        "/tenants/acme/webhooks/paymos",
        body=raw4,
        headers={"X-Webhook-Signature": sig4},
    )
    assert st_p2 == 200
    assert json.loads(b_p2) == {"tenant": "acme", "event_id": "evt_crit02_param_sub"}


# ---------------------------------------------------------------------------
# HIGH-01: Empty PATH_INFO with non-empty SCRIPT_NAME (PEP 3333 / Pyramid mount)
# ---------------------------------------------------------------------------


def test_high01_empty_path_info_with_script_name_enforced() -> None:
    def root_view(request: Request) -> Response:
        return Response(json_body={"ok": True, "event_id": request.paymos_event.event_id})

    # App mounted at SCRIPT_NAME="/webhooks" with internal webhook route "/"
    with Configurator(
        settings={
            "paymos.webhook_paths": "/",
            "paymos.webhook_secret": PRIMARY_SECRET,
            "paymos.webhook_now_provider": lambda: NOW_TS,
        }
    ) as config:
        config.include("pyramid_paymos")
        config.add_route("root_hook", "/")
        config.add_view(root_view, route_name="root_hook")
        app_root = config.make_wsgi_app()

    raw = _event_bytes("evt_high01_root")
    sig = build_webhook_signature_header(PRIMARY_SECRET, NOW_TS, raw)
    st_u, _, _ = _call_wsgi(
        app_root,
        "/",
        body=raw,
        extra_environ={"SCRIPT_NAME": "/webhooks", "PATH_INFO": ""},
    )
    assert st_u == 401

    st_s, _, b_s = _call_wsgi(
        app_root,
        "/",
        body=raw,
        headers={"X-Webhook-Signature": sig},
        extra_environ={"SCRIPT_NAME": "/webhooks", "PATH_INFO": ""},
    )
    assert st_s == 200
    assert json.loads(b_s)["event_id"] == "evt_high01_root"

    # Configured external full path "/webhooks/paymos" when SCRIPT_NAME="/webhooks/paymos", PATH_INFO=""
    app_mounted = _make_basic_app(path="/webhooks/paymos")
    raw2 = _event_bytes("evt_high01_full")
    st_u2, _, _ = _call_wsgi(
        app_mounted,
        "/",
        body=raw2,
        extra_environ={"SCRIPT_NAME": "/webhooks/paymos", "PATH_INFO": ""},
    )
    assert st_u2 == 401


# ---------------------------------------------------------------------------
# HIGH-02 & HIGH-03: ESC/APC redactor bypasses + 3-char anchored prefixes
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("sample", "leaked_fragment", "secrets"),
    [
        ("pk\x1b_test_SECRET99\x1b\\", "SECRET99", ()),
        ("pk\x1b[0m\x1b_test_SECRET99\x9c", "SECRET99", ()),
        ("pk\x1b(B\x1b_test_SECRET99\x1b\\", "SECRET99", ()),
        ("my_sec\x1b_ret_99\x1b\\", "ret_99", ("my_sec_ret_99",)),
        ("s\x1b=\x1bk\x1b]0;hi\x07_test_SECRET99", "SECRET99", ()),
    ],
)
def test_high02_esc_apc_spliced_secrets_redacted_everywhere(
    sample: str,
    leaked_fragment: str,
    secrets: tuple[str, ...],
) -> None:
    redacted = redact_secrets(sample, secrets)
    displayed = sanitize_for_display(sample, secrets=secrets)
    assert "[REDACTED]" in redacted
    assert "[REDACTED]" in displayed
    assert leaked_fragment not in redacted
    assert leaked_fragment not in displayed


def test_high03_three_char_anchored_secret_prefixes_caught() -> None:
    for bare in ("pk_", "rk_", "sk_", "rs_", "PK_", "RK_", "SK_", "RS_", "/pk_", "id=sk_", "whsec_", "wgt_"):
        assert contains_anchored_secret_prefix(bare) is True, bare
    for benign in ("task_live_1", "orders_live_1", "inv_orders_live_1", "xpk_", "ok_", "ab"):
        assert contains_anchored_secret_prefix(benign) is False, benign


# ---------------------------------------------------------------------------
# HIGH-04: /v1/sandbox/time unsigned route refusal
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "route",
    ["/v1/sandbox/time", "/v1/sandbox/%74ime", "/v1/sandbox/time/", "/v1/sandbox/TIME/now"],
)
def test_high04_sandbox_time_route_is_unsigned_and_refused(route: str) -> None:
    assert is_unsigned_route(route) is True
    for key, sec in (
        ("pk_test_example", "sk_test_example"),
        ("rk_test_example", "sk_test_example"),
        ("pk_live_example", "sk_live_example"),
    ):
        with pytest.raises(ValueError, match="unsigned"):
            sign_request(
                api_key=key,
                api_secret=sec,
                timestamp=NOW_TS,
                method="GET",
                path=route,
            )


# ---------------------------------------------------------------------------
# HIGH-05: Strict Content-Encoding validation parity (415)
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "bad_ce",
    ["", "   ", ",", "identity,", ",identity", "identity, identity", "\u00a0identity", "gzip"],
)
def test_high05_malformed_and_stacked_content_encoding_rejected_415(bad_ce: str) -> None:
    with pytest.raises(WebhookUnsupportedMediaTypeError):
        validate_content_encoding_values([bad_ce])

    app = _make_basic_app()
    raw = _event_bytes("evt_high05")
    sig = build_webhook_signature_header(PRIMARY_SECRET, NOW_TS, raw)
    status, _, body = _call_wsgi(
        app,
        "/api/webhooks/paymos",
        body=raw,
        headers={"X-Webhook-Signature": sig, "Content-Encoding": bad_ce},
    )
    assert status == 415
    assert json.loads(body)["code"] == "unsupported_media_type"


def test_high05_single_identity_content_encoding_accepted() -> None:
    validate_content_encoding_values(["identity"])
    validate_content_encoding_values(["  IDENTITY\t"])
    app = _make_basic_app()
    raw = _event_bytes("evt_high05_ok")
    sig = build_webhook_signature_header(PRIMARY_SECRET, NOW_TS, raw)
    status, _, _ = _call_wsgi(
        app,
        "/api/webhooks/paymos",
        body=raw,
        headers={"X-Webhook-Signature": sig, "Content-Encoding": "  IDENTITY\t"},
    )
    assert status == 200


# ---------------------------------------------------------------------------
# HIGH-06: Empty primary secret sequence must not fall back to previous_webhook_secret
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("empty_primary", [(), []])
def test_high06_empty_primary_secret_sequence_fails_closed(empty_primary: Any) -> None:
    raw = _event_bytes("evt_high06")
    sig_prev = build_webhook_signature_header(PREVIOUS_SECRET, NOW_TS, raw)
    res = verify_webhook_signature_detailed(
        raw,
        sig_prev,
        empty_primary,
        previous_webhook_secret=PREVIOUS_SECRET,
        now_seconds=NOW_TS,
    )
    assert res.valid is False
    assert res.reason == "invalid_secret"


# ---------------------------------------------------------------------------
# HIGH-07: Fail-closed INI boolean parsing
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "key",
    ["paymos.webhook_reject_replays", "paymos.webhook_require_known_event_type"],
)
@pytest.mark.parametrize("bad_val", ["maybe", "invalid", "2", "tru", ""])
def test_high07_unrecognized_ini_bool_raises_value_error(key: str, bad_val: str) -> None:
    if bad_val == "":
        # Empty string falls back to default False in from_settings.
        cfg = PaymosPyramidConfig.from_settings({key: bad_val})
        assert isinstance(cfg, PaymosPyramidConfig)
        return
    with pytest.raises(ValueError, match="boolean"):
        PaymosPyramidConfig.from_settings({key: bad_val})


# ---------------------------------------------------------------------------
# MED-01: Method-override headers & _method query parameters -> 405 + Allow: POST
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("headers", "extra_environ"),
    [
        ({"X-HTTP-Method-Override": "GET"}, None),
        ({"X-Method-Override": "PUT"}, None),
        ({"X-HTTP-Method": "DELETE"}, None),
        (None, {"QUERY_STRING": "_method=DELETE"}),
        (None, {"QUERY_STRING": "foo=1&%5fmethod=PUT"}),
        (None, {"QUERY_STRING": "foo=1&%255fmethod=GET"}),
        (None, {"RAW_URI": "/api/webhooks/paymos?_method=DELETE"}),
        (None, {"REQUEST_URI": "/api/webhooks/paymos?a=1;_method=PUT"}),
    ],
)
def test_med01_method_override_headers_and_query_params_rejected_405(
    headers: dict[str, str] | None,
    extra_environ: dict[str, Any] | None,
) -> None:
    app = _make_basic_app()
    raw = _event_bytes("evt_med01")
    sig = build_webhook_signature_header(PRIMARY_SECRET, NOW_TS, raw)
    merged_headers = {"X-Webhook-Signature": sig}
    if headers:
        merged_headers.update(headers)
    status, resp_headers, body = _call_wsgi(
        app,
        "/api/webhooks/paymos",
        body=raw,
        headers=merged_headers,
        extra_environ=extra_environ,
    )
    assert status == 405
    assert resp_headers.get("allow") == "POST"
    assert json.loads(body)["code"] == "method_not_allowed"


def test_med01_benign_query_params_allowed() -> None:
    app = _make_basic_app()
    raw = _event_bytes("evt_med01_ok")
    sig = build_webhook_signature_header(PRIMARY_SECRET, NOW_TS, raw)
    status, _, _ = _call_wsgi(
        app,
        "/api/webhooks/paymos?source=paymos&method=POST",
        body=raw,
        headers={"X-Webhook-Signature": sig},
    )
    assert status == 200


# ---------------------------------------------------------------------------
# MED-02: Callable SecretResolver sees request.body & request.matchdict
# ---------------------------------------------------------------------------


def test_med02_secret_resolver_receives_matchdict_and_rehydrated_body() -> None:
    tenant_secrets = {"acme": PRIMARY_SECRET, "beta": PREVIOUS_SECRET}
    observed: dict[str, Any] = {}

    def resolve_secret(request: Request) -> str | None:
        observed["tenant_id"] = request.matchdict["tenant_id"] if request.matchdict else None
        observed["body"] = request.body
        return tenant_secrets.get(observed["tenant_id"] or "")

    def tenant_view(request: Request) -> Response:
        return Response(
            json_body={
                "tenant_id": request.matchdict["tenant_id"],
                "event_id": request.paymos_event.event_id,
                "body_len": len(request.body),
            }
        )

    paymos_cfg = PaymosPyramidConfig(
        webhook_secret=resolve_secret,
        now_provider=lambda: NOW_TS,
    )
    with Configurator() as config:
        config.include("pyramid_paymos")
        config.configure_paymos(paymos_cfg)
        config.add_paymos_webhook_route("tenant_hook", "/webhooks/{tenant_id}/paymos")
        config.add_view(tenant_view, route_name="tenant_hook")
        app = config.make_wsgi_app()

    raw = _event_bytes("evt_med02_acme")
    sig = build_webhook_signature_header(PRIMARY_SECRET, NOW_TS, raw)
    status, _, body = _call_wsgi(
        app,
        "/webhooks/acme/paymos",
        body=raw,
        headers={"X-Webhook-Signature": sig},
    )
    assert status == 200
    assert observed["tenant_id"] == "acme"
    assert observed["body"] == raw
    assert json.loads(body) == {
        "tenant_id": "acme",
        "event_id": "evt_med02_acme",
        "body_len": len(raw),
    }

    # Unknown tenant fails closed with 401
    st_bad, _, _ = _call_wsgi(
        app,
        "/webhooks/unknown/paymos",
        body=raw,
        headers={"X-Webhook-Signature": sig},
    )
    assert st_bad == 401


# ---------------------------------------------------------------------------
# MED-03: Strict event_id / event_type whitespace, surrogate, and 256-char bounds
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "bad_event_id",
    [" evt_1", "evt_1 ", "\tevt_1", "evt_1\n", "e" * (MAX_EVENT_ID_LENGTH + 1), "bad\ud800id"],
)
def test_med03_replay_store_rejects_bad_event_ids(bad_event_id: str) -> None:
    store = InMemoryPaymosReplayStore()
    noop = NoopPaymosReplayStore()
    with pytest.raises(ValueError):
        store.try_acquire_lease(bad_event_id)
    with pytest.raises(ValueError):
        noop.try_acquire_lease(bad_event_id)
    assert store.has_seen(bad_event_id) is False


def test_med03_envelope_rejects_whitespace_and_overlong_event_id() -> None:
    # 256-char exact boundary is accepted
    ok_raw = _event_bytes(event_id="e" * MAX_EVENT_ID_LENGTH)
    ev = decode_and_validate_payload(ok_raw)
    assert len(ev.event_id) == MAX_EVENT_ID_LENGTH

    for bad_payload in (
        _event_bytes(event_id=" evt_leading"),
        _event_bytes(event_id="evt_trailing "),
        _event_bytes(event_type=" invoice.paid"),
        _event_bytes(event_type="invoice.paid "),
        _event_bytes(event_id="e" * (MAX_EVENT_ID_LENGTH + 1)),
    ):
        with pytest.raises(WebhookPayloadError):
            decode_and_validate_payload(bad_payload)


# ---------------------------------------------------------------------------
# MED-04: Expanded forbidden signature aliases
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "alias_header",
    ["Webhook-Signatures", f"{_ALIAS_VENDOR.title()}-Webhook-Signature"],
)
def test_med04_expanded_forbidden_signature_aliases_rejected_400(alias_header: str) -> None:
    raw = _event_bytes("evt_med04")
    sig = build_webhook_signature_header(PRIMARY_SECRET, NOW_TS, raw)
    with pytest.raises(WebhookHeaderError) as exc_info:
        extract_webhook_signature_header({"X-Webhook-Signature": sig, alias_header: sig})
    assert exc_info.value.problem_code == "unsupported_signature_header"

    app = _make_basic_app()
    status, _, body = _call_wsgi(
        app,
        "/api/webhooks/paymos",
        body=raw,
        headers={"X-Webhook-Signature": sig, alias_header: sig},
    )
    assert status == 400
    assert json.loads(body)["code"] == "unsupported_signature_header"


# ---------------------------------------------------------------------------
# MED-05: Safe rollback when response/HTTPException status_code is None / non-int / bool
# ---------------------------------------------------------------------------


def test_med05_safe_rollback_handles_none_and_non_int_status_code() -> None:
    from pyramid_paymos.tween import paymos_webhook_tween_factory

    store = InMemoryPaymosReplayStore()
    cfg = PaymosPyramidConfig(
        webhook_paths=("/api/webhooks/paymos",),
        webhook_secret=PRIMARY_SECRET,
        replay_store=store,
        now_provider=lambda: NOW_TS,
    )

    class _DummyRegistry:
        settings = {"paymos.config": cfg}

    registry = _DummyRegistry()

    class _WeirdResponse:
        status_code = None

    class _WeirdHttpError(HTTPException):
        status_code = None  # type: ignore[assignment]

    def _make_req(raw: bytes) -> Request:
        sig = build_webhook_signature_header(PRIMARY_SECRET, NOW_TS, raw)
        req = Request.blank("/api/webhooks/paymos")
        req.method = "POST"
        req.environ["REQUEST_METHOD"] = "POST"
        req.environ["wsgi.input"] = io.BytesIO(raw)
        req.environ["CONTENT_LENGTH"] = str(len(raw))
        req.environ["HTTP_X_WEBHOOK_SIGNATURE"] = sig
        return req

    # 1. Response with status_code = None -> rolls back lease cleanly without TypeError
    raw1 = _event_bytes("evt_med05_resp_none")
    tween1 = paymos_webhook_tween_factory(lambda _req: _WeirdResponse(), registry)  # type: ignore[arg-type]
    resp1 = tween1(_make_req(raw1))
    assert isinstance(resp1, _WeirdResponse)
    assert store.has_seen("evt_med05_resp_none") is False

    # 2. HTTPException with status_code = None -> rolls back lease cleanly without TypeError
    raw2 = _event_bytes("evt_med05_exc_none")

    def _raise_weird(_req: Request) -> Response:
        raise _WeirdHttpError()

    tween2 = paymos_webhook_tween_factory(_raise_weird, registry)
    with pytest.raises(_WeirdHttpError):
        tween2(_make_req(raw2))
    assert store.has_seen("evt_med05_exc_none") is False


# ---------------------------------------------------------------------------
# MED-06: EXCVIEW string resolution, tween_under default, aliases & post-include guard
# ---------------------------------------------------------------------------


def test_med06_tween_positioning_setting_aliases_and_post_include_guard() -> None:
    cfg_over = PaymosPyramidConfig.from_settings({"paymos.webhook_tween_over": "  EXCVIEW  "})
    assert cfg_over.tween_over == EXCVIEW
    assert cfg_over.tween_under is None

    cfg_under = PaymosPyramidConfig.from_settings({"paymos.webhook_tween_under": "EXCVIEW"})
    assert cfg_under.tween_over is None
    assert cfg_under.tween_under == EXCVIEW

    cfg_direct = PaymosPyramidConfig(tween_over="EXCVIEW")
    assert cfg_direct.tween_over == EXCVIEW

    cfg_alias_path = PaymosPyramidConfig.from_settings({"paymos.webhook_path": "/hooks/paymos"})
    assert cfg_alias_path.webhook_paths == ("/hooks/paymos",)

    with pytest.raises(ValueError, match="not both"):
        PaymosPyramidConfig.from_settings(
            {"paymos.webhook_path": "/a", "paymos.webhook_paths": "/b"}
        )

    cfg_alias_prev = PaymosPyramidConfig.from_settings(
        {"paymos.previous_webhook_secret": PREVIOUS_SECRET}
    )
    assert cfg_alias_prev.previous_webhook_secret == PREVIOUS_SECRET

    with pytest.raises(ValueError, match="not both"):
        PaymosPyramidConfig.from_settings(
            {
                "paymos.previous_webhook_secret": PREVIOUS_SECRET,
                "paymos.webhook_previous_secret": PRIMARY_SECRET,
            }
        )

    # Changing tween_over/tween_under via configure_paymos() after includeme() raises ValueError.
    with Configurator() as config:
        config.include("pyramid_paymos")
        with pytest.raises(ValueError, match="paymos.config"):
            config.configure_paymos(
                PaymosPyramidConfig(tween_over=None, tween_under=EXCVIEW)
            )

    # Passing custom tween placement via settings={'paymos.config': cfg} succeeds!
    custom_cfg = PaymosPyramidConfig(
        webhook_paths=("/api/webhooks/paymos",),
        webhook_secret=PRIMARY_SECRET,
        now_provider=lambda: NOW_TS,
        tween_over=None,
        tween_under=EXCVIEW,
    )
    with Configurator(settings={"paymos.config": custom_cfg}) as config:
        config.include("pyramid_paymos")
        config.add_route("hook", "/api/webhooks/paymos")
        config.add_view(
            lambda r: Response(json_body={"ok": True, "id": r.paymos_event.event_id}),
            route_name="hook",
        )
        app = config.make_wsgi_app()

    raw = _event_bytes("evt_med06_under")
    sig = build_webhook_signature_header(PRIMARY_SECRET, NOW_TS, raw)
    assert _call_wsgi(app, "/api/webhooks/paymos", body=raw)[0] == 401
    assert _call_wsgi(app, "/api/webhooks/paymos", body=raw, headers={"X-Webhook-Signature": sig})[0] == 200


# ---------------------------------------------------------------------------
# MED-07: Triple-JSON closing backslash run preservation & inner quote redaction
# ---------------------------------------------------------------------------


def test_med07_triple_json_closing_preserved_and_inner_escaped_quotes_redacted() -> None:
    # Triple-JSON closing backslash run (open_k=4, bs=11 -> (11-3) % 8 == 0): challenge preserved.
    triple_ok = r'path=\\\"C:\\\\\\\\\\\" Basic realm=\\\"Paymos\\\"'
    assert redact_secrets(triple_ok) == triple_ok

    # Double-JSON inside JSON (open_k=2, bs=5 -> (5-1) % 4 == 0): challenge preserved.
    double_ok = r'{"msg":"path=\"C:\\\\\" Basic realm=\"Paymos\""}'
    assert redact_secrets(double_ok) == double_ok

    # Inner escaped quote at depth 2 (open_k=2, bs=3 -> (3-1) % 4 == 2 != 0): still inside string -> REDACTED!
    inner_depth2 = r'a=\"foo\\\" Basic realm=\"Paymos\"\"'
    out2 = redact_secrets(inner_depth2)
    assert "[REDACTED]" in out2
    assert "realm=" not in out2

    # Inner escaped quote at depth 3 (open_k=4, bs=7 -> (7-3) % 8 == 4 != 0): still inside string -> REDACTED!
    inner_depth3 = r'a=\\\"foo\\\\\\\" Basic realm=\\\"Paymos\\\"\\\"'
    out3 = redact_secrets(inner_depth3)
    assert "[REDACTED]" in out3
    assert "realm=" not in out3


# ---------------------------------------------------------------------------
# LOW-01: Balanced-brace custom regex & slash-containing route params
# ---------------------------------------------------------------------------


def test_low01_balanced_brace_and_slash_pyramid_route_patterns() -> None:
    def view(request: Request) -> Response:
        return Response(
            json_body={
                "matchdict": dict(request.matchdict),
                "event_id": request.paymos_event.event_id,
            }
        )

    with Configurator(
        settings={
            "paymos.webhook_secret": PRIMARY_SECRET,
            "paymos.webhook_now_provider": lambda: NOW_TS,
        }
    ) as config:
        config.include("pyramid_paymos")
        config.add_paymos_webhook_route("quantified", "/webhooks/{tenant_id:[a-z0-9]{1,32}}/paymos")
        config.add_view(view, route_name="quantified")
        config.add_paymos_webhook_route("slashed", "/hooks/{slug:[a-z]+/[0-9]+}/paymos")
        config.add_view(view, route_name="slashed")
        app = config.make_wsgi_app()

    raw1 = _event_bytes("evt_low01_quant")
    sig1 = build_webhook_signature_header(PRIMARY_SECRET, NOW_TS, raw1)
    assert _call_wsgi(app, "/webhooks/tenant42/paymos", body=raw1)[0] == 401
    st1, _, b1 = _call_wsgi(
        app, "/webhooks/tenant42/paymos", body=raw1, headers={"X-Webhook-Signature": sig1}
    )
    assert st1 == 200
    assert json.loads(b1)["matchdict"] == {"tenant_id": "tenant42"}

    # Non-matching underscore does NOT hit the tween (Pyramid returns 404).
    assert _call_wsgi(app, "/webhooks/bad_tenant/paymos", body=raw1)[0] == 404

    raw2 = _event_bytes("evt_low01_slash")
    sig2 = build_webhook_signature_header(PRIMARY_SECRET, NOW_TS, raw2)
    assert _call_wsgi(app, "/hooks/acme/2026/paymos", body=raw2)[0] == 401
    st2, _, b2 = _call_wsgi(
        app, "/hooks/acme/2026/paymos", body=raw2, headers={"X-Webhook-Signature": sig2}
    )
    assert st2 == 200
    assert json.loads(b2)["matchdict"] == {"slug": "acme/2026"}


# ---------------------------------------------------------------------------
# LOW-03: Strict JSON parsing in parse_problem_details / fallback
# ---------------------------------------------------------------------------


def test_low03_problem_details_strict_json_parser() -> None:
    # 1. Duplicate JSON keys rejected
    dup_json = '{"status":400,"detail":"ok","detail":"spoofed"}'
    assert parse_problem_details(dup_json, expected_status=400) is None
    fb_dup = parse_problem_details_or_fallback(400, dup_json)
    assert fb_dup.detail == "Paymos API returned HTTP 400 (Bad Request)."

    # 2. Nesting depth > 32 rejected
    deep_json = '{"status":400,"detail":"deep","x":' + ("[" * 40) + "1" + ("]" * 40) + "}"
    assert parse_problem_details(deep_json, expected_status=400) is None
    fb_deep = parse_problem_details_or_fallback(400, deep_json)
    assert "deep" not in fb_deep.detail

    # 3. Unbounded numeric token (> 64 chars) rejected
    big_num = '{"status":400,"detail":"bignum","n":' + ("9" * 80) + "}"
    assert parse_problem_details(big_num, expected_status=400) is None
    fb_num = parse_problem_details_or_fallback(400, big_num)
    assert "bignum" not in fb_num.detail

    # 4. Huge float exponent rejected
    big_exp = '{"status":400,"detail":"bigexp","n":1e99999}'
    assert parse_problem_details(big_exp, expected_status=400) is None
    fb_exp = parse_problem_details_or_fallback(400, big_exp)
    assert "bigexp" not in fb_exp.detail

    # 5. JSON-escaped lone surrogate rejected
    surr_json = '{"status":400,"detail":"bad \\uD800 surrogate"}'
    assert parse_problem_details(surr_json, expected_status=400) is None
    fb_surr = parse_problem_details_or_fallback(400, surr_json)
    assert "surrogate" not in fb_surr.detail


# ---------------------------------------------------------------------------
# Round-2 Audit Regressions: R2-HIGH-01, R2-HIGH-02, R2-LOW-01
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "sample",
    [
        "s\x1b7\x1bk\x1b[0m_test_SECRET99",
        "s\x1b8\x1bk\x1b]0;hi\x07_test_SECRET99",
        "s\x1b7\x1bk\x1b]0;hi\x07\x1b_test_SECRET99\x1b\\",
    ],
)
def test_r2_high01_vt100_digit_esc_plus_bare_esc_letter_redacted(sample: str) -> None:
    redacted = redact_secrets(sample)
    displayed = sanitize_for_display(sample)
    assert "[REDACTED]" in redacted
    assert "[REDACTED]" in displayed
    assert "SECRET99" not in redacted
    assert "SECRET99" not in displayed


@pytest.mark.parametrize(
    ("sample", "leaked_fragment", "secrets"),
    [
        ("pk\x1b]0;hi\x07\x1b_test_SECRET99\x1b\\", "SECRET99", ()),
        ("pk\x1b=\x1b_test_SECRET99\x1b\\", "SECRET99", ()),
        ("pk\x1bPfoo\x1b\\\x1b_test_SECRET99\x1b\\", "SECRET99", ()),
        ("pk\x9d0;hi\x9c\x1b_test_SECRET99\x1b\\", "SECRET99", ()),
        ("pk\x90foo\x9c\x1b_test_SECRET99\x1b\\", "SECRET99", ()),
        ("my_sec\x1b]0;x\x07\x1b_ret_99\x1b\\", "ret_99", ("my_sec_ret_99",)),
        ("pk\x1b_test\x1b7\x1bk_SECRET99\x1b\\", "SECRET99", ()),
    ],
)
def test_r2_high02_ansi_before_bare_esc_apc_st_redacted(
    sample: str,
    leaked_fragment: str,
    secrets: tuple[str, ...],
) -> None:
    redacted = redact_secrets(sample, secrets)
    displayed = sanitize_for_display(sample, secrets=secrets)
    assert "[REDACTED]" in redacted
    assert "[REDACTED]" in displayed
    assert leaked_fragment not in redacted
    assert leaked_fragment not in displayed


@pytest.mark.parametrize(
    "flood",
    [
        "\x1b_" * 25_000,
        ("\x1b_" * 25_000) + "\x1b\\",
    ],
)
def test_r2_high02_apc_25k_flood_strictly_linear_under_100ms(flood: str) -> None:
    t0 = time.perf_counter()
    redact_secrets(flood)
    elapsed_ms = (time.perf_counter() - t0) * 1000.0
    assert elapsed_ms < 100.0, f"25k APC flood took {elapsed_ms:.1f}ms (expected <100ms)"


def test_r2_low01_same_tween_over_under_rejected_and_registry_fallback() -> None:
    from pyramid_paymos.tween import paymos_webhook_tween_factory

    with pytest.raises(ValueError, match="same tween"):
        PaymosPyramidConfig(tween_over=EXCVIEW, tween_under=EXCVIEW)
    with pytest.raises(ValueError, match="same tween"):
        PaymosPyramidConfig(tween_over="EXCVIEW", tween_under=EXCVIEW)
    with pytest.raises(ValueError, match="same tween"):
        PaymosPyramidConfig.from_settings(
            {"paymos.webhook_tween_over": "EXCVIEW", "paymos.webhook_tween_under": "EXCVIEW"}
        )

    # When request.registry is None, SecretResolver temporary route lookup falls back to factory registry.
    seen_tenant: dict[str, Any] = {}

    def resolve_secret(request: Request) -> str | None:
        seen_tenant["tenant_id"] = request.matchdict["tenant_id"] if request.matchdict else None
        return PRIMARY_SECRET if seen_tenant["tenant_id"] == "acme" else None

    paymos_cfg = PaymosPyramidConfig(
        webhook_secret=resolve_secret,
        now_provider=lambda: NOW_TS,
    )
    with Configurator() as config:
        config.include("pyramid_paymos")
        config.configure_paymos(paymos_cfg)
        config.add_paymos_webhook_route("tenant_hook", "/webhooks/{tenant_id}/paymos")
        config.commit()
        real_registry = config.registry

    raw = _event_bytes("evt_r2_low01")
    sig = build_webhook_signature_header(PRIMARY_SECRET, NOW_TS, raw)
    req = Request.blank("/webhooks/acme/paymos")
    req.method = "POST"
    req.environ["REQUEST_METHOD"] = "POST"
    req.environ["wsgi.input"] = io.BytesIO(raw)
    req.environ["CONTENT_LENGTH"] = str(len(raw))
    req.environ["HTTP_X_WEBHOOK_SIGNATURE"] = sig
    req.registry = None  # Simulate direct tween call without request.registry attached

    tween = paymos_webhook_tween_factory(
        lambda r: Response(json_body={"ok": True, "id": get_paymos_event(r).event_id}),
        real_registry,
    )
    resp = tween(req)
    assert resp.status_code == 200
    assert seen_tenant["tenant_id"] == "acme"
    assert json.loads(resp.body) == {"ok": True, "id": "evt_r2_low01"}


def test_r10_a5_07_non_boolean_missing_and_ambiguous_is_test_rejected_before_replay() -> None:
    """R10-A5-07: Pyramid tween rejects missing/None/1/0/string/dual-env data.is_test with 403 before replay."""
    from pyramid_paymos.webhook import (
        WebhookEnvironmentMismatchError,
        classify_webhook_secret_environment,
        validate_webhook_secret_environment_parity,
        verify_webhook_signature_with_matched_secrets,
    )

    assert classify_webhook_secret_environment("whsec_live_x") is False
    assert classify_webhook_secret_environment("whsec_test_x") is True
    assert classify_webhook_secret_environment("whsec_generic_x") is None

    for bad_data in (
        {},
        {"is_test": None},
        {"is_test": 1},
        {"is_test": 0},
        {"is_test": "true"},
        {"is_test": "false"},
        {"is_test": []},
    ):
        with pytest.raises(WebhookEnvironmentMismatchError):
            validate_webhook_secret_environment_parity(bad_data, "whsec_live_pyr_check")
        with pytest.raises(WebhookEnvironmentMismatchError):
            validate_webhook_secret_environment_parity(bad_data, "whsec_test_pyr_check")

    live_secret = "whsec_live_r10_pyr_1"
    test_secret = "whsec_test_r10_pyr_2"
    lease_calls = 0

    class _SpyReplayStore:
        def try_acquire_lease(self, event_id: str, ttl_seconds: float | None = None) -> str | None:
            nonlocal lease_calls
            lease_calls += 1
            return "tok"

        def release(self, event_id: str, owner_token: str | None = None) -> None:
            return None

        def has_seen(self, event_id: str) -> bool:
            return False

    app = _make_basic_app(
        secret=live_secret,
        extra_settings={
            "paymos.webhook_previous_secret": test_secret,
            "paymos.webhook_replay_store": _SpyReplayStore(),
        },
    )

    bad_datas: list[dict[str, Any]] = [
        {"invoice_id": "inv_missing"},
        {"invoice_id": "inv_none", "is_test": None},
        {"invoice_id": "inv_1", "is_test": 1},
        {"invoice_id": "inv_0", "is_test": 0},
        {"invoice_id": "inv_str_t", "is_test": "true"},
        {"invoice_id": "inv_str_f", "is_test": "false"},
    ]
    for idx, data in enumerate(bad_datas):
        raw = json.dumps(
            {
                "event_id": f"evt_pyr_r10_{idx}",
                "event_type": "invoice.paid",
                "version": 1,
                "occurred_at": NOW_TS,
                "data": data,
            },
            separators=(",", ":"),
        ).encode("utf-8")
        for sec in (live_secret, test_secret):
            sig = build_webhook_signature_header(sec, NOW_TS, raw)
            st, hdrs, out = _call_wsgi(
                app,
                "/api/webhooks/paymos",
                body=raw,
                headers={"X-Webhook-Signature": sig},
            )
            assert st == 403
            assert hdrs["content-type"] == "application/problem+json; charset=utf-8"
            assert hdrs["x-content-type-options"] == "nosniff"
            assert hdrs["cache-control"] == "no-store"
            assert sec not in out.decode("utf-8")
            prob = json.loads(out.decode("utf-8"))
            assert prob["code"] == "environment_mismatch"
            assert prob["status"] == 403

    # Dual-v1 matching BOTH whsec_live_* and whsec_test_* fails closed 403
    dual_raw = json.dumps(
        {
            "event_id": "evt_pyr_dual_ambig",
            "event_type": "invoice.paid",
            "version": 1,
            "occurred_at": NOW_TS,
            "data": {"invoice_id": "inv_dual", "is_test": False},
        },
        separators=(",", ":"),
    ).encode("utf-8")
    dual_sig = build_webhook_signature_header(live_secret, NOW_TS, dual_raw, secondary_secret=test_secret)
    res_dual, matched_dual = verify_webhook_signature_with_matched_secrets(
        dual_raw,
        dual_sig,
        live_secret,
        previous_webhook_secret=test_secret,
        now_seconds=NOW_TS,
    )
    assert res_dual.valid is True
    assert set(matched_dual) == {live_secret, test_secret}
    st_dual, _, out_dual = _call_wsgi(
        app,
        "/api/webhooks/paymos",
        body=dual_raw,
        headers={"X-Webhook-Signature": dual_sig},
    )
    assert st_dual == 403
    assert json.loads(out_dual.decode("utf-8"))["code"] == "environment_mismatch"
    assert lease_calls == 0

