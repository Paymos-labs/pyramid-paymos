"""End-to-end Pyramid 2.x WSGI integration, streaming body cap, anti-smuggling, and replay rollback tests."""

from __future__ import annotations

import io
import json
import threading
from typing import Any

import pytest
from pyramid.config import Configurator
from pyramid.httpexceptions import HTTPBadRequest, HTTPServiceUnavailable
from pyramid.request import Request
from pyramid.response import Response

from pyramid_paymos import (
    PROBLEM_CONTENT_TYPE,
    InMemoryPaymosReplayStore,
    NoopPaymosReplayStore,
    PaymosPyramidConfig,
    WebhookVerificationError,
    build_webhook_signature_header,
    normalize_configured_path,
    sign_webhook_payload,
    strict_json_loads,
    verify_webhook_headers,
)

TEST_SECRET = "whsec_pyramid_primary_123"
TEST_PREV_SECRET = "whsec_pyramid_previous_456"
NOW = 1_700_000_000
ALIAS_VENDOR = "Paymos"


def _make_event_body(
    event_id: str = "evt_pyr_1",
    event_type: str = "invoice.paid",
    data: dict[str, Any] | None = None,
) -> bytes:
    payload = {
        "event_id": event_id,
        "event_type": event_type,
        "version": 1,
        "occurred_at": NOW,
        "data": data if data is not None else {"invoice_id": "inv_1", "status": "paid", "tx_hash": None},
    }
    return json.dumps(payload, separators=(",", ":")).encode("utf-8")


def _call_wsgi(app: Any, environ: dict[str, Any]) -> tuple[int, dict[str, str], bytes]:
    captured_status: list[str] = []
    captured_headers: list[tuple[str, str]] = []

    def start_response(status: str, headers: list[tuple[str, str]], exc_info: Any = None) -> None:
        captured_status.append(status)
        captured_headers.extend(headers)

    chunks = app(environ, start_response)
    try:
        body = b"".join(chunks)
    finally:
        close = getattr(chunks, "close", None)
        if callable(close):
            close()
    status_code = int(captured_status[0].split(" ", 1)[0])
    headers_map = {k.lower(): v for k, v in captured_headers}
    return status_code, headers_map, body


def _make_environ(
    path: str = "/api/webhooks/paymos",
    *,
    method: str = "POST",
    body: bytes = b"",
    headers: dict[str, str] | None = None,
    extra_environ: dict[str, Any] | None = None,
    stream: Any = None,
    include_content_length: bool = True,
) -> dict[str, Any]:
    env: dict[str, Any] = {
        "REQUEST_METHOD": method,
        "SCRIPT_NAME": "",
        "PATH_INFO": path,
        "QUERY_STRING": "",
        "SERVER_NAME": "localhost",
        "SERVER_PORT": "80",
        "SERVER_PROTOCOL": "HTTP/1.1",
        "wsgi.version": (1, 0),
        "wsgi.url_scheme": "https",
        "wsgi.input": stream if stream is not None else io.BytesIO(body),
        "wsgi.errors": io.StringIO(),
        "wsgi.multithread": False,
        "wsgi.multiprocess": False,
        "wsgi.run_once": False,
    }
    if include_content_length:
        env["CONTENT_LENGTH"] = str(len(body))
    if headers:
        for k, v in headers.items():
            lower = k.lower()
            if lower == "content-type":
                env["CONTENT_TYPE"] = v
            elif lower == "content-length":
                env["CONTENT_LENGTH"] = v
            else:
                env["HTTP_" + k.upper().replace("-", "_")] = v
    if extra_environ:
        env.update(extra_environ)
    return env


def _assert_problem(
    status: int,
    headers: dict[str, str],
    body: bytes,
    *,
    expected_status: int,
    expected_code: str,
) -> dict[str, Any]:
    assert status == expected_status
    assert headers["content-type"] == PROBLEM_CONTENT_TYPE
    assert headers["x-content-type-options"] == "nosniff"
    assert headers["cache-control"] == "no-store"
    parsed = json.loads(body.decode("utf-8"))
    assert parsed["status"] == expected_status
    assert parsed["code"] == expected_code
    assert parsed["type"] == f"https://paymos.io/docs/errors/codes#{expected_code}"
    return parsed


def _build_pyramid_app(
    settings: dict[str, Any] | None = None,
    *,
    view_fn: Any = None,
    webhook_path: str = "/api/webhooks/paymos",
    use_directive_route: bool = False,
    programmatic_config: PaymosPyramidConfig | None = None,
) -> Any:
    base_settings: dict[str, Any] = {
        "paymos.webhook_paths": webhook_path,
        "paymos.webhook_secret": TEST_SECRET,
        "paymos.webhook_previous_secret": TEST_PREV_SECRET,
        "paymos.webhook_tolerance_seconds": "300",
        "paymos.webhook_max_body_bytes": "1048576",
        "paymos.webhook_replay_ttl_seconds": "3600",
        "paymos.webhook_require_known_event_type": "false",
        "paymos.webhook_now_provider": lambda: NOW,
    }
    if settings:
        base_settings.update(settings)
    if use_directive_route and "paymos.webhook_paths" not in (settings or {}):
        base_settings.pop("paymos.webhook_paths", None)

    config = Configurator(settings=base_settings)
    config.include("pyramid_paymos")
    if programmatic_config is not None:
        config.configure_paymos(programmatic_config)

    def default_webhook_view(request: Request) -> Response:
        event = request.paymos_event
        raw_body = request.paymos_raw_body
        # Downstream request.body & request.json_body MUST also work seamlessly!
        assert request.body == raw_body
        parsed_json = request.json_body
        return Response(
            json_body={
                "event_id": event.event_id,
                "event_type": event.event_type,
                "is_duplicate": event.is_duplicate,
                "tx_hash_is_none": event.data["tx_hash"] is None,
                "json_body_event_id": parsed_json["event_id"],
                "raw_len": len(raw_body),
                "matchdict": dict(request.matchdict or {}),
            }
        )

    def health_view(request: Request) -> Response:
        return Response(json_body={"ok": True})

    def unverified_view(request: Request) -> Response:
        _ = request.paymos_event
        return Response(text="unreachable")

    if use_directive_route:
        config.add_paymos_webhook_route("paymos_webhook", webhook_path)
    else:
        config.add_route("paymos_webhook", webhook_path)
    config.add_view(view_fn or default_webhook_view, route_name="paymos_webhook")

    config.add_route("health", "/health")
    config.add_view(health_view, route_name="health")

    config.add_route("unverified", "/unverified")
    config.add_view(unverified_view, route_name="unverified")

    return config.make_wsgi_app()


class _CountingChunkStream:
    """Custom WSGI stream proving bounded chunk reads stop at max_body_bytes + 1."""

    def __init__(self, total_bytes: int, chunk_size: int = 16_384, fill: bytes = b"x") -> None:
        self._remaining = total_bytes
        self._chunk_size = chunk_size
        self._fill = fill
        self.bytes_read = 0
        self.read_calls = 0

    def read(self, size: int = -1) -> bytes:
        self.read_calls += 1
        if self._remaining <= 0:
            return b""
        to_give = self._remaining if size < 0 else min(size, self._chunk_size, self._remaining)
        self._remaining -= to_give
        self.bytes_read += to_give
        return self._fill * to_give


def test_happy_path_settings_reified_properties_null_preservation_and_body_replay() -> None:
    app = _build_pyramid_app()
    raw = _make_event_body(event_id="evt_ok_1")
    sig = build_webhook_signature_header(TEST_SECRET, NOW, raw)

    status, _, resp_body = _call_wsgi(
        app,
        _make_environ(
            "/api/webhooks/paymos",
            body=raw,
            headers={"Content-Type": "application/json", "X-Webhook-Signature": sig},
        ),
    )
    assert status == 200
    data = json.loads(resp_body.decode("utf-8"))
    assert data["event_id"] == "evt_ok_1"
    assert data["event_type"] == "invoice.paid"
    assert data["is_duplicate"] is False
    assert data["tx_hash_is_none"] is True
    assert data["json_body_event_id"] == "evt_ok_1"
    assert data["raw_len"] == len(raw)

    # Non-webhook route passes straight through untouched.
    h_status, _, h_body = _call_wsgi(app, _make_environ("/health", method="GET"))
    assert h_status == 200
    assert json.loads(h_body.decode("utf-8")) == {"ok": True}

    # Accessing request.paymos_event on an unverified route fails closed.
    with pytest.raises(WebhookVerificationError):
        _call_wsgi(app, _make_environ("/unverified", method="GET"))


def test_rotated_secret_and_programmatic_config_repr_redacts_secrets() -> None:
    cfg = PaymosPyramidConfig(
        webhook_paths=("/api/webhooks/paymos",),
        webhook_secret=TEST_SECRET,
        previous_webhook_secret=TEST_PREV_SECRET,
        now_provider=lambda: NOW,
    )
    assert TEST_SECRET not in repr(cfg)
    assert TEST_PREV_SECRET not in repr(cfg)
    assert "whsec_****" in repr(cfg)

    app = _build_pyramid_app(programmatic_config=cfg)
    raw = _make_event_body(event_id="evt_rot_1")
    sig_prev = build_webhook_signature_header(TEST_PREV_SECRET, NOW, raw)
    status, _, resp_body = _call_wsgi(
        app,
        _make_environ(
            "/api/webhooks/paymos",
            body=raw,
            headers={"X-Webhook-Signature": sig_prev},
        ),
    )
    assert status == 200
    assert json.loads(resp_body.decode("utf-8"))["event_id"] == "evt_rot_1"


def test_dynamic_route_via_directive_and_static_path_placeholder_rejection() -> None:
    # Static configured paths MUST reject Pyramid/Javalin {param} and * placeholders.
    for bad_static in ("/webhooks/{tenant_id}/paymos", "/webhooks/*subpath", "/webhooks/<id>/paymos"):
        with pytest.raises(ValueError):
            normalize_configured_path(bad_static)
        with pytest.raises(ValueError):
            PaymosPyramidConfig(webhook_paths=(bad_static,))

    # Registering dynamic parameterized route via add_paymos_webhook_route succeeds & guards it!
    app = _build_pyramid_app(webhook_path="/webhooks/{tenant_id}/paymos", use_directive_route=True)
    raw = _make_event_body(event_id="evt_dyn_1")
    sig = build_webhook_signature_header(TEST_SECRET, NOW, raw)

    status, _, body = _call_wsgi(
        app,
        _make_environ(
            "/webhooks/acme/paymos",
            body=raw,
            headers={"X-Webhook-Signature": sig},
        ),
    )
    assert status == 200
    parsed = json.loads(body.decode("utf-8"))
    assert parsed["matchdict"] == {"tenant_id": "acme"}

    # Unsigned request on dynamic route fails closed 401.
    s2, h2, b2 = _call_wsgi(app, _make_environ("/webhooks/acme/paymos", body=raw))
    _assert_problem(s2, h2, b2, expected_status=401, expected_code="invalid_signature")

    # Smuggled percent-encoded dynamic route fails 400.
    s3, h3, b3 = _call_wsgi(
        app,
        _make_environ(
            "/webhooks/acme/paymos",
            body=raw,
            headers={"X-Webhook-Signature": sig},
            extra_environ={"RAW_URI": "/webhooks/%61cme/paymos"},
        ),
    )
    _assert_problem(s3, h3, b3, expected_status=400, expected_code="invalid_request_path")


def test_canonical_path_matching_and_anti_smuggling() -> None:
    app = _build_pyramid_app()
    raw = _make_event_body(event_id="evt_path_1")
    sig = build_webhook_signature_header(TEST_SECRET, NOW, raw)

    # Trailing slash CANNOT bypass verification (unsigned trailing-slash request fails closed 401).
    s_unauth, h_unauth, b_unauth = _call_wsgi(
        app,
        _make_environ("/api/webhooks/paymos/", body=raw),
    )
    _assert_problem(s_unauth, h_unauth, b_unauth, expected_status=401, expected_code="invalid_signature")

    # Trailing-slash route registered on Pyramid verifies and succeeds with valid signature.
    app_slash = _build_pyramid_app(webhook_path="/api/webhooks/paymos/")
    s_ok, _, _ = _call_wsgi(
        app_slash,
        _make_environ(
            "/api/webhooks/paymos/",
            body=raw,
            headers={"X-Webhook-Signature": sig},
        ),
    )
    assert s_ok == 200

    # Percent-encoded RAW_URI, dot-segment REQUEST_URI, matrix params, double slash -> 400.
    smuggle_cases = [
        ("/api/webhooks/paymos", {"RAW_URI": "/%61pi/webhooks/paymos"}),
        ("/api/webhooks/paymos", {"REQUEST_URI": "/x/../api/webhooks/paymos"}),
        ("/x/../api/webhooks/paymos", {}),
        ("/api/webhooks/paymos;v=1", {}),
        ("/api//webhooks/paymos", {}),
        ("/api/webhooks/paymos", {"SCRIPT_NAME": "/app", "RAW_URI": "/app/%61pi/webhooks/paymos"}),
    ]
    for path, extra in smuggle_cases:
        st, hdrs, body = _call_wsgi(
            app,
            _make_environ(path, body=raw, headers={"X-Webhook-Signature": sig}, extra_environ=extra),
        )
        _assert_problem(st, hdrs, body, expected_status=400, expected_code="invalid_request_path")


def test_post_only_and_method_override_rejected_with_405_and_allow_post() -> None:
    app = _build_pyramid_app()
    raw = _make_event_body(event_id="evt_m_1")
    sig = build_webhook_signature_header(TEST_SECRET, NOW, raw)

    for method in ("GET", "PUT", "DELETE"):
        st, hdrs, body = _call_wsgi(app, _make_environ("/api/webhooks/paymos", method=method))
        _assert_problem(st, hdrs, body, expected_status=405, expected_code="method_not_allowed")
        assert hdrs["allow"] == "POST"

    # POST with X-HTTP-Method-Override -> 405 + Allow: POST.
    st2, hdrs2, body2 = _call_wsgi(
        app,
        _make_environ(
            "/api/webhooks/paymos",
            method="POST",
            body=raw,
            headers={"X-Webhook-Signature": sig, "X-HTTP-Method-Override": "DELETE"},
        ),
    )
    _assert_problem(st2, hdrs2, body2, expected_status=405, expected_code="method_not_allowed")
    assert hdrs2["allow"] == "POST"


def test_streaming_body_cap_before_webob_and_413_before_415() -> None:
    max_bytes = 64_000
    app = _build_pyramid_app(settings={"paymos.webhook_max_body_bytes": str(max_bytes)})

    # 1. Chunked 5 MiB stream with Content-Encoding: gzip -> MUST stop at max_bytes + 1 and return 413 (BEFORE 415)!
    stream = _CountingChunkStream(total_bytes=5 * 1024 * 1024)
    st, hdrs, body = _call_wsgi(
        app,
        _make_environ(
            "/api/webhooks/paymos",
            stream=stream,
            include_content_length=False,
            headers={
                "Transfer-Encoding": "chunked",
                "Content-Encoding": "gzip",
            },
        ),
    )
    _assert_problem(st, hdrs, body, expected_status=413, expected_code="payload_too_large")
    assert stream.bytes_read == max_bytes + 1

    # 2. Oversized Content-Length + Content-Encoding: gzip -> 413 without reading stream!
    untouched = _CountingChunkStream(total_bytes=1024)
    st2, hdrs2, body2 = _call_wsgi(
        app,
        _make_environ(
            "/api/webhooks/paymos",
            stream=untouched,
            include_content_length=False,
            headers={
                "Content-Length": str(max_bytes + 10),
                "Content-Encoding": "gzip",
            },
        ),
    )
    _assert_problem(st2, hdrs2, body2, expected_status=413, expected_code="payload_too_large")
    assert untouched.bytes_read == 0

    # 3. Within-cap body with non-identity Content-Encoding -> 415!
    raw = _make_event_body(event_id="evt_ce_1")
    sig = build_webhook_signature_header(TEST_SECRET, NOW, raw)
    st3, hdrs3, body3 = _call_wsgi(
        app,
        _make_environ(
            "/api/webhooks/paymos",
            body=raw,
            headers={"Content-Encoding": "gzip", "X-Webhook-Signature": sig},
        ),
    )
    _assert_problem(st3, hdrs3, body3, expected_status=415, expected_code="unsupported_media_type")

    # 4. Valid chunked request (no Content-Length) succeeds and rehydrates request.body & request.json_body!
    st4, _, body4 = _call_wsgi(
        app,
        _make_environ(
            "/api/webhooks/paymos",
            stream=io.BytesIO(raw),
            include_content_length=False,
            headers={"Transfer-Encoding": "chunked", "X-Webhook-Signature": sig},
        ),
    )
    assert st4 == 200
    assert json.loads(body4.decode("utf-8"))["json_body_event_id"] == "evt_ce_1"


def test_framing_cl_te_malformed_headers_aliases_and_duplicates() -> None:
    app = _build_pyramid_app()
    raw = _make_event_body(event_id="evt_hdr_1")
    sig = build_webhook_signature_header(TEST_SECRET, NOW, raw)

    # Zero-padded, comma-list, duplicate CL, CL+TE -> 400 invalid_content_length
    for bad_cl_env in (
        {"CONTENT_LENGTH": f"0{len(raw)}"},
        {"CONTENT_LENGTH": f"{len(raw)}, {len(raw)}"},
        {"CONTENT_LENGTH": str(len(raw)), "HTTP_CONTENT_LENGTH": str(len(raw))},
        {"CONTENT_LENGTH": str(len(raw)), "HTTP_TRANSFER_ENCODING": "chunked"},
    ):
        env = _make_environ(
            "/api/webhooks/paymos",
            body=raw,
            headers={"X-Webhook-Signature": sig},
            include_content_length=False,
            extra_environ=bad_cl_env,
        )
        st, hdrs, body = _call_wsgi(app, env)
        _assert_problem(st, hdrs, body, expected_status=400, expected_code="invalid_content_length")

    # Malformed Transfer-Encoding: ',', '\u00a0chunked', empty, non-'chunked', stacked -> 400
    for bad_te in ("", ",", "chunked,", "\u00a0chunked", "gzip", "gzip, chunked", "chunked, chunked", "identity"):
        env = _make_environ(
            "/api/webhooks/paymos",
            body=raw,
            headers={"Transfer-Encoding": bad_te, "X-Webhook-Signature": sig},
            include_content_length=False,
        )
        st, hdrs, body = _call_wsgi(app, env)
        _assert_problem(st, hdrs, body, expected_status=400, expected_code="invalid_transfer_encoding")

    # Typo / legacy signature aliases rejected even when X-Webhook-Signature is also valid!
    for alias in (f"X-{ALIAS_VENDOR}-Signature", "Webhook-Signature", "X-Webhook-Signatures"):
        st, hdrs, body = _call_wsgi(
            app,
            _make_environ(
                "/api/webhooks/paymos",
                body=raw,
                headers={"X-Webhook-Signature": sig, alias: sig},
            ),
        )
        _assert_problem(st, hdrs, body, expected_status=400, expected_code="unsupported_signature_header")

    # Duplicate X-Webhook-Signature (both raw header pairs and WSGI comma-joined) -> 400
    st_dup1, hdrs_dup1, body_dup1 = _call_wsgi(
        app,
        _make_environ(
            "/api/webhooks/paymos",
            body=raw,
            extra_environ={
                "paymos.raw_headers": [
                    ("Content-Length", str(len(raw))),
                    ("X-Webhook-Signature", sig),
                    ("X-Webhook-Signature", sig),
                ]
            },
        ),
    )
    _assert_problem(st_dup1, hdrs_dup1, body_dup1, expected_status=400, expected_code="duplicate_signature_header")

    st_dup2, hdrs_dup2, body_dup2 = _call_wsgi(
        app,
        _make_environ(
            "/api/webhooks/paymos",
            body=raw,
            headers={"X-Webhook-Signature": f"{sig}, {sig}"},
        ),
    )
    _assert_problem(st_dup2, hdrs_dup2, body_dup2, expected_status=400, expected_code="duplicate_signature_header")


def test_zero_secret_presence_oracle_and_zero_tolerance() -> None:
    raw = _make_event_body(event_id="evt_oracle_1")
    sig = build_webhook_signature_header(TEST_SECRET, NOW, raw)

    # App with NO secret configured vs app with real secret + wrong signature: identical 401 envelope!
    app_no_secret = _build_pyramid_app(settings={"paymos.webhook_secret": ""})
    app_with_secret = _build_pyramid_app()

    st1, h1, b1 = _call_wsgi(
        app_no_secret,
        _make_environ("/api/webhooks/paymos", body=raw, headers={"X-Webhook-Signature": sig}),
    )
    st2, h2, b2 = _call_wsgi(
        app_with_secret,
        _make_environ(
            "/api/webhooks/paymos",
            body=raw,
            headers={"X-Webhook-Signature": f"t={NOW},v1={'0' * 64}"},
        ),
    )
    assert st1 == st2 == 401
    assert b1 == b2
    _assert_problem(st1, h1, b1, expected_status=401, expected_code="invalid_signature")

    # tolerance_seconds=0: exact timestamp passes, 1s skew fails.
    app_zero_tol = _build_pyramid_app(settings={"paymos.webhook_tolerance_seconds": "0"})
    st_ok, _, _ = _call_wsgi(
        app_zero_tol,
        _make_environ("/api/webhooks/paymos", body=raw, headers={"X-Webhook-Signature": sig}),
    )
    assert st_ok == 200

    sig_off1 = build_webhook_signature_header(TEST_SECRET, NOW - 1, raw)
    st_skew, h_skew, b_skew = _call_wsgi(
        app_zero_tol,
        _make_environ("/api/webhooks/paymos", body=raw, headers={"X-Webhook-Signature": sig_off1}),
    )
    _assert_problem(st_skew, h_skew, b_skew, expected_status=401, expected_code="invalid_signature")

    # verify_webhook_headers checks body cap (413) before Content-Encoding (415).
    oversize_res = verify_webhook_headers(
        b"a" * 100,
        {"Content-Encoding": "gzip", "X-Webhook-Signature": sig},
        TEST_SECRET,
        now_seconds=NOW,
        max_body_bytes=50,
    )
    assert oversize_res.valid is False
    assert oversize_res.reason == "payload_too_large"


def test_strict_json_parser_and_require_known_event_type() -> None:
    app = _build_pyramid_app(settings={"paymos.webhook_require_known_event_type": "true"})

    bad_payloads = [
        # Duplicate keys
        b'{"event_id":"e1","event_id":"e2","event_type":"invoice.paid","version":1,"occurred_at":1700000000,"data":{}}',
        # Deep nesting (>32)
        b'{"event_id":"e1","event_type":"invoice.paid","version":1,"occurred_at":1700000000,"data":'
        + (b'{"a":' * 34)
        + b"1"
        + (b"}" * 34)
        + b"}",
        # Lone surrogate escape
        b'{"event_id":"e1","event_type":"invoice.paid","version":1,"occurred_at":1700000000,"data":{"x":"\\uD800"}}',
        # Unbounded numeric token (>64 chars)
        b'{"event_id":"e1","event_type":"invoice.paid","version":1,"occurred_at":1700000000,"data":{"n":'
        + (b"9" * 65)
        + b"}}",
        # NaN / Infinity
        b'{"event_id":"e1","event_type":"invoice.paid","version":1,"occurred_at":1700000000,"data":{"n":NaN}}',
        b'{"event_id":"e1","event_type":"invoice.paid","version":1,"occurred_at":1700000000,"data":{"n":Infinity}}',
        # Unknown event type when require_known_event_type=True
        _make_event_body(event_id="evt_unk", event_type="invoice.made_up"),
    ]
    for raw in bad_payloads:
        sig = f"t={NOW},v1={sign_webhook_payload(TEST_SECRET, NOW, raw)}"
        st, hdrs, body = _call_wsgi(
            app,
            _make_environ("/api/webhooks/paymos", body=raw, headers={"X-Webhook-Signature": sig}),
        )
        _assert_problem(st, hdrs, body, expected_status=400, expected_code="invalid_payload")

    # Direct strict_json_loads preserves JSON null while rejecting 65-char floats/ints.
    parsed = strict_json_loads('{"a": null, "b": 123}')
    assert parsed == {"a": None, "b": 123}
    with pytest.raises(ValueError):
        strict_json_loads('{"n": ' + ("1" * 65) + "}")
    with pytest.raises(ValueError):
        strict_json_loads('{"n": 1.' + ("0" * 64) + "}")


def test_replay_store_ownership_tokens_rollback_on_exception_and_5xx() -> None:
    now_clock = [100.0]
    store = InMemoryPaymosReplayStore(max_entries=2, ttl_seconds=10.0, clock=lambda: now_clock[0])

    # Fail-closed on empty/blank event_id.
    for bad_id in ("", "   ", "evt\n1"):
        with pytest.raises(ValueError):
            store.try_acquire_lease(bad_id)

    # Ownership token guards release: stale token CANNOT release newer lease after expiry!
    tok1 = store.try_acquire_lease("evt_1")
    assert tok1 is not None
    assert store.try_acquire_lease("evt_1") is None
    assert store.has_seen("evt_1") is True

    now_clock[0] = 115.0  # TTL expired
    tok2 = store.try_acquire_lease("evt_1")
    assert tok2 is not None and tok2 != tok1
    store.release("evt_1", tok1)  # Stale token ignored!
    assert store.has_seen("evt_1") is True
    store.release("evt_1", tok2)  # Matching token releases!
    assert store.has_seen("evt_1") is False

    # Capacity bound + non-refreshing FIFO order.
    assert store.try_acquire("e_a") is True
    assert store.try_acquire("e_b") is True
    assert store.try_acquire("e_a") is False  # Replay must NOT refresh e_a
    assert store.try_acquire("e_c") is True   # Evicts e_a (oldest), keeps e_b
    assert store.has_seen("e_a") is False
    assert store.has_seen("e_b") is True
    assert store.has_seen("e_c") is True

    # Thread-safety check: only 1 of 16 concurrent threads wins the same event_id.
    conc_store = InMemoryPaymosReplayStore()
    wins: list[str] = []
    wins_lock = threading.Lock()

    def _worker() -> None:
        tok = conc_store.try_acquire_lease("evt_race")
        if tok is not None:
            with wins_lock:
                wins.append(tok)

    threads = [threading.Thread(target=_worker) for _ in range(16)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert len(wins) == 1

    # End-to-end Pyramid tween rollback on exception AND HTTP >= 500, NO rollback on 400!
    mode = {"behavior": "raise"}

    def flaky_view(request: Request) -> Response:
        if mode["behavior"] == "raise":
            raise RuntimeError("transient db error")
        if mode["behavior"] == "500":
            return Response(status=500, text="server fail")
        if mode["behavior"] == "503_exc":
            raise HTTPServiceUnavailable()
        if mode["behavior"] == "400_exc":
            raise HTTPBadRequest()
        return Response(json_body={"duplicate": request.paymos_event.is_duplicate})

    live_store = InMemoryPaymosReplayStore()
    app = _build_pyramid_app(
        settings={
            "paymos.webhook_replay_store": live_store,
            "paymos.webhook_reject_replays": "true",
        },
        view_fn=flaky_view,
    )
    raw = _make_event_body(event_id="evt_retry_1")
    sig = build_webhook_signature_header(TEST_SECRET, NOW, raw)

    # 1. Unhandled exception -> rolls back lease!
    with pytest.raises(RuntimeError):
        _call_wsgi(app, _make_environ("/api/webhooks/paymos", body=raw, headers={"X-Webhook-Signature": sig}))
    assert live_store.has_seen("evt_retry_1") is False

    # 2. HTTP 500 response -> rolls back lease!
    mode["behavior"] = "500"
    st_500, _, _ = _call_wsgi(
        app, _make_environ("/api/webhooks/paymos", body=raw, headers={"X-Webhook-Signature": sig})
    )
    assert st_500 == 500
    assert live_store.has_seen("evt_retry_1") is False

    # 3. HTTP 503 exception -> rolls back lease!
    mode["behavior"] = "503_exc"
    st_503, _, _ = _call_wsgi(
        app, _make_environ("/api/webhooks/paymos", body=raw, headers={"X-Webhook-Signature": sig})
    )
    assert st_503 == 503
    assert live_store.has_seen("evt_retry_1") is False

    # 4. Retry succeeds as fresh (200), then duplicate returns 409 Conflict!
    mode["behavior"] = "ok"
    st_ok, _, b_ok = _call_wsgi(
        app, _make_environ("/api/webhooks/paymos", body=raw, headers={"X-Webhook-Signature": sig})
    )
    assert st_ok == 200
    assert json.loads(b_ok.decode("utf-8")) == {"duplicate": False}

    st_dup, h_dup, b_dup = _call_wsgi(
        app, _make_environ("/api/webhooks/paymos", body=raw, headers={"X-Webhook-Signature": sig})
    )
    _assert_problem(st_dup, h_dup, b_dup, expected_status=409, expected_code="duplicate_event")

    # 5. 4xx exception does NOT roll back lease.
    mode["behavior"] = "400_exc"
    raw2 = _make_event_body(event_id="evt_400_keep")
    sig2 = build_webhook_signature_header(TEST_SECRET, NOW, raw2)
    st_400, _, _ = _call_wsgi(
        app, _make_environ("/api/webhooks/paymos", body=raw2, headers={"X-Webhook-Signature": sig2})
    )
    assert st_400 == 400
    assert live_store.has_seen("evt_400_keep") is True

    # 6. NoopPaymosReplayStore fails closed on blank event_id.
    noop = NoopPaymosReplayStore()
    assert noop.try_acquire_lease("evt_noop") == "noop"
    assert noop.has_seen("evt_noop") is False
    with pytest.raises(ValueError):
        noop.try_acquire_lease("")

    # 7. Broken replay store -> RFC 9457 503 replay_store_unavailable.
    class _BrokenStore:
        def try_acquire_lease(self, event_id: str, ttl_seconds: float | None = None) -> str | None:
            raise RuntimeError("redis offline")

        def release(self, event_id: str, owner_token: str | None = None) -> None:
            return None

        def has_seen(self, event_id: str) -> bool:
            return False

    app_broken = _build_pyramid_app(settings={"paymos.webhook_replay_store": _BrokenStore()})
    st_503_store, h_503_store, b_503_store = _call_wsgi(
        app_broken,
        _make_environ("/api/webhooks/paymos", body=raw, headers={"X-Webhook-Signature": sig}),
    )
    _assert_problem(
        st_503_store,
        h_503_store,
        b_503_store,
        expected_status=503,
        expected_code="replay_store_unavailable",
    )


def test_explicit_prefix_environment_parity_before_replay_store() -> None:
    """R10-A5-07: Pyramid tween enforces matched whsec_live_/whsec_test_ vs strict boolean data.is_test before replay."""
    live_primary = "whsec_live_pyr_primary_1"
    live_previous = "whsec_live_pyr_previous_0"
    test_secret = "whsec_test_pyr_sandbox_1"
    generic_secret = "whsec_generic_pyr_legacy_1"

    live_store = InMemoryPaymosReplayStore()
    view_hits: list[str] = []

    def tracking_view(request: Request) -> Response:
        ev = request.paymos_event
        view_hits.append(ev.event_id)
        return Response(json_body={"ok": True, "event_id": ev.event_id, "is_duplicate": ev.is_duplicate})

    app_live = _build_pyramid_app(
        settings={
            "paymos.webhook_secret": live_primary,
            "paymos.webhook_previous_secret": live_previous,
            "paymos.webhook_replay_store": live_store,
        },
        view_fn=tracking_view,
    )

    # 1. whsec_live_* rejects sandbox is_test=True (primary & rotated previous) with 403 BEFORE replay acquisition
    sb_raw = _make_event_body(event_id="evt_pyr_env_1", data={"invoice_id": "inv_1", "is_test": True})
    for sec in (live_primary, live_previous):
        sig = build_webhook_signature_header(sec, NOW, sb_raw)
        st, hdrs, body = _call_wsgi(
            app_live,
            _make_environ("/api/webhooks/paymos", body=sb_raw, headers={"X-Webhook-Signature": sig}),
        )
        _assert_problem(st, hdrs, body, expected_status=403, expected_code="environment_mismatch")
        assert sec not in body.decode("utf-8")
    assert live_store.has_seen("evt_pyr_env_1") is False
    assert view_hits == []

    # 2. Same event_id with matching is_test=False succeeds via rotated previous secret as non-duplicate
    live_raw = _make_event_body(event_id="evt_pyr_env_1", data={"invoice_id": "inv_1", "is_test": False})
    sig_live_prev = build_webhook_signature_header(live_previous, NOW, live_raw)
    st_ok, _, body_ok = _call_wsgi(
        app_live,
        _make_environ("/api/webhooks/paymos", body=live_raw, headers={"X-Webhook-Signature": sig_live_prev}),
    )
    assert st_ok == 200
    assert json.loads(body_ok.decode("utf-8")) == {"ok": True, "event_id": "evt_pyr_env_1", "is_duplicate": False}
    assert live_store.has_seen("evt_pyr_env_1") is True

    # 3. whsec_test_* rejects is_test=False and accepts is_test=True
    test_store = InMemoryPaymosReplayStore()
    app_test = _build_pyramid_app(
        settings={
            "paymos.webhook_secret": test_secret,
            "paymos.webhook_previous_secret": "",
            "paymos.webhook_replay_store": test_store,
        },
        view_fn=tracking_view,
    )
    prod_raw = _make_event_body(event_id="evt_pyr_test_1", data={"invoice_id": "inv_2", "is_test": False})
    st_t403, h_t403, b_t403 = _call_wsgi(
        app_test,
        _make_environ(
            "/api/webhooks/paymos",
            body=prod_raw,
            headers={"X-Webhook-Signature": build_webhook_signature_header(test_secret, NOW, prod_raw)},
        ),
    )
    _assert_problem(st_t403, h_t403, b_t403, expected_status=403, expected_code="environment_mismatch")
    assert test_store.has_seen("evt_pyr_test_1") is False

    test_ok_raw = _make_event_body(event_id="evt_pyr_test_1", data={"invoice_id": "inv_2", "is_test": True})
    st_tok, _, _ = _call_wsgi(
        app_test,
        _make_environ(
            "/api/webhooks/paymos",
            body=test_ok_raw,
            headers={"X-Webhook-Signature": build_webhook_signature_header(test_secret, NOW, test_ok_raw)},
        ),
    )
    assert st_tok == 200
    assert test_store.has_seen("evt_pyr_test_1") is True

    # 4. Mixed rotation (generic primary + whsec_live_ previous): generic stays backwards compatible
    mixed_store = InMemoryPaymosReplayStore()
    app_mixed = _build_pyramid_app(
        settings={
            "paymos.webhook_secret": generic_secret,
            "paymos.webhook_previous_secret": live_previous,
            "paymos.webhook_replay_store": mixed_store,
        },
        view_fn=tracking_view,
    )
    no_flag_raw = _make_event_body(event_id="evt_pyr_mixed_1", data={"invoice_id": "inv_3"})
    st_m403, h_m403, b_m403 = _call_wsgi(
        app_mixed,
        _make_environ(
            "/api/webhooks/paymos",
            body=no_flag_raw,
            headers={"X-Webhook-Signature": build_webhook_signature_header(live_previous, NOW, no_flag_raw)},
        ),
    )
    _assert_problem(st_m403, h_m403, b_m403, expected_status=403, expected_code="environment_mismatch")
    assert mixed_store.has_seen("evt_pyr_mixed_1") is False

    st_mok, _, _ = _call_wsgi(
        app_mixed,
        _make_environ(
            "/api/webhooks/paymos",
            body=no_flag_raw,
            headers={"X-Webhook-Signature": build_webhook_signature_header(generic_secret, NOW, no_flag_raw)},
        ),
    )
    assert st_mok == 200
    assert mixed_store.has_seen("evt_pyr_mixed_1") is True
