# pyramid-paymos

Official **Pyramid 2.x** add-on for [Paymos](https://paymos.io/docs/overview) — a custodial crypto payment processor supporting **4 stablecoins (`USDT`, `USDC`, `USD1`, `DAI`, 2 invoice decimals) and gold-backed `XAUT` (6 invoice decimals)** across **13 mainnet deposit networks** (`11` withdrawal and Payment Channel networks; `NEAR` and `SUI` are deposit-only) and **45 ISO 4217 fiat invoicing currencies**, with a **1.0%** standard incoming processing fee (**0.3%** on request for high-volume merchants) and **0% Paymos withdrawal commission** (disclosed subsidised network fee only).

`pyramid-paymos` wires fail-closed Paymos webhook verification directly into Pyramid via `config.include("pyramid_paymos")` with a single runtime dependency (`pyramid>=2.0,<3`).

- **Webhook Verification Docs:** https://paymos.io/docs/webhooks/verify
- **Server SDKs & Wire Contract:** https://paymos.io/docs/server-sdks
- **Error Codes (RFC 9457):** https://paymos.io/docs/errors/codes
- **Supported Currencies & Networks:** https://paymos.io/docs/supported-currencies

## Features

- **Idiomatic Pyramid 2.x Add-On (`includeme`):**
  - Registers `pyramid_paymos.tween.paymos_webhook_tween_factory` (`over=EXCVIEW` by default, configurable via `paymos.webhook_tween_over` / `paymos.webhook_tween_under`).
  - Adds reified request methods `request.paymos_event` (`PaymosWebhookEvent`) and `request.paymos_raw_body` (`bytes`).
  - Adds Configurator directives `config.add_paymos_webhook_route(name, pattern, **kw)` (supporting both static paths and Pyramid `{param}` / `*subpath` routes) and `config.configure_paymos(PaymosPyramidConfig(...))`.
- **Fail-Closed WSGI Streaming Tween:**
  - Enforces the `1 MiB` default streaming body cap directly on `request.environ["wsgi.input"]` **before** WebOb buffers `request.body` (stopping at `max_body_bytes + 1` with RFC 9457 `413 Payload Too Large`), then rehydrates `wsgi.input` with a seekable `io.BytesIO` so downstream `request.body` and `request.json_body` continue to work seamlessly.
  - Canonical anti-smuggling path matching across `PATH_INFO`, `SCRIPT_NAME`, `RAW_URI`, and `REQUEST_URI` (percent-encoding, dot-segments, trailing slashes, matrix `;` params).
  - Strict `POST`-only enforcement (rejects `X-HTTP-Method-Override` with RFC 9457 `405 Method Not Allowed` and `Allow: POST`).
  - Strict HTTP framing validation (`Content-Length` duplicates/zero-padding/comma-lists, `CL+TE`, malformed `Transfer-Encoding`) and non-identity `Content-Encoding` rejection (`415`, checked after `413`).
  - Constant-time `X-Webhook-Signature` HMAC-SHA256 verification across primary + rotated `whsec_*` secrets with zero secret-presence or timing oracle.
  - Strict RFC 8259 JSON parser rejecting duplicate keys, nesting depth `> 32`, lone surrogates, unbounded numeric tokens (`> 64` chars), and `NaN`/`Infinity`, while preserving JSON `null` values inside `data`.
  - Pluggable `PaymosReplayStore` and thread-safe `InMemoryPaymosReplayStore` with per-lease ownership tokens and automatic rollback on downstream exceptions or HTTP `>= 500`.
- **Merchant API v1 Signer, Hosted Checkout Validator, Catalog & Redactor:**
  - Canonical `HMAC-SHA256` request signing locked to `https://api.paymos.io` (with explicit `bool` `allow_loopback_http=True` opt-in for local tests), RFC 3986 encode-before-sort query canonicalization, and route-vs-role/environment enforcement.
  - Strict Hosted Checkout URL allowlist (`https://checkout.paymos.io/invoice/{id}` and `https://pay.paymos.io/i/{id}`).
  - Strictly `O(N)` fail-closed multi-pass secret redactor and RFC 9457 `ProblemDetails` Pyramid `Response` helpers.

## Installation

```bash
pip install pyramid-paymos
```

Requires **Python 3.10+** and **Pyramid 2.x** (`pyramid>=2.0,<3`).

## Quickstart (INI Settings + `includeme`)

```python
import os
from pyramid.config import Configurator
from pyramid.response import Response


def paymos_webhook_view(request):
    event = request.paymos_event
    if event.event_type == "invoice.paid" and not event.is_duplicate:
        invoice_id = event.data["invoice_id"]
        # Mark order paid in your database using invoice_id
        return Response(json_body={"received": True, "invoice_id": invoice_id})
    return Response(json_body={"received": True})


def make_app():
    settings = {
        "paymos.webhook_paths": "/api/webhooks/paymos",
        "paymos.webhook_secret": os.environ["PAYMOS_WEBHOOK_SECRET"],
        "paymos.webhook_previous_secret": os.environ.get("PAYMOS_WEBHOOK_PREVIOUS_SECRET", ""),
        "paymos.webhook_tolerance_seconds": "300",
        "paymos.webhook_max_body_bytes": "1048576",
        "paymos.webhook_replay_ttl_seconds": "86400",
        "paymos.webhook_require_known_event_type": "true",
    }
    with Configurator(settings=settings) as config:
        config.include("pyramid_paymos")
        config.add_route("paymos_webhook", "/api/webhooks/paymos")
        config.add_view(paymos_webhook_view, route_name="paymos_webhook")
        return config.make_wsgi_app()
```

## Programmatic Configuration & Parameterized Routes

Use `PaymosPyramidConfig` and `config.add_paymos_webhook_route(...)` for custom replay stores, callable per-tenant secret resolvers, or parameterized Pyramid routes:

```python
from pyramid.config import Configurator
from pyramid.response import Response
from pyramid_paymos import InMemoryPaymosReplayStore, PaymosPyramidConfig


def tenant_webhook_view(request):
    tenant_id = request.matchdict["tenant_id"]
    event = request.paymos_event
    return Response(json_body={"tenant": tenant_id, "event_id": event.event_id})


def make_tenant_app(resolve_tenant_secret):
    paymos_cfg = PaymosPyramidConfig(
        webhook_secret=resolve_tenant_secret,
        tolerance_seconds=300,
        replay_store=InMemoryPaymosReplayStore(max_entries=20_000, ttl_seconds=86_400),
        reject_replays=True,
        require_known_event_type=True,
    )
    with Configurator() as config:
        config.include("pyramid_paymos")
        config.configure_paymos(paymos_cfg)
        config.add_paymos_webhook_route("tenant_paymos_webhook", "/webhooks/{tenant_id}/paymos")
        config.add_view(tenant_webhook_view, route_name="tenant_paymos_webhook")
        return config.make_wsgi_app()
```

## Settings Reference

| Setting | Default | Description |
| ------- | ------- | ----------- |
| `paymos.webhook_paths` (alias `paymos.webhook_path`) | `/webhooks/paymos` | Static literal webhook path(s) (comma/whitespace-separated or sequence). Rejects `{param}` / `*` placeholders; use `add_paymos_webhook_route` for dynamic routes. |
| `paymos.webhook_secret` | `None` | Primary `whsec_*` signing secret (or sequence / callable resolver receiving `request` with `request.body` and `request.matchdict` populated). Fails closed (`401`) if unset. |
| `paymos.webhook_previous_secret` (alias `paymos.previous_webhook_secret`) | `None` | Optional rotated `whsec_*` signing secret accepted during key rollover. |
| `paymos.webhook_tolerance_seconds` | `300` | Replay timestamp window in seconds (`0..86400`, `0` allowed). |
| `paymos.webhook_max_body_bytes` | `1048576` | Streaming raw payload cap in bytes (`1..10485760`). |
| `paymos.webhook_replay_ttl_seconds` | `86400` | Default TTL (seconds) for the built-in `InMemoryPaymosReplayStore`. |
| `paymos.webhook_replay_max_entries` | `10000` | Default max entry capacity for the built-in replay store. |
| `paymos.webhook_reject_replays` | `false` | If `true`, duplicate `event_id` deliveries return RFC 9457 `409 Conflict` instead of setting `event.is_duplicate = True`. |
| `paymos.webhook_require_known_event_type` | `false` | If `true`, rejects event types outside the 18 canonical Paymos webhook event names with `400`. |
| `paymos.webhook_tween_over` | `EXCVIEW` | Pyramid tween ordering (`over` argument passed to `config.add_tween`; omit when setting `webhook_tween_under` or pass `settings={"paymos.config": cfg}` before `config.include`). |
| `paymos.webhook_tween_under` | `None` | Optional Pyramid tween ordering (`under` argument passed to `config.add_tween`; automatically clears default `over=EXCVIEW` unless `webhook_tween_over` is also set). |

## Canonical Merchant API Request Signing

```python
import time
from pyramid_paymos import sign_request, validate_checkout_url

signed = sign_request(
    api_key="pk_test_example",
    api_secret="sk_test_example",
    timestamp=int(time.time()),
    method="POST",
    path="/v1/invoices",
    body='{"amount":"47.00","currency":"USD"}',
)
# Send signed.headers ("Authorization" and "X-Request-Timestamp") to https://api.paymos.io/v1/invoices

checkout_url = validate_checkout_url("https://checkout.paymos.io/invoice/inv_74BPZFhr9qy9Uz2fbRkdJX")
```

## License

MIT License — see [LICENSE](LICENSE). Copyright (c) 2026 Paymos Labs.
