# Changelog

All notable changes to `pyramid-paymos` are documented in this file.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [1.0.2] - 2026-12-31

- fix(ecosystem): fix lockfile-less CI workflows, dynamic SemVer assertions, and canonical contract SHA-256 across 25 Tier-2 mirrors

## [1.0.1] - 2026-12-30

- fix(plugins,sdks): harden webhook env parity, retry storms, SSRF, redirects & release scripts (Waves 3-10)

## [1.0.0] - 2026-12-20

### Added
- Standard Pyramid 2.x add-on (`includeme(config)`) wiring `paymos_webhook_tween_factory` (`over=EXCVIEW` by default), reified `request.paymos_event` and `request.paymos_raw_body` request methods, and `config.add_paymos_webhook_route(...)` / `config.configure_paymos(...)` Configurator directives.
- INI settings (`paymos.webhook_*`) and programmatic `PaymosPyramidConfig` configuration with redacted `repr()`/`str()`.
- Fail-closed WSGI streaming body cap (`1 MiB` default) enforced directly on `wsgi.input` before WebOb buffering, with seekable `BytesIO` rehydration for downstream `request.body` / `request.json_body`.
- Anti-smuggling canonical path matching across `PATH_INFO`, `SCRIPT_NAME`, `RAW_URI`, and `REQUEST_URI`, strict `POST`-only enforcement (rejecting `X-HTTP-Method-Override` with RFC 9457 `405` + `Allow: POST`), strict `Content-Length` / `Transfer-Encoding` framing checks, and non-identity `Content-Encoding` rejection (`415` evaluated after `413`).
- Constant-time `X-Webhook-Signature` HMAC-SHA256 verification across all `(secret, v1)` pairs (primary + rotated `whsec_*`) with a non-prefixed constant-work dummy HMAC fallback eliminating secret-presence and timing oracles.
- Strict RFC 8259 JSON parser rejecting duplicate keys, nesting depth `> 32`, lone surrogates, unbounded numeric tokens (`> 64` chars), and `NaN`/`Infinity` while preserving JSON `null` values inside `data`.
- Pluggable `PaymosReplayStore` protocol and thread-safe `InMemoryPaymosReplayStore` with per-lease ownership tokens, TTL/capacity bounds, and automatic rollback on downstream exceptions or HTTP `>= 500`.
- Canonical Paymos Merchant API v1 `HMAC-SHA256` request signer (`https://api.paymos.io` origin lock with explicit `bool` `allow_loopback_http=True` opt-in for local tests), Hosted Checkout URL validator, canonical asset/network/fiat catalog, RFC 9457 `ProblemDetails` Pyramid `Response` helpers, and strictly `O(N)` fail-closed secret redactor.
- Full conformance test suite pinned to `tests/fixtures/contract.json`.
