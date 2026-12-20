# Security Policy

## Supported Versions

| Version | Supported |
| ------- | --------- |
| 1.0.x   | Yes       |

## Reporting a Vulnerability

Please report security issues privately to **security@paymos.io** instead of opening a public GitHub issue.

Include:
- Package version (`pyramid_paymos.__version__`) and Python / `pyramid` versions
- Minimal reproduction steps (with all API keys, secrets, and webhook secrets redacted)
- Expected vs. observed behavior

We acknowledge reports promptly and coordinate fixes before public disclosure.

## Built-in Security Controls

- **Bounded WSGI streaming body cap before WebOb buffering:** `paymos_webhook_tween_factory` reads chunks directly from `request.environ["wsgi.input"]` up to `max_body_bytes + 1` (`1 MiB` default, `10 MiB` upper cap) before WebOb touches `request.body`, validates `Content-Length` and `Transfer-Encoding` framing (`400` / `413`), enforces `413` ahead of `415` (`Content-Encoding`), and rehydrates `wsgi.input` with a seekable `io.BytesIO` for downstream views.
- **Anti-smuggling path canonicalization:** Protected routes are matched across `PATH_INFO`, `SCRIPT_NAME`, `RAW_URI`, and `REQUEST_URI`, rejecting percent-encoded path obfuscation, dot-segment traversal, matrix parameters (`;`), duplicate slashes, backslashes, and non-POST methods or `X-HTTP-Method-Override` (`405 Method Not Allowed` with `Allow: POST`). Static configured paths reject `{param}` and `*` placeholders unless explicitly registered via `config.add_paymos_webhook_route(...)`.
- **Constant-time HMAC verification with zero secret-presence oracles:** Accepts only `X-Webhook-Signature: t={unix},v1={64-lower-hex}[,v1=...]`, rejects typo/legacy header aliases and duplicate signature headers (`400`), evaluates all `(secret, v1)` pairs with `hmac.compare_digest` (primary + rotated `whsec_*`), and executes a constant-work dummy HMAC using a non-prefixed padding key when secrets are missing or invalid (`401`).
- **Strict RFC 8259 JSON parsing & RFC 9457 error envelopes:** Rejects duplicate object keys, nesting depth `> 32`, lone UTF-16 surrogates, unbounded numeric tokens (`> 64` chars), and `NaN`/`Infinity`, while preserving JSON `null` values inside `data`. All rejections return `application/problem+json; charset=utf-8` with `X-Content-Type-Options: nosniff` and `Cache-Control: no-store`.
- **Ownership-token replay protection:** `InMemoryPaymosReplayStore` uses per-lease ownership tokens (`try_acquire_lease` / `release(event_id, owner_token)`) with bounded capacity, TTL eviction, and automatic rollback when a downstream view raises an exception or returns HTTP `>= 500`.
- **Strictly O(N) fail-closed redaction & API request signing:** Canonical `HMAC-SHA256` request signing enforces route-vs-role (`pk_*` vs. `rk_*`) and environment (`*_live_*` vs. `*_test_*`) isolation on `https://api.paymos.io`, Hosted Checkout URLs are strictly allowlisted, and `redact_secrets` scrubs credentials, auth tokens, ANSI/C1/control splices, and `v1=` signatures in linear time.
