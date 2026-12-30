"""Constant-time Paymos ``X-Webhook-Signature`` verification, strict JSON parsing, and event validation.

Security guarantees:
- Strictly accepts ONLY ``X-Webhook-Signature: t={unix},v1={64-lower-hex}[,v1=...]``
  (``t > 0``, lowercase 64-char hex).
- Enforces RFC 9110 header name syntax, rejects duplicate ``X-Webhook-Signature``
  headers (HTTP 400), and rejects legacy/typo signature header aliases (HTTP 400)
  even when ``X-Webhook-Signature`` is also present.
- Validates body cap (HTTP 413) BEFORE non-identity ``Content-Encoding`` (HTTP 415),
  header syntax, replay tolerance (``0..86400s``, explicitly allowing ``0``), and
  secret validity.
- Executes constant-work dummy HMAC-SHA256 with a non-prefixed padding key
  (``b"paymos-pyramid-constant-work-pad"``) when secrets are empty or invalid so
  there is ZERO secret-presence or timing oracle.
- Verifies HMAC-SHA256 over ``{t}.{raw_utf8_body}`` in constant time across ALL
  ``(secret, v1)`` pairs with ZERO early exit, supporting primary + rotated
  ``previous_webhook_secret`` (both ``whsec_*``).
- Strict UTF-8 decoding and RFC 8259 JSON parser rejecting duplicate keys, deep
  nesting (``> 32``), lone surrogates, unbounded numeric tokens (``> 64`` chars),
  and ``NaN``/``Infinity``, while preserving JSON ``null`` values inside ``data``.
- Emits uniform RFC 9457 ``application/problem+json; charset=utf-8`` Pyramid
  responses with ``X-Content-Type-Options: nosniff`` and ``Cache-Control: no-store``.
"""

from __future__ import annotations

import email.message
import hashlib
import hmac
import json
import math
import re
import time
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from types import MappingProxyType
from typing import Any, NoReturn, Union

from pyramid.response import Response

from .catalog import (
    DEFAULT_MAX_WEBHOOK_BODY_BYTES,
    DEFAULT_WEBHOOK_TOLERANCE_SECONDS,
    MAX_UNIX_TIMESTAMP,
    MAX_WEBHOOK_BODY_BYTES_UPPER_CAP,
    MAX_WEBHOOK_TOLERANCE_SECONDS,
    MIN_WEBHOOK_TOLERANCE_SECONDS,
    WEBHOOK_SIGNATURE_HEADER,
    is_webhook_event,
)
from .problem_details import ProblemDetails, build_problem_details, problem_response
from .redactor import (
    contains_control_char,
    contains_lone_surrogate,
    redact_secrets,
    validate_webhook_secret,
)

__all__ = (
    "FORBIDDEN_SIGNATURE_ALIASES",
    "FORBIDDEN_SIGNATURE_ALIAS_SET",
    "MAX_JSON_EXPONENT",
    "MAX_JSON_NUMBER_CHARS",
    "MAX_WEBHOOK_HEADER_LENGTH",
    "MAX_WEBHOOK_JSON_DEPTH",
    "MAX_WEBHOOK_SECRETS",
    "MAX_WEBHOOK_SIGNATURES",
    "HeaderInput",
    "ParsedWebhookHeader",
    "PaymosWebhookEvent",
    "RawBodyInput",
    "SecretInput",
    "WebhookClientDisconnectedError",
    "WebhookEnvironmentMismatchError",
    "WebhookError",
    "WebhookHeaderError",
    "WebhookMethodNotAllowedError",
    "WebhookPathError",
    "WebhookPayloadError",
    "WebhookPayloadTooLargeError",
    "WebhookReplayError",
    "WebhookReplayStoreError",
    "WebhookUnsupportedMediaTypeError",
    "WebhookVerificationError",
    "WebhookVerificationResult",
    "build_webhook_signature_header",
    "classify_webhook_secret_environment",
    "decode_and_validate_payload",
    "extract_webhook_signature_header",
    "has_comma_joined_duplicate_signature",
    "is_valid_rfc9110_header_name",
    "parse_webhook_event",
    "parse_webhook_signature_header",
    "sign_webhook_payload",
    "strict_json_loads",
    "validate_content_encoding_values",
    "validate_transfer_encoding_values",
    "validate_webhook_envelope",
    "validate_webhook_secret_environment_parity",
    "verify_webhook_headers",
    "verify_webhook_signature",
    "verify_webhook_signature_detailed",
    "verify_webhook_signature_with_matched_secrets",
    "webhook_error_to_problem",
    "webhook_error_to_response",
)

RawBodyInput = Union[bytes, bytearray, memoryview, str]
SecretInput = Union[str, Sequence[str]]
HeaderInput = Union[Mapping[str, Any], Sequence[tuple[str, str]]]

MAX_WEBHOOK_HEADER_LENGTH = 8192
MAX_WEBHOOK_SIGNATURES = 16
MAX_WEBHOOK_SECRETS = 8
MAX_WEBHOOK_JSON_DEPTH = 32
MAX_JSON_NUMBER_CHARS = 64
MAX_JSON_EXPONENT = 10_000

_NON_VISIBLE_ASCII_RE = re.compile(r"[^\x21-\x7e]")
_CANONICAL_POSITIVE_INT_RE = re.compile(r"^[1-9][0-9]*\Z", re.ASCII)
_LOWER_HEX_64_RE = re.compile(r"^[0-9a-f]{64}\Z", re.ASCII)
_RFC9110_HEADER_NAME_RE = re.compile(r"^[A-Za-z0-9!#$%&'*+\-.^_`|~]+\Z", re.ASCII)
_HEADER_VALUE_FORBIDDEN_RE = re.compile(r"[\x00-\x08\x0a-\x1f\x7f-\x9f\u2028\u2029]")

_CANONICAL_HEADER_LOWER = WEBHOOK_SIGNATURE_HEADER.lower()
_ASCII_OWS = " \t"
_DUMMY_TIMING_KEY = b"paymos-pyramid-constant-work-pad"

_ALIAS_VENDOR = "paymos"
FORBIDDEN_SIGNATURE_ALIASES: tuple[str, ...] = (
    f"x-{_ALIAS_VENDOR}-signature",
    f"x-{_ALIAS_VENDOR}-webhook",
    f"x-{_ALIAS_VENDOR}-webhook-signature",
    f"{_ALIAS_VENDOR}-signature",
    f"{_ALIAS_VENDOR}-webhook-signature",
    "webhook-signature",
    "webhook-signatures",
    "x-webhook-signatures",
    "x-signature",
    "x-hub-signature",
    "x-hub-signature-256",
)
FORBIDDEN_SIGNATURE_ALIAS_SET: frozenset[str] = frozenset(FORBIDDEN_SIGNATURE_ALIASES)

_ENVELOPE_CORE_KEYS: frozenset[str] = frozenset(
    {"event_id", "event_type", "version", "occurred_at", "data"}
)


class WebhookError(ValueError):
    """Base error for Paymos webhook signature, header, framing, and payload failures."""

    http_status: int = 400
    problem_code: str = "invalid_webhook"

    def __init__(
        self,
        message: str,
        *,
        reason: str = "invalid_webhook",
        problem_code: str | None = None,
    ) -> None:
        super().__init__(redact_secrets(message))
        self.reason = reason
        if problem_code is not None:
            self.problem_code = problem_code


class WebhookVerificationError(WebhookError):
    """Raised when ``X-Webhook-Signature`` cryptographic, syntax, or replay verification fails."""

    http_status = 401
    problem_code = "invalid_signature"

    def __init__(
        self,
        message: str = "Webhook signature verification failed.",
        *,
        reason: str = "invalid_signature",
    ) -> None:
        super().__init__(message, reason=reason, problem_code="invalid_signature")


class WebhookHeaderError(WebhookError):
    """Raised when webhook request headers are malformed, duplicated, conflicting, or use aliases."""

    http_status = 400
    problem_code = "invalid_header"

    def __init__(
        self,
        message: str = "Webhook request headers are invalid.",
        *,
        reason: str = "invalid_header",
        problem_code: str = "invalid_header",
    ) -> None:
        super().__init__(message, reason=reason, problem_code=problem_code)


class WebhookPathError(WebhookError):
    """Raised when a protected webhook request path exhibits smuggling or traversal."""

    http_status = 400
    problem_code = "invalid_request_path"

    def __init__(
        self,
        message: str = "Webhook request path contains disallowed traversal or encoding.",
        *,
        reason: str = "invalid_request_path",
    ) -> None:
        super().__init__(message, reason=reason, problem_code="invalid_request_path")


class WebhookClientDisconnectedError(WebhookError):
    """Raised when a client disconnects before completing the webhook request body."""

    http_status = 400
    problem_code = "client_disconnected"

    def __init__(
        self,
        message: str = "Client disconnected before completing webhook request.",
        *,
        reason: str = "client_disconnected",
    ) -> None:
        super().__init__(message, reason=reason, problem_code="client_disconnected")


class WebhookPayloadTooLargeError(WebhookError):
    """Raised when a webhook request exceeds ``max_body_bytes``."""

    http_status = 413
    problem_code = "payload_too_large"

    def __init__(
        self,
        message: str = "Webhook payload exceeds maximum allowed size.",
        *,
        reason: str = "payload_too_large",
    ) -> None:
        super().__init__(message, reason=reason, problem_code="payload_too_large")


class WebhookPayloadError(WebhookError):
    """Raised when a verified webhook payload fails UTF-8, JSON, framing, or envelope validation."""

    http_status = 400
    problem_code = "invalid_payload"

    def __init__(
        self,
        message: str = "Webhook payload is malformed.",
        *,
        reason: str = "invalid_payload",
    ) -> None:
        super().__init__(message, reason=reason, problem_code="invalid_payload")


class WebhookMethodNotAllowedError(WebhookError):
    """Raised when a webhook endpoint receives a non-POST HTTP request or method override."""

    http_status = 405
    problem_code = "method_not_allowed"

    def __init__(
        self,
        message: str = "Webhook endpoint requires HTTP POST.",
        *,
        reason: str = "method_not_allowed",
    ) -> None:
        super().__init__(message, reason=reason, problem_code="method_not_allowed")


class WebhookUnsupportedMediaTypeError(WebhookError):
    """Raised when a webhook request sends a non-identity Content-Encoding."""

    http_status = 415
    problem_code = "unsupported_media_type"

    def __init__(
        self,
        message: str = "Webhook payload must not use non-identity Content-Encoding.",
        *,
        reason: str = "unsupported_content_encoding",
    ) -> None:
        super().__init__(message, reason=reason, problem_code="unsupported_media_type")


class WebhookReplayError(WebhookError):
    """Raised when a duplicate webhook event is rejected by replay protection."""

    http_status = 409
    problem_code = "duplicate_event"

    def __init__(
        self,
        message: str = "Webhook event has already been processed.",
        *,
        reason: str = "duplicate_event",
    ) -> None:
        super().__init__(message, reason=reason, problem_code="duplicate_event")


class WebhookReplayStoreError(WebhookError):
    """Raised when the configured replay store is temporarily unavailable."""

    http_status = 503
    problem_code = "replay_store_unavailable"

    def __init__(
        self,
        message: str = "Webhook replay protection store is temporarily unavailable.",
        *,
        reason: str = "replay_store_unavailable",
    ) -> None:
        super().__init__(message, reason=reason, problem_code="replay_store_unavailable")


class WebhookEnvironmentMismatchError(WebhookError):
    """Raised when ``data.is_test`` conflicts with an explicit ``whsec_live_``/``whsec_test_`` secret prefix."""

    http_status = 403
    problem_code = "environment_mismatch"

    def __init__(
        self,
        message: str = "Webhook payload environment does not match the matched signing secret.",
        *,
        reason: str = "environment_mismatch",
    ) -> None:
        super().__init__(message, reason=reason, problem_code="environment_mismatch")


@dataclass(frozen=True)
class ParsedWebhookHeader:
    """Parsed Paymos ``X-Webhook-Signature`` header."""

    timestamp: int
    timestamp_str: str
    signatures: tuple[str, ...]


@dataclass(frozen=True)
class WebhookVerificationResult:
    """Structured fail-closed webhook signature verification result."""

    valid: bool
    reason: str | None = None
    message: str = ""
    timestamp: int | None = None
    matched_index: int | None = None
    matched_secret_index: int | None = None
    signature_count: int = 0
    skew_seconds: int | None = None


@dataclass(frozen=True)
class PaymosWebhookEvent:
    """Typed, immutable Paymos webhook event verified from exact raw UTF-8 bytes."""

    event_id: str
    event_type: str
    version: int
    occurred_at: int
    data: dict[str, Any]
    raw_body: bytes = field(default=b"", repr=False)
    signature_timestamp: int | None = None
    is_duplicate: bool = False
    extra: Mapping[str, Any] = field(default_factory=lambda: MappingProxyType({}), repr=False)

    def __post_init__(self) -> None:
        if not isinstance(self.extra, MappingProxyType):
            object.__setattr__(self, "extra", MappingProxyType(dict(self.extra)))

    @property
    def is_known_event_type(self) -> bool:
        """Return ``True`` iff ``event_type`` is one of the 18 canonical Paymos webhook events."""
        return is_webhook_event(self.event_type)

    @property
    def is_test(self) -> bool | None:
        """Return ``data['is_test']`` when present as a boolean, else ``None``."""
        raw = self.data.get("is_test")
        return raw if isinstance(raw, bool) else None

    def to_dict(self) -> dict[str, Any]:
        """Serialize the verified event envelope back to a plain JSON-compatible dict."""
        result: dict[str, Any] = dict(self.extra)
        result.update(
            {
                "event_id": self.event_id,
                "event_type": self.event_type,
                "version": self.version,
                "occurred_at": self.occurred_at,
                "data": dict(self.data),
            }
        )
        return result


_FIXED_HEADER_PROBLEMS: Mapping[str, tuple[str, str]] = MappingProxyType(
    {
        "unsupported_signature_header": (
            "unsupported_signature_header",
            "Legacy or aliased webhook signature headers are not accepted; use X-Webhook-Signature only.",
        ),
        "duplicate_signature_header": (
            "duplicate_signature_header",
            "Duplicate X-Webhook-Signature headers are not allowed.",
        ),
        "invalid_content_length": (
            "invalid_content_length",
            "Request Content-Length header is invalid or conflicting.",
        ),
        "invalid_transfer_encoding": (
            "invalid_transfer_encoding",
            "Request Transfer-Encoding header is invalid.",
        ),
        "invalid_header": (
            "invalid_header",
            "Request contains malformed HTTP headers.",
        ),
    }
)


def webhook_error_to_problem(exc: WebhookError) -> ProblemDetails:
    """Map a :class:`WebhookError` to a fixed, non-oracle RFC 9457 :class:`ProblemDetails`."""
    if isinstance(exc, WebhookPayloadTooLargeError):
        return build_problem_details(
            413,
            "payload_too_large",
            "Webhook payload exceeds maximum allowed size.",
        )
    if isinstance(exc, WebhookMethodNotAllowedError):
        return build_problem_details(
            405,
            "method_not_allowed",
            "Webhook endpoint requires HTTP POST.",
        )
    if isinstance(exc, WebhookUnsupportedMediaTypeError):
        return build_problem_details(
            415,
            "unsupported_media_type",
            "Webhook payload must not use non-identity Content-Encoding.",
        )
    if isinstance(exc, WebhookReplayError):
        return build_problem_details(
            409,
            "duplicate_event",
            "Webhook event has already been processed.",
        )
    if isinstance(exc, WebhookReplayStoreError):
        return build_problem_details(
            503,
            "replay_store_unavailable",
            "Webhook replay protection store is temporarily unavailable.",
        )
    if isinstance(exc, WebhookPathError):
        return build_problem_details(
            400,
            "invalid_request_path",
            "Webhook request path contains disallowed traversal or encoding.",
        )
    if isinstance(exc, WebhookClientDisconnectedError):
        return build_problem_details(
            400,
            "client_disconnected",
            "Client disconnected before completing webhook request.",
        )
    if isinstance(exc, WebhookHeaderError):
        code, detail = _FIXED_HEADER_PROBLEMS.get(
            exc.problem_code,
            ("invalid_header", "Request contains malformed HTTP headers."),
        )
        return build_problem_details(400, code, detail)
    if isinstance(exc, WebhookPayloadError):
        return build_problem_details(
            400,
            "invalid_payload",
            "Webhook payload is malformed.",
        )
    if isinstance(exc, WebhookEnvironmentMismatchError):
        return build_problem_details(
            403,
            "environment_mismatch",
            "Webhook payload environment does not match the matched signing secret.",
        )
    return build_problem_details(
        401,
        "invalid_signature",
        "Webhook signature verification failed.",
    )


def webhook_error_to_response(exc: WebhookError) -> Response:
    """Convert a :class:`WebhookError` into an RFC 9457 Pyramid :class:`Response`."""
    problem = webhook_error_to_problem(exc)
    extra: dict[str, str] | None = {"Allow": "POST"} if problem.status == 405 else None
    return problem_response(problem, extra_headers=extra)


def is_valid_rfc9110_header_name(name: Any) -> bool:
    """Return ``True`` iff ``name`` is a valid RFC 9110 HTTP field-name token."""
    return (
        isinstance(name, str)
        and 1 <= len(name) <= 256
        and bool(_RFC9110_HEADER_NAME_RE.fullmatch(name))
    )


def has_comma_joined_duplicate_signature(value: str) -> bool:
    """Return ``True`` in O(N) time if ``value`` contains >= 2 comma-separated ``t=`` parts."""
    if not isinstance(value, str) or "," not in value:
        return False
    t_count = 0
    for part in value.split(","):
        if part.lstrip(_ASCII_OWS).startswith("t="):
            t_count += 1
            if t_count >= 2:
                return True
    return False


def validate_content_encoding_values(values: Sequence[str]) -> None:
    """Strictly allow only a single ``identity`` Content-Encoding token (ASCII OWS only).

    Rejects empty values, bare commas, trailing/leading commas, NBSP (``\\u00a0``),
    stacked codings, or any non-``identity`` Content-Encoding with HTTP 415.
    """
    tokens: list[str] = []
    for raw_ce in values:
        if not isinstance(raw_ce, str):
            raise WebhookUnsupportedMediaTypeError()
        for part in raw_ce.split(","):
            tok = part.strip(_ASCII_OWS)
            if not tok or not tok.isascii() or tok.lower() != "identity":
                raise WebhookUnsupportedMediaTypeError()
            tokens.append(tok.lower())
    if len(tokens) != 1 or tokens[0] != "identity":
        raise WebhookUnsupportedMediaTypeError()


def validate_transfer_encoding_values(values: Sequence[str]) -> None:
    """Strictly allow only a single ``chunked`` Transfer-Encoding token (ASCII OWS only).

    Rejects empty values, bare commas, trailing/leading commas, NBSP (``\\u00a0``),
    stacked codings, or any non-``chunked`` Transfer-Encoding with HTTP 400.
    """
    tokens: list[str] = []
    for raw_te in values:
        if not isinstance(raw_te, str):
            raise WebhookHeaderError(
                "Transfer-Encoding header must be a string.",
                reason="invalid_transfer_encoding",
                problem_code="invalid_transfer_encoding",
            )
        parts = raw_te.split(",")
        for part in parts:
            tok = part.strip(_ASCII_OWS)
            if not tok or not tok.isascii() or tok.lower() != "chunked":
                raise WebhookHeaderError(
                    "Transfer-Encoding must be strictly 'chunked' without empty or unsupported codings.",
                    reason="invalid_transfer_encoding",
                    problem_code="invalid_transfer_encoding",
                )
            tokens.append(tok.lower())
    if len(tokens) != 1 or tokens[0] != "chunked":
        raise WebhookHeaderError(
            "Transfer-Encoding must specify a single 'chunked' token.",
            reason="invalid_transfer_encoding",
            problem_code="invalid_transfer_encoding",
        )


def _iter_header_pairs(headers: HeaderInput) -> list[tuple[str, str]]:
    pairs: list[tuple[str, str]] = []
    if isinstance(headers, email.message.Message):
        for raw_name, raw_val in headers.items():
            if not isinstance(raw_name, str) or not isinstance(raw_val, str):
                raise WebhookHeaderError(
                    "HTTP header names and values must be strings.",
                    reason="invalid_header_name",
                    problem_code="invalid_header",
                )
            pairs.append((raw_name, raw_val))
        return pairs

    if isinstance(headers, Mapping):
        if callable(getattr(headers, "getall", None)):
            for raw_name, raw_val in headers.items():
                if not isinstance(raw_name, str) or not isinstance(raw_val, str):
                    raise WebhookHeaderError(
                        "HTTP header names and values must be strings.",
                        reason="invalid_header_name",
                        problem_code="invalid_header",
                    )
                pairs.append((raw_name, raw_val))
            return pairs

        get_all = getattr(headers, "get_all", None) or getattr(headers, "getlist", None)
        if callable(get_all):
            seen_exact_names: set[str] = set()
            for raw_name in headers.keys():
                if not isinstance(raw_name, str):
                    raise WebhookHeaderError(
                        "HTTP header name must be a string.",
                        reason="invalid_header_name",
                        problem_code="invalid_header",
                    )
                if raw_name in seen_exact_names:
                    continue
                seen_exact_names.add(raw_name)
                values = get_all(raw_name)
                if values is None:
                    continue
                for val in values:
                    if not isinstance(val, str):
                        raise WebhookHeaderError(
                            "HTTP header value must be a string.",
                            reason="invalid_header_value",
                            problem_code="invalid_header",
                        )
                    pairs.append((raw_name, val))
            return pairs

        for raw_name, raw_val in headers.items():
            if not isinstance(raw_name, str):
                raise WebhookHeaderError(
                    "HTTP header name must be a string.",
                    reason="invalid_header_name",
                    problem_code="invalid_header",
                )
            if isinstance(raw_val, str):
                pairs.append((raw_name, raw_val))
            elif isinstance(raw_val, Sequence) and not isinstance(raw_val, (bytes, bytearray)):
                for item in raw_val:
                    if not isinstance(item, str):
                        raise WebhookHeaderError(
                            "HTTP header value must be a string.",
                            reason="invalid_header_value",
                            problem_code="invalid_header",
                        )
                    pairs.append((raw_name, item))
            else:
                raise WebhookHeaderError(
                    "HTTP header value must be a string.",
                    reason="invalid_header_value",
                    problem_code="invalid_header",
                )
        return pairs

    if isinstance(headers, Sequence) and not isinstance(headers, (str, bytes, bytearray)):
        for entry in headers:
            if (
                not isinstance(entry, tuple)
                or len(entry) != 2
                or not isinstance(entry[0], str)
                or not isinstance(entry[1], str)
            ):
                raise WebhookHeaderError(
                    "HTTP header pairs must be (name, value) string tuples.",
                    reason="invalid_header_name",
                    problem_code="invalid_header",
                )
            pairs.append((entry[0], entry[1]))
        return pairs

    raise WebhookHeaderError(
        "HTTP headers must be a mapping or sequence of (name, value) tuples.",
        reason="invalid_header_name",
        problem_code="invalid_header",
    )


def extract_webhook_signature_header(
    headers: HeaderInput,
    *,
    reject_non_identity_content_encoding: bool = False,
) -> str:
    """Strictly extract the single ``X-Webhook-Signature`` header with RFC 9110 validation."""
    pairs = _iter_header_pairs(headers)
    matched_values: list[str] = []
    content_encoding_values: list[str] = []
    has_forbidden_alias = False

    for name, value in pairs:
        if not is_valid_rfc9110_header_name(name):
            raise WebhookHeaderError(
                "HTTP header name violates RFC 9110 token syntax.",
                reason="invalid_header_name",
                problem_code="invalid_header",
            )
        if _HEADER_VALUE_FORBIDDEN_RE.search(value) or contains_lone_surrogate(value):
            raise WebhookHeaderError(
                "HTTP header value contains disallowed control characters.",
                reason="invalid_header_value",
                problem_code="invalid_header",
            )
        lower_name = name.lower()
        if lower_name == "content-encoding":
            content_encoding_values.append(value)
        elif lower_name in FORBIDDEN_SIGNATURE_ALIAS_SET:
            has_forbidden_alias = True
        elif lower_name == _CANONICAL_HEADER_LOWER:
            matched_values.append(value)

    if reject_non_identity_content_encoding and content_encoding_values:
        validate_content_encoding_values(content_encoding_values)

    if has_forbidden_alias:
        raise WebhookHeaderError(
            f"Rejected non-canonical signature header alias; use {WEBHOOK_SIGNATURE_HEADER} only.",
            reason="forbidden_header_alias",
            problem_code="unsupported_signature_header",
        )
    if len(matched_values) > 1 or any(
        has_comma_joined_duplicate_signature(val) for val in matched_values
    ):
        raise WebhookHeaderError(
            f"Duplicate {WEBHOOK_SIGNATURE_HEADER} headers are not allowed.",
            reason="duplicate_signature_header",
            problem_code="duplicate_signature_header",
        )
    if not matched_values:
        raise WebhookVerificationError(
            f"Missing {WEBHOOK_SIGNATURE_HEADER} header.",
            reason="missing_signature",
        )
    return matched_values[0]


def _to_required_bytes(body: Any) -> bytes | None:
    if isinstance(body, (bytes, bytearray, memoryview)):
        return bytes(body)
    if isinstance(body, str):
        if contains_lone_surrogate(body):
            return None
        try:
            return body.encode("utf-8")
        except UnicodeEncodeError:
            return None
    return None


def _normalize_webhook_secrets(
    secret: SecretInput | None,
    previous_webhook_secret: str | None = None,
) -> list[bytes] | None:
    candidates: list[Any] = []
    if secret is None:
        return None
    if isinstance(secret, str):
        candidates.append(secret)
    elif isinstance(secret, Sequence) and not isinstance(secret, (bytes, bytearray, memoryview)):
        candidates.extend(secret)
    else:
        return None

    # Primary secret must be non-empty before consulting previous_webhook_secret.
    if not candidates:
        return None

    if previous_webhook_secret is not None:
        if not isinstance(previous_webhook_secret, str):
            return None
        if previous_webhook_secret != "":
            candidates.append(previous_webhook_secret)

    if not candidates or len(candidates) > MAX_WEBHOOK_SECRETS:
        return None

    encoded: list[bytes] = []
    seen: set[bytes] = set()
    for item in candidates:
        try:
            clean = validate_webhook_secret(item)
        except ValueError:
            return None
        key_bytes = clean.encode("utf-8")
        if key_bytes not in seen:
            seen.add(key_bytes)
            encoded.append(key_bytes)
    return encoded if encoded else None


def parse_webhook_signature_header(header: str | None) -> ParsedWebhookHeader | None:
    """Strictly parse ``X-Webhook-Signature: t={unix},v1={64-lower-hex}[,v1=...]``."""
    if (
        not isinstance(header, str)
        or not header
        or len(header) > MAX_WEBHOOK_HEADER_LENGTH
        or _NON_VISIBLE_ASCII_RE.search(header)
    ):
        return None

    timestamp: int | None = None
    timestamp_str = ""
    timestamp_count = 0
    signatures: list[str] = []

    for part in header.split(","):
        if not part:
            return None
        key, sep, value = part.partition("=")
        if not sep or not key or not value or "=" in value:
            return None

        if key == "t":
            timestamp_count += 1
            if timestamp_count > 1 or not _CANONICAL_POSITIVE_INT_RE.fullmatch(value):
                return None
            if len(value) > 12:
                return None
            parsed_ts = int(value)
            if parsed_ts <= 0 or parsed_ts > MAX_UNIX_TIMESTAMP:
                return None
            timestamp = parsed_ts
            timestamp_str = value
        elif key == "v1":
            if not _LOWER_HEX_64_RE.fullmatch(value) or len(signatures) >= MAX_WEBHOOK_SIGNATURES:
                return None
            signatures.append(value)
        else:
            return None

    if timestamp is None or timestamp_count != 1 or not signatures:
        return None

    return ParsedWebhookHeader(
        timestamp=timestamp,
        timestamp_str=timestamp_str,
        signatures=tuple(signatures),
    )


def sign_webhook_payload(secret: str, timestamp: int, raw_body: RawBodyInput) -> str:
    """Compute lowercase 64-char hex HMAC-SHA256 webhook signature over ``{t}.{raw_body}``."""
    clean_secret = validate_webhook_secret(secret)
    if (
        isinstance(timestamp, bool)
        or not isinstance(timestamp, int)
        or timestamp <= 0
        or timestamp > MAX_UNIX_TIMESTAMP
    ):
        raise ValueError(f"Webhook timestamp must be an integer between 1 and {MAX_UNIX_TIMESTAMP}.")
    raw_bytes = _to_required_bytes(raw_body)
    if raw_bytes is None:
        raise ValueError("Webhook raw_body must be bytes or valid UTF-8 string.")
    payload = f"{timestamp}.".encode("ascii") + raw_bytes
    return hmac.new(clean_secret.encode("utf-8"), payload, hashlib.sha256).hexdigest()


def build_webhook_signature_header(
    secret: str,
    timestamp: int,
    raw_body: RawBodyInput,
    *,
    secondary_secret: str | None = None,
) -> str:
    """Build a canonical ``X-Webhook-Signature`` header with optional dual-``v1`` rotation."""
    primary = sign_webhook_payload(secret, timestamp, raw_body)
    parts = [f"t={timestamp}", f"v1={primary}"]
    if secondary_secret is not None and secondary_secret != "":
        secondary = sign_webhook_payload(secondary_secret, timestamp, raw_body)
        parts.append(f"v1={secondary}")
    return ",".join(parts)


def classify_webhook_secret_environment(secret: str | bytes | None) -> bool | None:
    """Return ``False`` for ``whsec_live_*``, ``True`` for ``whsec_test_*``, else ``None``."""
    if isinstance(secret, bytes):
        try:
            secret_str = secret.decode("utf-8")
        except UnicodeDecodeError:
            return None
    elif isinstance(secret, str):
        secret_str = secret
    else:
        return None
    lower = secret_str.lower()
    if lower.startswith("whsec_live_"):
        return False
    if lower.startswith("whsec_test_"):
        return True
    return None


def validate_webhook_secret_environment_parity(
    event_data: Any,
    matched_secrets: str | Sequence[str] | None,
) -> None:
    """Enforce explicit ``whsec_live_``/``whsec_test_`` matched secret vs strict boolean ``data.is_test`` parity.

    Generic unprefixed ``whsec_*`` secrets remain backwards compatible.
    """
    if matched_secrets is None:
        return
    if isinstance(matched_secrets, str):
        candidates: tuple[str, ...] = (matched_secrets,)
    else:
        candidates = tuple(matched_secrets)

    explicit_expected: set[bool] = set()
    for secret_item in candidates:
        expected = classify_webhook_secret_environment(secret_item)
        if expected is not None:
            explicit_expected.add(expected)

    if len(explicit_expected) > 1:
        raise WebhookEnvironmentMismatchError()
    if not explicit_expected:
        return

    expected_is_test = next(iter(explicit_expected))
    raw_is_test = event_data.get("is_test") if isinstance(event_data, Mapping) else None
    if type(raw_is_test) is not bool or raw_is_test is not expected_is_test:
        raise WebhookEnvironmentMismatchError()


def verify_webhook_signature_with_matched_secrets(
    raw_body: RawBodyInput,
    signature_header: str | None,
    secret: SecretInput | None,
    *,
    previous_webhook_secret: str | None = None,
    previous_secret: str | None = None,
    tolerance_seconds: int = DEFAULT_WEBHOOK_TOLERANCE_SECONDS,
    now_seconds: int | None = None,
    max_body_bytes: int = DEFAULT_MAX_WEBHOOK_BODY_BYTES,
) -> tuple[WebhookVerificationResult, tuple[str, ...]]:
    """Verify ``X-Webhook-Signature`` in constant time and return ``(result, matched_secrets)``."""
    if (
        isinstance(max_body_bytes, bool)
        or not isinstance(max_body_bytes, int)
        or max_body_bytes < 1
        or max_body_bytes > MAX_WEBHOOK_BODY_BYTES_UPPER_CAP
    ):
        return (
            WebhookVerificationResult(
                valid=False,
                reason="invalid_max_body_bytes",
                message="max_body_bytes must be a positive integer within the allowed cap.",
            ),
            (),
        )

    raw_bytes = _to_required_bytes(raw_body)
    if raw_bytes is None:
        return (
            WebhookVerificationResult(
                valid=False,
                reason="invalid_body",
                message="Webhook body must be bytes or valid UTF-8 string.",
            ),
            (),
        )
    if len(raw_bytes) > max_body_bytes:
        return (
            WebhookVerificationResult(
                valid=False,
                reason="payload_too_large",
                message=f"Webhook payload exceeds maximum allowed size of {max_body_bytes} bytes.",
            ),
            (),
        )

    if (
        isinstance(tolerance_seconds, bool)
        or not isinstance(tolerance_seconds, int)
        or tolerance_seconds < MIN_WEBHOOK_TOLERANCE_SECONDS
        or tolerance_seconds > MAX_WEBHOOK_TOLERANCE_SECONDS
    ):
        return (
            WebhookVerificationResult(
                valid=False,
                reason="invalid_tolerance",
                message=(
                    f"Webhook tolerance must be an integer between "
                    f"{MIN_WEBHOOK_TOLERANCE_SECONDS} and {MAX_WEBHOOK_TOLERANCE_SECONDS} seconds."
                ),
            ),
            (),
        )

    if now_seconds is None:
        current = int(time.time())
    else:
        if (
            isinstance(now_seconds, bool)
            or not isinstance(now_seconds, int)
            or now_seconds <= 0
            or now_seconds > MAX_UNIX_TIMESTAMP
        ):
            return (
                WebhookVerificationResult(
                    valid=False,
                    reason="invalid_timestamp",
                    message="Reference Unix timestamp must be a positive integer.",
                ),
                (),
            )
        current = now_seconds

    if not isinstance(signature_header, str) or not signature_header:
        return (
            WebhookVerificationResult(
                valid=False,
                reason="missing_signature",
                message=f"Missing {WEBHOOK_SIGNATURE_HEADER} header.",
            ),
            (),
        )

    parsed = parse_webhook_signature_header(signature_header)
    if parsed is None:
        return (
            WebhookVerificationResult(
                valid=False,
                reason="malformed_header",
                message=f"Malformed {WEBHOOK_SIGNATURE_HEADER} header.",
            ),
            (),
        )

    skew = abs(current - parsed.timestamp)
    if skew > tolerance_seconds:
        return (
            WebhookVerificationResult(
                valid=False,
                reason="timestamp_skew",
                message="Webhook timestamp is outside the allowed replay tolerance window.",
                timestamp=parsed.timestamp,
                signature_count=len(parsed.signatures),
                skew_seconds=skew,
            ),
            (),
        )

    signed_payload = parsed.timestamp_str.encode("ascii") + b"." + raw_bytes
    candidate_digests = [bytes.fromhex(sig_hex) for sig_hex in parsed.signatures]

    effective_previous = (
        previous_webhook_secret if previous_webhook_secret is not None else previous_secret
    )
    if (
        previous_webhook_secret is not None
        and previous_secret is not None
        and previous_webhook_secret != previous_secret
    ):
        secret_bytes_list = None
    else:
        secret_bytes_list = _normalize_webhook_secrets(
            secret,
            previous_webhook_secret=effective_previous,
        )

    if secret_bytes_list is None:
        dummy_digest = hmac.new(_DUMMY_TIMING_KEY, signed_payload, hashlib.sha256).digest()
        for candidate_digest in candidate_digests:
            hmac.compare_digest(candidate_digest, dummy_digest)
        return (
            WebhookVerificationResult(
                valid=False,
                reason="invalid_secret",
                message="At least one valid whsec_* webhook signing secret is required.",
                timestamp=parsed.timestamp,
                signature_count=len(parsed.signatures),
                skew_seconds=skew,
            ),
            (),
        )

    expected_digests = [
        hmac.new(key_bytes, signed_payload, hashlib.sha256).digest()
        for key_bytes in secret_bytes_list
    ]

    # Constant-time comparison across ALL (secret, v1) pairs with zero early exit.
    matched = 0
    matched_index: int | None = None
    matched_secret_index: int | None = None
    matched_secret_indices: list[int] = []
    for secret_idx, expected_digest in enumerate(expected_digests):
        secret_matched = 0
        for sig_idx, candidate_digest in enumerate(candidate_digests):
            if hmac.compare_digest(candidate_digest, expected_digest):
                matched |= 1
                secret_matched |= 1
                if matched_index is None:
                    matched_index = sig_idx
                    matched_secret_index = secret_idx
        if secret_matched == 1:
            matched_secret_indices.append(secret_idx)

    if matched == 1 and matched_index is not None:
        matched_secrets = tuple(
            secret_bytes_list[idx].decode("utf-8") for idx in matched_secret_indices
        )
        return (
            WebhookVerificationResult(
                valid=True,
                timestamp=parsed.timestamp,
                matched_index=matched_index,
                matched_secret_index=matched_secret_index,
                signature_count=len(parsed.signatures),
                skew_seconds=skew,
            ),
            matched_secrets,
        )

    return (
        WebhookVerificationResult(
            valid=False,
            reason="signature_mismatch",
            message="Webhook signature did not match payload.",
            timestamp=parsed.timestamp,
            signature_count=len(parsed.signatures),
            skew_seconds=skew,
        ),
        (),
    )


def verify_webhook_signature_detailed(
    raw_body: RawBodyInput,
    signature_header: str | None,
    secret: SecretInput | None,
    *,
    previous_webhook_secret: str | None = None,
    previous_secret: str | None = None,
    tolerance_seconds: int = DEFAULT_WEBHOOK_TOLERANCE_SECONDS,
    now_seconds: int | None = None,
    max_body_bytes: int = DEFAULT_MAX_WEBHOOK_BODY_BYTES,
) -> WebhookVerificationResult:
    """Verify ``X-Webhook-Signature`` in constant time across ALL ``(secret, v1)`` pairs."""
    result, _ = verify_webhook_signature_with_matched_secrets(
        raw_body,
        signature_header,
        secret,
        previous_webhook_secret=previous_webhook_secret,
        previous_secret=previous_secret,
        tolerance_seconds=tolerance_seconds,
        now_seconds=now_seconds,
        max_body_bytes=max_body_bytes,
    )
    return result


def verify_webhook_headers(
    raw_body: RawBodyInput,
    headers: HeaderInput,
    secret: SecretInput | None,
    *,
    previous_webhook_secret: str | None = None,
    previous_secret: str | None = None,
    tolerance_seconds: int = DEFAULT_WEBHOOK_TOLERANCE_SECONDS,
    now_seconds: int | None = None,
    max_body_bytes: int = DEFAULT_MAX_WEBHOOK_BODY_BYTES,
) -> WebhookVerificationResult:
    """Validate body cap (413) BEFORE Content-Encoding (415) and headers, then verify signature."""
    if (
        isinstance(max_body_bytes, bool)
        or not isinstance(max_body_bytes, int)
        or max_body_bytes < 1
        or max_body_bytes > MAX_WEBHOOK_BODY_BYTES_UPPER_CAP
    ):
        return WebhookVerificationResult(
            valid=False,
            reason="invalid_max_body_bytes",
            message="max_body_bytes must be a positive integer within the allowed cap.",
        )
    raw_bytes = _to_required_bytes(raw_body)
    if raw_bytes is None:
        return WebhookVerificationResult(
            valid=False,
            reason="invalid_body",
            message="Webhook body must be bytes or valid UTF-8 string.",
        )
    if len(raw_bytes) > max_body_bytes:
        return WebhookVerificationResult(
            valid=False,
            reason="payload_too_large",
            message=f"Webhook payload exceeds maximum allowed size of {max_body_bytes} bytes.",
        )
    try:
        sig_header = extract_webhook_signature_header(
            headers,
            reject_non_identity_content_encoding=True,
        )
    except WebhookError as exc:
        return WebhookVerificationResult(
            valid=False,
            reason=exc.reason,
            message=str(exc),
        )
    return verify_webhook_signature_detailed(
        raw_bytes,
        sig_header,
        secret,
        previous_webhook_secret=previous_webhook_secret,
        previous_secret=previous_secret,
        tolerance_seconds=tolerance_seconds,
        now_seconds=now_seconds,
        max_body_bytes=max_body_bytes,
    )


def verify_webhook_signature(
    raw_body: RawBodyInput,
    signature_header: str | None,
    secret: SecretInput | None,
    *,
    previous_webhook_secret: str | None = None,
    previous_secret: str | None = None,
    tolerance_seconds: int = DEFAULT_WEBHOOK_TOLERANCE_SECONDS,
    now_seconds: int | None = None,
    max_body_bytes: int = DEFAULT_MAX_WEBHOOK_BODY_BYTES,
) -> bool:
    """Return ``True`` iff ``X-Webhook-Signature`` verifies in constant time."""
    return verify_webhook_signature_detailed(
        raw_body,
        signature_header,
        secret,
        previous_webhook_secret=previous_webhook_secret,
        previous_secret=previous_secret,
        tolerance_seconds=tolerance_seconds,
        now_seconds=now_seconds,
        max_body_bytes=max_body_bytes,
    ).valid


def _reject_json_constant(token: str) -> NoReturn:
    raise ValueError(f"Non-standard JSON constant not allowed: {token}")


def _make_strict_int_parser(max_number_chars: int):
    def _parse_int(token: str) -> int:
        if len(token) > max_number_chars:
            raise ValueError("JSON integer token exceeds maximum allowed length.")
        return int(token)

    return _parse_int


def _make_strict_float_parser(max_number_chars: int):
    def _parse_float(token: str) -> float:
        if len(token) > max_number_chars:
            raise ValueError("JSON numeric token exceeds maximum allowed length.")
        e_idx = token.find("e")
        if e_idx == -1:
            e_idx = token.find("E")
        if e_idx != -1:
            exp_str = token[e_idx + 1 :]
            if exp_str.startswith(("+", "-")):
                exp_str = exp_str[1:]
            if not exp_str or len(exp_str) > 5 or int(exp_str) > MAX_JSON_EXPONENT:
                raise ValueError("JSON numeric exponent exceeds maximum allowed bound.")
        val = float(token)
        if not math.isfinite(val):
            raise ValueError("JSON float overflowed to non-finite value.")
        return val

    return _parse_float


def _check_json_depth(text: str, max_depth: int) -> None:
    depth = 0
    in_string = False
    escaped = False
    for ch in text:
        if in_string:
            if escaped:
                escaped = False
            elif ch == "\\":
                escaped = True
            elif ch == '"':
                in_string = False
        else:
            if ch == '"':
                in_string = True
            elif ch in ("{", "["):
                depth += 1
                if depth > max_depth:
                    raise ValueError("JSON nesting depth exceeded.")
            elif ch in ("}", "]"):
                if depth > 0:
                    depth -= 1


def _reject_duplicate_json_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    obj: dict[str, Any] = {}
    for key, val in pairs:
        if key in obj:
            raise ValueError("Duplicate JSON object key.")
        obj[key] = val
    return obj


def strict_json_loads(
    text: str,
    *,
    max_depth: int = MAX_WEBHOOK_JSON_DEPTH,
    max_number_chars: int = MAX_JSON_NUMBER_CHARS,
) -> Any:
    """Parse strict RFC 8259 JSON rejecting duplicate keys, excess depth, surrogates, unbounded numbers, and NaN/Infinity.

    Preserves JSON ``null`` values as Python ``None`` inside parsed objects and arrays.
    """
    if not isinstance(text, str) or contains_lone_surrogate(text):
        raise ValueError("Invalid JSON text.")
    if isinstance(max_depth, bool) or not isinstance(max_depth, int) or max_depth < 1:
        raise ValueError("max_depth must be a positive integer.")
    if (
        isinstance(max_number_chars, bool)
        or not isinstance(max_number_chars, int)
        or max_number_chars < 1
    ):
        raise ValueError("max_number_chars must be a positive integer.")

    _check_json_depth(text, max_depth)
    parsed = json.loads(
        text,
        object_pairs_hook=_reject_duplicate_json_keys,
        parse_constant=_reject_json_constant,
        parse_int=_make_strict_int_parser(max_number_chars),
        parse_float=_make_strict_float_parser(max_number_chars),
    )
    stack: list[tuple[Any, int]] = [(parsed, 0)]
    while stack:
        node, depth = stack.pop()
        if isinstance(node, str):
            if contains_lone_surrogate(node):
                raise ValueError("Lone UTF-16 surrogate in JSON string.")
        elif isinstance(node, dict):
            next_depth = depth + 1
            if next_depth > max_depth:
                raise ValueError("JSON nesting depth exceeded.")
            for k, v in node.items():
                if isinstance(k, str) and contains_lone_surrogate(k):
                    raise ValueError("Lone UTF-16 surrogate in JSON key.")
                stack.append((v, next_depth))
        elif isinstance(node, list):
            next_depth = depth + 1
            if next_depth > max_depth:
                raise ValueError("JSON nesting depth exceeded.")
            for item in node:
                stack.append((item, next_depth))
    return parsed


def validate_webhook_envelope(
    parsed: Any,
    *,
    require_known_event_type: bool = False,
    raw_body: bytes = b"",
    signature_timestamp: int | None = None,
) -> PaymosWebhookEvent:
    """Validate canonical Paymos webhook event envelope fields into a :class:`PaymosWebhookEvent`."""
    if not isinstance(parsed, dict):
        raise WebhookPayloadError("Webhook payload must be a JSON object.", reason="invalid_payload")

    event_id = parsed.get("event_id")
    event_type = parsed.get("event_type")
    version = parsed.get("version")
    occurred_at = parsed.get("occurred_at")
    data = parsed.get("data")

    if (
        not isinstance(event_id, str)
        or not event_id
        or event_id != event_id.strip()
        or len(event_id) > 256
        or contains_control_char(event_id)
        or contains_lone_surrogate(event_id)
    ):
        raise WebhookPayloadError(
            "Webhook event_id must be a 1..256-char string without leading/trailing whitespace or controls."
        )
    if (
        not isinstance(event_type, str)
        or not event_type
        or event_type != event_type.strip()
        or len(event_type) > 128
        or contains_control_char(event_type)
        or contains_lone_surrogate(event_type)
    ):
        raise WebhookPayloadError(
            "Webhook event_type must be a 1..128-char string without leading/trailing whitespace or controls."
        )
    if require_known_event_type and not is_webhook_event(event_type):
        raise WebhookPayloadError("Unsupported Paymos webhook event_type.")
    if isinstance(version, bool) or not isinstance(version, int) or version < 1:
        raise WebhookPayloadError("Webhook version must be a positive integer.")
    if (
        isinstance(occurred_at, bool)
        or not isinstance(occurred_at, int)
        or occurred_at <= 0
        or occurred_at > MAX_UNIX_TIMESTAMP
    ):
        raise WebhookPayloadError("Webhook occurred_at must be a positive Unix timestamp.")
    if not isinstance(data, dict):
        raise WebhookPayloadError("Webhook data must be a JSON object.")

    extra = {k: v for k, v in parsed.items() if k not in _ENVELOPE_CORE_KEYS}
    return PaymosWebhookEvent(
        event_id=event_id,
        event_type=event_type,
        version=version,
        occurred_at=occurred_at,
        data=data,
        raw_body=raw_body,
        signature_timestamp=signature_timestamp,
        extra=extra,
    )


def decode_and_validate_payload(
    raw_bytes: bytes,
    *,
    require_known_event_type: bool = False,
    signature_timestamp: int | None = None,
) -> PaymosWebhookEvent:
    """Strictly decode UTF-8 JSON bytes and validate the Paymos webhook envelope."""
    try:
        body_text = raw_bytes.decode("utf-8", errors="strict")
    except UnicodeDecodeError as exc:
        raise WebhookPayloadError("Webhook body is not valid UTF-8.", reason="invalid_utf8") from exc

    json_text = body_text[1:] if body_text.startswith("\ufeff") else body_text
    try:
        parsed = strict_json_loads(json_text, max_depth=MAX_WEBHOOK_JSON_DEPTH)
    except (json.JSONDecodeError, ValueError, RecursionError) as exc:
        raise WebhookPayloadError("Webhook body is not valid JSON.", reason="invalid_json") from exc

    return validate_webhook_envelope(
        parsed,
        require_known_event_type=require_known_event_type,
        raw_body=raw_bytes,
        signature_timestamp=signature_timestamp,
    )


def parse_webhook_event(
    raw_body: RawBodyInput,
    signature_header: str | None,
    secret: SecretInput | None,
    *,
    previous_webhook_secret: str | None = None,
    previous_secret: str | None = None,
    tolerance_seconds: int = DEFAULT_WEBHOOK_TOLERANCE_SECONDS,
    now_seconds: int | None = None,
    require_known_event_type: bool = False,
    max_body_bytes: int = DEFAULT_MAX_WEBHOOK_BODY_BYTES,
) -> PaymosWebhookEvent:
    """Verify ``X-Webhook-Signature`` over exact raw bytes, then decode and validate event JSON."""
    result = verify_webhook_signature_detailed(
        raw_body,
        signature_header,
        secret,
        previous_webhook_secret=previous_webhook_secret,
        previous_secret=previous_secret,
        tolerance_seconds=tolerance_seconds,
        now_seconds=now_seconds,
        max_body_bytes=max_body_bytes,
    )
    if not result.valid:
        if result.reason == "payload_too_large":
            raise WebhookPayloadTooLargeError()
        raise WebhookVerificationError(
            "Webhook signature verification failed.",
            reason=result.reason or "invalid_signature",
        )

    raw_bytes = _to_required_bytes(raw_body)
    if raw_bytes is None:
        raise WebhookPayloadError("Webhook body must be valid UTF-8.", reason="invalid_utf8")
    return decode_and_validate_payload(
        raw_bytes,
        require_known_event_type=require_known_event_type,
        signature_timestamp=result.timestamp,
    )
