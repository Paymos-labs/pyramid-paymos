"""Fail-closed Pyramid 2.x webhook verification tween, Configurator directives, and request methods.

Wires Paymos webhook verification directly into Pyramid via :func:`includeme`:
- ``config.add_tween("pyramid_paymos.tween.paymos_webhook_tween_factory", over=EXCVIEW)``
- ``config.add_request_method(get_paymos_event, "paymos_event", reify=True)``
- ``config.add_request_method(get_paymos_raw_body, "paymos_raw_body", reify=True)``
- ``config.add_directive("add_paymos_webhook_route", add_paymos_webhook_route)``
- ``config.add_directive("configure_paymos", configure_paymos)``

Security controls enforced by the tween before any downstream Pyramid view executes:
1. Canonical anti-smuggling path matching across ``PATH_INFO``, ``SCRIPT_NAME``,
   ``RAW_URI``, and ``REQUEST_URI`` (handling percent-encoding, dot-segments, trailing
   slashes, matrix parameters ``;``, and rejecting ``{param}`` / ``*`` placeholders in
   static configured paths unless registered via ``add_paymos_webhook_route``).
2. Strict HTTP ``POST``-only enforcement (rejecting ``X-HTTP-Method-Override`` with
   RFC 9457 ``405 Method Not Allowed`` + ``Allow: POST``).
3. Bounded streaming body cap (``1 MiB`` default) enforced directly on
   ``request.environ["wsgi.input"]`` BEFORE WebOb buffers ``request.body``, rejecting
   oversized/duplicate/zero-padded/comma-list ``Content-Length``, ``CL+TE``, and
   malformed ``Transfer-Encoding`` (``,``, ``\\u00a0``, non-``chunked``), then replacing
   ``request.environ["wsgi.input"]`` with a fresh seekable ``io.BytesIO(raw_bytes)``
   and updating ``CONTENT_LENGTH`` so downstream ``request.body`` / ``request.json_body``
   continue to work seamlessly.
4. Non-identity ``Content-Encoding`` rejection (RFC 9457 ``415``) checked AFTER the
   body cap (``413``).
5. Rejection of legacy/typo signature header aliases and duplicate ``X-Webhook-Signature``
   headers (RFC 9457 ``400``).
6. Constant-time HMAC-SHA256 verification across all ``(secret, v1)`` pairs with a
   non-prefixed constant-work dummy HMAC key when secrets are empty or invalid (``401``).
7. Strict UTF-8 / RFC 8259 JSON parsing and event envelope validation (``400``).
8. Pluggable :class:`PaymosReplayStore` with ownership-token-guarded automatic rollback
   whenever a downstream Pyramid view raises an exception or returns HTTP ``>= 500``.
"""

from __future__ import annotations

import io
import math
import posixpath
import re
import time
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, replace
from typing import Any, Union

from urllib.parse import unquote

from pyramid.config import Configurator
from pyramid.httpexceptions import HTTPException
from pyramid.interfaces import IRoutesMapper
from pyramid.request import Request
from pyramid.response import Response
from pyramid.tweens import EXCVIEW

from .catalog import (
    DEFAULT_MAX_WEBHOOK_BODY_BYTES,
    DEFAULT_WEBHOOK_TOLERANCE_SECONDS,
    MAX_UNIX_TIMESTAMP,
    MAX_WEBHOOK_BODY_BYTES_UPPER_CAP,
    MAX_WEBHOOK_TOLERANCE_SECONDS,
    MIN_WEBHOOK_TOLERANCE_SECONDS,
    WEBHOOK_SIGNATURE_HEADER,
    inspect_multi_pass_percent,
)
from .redactor import (
    contains_control_char,
    contains_lone_surrogate,
    contains_whitespace_or_control,
    mask_key,
)
from .replay import (
    DEFAULT_REPLAY_MAX_ENTRIES,
    DEFAULT_REPLAY_TTL_SECONDS,
    InMemoryPaymosReplayStore,
    PaymosReplayStore,
)
from .webhook import (
    FORBIDDEN_SIGNATURE_ALIAS_SET,
    PaymosWebhookEvent,
    SecretInput,
    WebhookClientDisconnectedError,
    WebhookError,
    WebhookHeaderError,
    WebhookMethodNotAllowedError,
    WebhookPathError,
    WebhookPayloadError,
    WebhookPayloadTooLargeError,
    WebhookReplayError,
    WebhookReplayStoreError,
    WebhookVerificationError,
    decode_and_validate_payload,
    has_comma_joined_duplicate_signature,
    is_valid_rfc9110_header_name,
    parse_webhook_signature_header,
    validate_content_encoding_values,
    validate_transfer_encoding_values,
    validate_webhook_secret_environment_parity,
    verify_webhook_signature_with_matched_secrets,
    webhook_error_to_response,
)

__all__ = (
    "DEFAULT_WEBHOOK_PATH",
    "PAYMOS_DUPLICATE_ENVIRON_KEY",
    "PAYMOS_EVENT_ENVIRON_KEY",
    "PAYMOS_RAW_BODY_ENVIRON_KEY",
    "PAYMOS_REGISTRY_STATE_KEY",
    "PAYMOS_VERIFICATION_ENVIRON_KEY",
    "PaymosPyramidConfig",
    "SecretResolver",
    "add_paymos_webhook_route",
    "configure_paymos",
    "find_paymos_event",
    "get_paymos_event",
    "get_paymos_raw_body",
    "includeme",
    "normalize_configured_path",
    "paymos_webhook_tween_factory",
)

DEFAULT_WEBHOOK_PATH = "/webhooks/paymos"

PAYMOS_REGISTRY_STATE_KEY = "pyramid_paymos.state"
PAYMOS_EVENT_ENVIRON_KEY = "pyramid_paymos.webhook_event"
PAYMOS_RAW_BODY_ENVIRON_KEY = "pyramid_paymos.webhook_raw_body"
PAYMOS_VERIFICATION_ENVIRON_KEY = "pyramid_paymos.webhook_verification"
PAYMOS_DUPLICATE_ENVIRON_KEY = "pyramid_paymos.webhook_is_duplicate"

SecretResolver = Callable[[Request], Union[SecretInput, None]]

_CANONICAL_HEADER_LOWER = WEBHOOK_SIGNATURE_HEADER.lower()
_HEADER_VALUE_FORBIDDEN_RE = re.compile(r"[\x00-\x08\x0a-\x1f\x7f-\x9f\u2028\u2029]")
_MULTI_SLASH_RE = re.compile(r"/+")
_ASCII_DIGITS_RE = re.compile(r"^[0-9]+\Z", re.ASCII)
_PLACEHOLDER_NAME_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*\Z", re.ASCII)
_PYRAMID_REMAINDER_RE = re.compile(r"^\*([A-Za-z_][A-Za-z0-9_]*)\Z", re.ASCII)
_METHOD_OVERRIDE_HEADERS = frozenset(
    {"x-http-method-override", "x-method-override", "x-http-method"}
)
_METHOD_OVERRIDE_ENVIRON_KEYS = (
    "HTTP_X_HTTP_METHOD_OVERRIDE",
    "HTTP_X_METHOD_OVERRIDE",
    "HTTP_X_HTTP_METHOD",
)
_MAX_EMPTY_STREAM_READS = 1024
_READ_CHUNK_SIZE = 8192


# ---------------------------------------------------------------------------
# Path canonicalization & Pyramid route pattern matching
# ---------------------------------------------------------------------------


def normalize_configured_path(path: str) -> str:
    """Validate and normalize a literal static webhook path (rejecting dynamic ``{param}`` / ``*``)."""
    if (
        not isinstance(path, str)
        or not path.startswith("/")
        or not path.isascii()
        or contains_whitespace_or_control(path)
        or contains_lone_surrogate(path)
    ):
        raise ValueError(
            "Each configured webhook path must start with '/' and contain printable non-whitespace ASCII only."
        )
    if any(ch in path for ch in ("{", "}", "<", ">", "*")):
        raise ValueError(
            "Static webhook_paths must not contain dynamic placeholders ('{', '}', '<', '>', '*'); "
            "use config.add_paymos_webhook_route(...) for parameterized routes."
        )
    if any(ch in path for ch in ("?", "#", ";", "\\", "%")) or "//" in path:
        raise ValueError(
            "Configured webhook paths must not contain '?', '#', ';', '\\\\', '%', or '//'."
        )
    if any(seg in (".", "..") for seg in path.split("/")):
        raise ValueError("Configured webhook paths must not contain '.' or '..' segments.")
    stripped = path.rstrip("/")
    return (stripped or "/").lower()


@dataclass(frozen=True)
class _DynamicRoutePattern:
    raw_pattern: str
    regex: re.Pattern[str]
    static_prefix_segments: tuple[str, ...]

    def matches(self, normalized_path: str) -> bool:
        return self.regex.fullmatch(normalized_path) is not None


def _compile_pyramid_route_pattern(pattern: str) -> _DynamicRoutePattern:
    """Validate and compile a Pyramid route pattern with balanced-brace ``{param[:regex]}`` and ``*subpath``."""
    if (
        not isinstance(pattern, str)
        or not pattern.startswith("/")
        or not pattern.isascii()
        or contains_whitespace_or_control(pattern)
        or contains_lone_surrogate(pattern)
    ):
        raise ValueError(
            "Webhook route pattern must start with '/' and contain printable non-whitespace ASCII only."
        )
    if any(ch in pattern for ch in ("?", "#", ";", "\\", "%")) or "//" in pattern:
        raise ValueError(
            "Webhook route pattern must not contain '?', '#', ';', '\\\\', '%', or '//'."
        )

    stripped = pattern.rstrip("/") or "/"
    if stripped == "/":
        return _DynamicRoutePattern(
            raw_pattern=pattern,
            regex=re.compile(r"^/\Z", re.ASCII),
            static_prefix_segments=(),
        )

    length = len(stripped)
    regex_parts: list[str] = []
    static_prefix: list[str] = []
    collecting_prefix = True
    cur_static_seg: list[str] = []
    seg_has_dynamic = False
    seg_start = 1
    has_trailing_wildcard = False
    pos = 1

    while pos < length:
        ch = stripped[pos]
        if ch == "/":
            if not seg_has_dynamic:
                lit_seg = "".join(cur_static_seg)
                if lit_seg in (".", ".."):
                    raise ValueError("Webhook route pattern must not contain '.' or '..' segments.")
                if collecting_prefix and lit_seg:
                    static_prefix.append(lit_seg.lower())
            regex_parts.append("/")
            cur_static_seg = []
            seg_has_dynamic = False
            pos += 1
            seg_start = pos
            continue

        if ch == "{":
            collecting_prefix = False
            seg_has_dynamic = True
            depth = 1
            j = pos + 1
            while j < length and depth > 0:
                cj = stripped[j]
                if cj == "{":
                    depth += 1
                elif cj == "}":
                    depth -= 1
                j += 1
            if depth != 0:
                raise ValueError("Malformed '{param}' placeholder in webhook route pattern.")
            close_idx = j - 1
            inner = stripped[pos + 1 : close_idx]
            name, has_colon, custom_pat = inner.partition(":")
            if not _PLACEHOLDER_NAME_RE.fullmatch(name):
                raise ValueError("Invalid parameter name in webhook route pattern.")
            if has_colon:
                if not custom_pat or len(custom_pat) > 128:
                    raise ValueError("Custom route parameter regex must be 1..128 characters.")
                try:
                    re.compile(custom_pat)
                except re.error as exc:
                    raise ValueError("Invalid regex in Pyramid route parameter.") from exc
                regex_parts.append(f"(?:{custom_pat})")
            else:
                regex_parts.append("[^/]+")
            pos = close_idx + 1
            continue

        if ch == "}":
            raise ValueError("Malformed '{param}' placeholder in webhook route pattern.")

        if ch == "*":
            if pos != seg_start or not _PYRAMID_REMAINDER_RE.fullmatch(stripped[pos:]):
                raise ValueError(
                    "Wildcard '*name' is only permitted as the final segment of a Pyramid route pattern."
                )
            collecting_prefix = False
            seg_has_dynamic = True
            has_trailing_wildcard = True
            break

        lit_end = pos + 1
        while lit_end < length and stripped[lit_end] not in ("/", "{", "}", "*"):
            lit_end += 1
        lit = stripped[pos:lit_end]
        cur_static_seg.append(lit)
        regex_parts.append(re.escape(lit))
        pos = lit_end

    if not has_trailing_wildcard and not seg_has_dynamic:
        lit_seg = "".join(cur_static_seg)
        if lit_seg in (".", ".."):
            raise ValueError("Webhook route pattern must not contain '.' or '..' segments.")
        if collecting_prefix and lit_seg:
            static_prefix.append(lit_seg.lower())

    if has_trailing_wildcard:
        if regex_parts and regex_parts[-1] == "/":
            regex_parts.pop()
        if not regex_parts:
            full_regex = re.compile(r"^/.*\Z", re.IGNORECASE | re.ASCII)
        else:
            prefix_re = "".join(regex_parts)
            full_regex = re.compile(rf"^/{prefix_re}(?:/.*)?\Z", re.IGNORECASE | re.ASCII)
    else:
        body_re = "".join(regex_parts)
        full_regex = re.compile(rf"^/{body_re}\Z", re.IGNORECASE | re.ASCII)

    return _DynamicRoutePattern(
        raw_pattern=pattern,
        regex=full_regex,
        static_prefix_segments=tuple(static_prefix),
    )


def _strip_segment_matrix_params(path: str) -> str:
    return "/".join(seg.split(";", 1)[0] for seg in path.split("/"))


def _normalize_dot_path(path: str) -> str:
    slash_norm = path.replace("\\", "/")
    collapsed = _MULTI_SLASH_RE.sub("/", slash_norm.lower())
    normed = posixpath.normpath(collapsed)
    if not normed.startswith("/"):
        normed = "/" + normed
    return normed.rstrip("/") or "/"


def _has_smuggling_syntax(path: str) -> bool:
    if not path.isascii() or contains_control_char(path):
        return True
    if ";" in path or "//" in path or "\\" in path or "%" in path or "?" in path or "#" in path:
        return True
    return any(seg in (".", "..") for seg in path.split("/"))


def _normalize_script_name(raw_root: Any) -> str:
    if not isinstance(raw_root, str) or not raw_root:
        return ""
    stripped = raw_root.rstrip("/")
    if not stripped:
        return ""
    return stripped if stripped.startswith("/") else "/" + stripped


def _strip_root_exact(path: str, normalized_root: str) -> str | None:
    if not normalized_root:
        return None
    if path == normalized_root:
        return "/"
    if path.startswith(normalized_root + "/"):
        return path[len(normalized_root) :] or "/"
    return None


def _strip_root_ci(path: str, normalized_root_lower: str) -> str | None:
    if not normalized_root_lower:
        return None
    lower = path.lower()
    if lower == normalized_root_lower:
        return "/"
    if lower.startswith(normalized_root_lower + "/"):
        return path[len(normalized_root_lower) :] or "/"
    return None


def _form_matches_targets(
    form: str,
    static_targets: frozenset[str],
    dynamic_routes: tuple[_DynamicRoutePattern, ...],
) -> bool:
    if form in static_targets:
        return True
    for dyn in dynamic_routes:
        if dyn.matches(form):
            return True
    return False


def _evaluate_path_candidate(
    candidate: str,
    static_targets: frozenset[str],
    dynamic_routes: tuple[_DynamicRoutePattern, ...],
) -> tuple[bool, bool]:
    if not candidate:
        return (False, False)
    direct = (candidate.rstrip("/") or "/").lower()
    has_matrix = ";" in candidate
    has_multi_slash = "//" in candidate
    has_backslash = "\\" in candidate
    slash_cand = candidate.replace("\\", "/")
    has_dot_seg = any(seg in (".", "..") for seg in slash_cand.split("/"))

    no_matrix = _strip_segment_matrix_params(slash_cand)
    norm_before_matrix = _normalize_dot_path(slash_cand)
    norm_after_matrix = _normalize_dot_path(no_matrix)
    norm_matrix_after_dot = _normalize_dot_path(_strip_segment_matrix_params(norm_before_matrix))
    no_matrix_direct = (no_matrix.rstrip("/") or "/").lower()

    forms = (
        direct,
        norm_before_matrix,
        no_matrix_direct,
        norm_after_matrix,
        norm_matrix_after_dot,
    )
    if any(_form_matches_targets(form, static_targets, dynamic_routes) for form in forms):
        direct_matched = _form_matches_targets(direct, static_targets, dynamic_routes)
        had_smuggling = (
            has_matrix
            or has_multi_slash
            or has_backslash
            or has_dot_seg
            or (not direct_matched)
        )
        return (True, had_smuggling)
    return (False, False)


def _evaluate_candidate_with_root(
    candidate: str,
    static_targets: frozenset[str],
    dynamic_routes: tuple[_DynamicRoutePattern, ...],
    normalized_root: str,
) -> tuple[bool, bool]:
    matched, attack = _evaluate_path_candidate(candidate, static_targets, dynamic_routes)
    if not normalized_root:
        return (matched, attack)

    root_lower = normalized_root.lower()
    stripped_exact = _strip_root_exact(candidate, normalized_root)
    if stripped_exact is not None:
        m2, a2 = _evaluate_path_candidate(stripped_exact, static_targets, dynamic_routes)
        if m2:
            matched = True
            attack |= a2

    stripped_ci = _strip_root_ci(candidate, root_lower)
    if stripped_ci is not None and stripped_ci != stripped_exact:
        m3, a3 = _evaluate_path_candidate(stripped_ci, static_targets, dynamic_routes)
        if m3:
            matched = True
            attack |= a3

    slash_cand = candidate.replace("\\", "/")
    no_matrix = _strip_segment_matrix_params(slash_cand)
    norm_forms = (
        _normalize_dot_path(slash_cand),
        _normalize_dot_path(no_matrix),
        _normalize_dot_path(_strip_segment_matrix_params(_normalize_dot_path(slash_cand))),
        (no_matrix.rstrip("/") or "/").lower(),
    )
    for nf in norm_forms:
        stripped_nf = _strip_root_ci(nf, root_lower)
        if stripped_nf is not None:
            m4, _ = _evaluate_path_candidate(stripped_nf, static_targets, dynamic_routes)
            if m4:
                matched = True
                if stripped_exact is None or _has_smuggling_syntax(candidate):
                    attack = True

    return (matched, attack)


def _raw_path_could_target_protected(
    raw_path: str,
    root_static_targets: frozenset[str],
    dynamic_routes: tuple[_DynamicRoutePattern, ...],
    normalized_root: str,
) -> bool:
    before_pct = raw_path.split("%", 1)[0].replace("\\", "/")
    cleaned_prefix = _strip_segment_matrix_params(before_pct).lower()
    collapsed_prefix = _MULTI_SLASH_RE.sub("/", cleaned_prefix)
    ends_with_slash = collapsed_prefix.endswith("/")
    normed_prefix = posixpath.normpath(collapsed_prefix) if collapsed_prefix else "/"
    if not normed_prefix.startswith("/"):
        normed_prefix = "/" + normed_prefix
    prefix_segs = [s for s in normed_prefix.split("/") if s]
    raw_lower = raw_path.lower()

    for target in root_static_targets:
        if target == "/":
            return True
        target_segs = [s for s in target.split("/") if s]
        if not prefix_segs:
            if any(f"/{seg}" in raw_lower for seg in target_segs):
                return True
            continue
        if len(prefix_segs) > len(target_segs):
            if prefix_segs[: len(target_segs)] == target_segs:
                return True
            continue
        complete_count = len(prefix_segs) if ends_with_slash else len(prefix_segs) - 1
        if all(prefix_segs[idx] == target_segs[idx] for idx in range(complete_count)):
            if ends_with_slash or target_segs[complete_count].startswith(prefix_segs[complete_count]):
                return True

    root_segs = [s for s in normalized_root.lower().split("/") if s] if normalized_root else []
    for dyn in dynamic_routes:
        if not dyn.static_prefix_segments:
            return True
        for base_segs in (dyn.static_prefix_segments, tuple(root_segs) + dyn.static_prefix_segments):
            if not prefix_segs:
                if any(f"/{seg}" in raw_lower for seg in base_segs):
                    return True
                continue
            check_len = min(len(prefix_segs), len(base_segs))
            if all(prefix_segs[idx] == base_segs[idx] for idx in range(check_len)):
                return True
    return False


def _paths_agree(path_a: str, path_b: str, normalized_root: str) -> bool:
    if _has_smuggling_syntax(path_a) or _has_smuggling_syntax(path_b):
        return False
    norm_a = (path_a.rstrip("/") or "/").lower()
    norm_b = (path_b.rstrip("/") or "/").lower()
    if norm_a == norm_b:
        return True
    if normalized_root:
        sa = _strip_root_exact(path_a, normalized_root)
        sb = _strip_root_exact(path_b, normalized_root)
        route_a = ((sa if sa is not None else path_a).rstrip("/") or "/").lower()
        route_b = ((sb if sb is not None else path_b).rstrip("/") or "/").lower()
        if route_a == route_b:
            return True
    return False


def _extract_wsgi_path_candidates(environ: Mapping[str, Any]) -> tuple[str, list[str]]:
    normalized_root = _normalize_script_name(environ.get("SCRIPT_NAME", ""))
    candidates: list[str] = []

    def _add(raw_val: Any, *, strip_query: bool = False) -> None:
        if not isinstance(raw_val, str) or not raw_val:
            return
        val = raw_val.split("?", 1)[0] if strip_query else raw_val
        if val and val not in candidates:
            candidates.append(val)

    path_info = environ.get("PATH_INFO")
    if isinstance(path_info, str):
        effective_path_info = path_info if path_info else "/"
        _add(effective_path_info, strip_query=False)
        if normalized_root:
            if path_info == "":
                _add(normalized_root, strip_query=False)
            else:
                combined = normalized_root + (
                    path_info if path_info.startswith("/") else "/" + path_info
                )
                _add(combined, strip_query=False)
    elif normalized_root:
        _add(normalized_root, strip_query=False)

    for raw_key in ("RAW_URI", "REQUEST_URI", "RAW_PATH_INFO"):
        raw_uri = environ.get(raw_key)
        if isinstance(raw_uri, (bytes, bytearray)):
            raw_uri = bytes(raw_uri).decode("latin-1")
        _add(raw_uri, strip_query=True)

    return normalized_root, candidates


def _environ_matches_protected_paths(
    environ: Mapping[str, Any],
    static_targets: frozenset[str],
    dynamic_routes: tuple[_DynamicRoutePattern, ...],
) -> tuple[bool, bool]:
    """Return ``(matched, smuggling_detected)`` across ``PATH_INFO``, ``SCRIPT_NAME``, ``RAW_URI``, ``REQUEST_URI``."""
    normalized_root, candidates = _extract_wsgi_path_candidates(environ)
    if normalized_root:
        root_static_targets = frozenset(
            static_targets
            | {
                (normalized_root.lower() if t == "/" else f"{normalized_root.lower()}{t}")
                for t in static_targets
            }
        )
    else:
        root_static_targets = static_targets

    matched = False
    attack_detected = False

    for cand in candidates:
        m, atk = _evaluate_candidate_with_root(cand, static_targets, dynamic_routes, normalized_root)
        if m:
            matched = True
            attack_detected |= atk
            if not cand.isascii() or contains_control_char(cand):
                attack_detected = True

        try:
            passes, exceeded = inspect_multi_pass_percent(cand)
        except ValueError:
            if matched or _raw_path_could_target_protected(
                cand, root_static_targets, dynamic_routes, normalized_root
            ):
                return (True, True)
            continue

        if exceeded:
            if matched or _raw_path_could_target_protected(
                cand, root_static_targets, dynamic_routes, normalized_root
            ):
                return (True, True)
            continue

        for idx, decoded_item in enumerate(passes):
            if idx == 0:
                continue
            dm, datk = _evaluate_candidate_with_root(
                decoded_item, static_targets, dynamic_routes, normalized_root
            )
            if dm:
                matched = True
                attack_detected = True
                if datk or not cand.isascii() or contains_control_char(decoded_item):
                    attack_detected = True

    if matched:
        for cand in candidates:
            if _has_smuggling_syntax(cand):
                attack_detected = True
        if not attack_detected and len(candidates) > 1:
            first = candidates[0]
            for other in candidates[1:]:
                if not _paths_agree(first, other, normalized_root):
                    attack_detected = True
                    break

    return (matched, attack_detected)


# ---------------------------------------------------------------------------
# Strict WSGI header inspection & bounded streaming body reader
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class _WsgiHeaderInspection:
    signature_header: str | None
    declared_content_length: int | None
    content_encoding_values: tuple[str, ...]
    has_forbidden_alias: bool
    has_duplicate_signature: bool


def _extract_wsgi_raw_headers(environ: Mapping[str, Any]) -> tuple[list[tuple[str, str]], bool]:
    explicit_raw = environ.get("paymos.raw_headers")
    if explicit_raw is None:
        explicit_raw = environ.get("wsgi.raw_headers")
    if explicit_raw is not None:
        pairs: list[tuple[str, str]] = []
        if not isinstance(explicit_raw, Sequence) or isinstance(explicit_raw, (str, bytes, bytearray)):
            raise WebhookHeaderError(
                "Raw headers must be a sequence of (name, value) pairs.",
                reason="invalid_header_name",
                problem_code="invalid_header",
            )
        for item in explicit_raw:
            if not isinstance(item, tuple) or len(item) != 2:
                raise WebhookHeaderError(
                    "Malformed raw header tuple.",
                    reason="invalid_header_name",
                    problem_code="invalid_header",
                )
            raw_k, raw_v = item
            if isinstance(raw_k, (bytes, bytearray)):
                try:
                    k_str = bytes(raw_k).decode("ascii")
                except UnicodeDecodeError as exc:
                    raise WebhookHeaderError(
                        "HTTP header name must be ASCII.",
                        reason="invalid_header_name",
                        problem_code="invalid_header",
                    ) from exc
            elif isinstance(raw_k, str):
                k_str = raw_k
            else:
                raise WebhookHeaderError(
                    "HTTP header name must be str or bytes.",
                    reason="invalid_header_name",
                    problem_code="invalid_header",
                )
            if isinstance(raw_v, (bytes, bytearray)):
                v_str = bytes(raw_v).decode("latin-1")
            elif isinstance(raw_v, str):
                v_str = raw_v
            else:
                raise WebhookHeaderError(
                    "HTTP header value must be str or bytes.",
                    reason="invalid_header_value",
                    problem_code="invalid_header",
                )
            pairs.append((k_str, v_str))
        return pairs, True

    pairs = []
    if "CONTENT_LENGTH" in environ:
        cl_val = environ["CONTENT_LENGTH"]
        if cl_val is not None and cl_val != "":
            if not isinstance(cl_val, str):
                raise WebhookHeaderError(
                    "CONTENT_LENGTH must be a string.",
                    reason="invalid_content_length",
                    problem_code="invalid_content_length",
                )
            pairs.append(("Content-Length", cl_val))
    if "CONTENT_TYPE" in environ:
        ct_val = environ["CONTENT_TYPE"]
        if ct_val is not None and ct_val != "":
            if not isinstance(ct_val, str):
                raise WebhookHeaderError(
                    "CONTENT_TYPE must be a string.",
                    reason="invalid_header_value",
                    problem_code="invalid_header",
                )
            pairs.append(("Content-Type", ct_val))

    for key, val in environ.items():
        if not isinstance(key, str) or not key.startswith("HTTP_"):
            continue
        hdr_name = key[5:].replace("_", "-")
        if not isinstance(val, str):
            raise WebhookHeaderError(
                "HTTP header value must be a string.",
                reason="invalid_header_value",
                problem_code="invalid_header",
            )
        pairs.append((hdr_name, val))
    return pairs, False


def _query_has_method_override(query_str: str) -> bool:
    if not query_str:
        return False
    for pair in re.split(r"[&;]", query_str):
        if not pair:
            continue
        raw_key = pair.split("=", 1)[0]
        if not raw_key:
            continue
        if raw_key.lower() == "_method":
            return True
        if "%" in raw_key:
            cur = raw_key
            for _ in range(6):
                nxt = unquote(cur)
                if nxt == cur:
                    break
                if nxt.lower() == "_method":
                    return True
                cur = nxt
    return False


def _has_method_override(request: Request, raw_pairs: Sequence[tuple[str, str]]) -> bool:
    for name, _ in raw_pairs:
        if name.lower() in _METHOD_OVERRIDE_HEADERS:
            return True
    environ = request.environ
    for env_key in _METHOD_OVERRIDE_ENVIRON_KEYS:
        if env_key in environ:
            return True
    qs = environ.get("QUERY_STRING")
    if isinstance(qs, str) and _query_has_method_override(qs):
        return True
    for raw_key in ("RAW_URI", "REQUEST_URI"):
        raw_uri = environ.get(raw_key)
        if isinstance(raw_uri, (bytes, bytearray)):
            raw_uri = bytes(raw_uri).decode("latin-1")
        if isinstance(raw_uri, str) and "?" in raw_uri:
            if _query_has_method_override(raw_uri.split("?", 1)[1].split("#", 1)[0]):
                return True
    return False


def _inspect_wsgi_headers_pre_body(
    raw_pairs: Sequence[tuple[str, str]],
    *,
    is_explicit_raw: bool,
    max_body_bytes: int,
) -> _WsgiHeaderInspection:
    """Validate framing headers (TE/CL/413) BEFORE reading body; defer CE(415)/alias/dup until after 413."""
    content_length_values: list[str] = []
    transfer_encoding_values: list[str] = []
    content_encoding_values: list[str] = []
    signature_values: list[str] = []
    has_forbidden_alias = False

    for name, value in raw_pairs:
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
        lower = name.lower()
        if lower == "content-length":
            content_length_values.append(value)
        elif lower == "transfer-encoding":
            transfer_encoding_values.append(value)
        elif lower == "content-encoding":
            content_encoding_values.append(value)
        elif lower in FORBIDDEN_SIGNATURE_ALIAS_SET:
            has_forbidden_alias = True
        elif lower == _CANONICAL_HEADER_LOWER:
            signature_values.append(value)

    # 1. Validate Content-Length + Transfer-Encoding conflict BEFORE TE detail check so CL+TE -> 400 invalid_content_length.
    if content_length_values and transfer_encoding_values:
        raise WebhookHeaderError(
            "Conflicting Content-Length and Transfer-Encoding headers are not allowed.",
            reason="invalid_content_length",
            problem_code="invalid_content_length",
        )

    # 2. Validate Transfer-Encoding strictly (reject ',', '\u00a0', empty, non-'chunked') -> 400.
    if transfer_encoding_values:
        validate_transfer_encoding_values(transfer_encoding_values)

    # 3. Validate Content-Length & fast-reject oversized Content-Length -> 400 / 413.
    declared_content_length: int | None = None
    if content_length_values:
        if len(content_length_values) > 1:
            raise WebhookHeaderError(
                "Duplicate Content-Length headers are not allowed.",
                reason="duplicate_content_length",
                problem_code="invalid_content_length",
            )
        raw_cl = content_length_values[0]
        if "," in raw_cl or not raw_cl or not _ASCII_DIGITS_RE.fullmatch(raw_cl):
            raise WebhookHeaderError(
                "Content-Length header must contain ASCII digits only.",
                reason="invalid_content_length",
                problem_code="invalid_content_length",
            )
        if len(raw_cl) > 1 and raw_cl.startswith("0"):
            raise WebhookHeaderError(
                "Leading zero-padded Content-Length header is not allowed.",
                reason="invalid_content_length",
                problem_code="invalid_content_length",
            )
        if len(raw_cl) > 18 or int(raw_cl) > max_body_bytes:
            raise WebhookPayloadTooLargeError()
        declared_content_length = int(raw_cl)

    has_duplicate_signature = len(signature_values) > 1 or any(
        has_comma_joined_duplicate_signature(sig) for sig in signature_values
    )

    return _WsgiHeaderInspection(
        signature_header=signature_values[0] if signature_values else None,
        declared_content_length=declared_content_length,
        content_encoding_values=tuple(content_encoding_values),
        has_forbidden_alias=has_forbidden_alias,
        has_duplicate_signature=has_duplicate_signature,
    )


def _read_wsgi_body_limited(
    environ: dict[str, Any],
    *,
    max_body_bytes: int,
    declared_content_length: int | None,
) -> bytes:
    """Incrementally read ``environ['wsgi.input']`` with hard ``max_body_bytes + 1`` cap BEFORE WebOb buffers."""
    if declared_content_length is not None and declared_content_length > max_body_bytes:
        raise WebhookPayloadTooLargeError()

    stream = environ.get("wsgi.input")
    if stream is None:
        if declared_content_length is not None and declared_content_length > 0:
            raise WebhookPayloadError(
                "Webhook request body length does not match Content-Length.",
                reason="content_length_mismatch",
            )
        return b""

    read_fn = getattr(stream, "read", None)
    if not callable(read_fn):
        raise WebhookPayloadError(
            "WSGI input stream is not readable.",
            reason="invalid_body_framing",
        )

    buf = bytearray()
    empty_reads = 0
    try:
        while True:
            remaining_plus_one = (max_body_bytes - len(buf)) + 1
            to_read = _READ_CHUNK_SIZE if remaining_plus_one > _READ_CHUNK_SIZE else remaining_plus_one
            chunk = read_fn(to_read)
            if chunk is None or chunk == b"":
                break
            if not isinstance(chunk, (bytes, bytearray, memoryview)):
                raise WebhookPayloadError(
                    "WSGI input stream yielded non-bytes chunk.",
                    reason="invalid_body_framing",
                )
            chunk_len = len(chunk)
            if chunk_len == 0:
                empty_reads += 1
                if empty_reads > _MAX_EMPTY_STREAM_READS:
                    raise WebhookPayloadError(
                        "Excessive empty WSGI body chunks.",
                        reason="invalid_body_framing",
                    )
                continue
            empty_reads = 0
            if len(buf) + chunk_len > max_body_bytes:
                raise WebhookPayloadTooLargeError()
            buf.extend(chunk)
    except WebhookError:
        raise
    except OSError as exc:
        raise WebhookClientDisconnectedError() from exc

    raw_bytes = bytes(buf)
    if declared_content_length is not None and len(raw_bytes) != declared_content_length:
        raise WebhookPayloadError(
            "Webhook request body length does not match Content-Length.",
            reason="content_length_mismatch",
        )
    return raw_bytes


def _rehydrate_wsgi_input(request: Request, raw_bytes: bytes) -> None:
    """Replace ``request.environ['wsgi.input']`` with a fresh seekable ``BytesIO`` and update ``CONTENT_LENGTH``."""
    environ = request.environ
    environ["wsgi.input"] = io.BytesIO(raw_bytes)
    environ["CONTENT_LENGTH"] = str(len(raw_bytes))
    environ["webob.is_body_seekable"] = True
    environ.pop("webob._parsed_post_vars", None)
    environ.pop("webob._body_file", None)


def _should_rollback_status(obj: Any) -> bool:
    status_code = getattr(obj, "status_code", None)
    if isinstance(status_code, bool) or not isinstance(status_code, int):
        return True
    return status_code >= 500


def _safe_release_replay(store: PaymosReplayStore, event_id: str, owner_token: str) -> None:
    try:
        store.release(event_id, owner_token)
    except Exception:
        # Never mask downstream exception or response on transient rollback error.
        return


# ---------------------------------------------------------------------------
# Configuration & Registry State
# ---------------------------------------------------------------------------


def _parse_int_setting(value: Any, name: str) -> int:
    if isinstance(value, bool):
        raise ValueError(f"{name} must be an integer, not a bool.")
    if isinstance(value, int):
        return value
    if isinstance(value, str):
        clean = value.strip()
        if clean and _ASCII_DIGITS_RE.fullmatch(clean):
            return int(clean)
    raise ValueError(f"{name} must be a non-negative integer.")


def _parse_float_setting(value: Any, name: str) -> float:
    if isinstance(value, bool):
        raise ValueError(f"{name} must be a finite number, not a bool.")
    if isinstance(value, (int, float)):
        result = float(value)
    elif isinstance(value, str):
        try:
            result = float(value.strip())
        except ValueError as exc:
            raise ValueError(f"{name} must be a positive finite number.") from exc
    else:
        raise ValueError(f"{name} must be a positive finite number.")
    if not math.isfinite(result) or result <= 0:
        raise ValueError(f"{name} must be a positive finite number.")
    return result


def _parse_bool_setting(value: Any, name: str) -> bool:
    if isinstance(value, bool):
        return value
    if isinstance(value, str):
        clean = value.strip().lower()
        if clean in ("true", "1", "yes", "on", "t", "y"):
            return True
        if clean in ("false", "0", "no", "off", "f", "n"):
            return False
    raise ValueError(
        f"{name} must be a boolean ('true'/'false', '1'/'0', 'yes'/'no', 'on'/'off')."
    )


def _normalize_tween_pos(value: Any, name: str) -> str | None:
    if value is None:
        return None
    if not isinstance(value, str):
        raise ValueError(f"{name} must be a tween name string or None.")
    clean = value.strip()
    if not clean:
        return None
    if clean == "EXCVIEW":
        return EXCVIEW
    return clean


def _parse_paths_setting(raw_paths: Any) -> tuple[str, ...]:
    if isinstance(raw_paths, str):
        parts = [p for p in re.split(r"[\s,]+", raw_paths.strip()) if p]
        if not parts:
            raise ValueError("paymos.webhook_paths must contain at least one path.")
        return tuple(parts)
    if isinstance(raw_paths, Sequence) and not isinstance(raw_paths, (bytes, bytearray)):
        parts = list(raw_paths)
        if not parts:
            raise ValueError("paymos.webhook_paths must contain at least one path.")
        return tuple(parts)
    raise ValueError("paymos.webhook_paths must be a path string or non-empty sequence of paths.")


@dataclass(frozen=True)
class PaymosPyramidConfig:
    """Programmatic configuration for ``pyramid_paymos`` with redacted ``repr``/``str``."""

    webhook_paths: tuple[str, ...] | None = None
    webhook_secret: SecretInput | SecretResolver | None = None
    previous_webhook_secret: str | None = None
    tolerance_seconds: int = DEFAULT_WEBHOOK_TOLERANCE_SECONDS
    max_body_bytes: int = DEFAULT_MAX_WEBHOOK_BODY_BYTES
    replay_store: PaymosReplayStore | None = None
    replay_ttl_seconds: float = DEFAULT_REPLAY_TTL_SECONDS
    replay_max_entries: int = DEFAULT_REPLAY_MAX_ENTRIES
    reject_replays: bool = False
    require_known_event_type: bool = False
    now_provider: Callable[[], int] | None = None
    tween_over: str | None = EXCVIEW
    tween_under: str | None = None

    def __post_init__(self) -> None:
        if (
            isinstance(self.tolerance_seconds, bool)
            or not isinstance(self.tolerance_seconds, int)
            or self.tolerance_seconds < MIN_WEBHOOK_TOLERANCE_SECONDS
            or self.tolerance_seconds > MAX_WEBHOOK_TOLERANCE_SECONDS
        ):
            raise ValueError(
                f"tolerance_seconds must be an integer between "
                f"{MIN_WEBHOOK_TOLERANCE_SECONDS} and {MAX_WEBHOOK_TOLERANCE_SECONDS}."
            )
        if (
            isinstance(self.max_body_bytes, bool)
            or not isinstance(self.max_body_bytes, int)
            or self.max_body_bytes < 1
            or self.max_body_bytes > MAX_WEBHOOK_BODY_BYTES_UPPER_CAP
        ):
            raise ValueError(
                f"max_body_bytes must be an integer between 1 and {MAX_WEBHOOK_BODY_BYTES_UPPER_CAP}."
            )
        if (
            isinstance(self.replay_ttl_seconds, bool)
            or not isinstance(self.replay_ttl_seconds, (int, float))
            or not math.isfinite(self.replay_ttl_seconds)
            or self.replay_ttl_seconds <= 0
        ):
            raise ValueError("replay_ttl_seconds must be a positive finite number.")
        if (
            isinstance(self.replay_max_entries, bool)
            or not isinstance(self.replay_max_entries, int)
            or self.replay_max_entries < 1
        ):
            raise ValueError("replay_max_entries must be a positive integer.")
        if not isinstance(self.reject_replays, bool):
            raise ValueError("reject_replays must be a bool.")
        if not isinstance(self.require_known_event_type, bool):
            raise ValueError("require_known_event_type must be a bool.")
        if self.now_provider is not None and not callable(self.now_provider):
            raise TypeError("now_provider must be callable or None.")
        object.__setattr__(
            self,
            "tween_over",
            _normalize_tween_pos(self.tween_over, "tween_over"),
        )
        object.__setattr__(
            self,
            "tween_under",
            _normalize_tween_pos(self.tween_under, "tween_under"),
        )
        if self.tween_over is not None and self.tween_over == self.tween_under:
            raise ValueError("tween_over and tween_under cannot reference the same tween.")

        if self.webhook_paths is not None:
            if isinstance(self.webhook_paths, str):
                normalized = (normalize_configured_path(self.webhook_paths),)
            elif (
                isinstance(self.webhook_paths, (bytes, bytearray))
                or not isinstance(self.webhook_paths, Sequence)
                or len(self.webhook_paths) == 0
            ):
                raise ValueError("webhook_paths must be a path string or non-empty sequence of paths.")
            else:
                normalized = tuple(normalize_configured_path(p) for p in self.webhook_paths)
            object.__setattr__(self, "webhook_paths", normalized)

    def __repr__(self) -> str:
        if callable(self.webhook_secret):
            secret_disp = "<callable>"
        elif isinstance(self.webhook_secret, str):
            secret_disp = repr(mask_key(self.webhook_secret))
        elif isinstance(self.webhook_secret, Sequence):
            secret_disp = f"<{len(self.webhook_secret)} secrets>"
        else:
            secret_disp = "None"
        prev_disp = (
            repr(mask_key(self.previous_webhook_secret))
            if isinstance(self.previous_webhook_secret, str)
            else "None"
        )
        return (
            f"PaymosPyramidConfig(webhook_paths={self.webhook_paths!r}, "
            f"webhook_secret={secret_disp}, previous_webhook_secret={prev_disp}, "
            f"tolerance_seconds={self.tolerance_seconds!r}, "
            f"max_body_bytes={self.max_body_bytes!r}, "
            f"replay_ttl_seconds={self.replay_ttl_seconds!r}, "
            f"reject_replays={self.reject_replays!r}, "
            f"require_known_event_type={self.require_known_event_type!r})"
        )

    def __str__(self) -> str:
        return repr(self)

    @classmethod
    def from_settings(cls, settings: Mapping[str, Any] | None) -> PaymosPyramidConfig:
        """Build a :class:`PaymosPyramidConfig` from Pyramid ``registry.settings``."""
        if not settings:
            return cls()
        direct = settings.get("paymos.config")
        if direct is not None:
            if not isinstance(direct, cls):
                raise TypeError("settings['paymos.config'] must be a PaymosPyramidConfig instance.")
            return direct

        has_paths = (
            "paymos.webhook_paths" in settings
            and settings["paymos.webhook_paths"] not in (None, "")
        )
        has_path = (
            "paymos.webhook_path" in settings
            and settings["paymos.webhook_path"] not in (None, "")
        )
        if has_paths and has_path:
            raise ValueError(
                "Configure either 'paymos.webhook_path' or 'paymos.webhook_paths', not both."
            )
        webhook_paths: tuple[str, ...] | None = None
        if has_paths:
            webhook_paths = _parse_paths_setting(settings["paymos.webhook_paths"])
        elif has_path:
            webhook_paths = _parse_paths_setting(settings["paymos.webhook_path"])

        webhook_secret = settings.get("paymos.webhook_secret")
        if webhook_secret == "":
            webhook_secret = None

        has_prev_a = (
            "paymos.webhook_previous_secret" in settings
            and settings["paymos.webhook_previous_secret"] not in (None, "")
        )
        has_prev_b = (
            "paymos.previous_webhook_secret" in settings
            and settings["paymos.previous_webhook_secret"] not in (None, "")
        )
        if has_prev_a and has_prev_b:
            raise ValueError(
                "Configure either 'paymos.webhook_previous_secret' or 'paymos.previous_webhook_secret', not both."
            )
        previous_secret: str | None = None
        if has_prev_a:
            previous_secret = settings["paymos.webhook_previous_secret"]
        elif has_prev_b:
            previous_secret = settings["paymos.previous_webhook_secret"]

        tolerance_seconds = (
            _parse_int_setting(settings["paymos.webhook_tolerance_seconds"], "paymos.webhook_tolerance_seconds")
            if "paymos.webhook_tolerance_seconds" in settings
            and settings["paymos.webhook_tolerance_seconds"] not in (None, "")
            else DEFAULT_WEBHOOK_TOLERANCE_SECONDS
        )
        max_body_bytes = (
            _parse_int_setting(settings["paymos.webhook_max_body_bytes"], "paymos.webhook_max_body_bytes")
            if "paymos.webhook_max_body_bytes" in settings
            and settings["paymos.webhook_max_body_bytes"] not in (None, "")
            else DEFAULT_MAX_WEBHOOK_BODY_BYTES
        )
        replay_ttl_seconds = (
            _parse_float_setting(
                settings["paymos.webhook_replay_ttl_seconds"], "paymos.webhook_replay_ttl_seconds"
            )
            if "paymos.webhook_replay_ttl_seconds" in settings
            and settings["paymos.webhook_replay_ttl_seconds"] not in (None, "")
            else DEFAULT_REPLAY_TTL_SECONDS
        )
        replay_max_entries = (
            _parse_int_setting(
                settings["paymos.webhook_replay_max_entries"], "paymos.webhook_replay_max_entries"
            )
            if "paymos.webhook_replay_max_entries" in settings
            and settings["paymos.webhook_replay_max_entries"] not in (None, "")
            else DEFAULT_REPLAY_MAX_ENTRIES
        )
        reject_replays = (
            _parse_bool_setting(settings["paymos.webhook_reject_replays"], "paymos.webhook_reject_replays")
            if "paymos.webhook_reject_replays" in settings
            and settings["paymos.webhook_reject_replays"] not in (None, "")
            else False
        )
        require_known = (
            _parse_bool_setting(
                settings["paymos.webhook_require_known_event_type"],
                "paymos.webhook_require_known_event_type",
            )
            if "paymos.webhook_require_known_event_type" in settings
            and settings["paymos.webhook_require_known_event_type"] not in (None, "")
            else False
        )

        replay_store = settings.get("paymos.webhook_replay_store")
        now_provider = settings.get("paymos.webhook_now_provider")

        has_tween_over = "paymos.webhook_tween_over" in settings
        raw_tween_under = settings.get("paymos.webhook_tween_under")
        tween_under = _normalize_tween_pos(raw_tween_under, "paymos.webhook_tween_under")
        if has_tween_over:
            tween_over = _normalize_tween_pos(
                settings.get("paymos.webhook_tween_over"), "paymos.webhook_tween_over"
            )
        elif tween_under is not None:
            tween_over = None
        else:
            tween_over = EXCVIEW

        return cls(
            webhook_paths=webhook_paths,
            webhook_secret=webhook_secret,
            previous_webhook_secret=previous_secret,
            tolerance_seconds=tolerance_seconds,
            max_body_bytes=max_body_bytes,
            replay_store=replay_store,
            replay_ttl_seconds=replay_ttl_seconds,
            replay_max_entries=replay_max_entries,
            reject_replays=reject_replays,
            require_known_event_type=require_known,
            now_provider=now_provider,
            tween_over=tween_over,
            tween_under=tween_under,
        )


class _PaymosRegistryState:
    """Mutable per-registry configuration + route table populated before ``make_wsgi_app()``."""

    def __init__(self, config: PaymosPyramidConfig) -> None:
        self.config: PaymosPyramidConfig = config
        self.route_static_paths: list[str] = []
        self.route_dynamic_patterns: list[_DynamicRoutePattern] = []
        self._default_replay_store: PaymosReplayStore | None = None
        self.tween_registered: bool = False
        self.registered_tween_over: str | None = config.tween_over
        self.registered_tween_under: str | None = config.tween_under

    def resolve_replay_store(self) -> PaymosReplayStore:
        if self.config.replay_store is not None:
            return self.config.replay_store
        if self._default_replay_store is None:
            self._default_replay_store = InMemoryPaymosReplayStore(
                max_entries=self.config.replay_max_entries,
                ttl_seconds=self.config.replay_ttl_seconds,
            )
        return self._default_replay_store

    def effective_match_targets(self) -> tuple[frozenset[str], tuple[_DynamicRoutePattern, ...]]:
        static_set: set[str] = set(self.route_static_paths)
        if self.config.webhook_paths is not None:
            static_set.update(self.config.webhook_paths)
        elif not static_set and not self.route_dynamic_patterns:
            static_set.add(DEFAULT_WEBHOOK_PATH)
        return frozenset(static_set), tuple(self.route_dynamic_patterns)


def _get_or_init_registry_state(registry: Any) -> _PaymosRegistryState:
    state = getattr(registry, "_pyramid_paymos_state", None)
    if isinstance(state, _PaymosRegistryState):
        return state
    settings = getattr(registry, "settings", None)
    cfg = PaymosPyramidConfig.from_settings(settings)
    state = _PaymosRegistryState(cfg)
    setattr(registry, "_pyramid_paymos_state", state)
    return state


# ---------------------------------------------------------------------------
# Pyramid Request Methods
# ---------------------------------------------------------------------------


def find_paymos_event(request: Request) -> PaymosWebhookEvent | None:
    """Return the verified :class:`PaymosWebhookEvent` attached to ``request``, or ``None``."""
    ev = request.environ.get(PAYMOS_EVENT_ENVIRON_KEY)
    return ev if isinstance(ev, PaymosWebhookEvent) else None


def get_paymos_event(request: Request) -> PaymosWebhookEvent:
    """Return the verified :class:`PaymosWebhookEvent` attached to ``request`` (fail-closed)."""
    ev = find_paymos_event(request)
    if ev is None:
        raise WebhookVerificationError(
            "No verified Paymos webhook event is attached to this request.",
            reason="missing_verified_event",
        )
    return ev


def get_paymos_raw_body(request: Request) -> bytes:
    """Return the exact verified raw UTF-8 webhook payload bytes attached to ``request``."""
    raw = request.environ.get(PAYMOS_RAW_BODY_ENVIRON_KEY)
    if not isinstance(raw, bytes):
        raise WebhookVerificationError(
            "No verified Paymos webhook raw body is attached to this request.",
            reason="missing_verified_body",
        )
    return raw


# ---------------------------------------------------------------------------
# Pyramid Tween Factory
# ---------------------------------------------------------------------------


def paymos_webhook_tween_factory(
    handler: Callable[[Request], Response],
    registry: Any,
) -> Callable[[Request], Response]:
    """Pyramid tween factory enforcing fail-closed Paymos webhook verification."""
    state = _get_or_init_registry_state(registry)

    def paymos_webhook_tween(request: Request) -> Response:
        cfg = state.config
        static_targets, dynamic_routes = state.effective_match_targets()

        # 1. Path scoping & anti-smuggling guard (non-matching paths pass straight through).
        matched, smuggling = _environ_matches_protected_paths(
            request.environ, static_targets, dynamic_routes
        )
        if not matched:
            return handler(request)
        if smuggling:
            return webhook_error_to_response(WebhookPathError())

        # 2. Extract raw headers and enforce strict HTTP POST-only (rejecting X-HTTP-Method-Override).
        try:
            raw_pairs, is_explicit_raw = _extract_wsgi_raw_headers(request.environ)
        except WebhookError as exc:
            return webhook_error_to_response(exc)

        raw_method = request.environ.get("REQUEST_METHOD", "")
        if raw_method != "POST" or request.method != "POST" or _has_method_override(request, raw_pairs):
            return webhook_error_to_response(WebhookMethodNotAllowedError())

        # 3. Validate framing headers (TE/CL/413), then stream-read body with hard max_body_bytes cap
        #    BEFORE WebOb buffers request.body and BEFORE checking Content-Encoding (415) or signature (401).
        try:
            inspection = _inspect_wsgi_headers_pre_body(
                raw_pairs,
                is_explicit_raw=is_explicit_raw,
                max_body_bytes=cfg.max_body_bytes,
            )
            raw_bytes = _read_wsgi_body_limited(
                request.environ,
                max_body_bytes=cfg.max_body_bytes,
                declared_content_length=inspection.declared_content_length,
            )
            # 4. Reject non-identity Content-Encoding (415) AFTER body cap (413).
            if inspection.content_encoding_values:
                validate_content_encoding_values(inspection.content_encoding_values)

            # 5. Reject legacy/typo signature header aliases and duplicate X-Webhook-Signature (400).
            if inspection.has_forbidden_alias:
                raise WebhookHeaderError(
                    f"Legacy or aliased webhook signature header rejected; use {WEBHOOK_SIGNATURE_HEADER} only.",
                    reason="forbidden_header_alias",
                    problem_code="unsupported_signature_header",
                )
            if inspection.has_duplicate_signature:
                raise WebhookHeaderError(
                    f"Duplicate {WEBHOOK_SIGNATURE_HEADER} headers are not allowed.",
                    reason="duplicate_signature_header",
                    problem_code="duplicate_signature_header",
                )

            sig_header = inspection.signature_header
            if sig_header is None:
                raise WebhookVerificationError(
                    "Webhook signature verification failed.",
                    reason="missing_signature",
                )
            parsed_sig = parse_webhook_signature_header(sig_header)
            if parsed_sig is None:
                raise WebhookVerificationError(
                    "Webhook signature verification failed.",
                    reason="malformed_header",
                )
            now_seconds = cfg.now_provider() if cfg.now_provider is not None else int(time.time())
            if (
                isinstance(now_seconds, bool)
                or not isinstance(now_seconds, int)
                or now_seconds <= 0
                or now_seconds > MAX_UNIX_TIMESTAMP
            ):
                raise WebhookVerificationError(
                    "Webhook signature verification failed.",
                    reason="invalid_timestamp",
                )
            if abs(now_seconds - parsed_sig.timestamp) > cfg.tolerance_seconds:
                raise WebhookVerificationError(
                    "Webhook signature verification failed.",
                    reason="timestamp_skew",
                )
        except WebhookError as exc:
            return webhook_error_to_response(exc)

        # 6. Rehydrate wsgi.input BEFORE resolving callable secret so SecretResolver can read
        #    request.body and request.matchdict (temporarily matched via IRoutesMapper if needed),
        #    then run constant-time verification with dummy HMAC fallback.
        _rehydrate_wsgi_input(request, raw_bytes)
        resolved_secret: SecretInput | None
        if callable(cfg.webhook_secret):
            prev_matchdict = getattr(request, "matchdict", None)
            prev_matched_route = getattr(request, "matched_route", None)
            populated_route = False
            try:
                if prev_matchdict is None:
                    active_registry = getattr(request, "registry", None) or registry
                    query_utility = getattr(active_registry, "queryUtility", None)
                    mapper = query_utility(IRoutesMapper) if callable(query_utility) else None
                    if mapper is not None:
                        info = mapper(request)
                        if isinstance(info, Mapping):
                            request.matchdict = info.get("match")
                            request.matched_route = info.get("route")
                            populated_route = True
                resolved_secret = cfg.webhook_secret(request)
            except Exception:
                resolved_secret = None
            finally:
                if populated_route:
                    request.matchdict = prev_matchdict
                    request.matched_route = prev_matched_route
        else:
            resolved_secret = cfg.webhook_secret

        result, matched_secrets = verify_webhook_signature_with_matched_secrets(
            raw_bytes,
            sig_header,
            resolved_secret,
            previous_webhook_secret=cfg.previous_webhook_secret,
            tolerance_seconds=cfg.tolerance_seconds,
            now_seconds=now_seconds,
            max_body_bytes=cfg.max_body_bytes,
        )
        if not result.valid:
            if result.reason == "payload_too_large":
                return webhook_error_to_response(WebhookPayloadTooLargeError())
            return webhook_error_to_response(WebhookVerificationError())

        # 7. Strictly decode UTF-8 / RFC 8259 JSON, validate canonical webhook event envelope,
        #    and enforce explicit whsec_live_/whsec_test_ matched secret vs strict boolean
        #    data.is_test parity strictly BEFORE replay lease acquisition and handler dispatch.
        try:
            event = decode_and_validate_payload(
                raw_bytes,
                require_known_event_type=cfg.require_known_event_type,
                signature_timestamp=result.timestamp,
            )
            validate_webhook_secret_environment_parity(event.data, matched_secrets)
        except WebhookError as exc:
            return webhook_error_to_response(exc)

        # 8. Ownership-token-guarded replay store lease acquisition.
        replay_store = state.resolve_replay_store()
        owner_token: str | None = None
        is_duplicate = False
        try:
            owner_token = replay_store.try_acquire_lease(event.event_id)
        except Exception:
            return webhook_error_to_response(WebhookReplayStoreError())

        if owner_token is None:
            is_duplicate = True
            if cfg.reject_replays:
                return webhook_error_to_response(WebhookReplayError())
            event = replace(event, is_duplicate=True)

        # 9. Rewind wsgi.input cleanly for downstream request.body / request.json_body
        #    and attach verified event & raw bytes to request.environ.
        _rehydrate_wsgi_input(request, raw_bytes)
        request.environ[PAYMOS_EVENT_ENVIRON_KEY] = event
        request.environ[PAYMOS_RAW_BODY_ENVIRON_KEY] = raw_bytes
        request.environ[PAYMOS_VERIFICATION_ENVIRON_KEY] = result
        request.environ[PAYMOS_DUPLICATE_ENVIRON_KEY] = is_duplicate

        # 10. Invoke downstream handler with automatic ownership-token-guarded rollback on exception or HTTP >= 500.
        try:
            response = handler(request)
        except HTTPException as exc:
            if owner_token is not None and _should_rollback_status(exc):
                _safe_release_replay(replay_store, event.event_id, owner_token)
            raise
        except BaseException:
            if owner_token is not None:
                _safe_release_replay(replay_store, event.event_id, owner_token)
            raise

        if owner_token is not None and _should_rollback_status(response):
            _safe_release_replay(replay_store, event.event_id, owner_token)

        return response

    return paymos_webhook_tween


# ---------------------------------------------------------------------------
# Pyramid Configurator Directives & includeme()
# ---------------------------------------------------------------------------


def _join_route_prefix(raw_prefix: Any, pattern: str) -> str:
    """Compute Pyramid's effective prefixed route pattern from ``config.route_prefix`` + ``pattern``."""
    if not isinstance(raw_prefix, str) or not raw_prefix.strip("/"):
        return pattern
    prefix = "/" + raw_prefix.strip("/")
    if pattern in ("", "/"):
        return prefix
    suffix = pattern if pattern.startswith("/") else "/" + pattern
    return prefix + suffix


def configure_paymos(config: Configurator, paymos_config: PaymosPyramidConfig) -> None:
    """Configurator directive to install a programmatic :class:`PaymosPyramidConfig`.

    Note: tween ordering (``tween_over`` / ``tween_under``) is registered when
    ``config.include('pyramid_paymos')`` runs. To customize tween placement, pass
    ``settings={'paymos.config': cfg}`` before calling ``config.include('pyramid_paymos')``.
    """
    if not isinstance(paymos_config, PaymosPyramidConfig):
        raise TypeError("paymos_config must be a PaymosPyramidConfig instance.")
    state = _get_or_init_registry_state(config.registry)
    if state.tween_registered and (
        paymos_config.tween_over != state.registered_tween_over
        or paymos_config.tween_under != state.registered_tween_under
    ):
        raise ValueError(
            "Cannot change tween_over/tween_under via configure_paymos() after "
            "config.include('pyramid_paymos'); pass PaymosPyramidConfig via "
            "Configurator(settings={'paymos.config': cfg}) instead."
        )
    state.config = paymos_config
    state._default_replay_store = None


def add_paymos_webhook_route(
    config: Configurator,
    name: str,
    pattern: str,
    **route_kwargs: Any,
) -> None:
    """Configurator directive registering a Pyramid route guarded by Paymos webhook verification.

    Honors active ``config.route_prefix`` (e.g. ``config.route_prefix_context('/api')`` or
    ``config.include(..., route_prefix='/api')``) and supports both static paths and Pyramid
    parameterized/wildcard patterns (``/webhooks/{tenant_id}/paymos``,
    ``/webhooks/{tenant_id:[a-z0-9]{1,32}}/paymos``, ``/webhooks/*subpath``).
    """
    if not isinstance(name, str) or not name.strip():
        raise ValueError("Webhook route name must be a non-empty string.")
    raw_prefix = getattr(config, "route_prefix", None)
    has_prefix = isinstance(raw_prefix, str) and bool(raw_prefix.strip("/"))
    if not isinstance(pattern, str) or (
        not pattern.startswith("/") and not (pattern == "" and has_prefix)
    ):
        raise ValueError("Webhook route pattern must start with '/'.")

    state = _get_or_init_registry_state(config.registry)
    effective_pattern = _join_route_prefix(raw_prefix, pattern)

    if any(ch in effective_pattern for ch in ("{", "}", "*")):
        compiled = _compile_pyramid_route_pattern(effective_pattern)
        state.route_dynamic_patterns.append(compiled)
    else:
        normalized = normalize_configured_path(effective_pattern)
        if normalized not in state.route_static_paths:
            state.route_static_paths.append(normalized)

    config.add_route(name, pattern, **route_kwargs)


def includeme(config: Configurator) -> None:
    """Standard Pyramid add-on entry point (``config.include('pyramid_paymos')``)."""
    state = _get_or_init_registry_state(config.registry)
    cfg = state.config
    config.add_request_method(get_paymos_event, "paymos_event", reify=True)
    config.add_request_method(get_paymos_raw_body, "paymos_raw_body", reify=True)
    config.add_directive("add_paymos_webhook_route", add_paymos_webhook_route)
    config.add_directive("configure_paymos", configure_paymos)
    config.add_tween(
        "pyramid_paymos.tween.paymos_webhook_tween_factory",
        over=cfg.tween_over,
        under=cfg.tween_under,
    )
    state.tween_registered = True
    state.registered_tween_over = cfg.tween_over
    state.registered_tween_under = cfg.tween_under
