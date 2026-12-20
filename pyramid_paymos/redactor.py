"""Strictly O(N) fail-closed secret redactor, key masker, and ECMA-48 ANSI/control scrubber.

Security invariants:
- Strictly linear-time O(N) character scanners with zero catastrophic regex backtracking.
- Monotonic OSC and ST watermarks guarantee O(N) performance on adversarial 7-bit and
  8-bit C1 CSI, OSC, DCS/SOS/PM/APC, nF ESC, and 2-byte ESC floods.
- Four control-stripped views on every escape-decoded pass:
  1. ANSI-only stripped (preserving C0/newlines for control-bearing explicit secrets)
  2. Full control stripped (ANSI + C0/DEL/C1 + lone surrogates)
  3. Bare-control view (strips CSI/nF/control-string introducers & ST WITHOUT swallowing
     terminated OSC/DCS/SOS/PM/APC bodies and WITHOUT swallowing ``\\x1b<letter>``)
  4. Single-char control view (strips only lone C0/DEL/C1 + surrogates)
- Stripped-span gap ``orig_starts[i] > orig_ends[i - 1]`` catches combined prefix-gluing
  + mid-token splices with zero false positives on ``task_live_1``, ``orders_live_1``, or
  ``inv_orders_live_1``.
- Scoped O(N) quote-nesting stack (handling ``{"note":"5'"}`` and ``msg='5"'`` symmetrically),
  strict 1-2 letter English contractions, plural possessives (``users'``), odd/even backslash
  run depths (single/double/triple JSON challenges + ``path=\\"C:\\\\\\"``), raw-only newline
  reset, and ``basic``/``bearer``-only RFC 9110 challenge preservation with strict ``tchar``
  validation on unquoted values.
- O(N) Aho-Corasick explicit secret matcher with ``\\r\\n``/``\\r``/``\\n``/1-space/2-space,
  JSON-escaped, ``\\/``, percent-encoded, and control-scrubbed variants.
- Hardened :func:`redact_and_truncate` sanitizing ``ellipsis`` and checking post-concatenation
  redaction so truncation boundaries can never synthesize or leak secrets.
- Fails closed to ``[REDACTED]`` on deeply nested escape evasion (> 6 passes) or any residual
  sensitive span on post-check.
"""

from __future__ import annotations

import json
import re
from collections import deque
from collections.abc import Sequence
from dataclasses import dataclass
from enum import Enum
from urllib.parse import quote

__all__ = (
    "CHALLENGE_PARAM_NAMES",
    "CREDENTIAL_PREFIXES",
    "MAX_CREDENTIAL_LENGTH",
    "MAX_DECODE_PASSES",
    "MIN_EXPLICIT_SECRET_LENGTH",
    "REDACTED",
    "KeyEnvironment",
    "KeyMetadata",
    "KeyRole",
    "classify_api_key",
    "contains_anchored_secret_prefix",
    "contains_control_char",
    "contains_lone_surrogate",
    "contains_whitespace_or_control",
    "decode_escaped_variants",
    "mask_key",
    "redact_and_truncate",
    "redact_secrets",
    "sanitize_for_display",
    "scrub_control_chars",
    "validate_api_secret",
    "validate_credential_pair",
    "validate_webhook_secret",
)

REDACTED = "[REDACTED]"
MIN_EXPLICIT_SECRET_LENGTH = 6
MAX_CREDENTIAL_LENGTH = 256
MAX_DECODE_PASSES = 6

CREDENTIAL_PREFIXES: tuple[str, ...] = (
    "pk_live_",
    "pk_test_",
    "rk_live_",
    "rk_test_",
    "sk_live_",
    "sk_test_",
    "rs_live_",
    "rs_test_",
    "whsec_",
    "wgt_",
)

_SHORT_ANCHORED_PREFIXES: tuple[str, ...] = (
    "pk_",
    "rk_",
    "sk_",
    "rs_",
    "whsec_",
    "wgt_",
)

_API_KEY_RE = re.compile(r"^(pk|rk)_(live|test)_([!-9;-~]+)\Z", re.ASCII)
_API_SECRET_RE = re.compile(r"^sk_(live|test)_([\x21-\x7e]+)\Z", re.ASCII)
_WEBHOOK_SECRET_RE = re.compile(r"^whsec_[\x21-\x7e]+\Z", re.ASCII)

CHALLENGE_PARAM_NAMES: frozenset[str] = frozenset(
    {
        "realm",
        "charset",
        "error",
        "error_description",
        "error_uri",
        "scope",
    }
)

_MAX_CHALLENGE_PARAM_LEN = max(len(p) for p in CHALLENGE_PARAM_NAMES)
_MAX_CHALLENGE_VALUE_LEN = 128
_MAX_CONTROL_STRING_LEN = 4096
_MAX_ESC_NF_INTERMEDIATES = 16
_REDACTED_UPPER = REDACTED.upper()

_CREDENTIAL_DELIMITERS = frozenset(
    {
        '"',
        "'",
        "`",
        "<",
        ">",
        ",",
        ";",
        "(",
        ")",
        "[",
        "]",
        "{",
        "}",
        "\\",
        "&",
    }
)

_AUTH_SEPARATORS = frozenset({" ", "\t", "\n", "\r", "\x0b", "\x0c", "+"})
_V1_WHITESPACE = frozenset({" ", "\t", "\n", "\r", "\x0b", "\x0c"})

_AUTH_PROSE_STOPWORDS = frozenset(
    {
        "authentication",
        "authorization",
        "basic",
        "bearer",
        "credentials",
        "credential",
        "token",
        "tokens",
        "header",
        "headers",
        "scheme",
        "signature",
        "signing",
        "secret",
        "verification",
        "digest",
        "validation",
        "setup",
        "mode",
        "access",
        "auth",
        "request",
        "payload",
        "mismatch",
        "missing",
        "invalid",
        "required",
        "failed",
        "error",
        "paymos",
        "expired",
        "revoked",
        "refreshed",
        "format",
        "type",
        "prefix",
        "length",
        "status",
    }
)

_CHALLENGE_VALUE_BAD_START = frozenset(
    {" ", "\t", "\n", "\r", ",", ";", ":", "}", "]", ")", '"', "'", "\\", "<", ">", "&"}
)
_CHALLENGE_AFTER_CLOSE_OK = frozenset(
    {" ", "\t", "\n", "\r", ",", ";", ")", "]", "}", '"', "'", "<"}
)
_AFTER_STRING_CLOSING_CHARS = frozenset(
    {" ", "\t", "\n", "\r", ",", ";", ":", ")", "]", "}", ">"}
)
_ENGLISH_CONTRACTION_TAILS = frozenset({"t", "s", "m", "d", "re", "ve", "ll"})
_JSON_CONTROL_ESCAPES: dict[str, str] = {
    "n": "\n",
    "r": "\r",
    "t": "\t",
    "b": "\b",
    "f": "\f",
}
_C1_CONTROL_STRING_INTRODUCERS = frozenset({0x90, 0x98, 0x9D, 0x9E, 0x9F})
_ANSI_INTRODUCERS = frozenset({0x1B, 0x9B, 0x90, 0x98, 0x9D, 0x9E, 0x9F})
_SEVEN_BIT_ST_CHARS = frozenset({"P", "X", "^", "_"})
_RFC9110_TCHAR_EXTRA = frozenset("!#$%&'*+-.^_`|~")
_CREDENTIAL_FIRST_CHARS = frozenset("pPrRsSwW")
_AUTH_SCHEME_FIRST_CHARS = frozenset("hHbBtT")


class KeyRole(str, Enum):
    """Paymos Merchant API key role determined by prefix."""

    PAYMENT = "payment"
    PAYOUT = "payout"


class KeyEnvironment(str, Enum):
    """Paymos environment determined purely by key/secret prefix on ``https://api.paymos.io``."""

    LIVE = "live"
    SANDBOX = "sandbox"


@dataclass(frozen=True)
class KeyMetadata:
    """Validated metadata parsed from a Paymos Merchant API key."""

    role: KeyRole
    environment: KeyEnvironment
    masked_key: str


@dataclass(frozen=True)
class _MappedView:
    text: str
    orig_starts: list[int]
    orig_ends: list[int]


class _MonotonicTermScanner:
    """Strictly O(N) monotonic watermark scanner for bounded OSC and DCS/SOS/PM/APC control strings."""

    __slots__ = ("_allow_bel", "_found_start", "_found_end", "_abort_at", "_scanned_until")

    def __init__(self, allow_bel: bool) -> None:
        self._allow_bel = allow_bel
        self._found_start = -1
        self._found_end = -1
        self._abort_at = -1
        self._scanned_until = 0

    def find_end(self, text: str, content_start: int) -> int:
        length = len(text)
        if self._found_start >= content_start:
            if self._found_start - content_start <= _MAX_CONTROL_STRING_LEN:
                return self._found_end
            return -1
        if content_start < self._abort_at:
            return -1

        limit = content_start + _MAX_CONTROL_STRING_LEN
        if limit > length:
            limit = length
        j = content_start if content_start > self._scanned_until else self._scanned_until
        allow_bel = self._allow_bel
        c1_intro = _C1_CONTROL_STRING_INTRODUCERS
        _ord = ord
        while j < limit:
            code = _ord(text[j])
            if code == 0x9C or (allow_bel and code == 0x07):
                self._found_start = j
                self._found_end = j + 1
                self._scanned_until = self._found_end
                return self._found_end
            if code == 0x1B:
                if j + 1 < length and text[j + 1] == "\\":
                    self._found_start = j
                    self._found_end = j + 2
                    self._scanned_until = self._found_end
                    return self._found_end
                self._abort_at = j
                self._scanned_until = j + 1
                return -1
            if code == 0x0A or code == 0x0D or code == 0x9B or code in c1_intro:
                self._abort_at = j
                self._scanned_until = j + 1
                return -1
            j += 1

        if j == length:
            self._abort_at = length
            self._scanned_until = length
        else:
            self._scanned_until = j
        return -1


def _is_hex_code(code: int) -> bool:
    return (0x30 <= code <= 0x39) or (0x41 <= code <= 0x46) or (0x61 <= code <= 0x66)


def _hex_value(ch: str) -> int:
    code = ord(ch)
    if 0x30 <= code <= 0x39:
        return code - 0x30
    if 0x41 <= code <= 0x46:
        return code - 0x41 + 10
    if 0x61 <= code <= 0x66:
        return code - 0x61 + 10
    return -1


def _is_ascii_upper(code: int) -> bool:
    return 0x41 <= code <= 0x5A


def _is_ascii_lower(code: int) -> bool:
    return 0x61 <= code <= 0x7A


def _is_ascii_digit(code: int) -> bool:
    return 0x30 <= code <= 0x39


def _is_ascii_alpha(code: int) -> bool:
    return (0x41 <= code <= 0x5A) or (0x61 <= code <= 0x7A)


def _is_ascii_alnum(code: int) -> bool:
    return (0x30 <= code <= 0x39) or (0x41 <= code <= 0x5A) or (0x61 <= code <= 0x7A)


def _is_ascii_space(code: int) -> bool:
    return code in (0x20, 0x09, 0x0A, 0x0B, 0x0C, 0x0D)


def _is_rfc9110_tchar(ch: str) -> bool:
    code = ord(ch)
    if _is_ascii_alnum(code):
        return True
    return ch in _RFC9110_TCHAR_EXTRA


def _is_printable_ascii_only(value: str) -> bool:
    for ch in value:
        code = ord(ch)
        if code < 0x21 or code > 0x7E:
            return False
    return True


def _starts_with_ascii_ci(text: str, offset: int, target_lower: str) -> bool:
    t_len = len(target_lower)
    if offset < 0 or offset + t_len > len(text):
        return False
    for k in range(t_len):
        c = ord(text[offset + k])
        if 0x41 <= c <= 0x5A:
            c += 0x20
        if c != ord(target_lower[k]):
            return False
    return True


def _is_disallowed_control_code(code: int) -> bool:
    return (
        code <= 0x1F
        or (0x7F <= code <= 0x9F)
        or code == 0x2028
        or code == 0x2029
    )


def contains_lone_surrogate(value: str | None) -> bool:
    """Return ``True`` if ``value`` contains any lone UTF-16 surrogate code point."""
    if not isinstance(value, str):
        return False
    for ch in value:
        code = ord(ch)
        if 0xD800 <= code <= 0xDFFF:
            return True
    return False


def contains_control_char(value: str | None) -> bool:
    """Return ``True`` if ``value`` contains C0/DEL/C1 controls or U+2028/U+2029."""
    if not isinstance(value, str):
        return False
    for ch in value:
        if _is_disallowed_control_code(ord(ch)):
            return True
    return False


def contains_whitespace_or_control(value: str | None) -> bool:
    """Return ``True`` if ``value`` contains any whitespace or disallowed control character."""
    if not isinstance(value, str):
        return False
    for ch in value:
        if ch.isspace() or _is_disallowed_control_code(ord(ch)):
            return True
    return False


def contains_anchored_secret_prefix(value: str | None) -> bool:
    """Return ``True`` if ``value`` contains a separator-anchored Paymos credential prefix.

    Rejects anchored ``pk_``, ``rk_``, ``sk_``, ``rs_``, ``whsec_``, and ``wgt_`` prefixes
    while allowing benign identifiers like ``task_live_1``, ``orders_live_1``, and
    ``inv_orders_live_1``.
    """
    if not isinstance(value, str) or len(value) < 3:
        return False
    length = len(value)
    for i in range(length):
        if i > 0 and _is_ascii_alnum(ord(value[i - 1])):
            continue
        if value[i] not in _CREDENTIAL_FIRST_CHARS:
            continue
        for pref in _SHORT_ANCHORED_PREFIXES:
            if _starts_with_ascii_ci(value, i, pref):
                return True
    return False


def _inspect_ctrl_kinds(text: str) -> tuple[bool, bool]:
    """Return ``(has_ansi_introducer, has_non_ansi_ctrl_or_surrogate)`` in a single pass."""
    has_ansi = False
    has_other = False
    ansi_set = _ANSI_INTRODUCERS
    for ch in text:
        code = ord(ch)
        if code in ansi_set:
            has_ansi = True
            if has_other:
                return True, True
        elif (
            code <= 0x1F
            or (0x7F <= code <= 0x9F)
            or code == 0x2028
            or code == 0x2029
            or (0xD800 <= code <= 0xDFFF)
        ):
            has_other = True
            if has_ansi:
                return True, True
    return has_ansi, has_other


def _match_csi_tail_end(text: str, start: int) -> int | None:
    length = len(text)
    j = start
    while j < length and 0x30 <= ord(text[j]) <= 0x3F:
        j += 1
    while j < length and 0x20 <= ord(text[j]) <= 0x2F:
        j += 1
    if j < length and 0x40 <= ord(text[j]) <= 0x7E:
        return j + 1
    return None


def _match_esc_or_c1_sequence_end(
    text: str,
    i: int,
    osc_scanner: _MonotonicTermScanner,
    st_scanner: _MonotonicTermScanner,
    *,
    two_byte_mode: str = "all",
    skip_apc: bool = False,
) -> tuple[int | None, bool]:
    """Return ``(end_idx_or_none, used_two_byte_esc)`` for 7-bit/8-bit CSI/OSC/DCS/SOS/PM/APC/nF/ESC.

    ``two_byte_mode`` controls 2-byte ESC handling (``0x30..0x7E``):
    - ``"all"``: consume all 2-byte ESC sequences
    - ``"non_alpha"``: consume non-letter 2-byte ESC (e.g. ``\\x1b7``, ``\\x1b8``, ``\\x1b=``)
      while preserving letters after bare ``\\x1b`` (e.g. ``\\x1bk`` -> ``k``)
    - ``"non_alnum"``: consume non-alphanumeric 2-byte ESC (e.g. ``\\x1b=``) while preserving
      alphanumeric chars after bare ``\\x1b`` (e.g. ``\\x1bk`` -> ``k``)
    - ``"none"``: consume no 2-byte ESC sequences
    """
    length = len(text)
    code = ord(text[i])

    if code == 0x9B:
        return _match_csi_tail_end(text, i + 1), False
    if code == 0x9D:
        end = osc_scanner.find_end(text, i + 1)
        return (end if end >= 0 else None), False
    if code in _C1_CONTROL_STRING_INTRODUCERS:
        end = st_scanner.find_end(text, i + 1)
        return (end if end >= 0 else None), False
    if code != 0x1B or i + 1 >= length:
        return None, False

    nxt = text[i + 1]
    nxt_code = ord(nxt)

    if nxt == "[":
        if text.startswith(REDACTED, i + 1):
            return None, False
        return _match_csi_tail_end(text, i + 2), False
    if nxt == "]":
        end = osc_scanner.find_end(text, i + 2)
        return (end if end >= 0 else None), False
    if nxt in _SEVEN_BIT_ST_CHARS:
        if skip_apc and nxt == "_":
            return None, False
        end = st_scanner.find_end(text, i + 2)
        return (end if end >= 0 else None), False
    if nxt == "\\":
        return i + 2, False
    if 0x20 <= nxt_code <= 0x2F:
        j = i + 1
        limit = min(length, i + 1 + _MAX_ESC_NF_INTERMEDIATES)
        while j < limit and 0x20 <= ord(text[j]) <= 0x2F:
            j += 1
        if j > i + 1 and j < length and 0x30 <= ord(text[j]) <= 0x7E:
            return j + 1, False
        return None, False
    if 0x30 <= nxt_code <= 0x7E:
        if two_byte_mode == "all":
            return i + 2, True
        if two_byte_mode == "non_alpha" and not _is_ascii_alpha(nxt_code):
            return i + 2, True
        if two_byte_mode == "non_alnum" and not _is_ascii_alnum(nxt_code):
            return i + 2, True
    return None, False


def scrub_control_chars(text: str | None) -> str:
    """Strip 7-bit/8-bit ANSI CSI/OSC/DCS/SOS/PM/APC/nF/2-byte ESC, lone surrogates, and controls in O(N)."""
    if not isinstance(text, str) or not text:
        return ""
    length = len(text)
    out: list[str] = []
    out_append = out.append
    osc_scanner = _MonotonicTermScanner(allow_bel=True)
    st_scanner = _MonotonicTermScanner(allow_bel=False)
    osc_find = osc_scanner.find_end
    st_find = st_scanner.find_end
    ansi_intro = _ANSI_INTRODUCERS
    seven_bit_st = _SEVEN_BIT_ST_CHARS
    _ord = ord
    i = 0
    while i < length:
        ch = text[i]
        code = _ord(ch)
        if code in ansi_intro:
            if code == 0x1B and i + 1 < length:
                nxt = text[i + 1]
                if nxt == "]":
                    if i + 2 < length and text[i + 2] == "\x1b" and (i + 3 >= length or text[i + 3] != "\\"):
                        i += 1
                        continue
                    end = osc_find(text, i + 2)
                    i = end if end >= 0 else i + 1
                    continue
                if nxt in seven_bit_st:
                    if i + 2 < length and text[i + 2] == "\x1b" and (i + 3 >= length or text[i + 3] != "\\"):
                        i += 1
                        continue
                    end = st_find(text, i + 2)
                    i = end if end >= 0 else i + 1
                    continue
            elif code == 0x9D:
                if i + 1 < length and text[i + 1] == "\x9d":
                    i += 1
                    continue
                end = osc_find(text, i + 1)
                i = end if end >= 0 else i + 1
                continue
            seq_end, _ = _match_esc_or_c1_sequence_end(text, i, osc_scanner, st_scanner)
            i = seq_end if seq_end is not None else i + 1
            continue
        if 0x20 <= code <= 0x7E:
            out_append(ch)
        elif code == 0x0D or code == 0x0A or code == 0x09 or code == 0x2028 or code == 0x2029:
            out_append(" ")
        elif code > 0x9F and not (0xD800 <= code <= 0xDFFF):
            out_append(ch)
        i += 1
    return "".join(out)


def _build_ansi_only_stripped_view(
    view: _MappedView,
    *,
    two_byte_mode: str = "all",
    skip_apc: bool = False,
) -> tuple[_MappedView | None, bool]:
    """Strip ANSI/C1 sequences while preserving C0 controls/newlines for control-bearing secrets."""
    s = view.text
    in_starts = view.orig_starts
    in_ends = view.orig_ends
    length = len(s)
    out_chars: list[str] = []
    out_starts: list[int] = []
    out_ends: list[int] = []
    append_c = out_chars.append
    append_s = out_starts.append
    append_e = out_ends.append
    osc_scanner = _MonotonicTermScanner(allow_bel=True)
    st_scanner = _MonotonicTermScanner(allow_bel=False)
    osc_find = osc_scanner.find_end
    st_find = st_scanner.find_end
    ansi_intro = _ANSI_INTRODUCERS
    seven_bit_st = _SEVEN_BIT_ST_CHARS
    _ord = ord
    saw_two_byte = False
    i = 0
    while i < length:
        ch = s[i]
        code = _ord(ch)
        if code in ansi_intro:
            if code == 0x1B and i + 1 < length:
                nxt = s[i + 1]
                if nxt == "]":
                    if i + 2 < length and s[i + 2] == "\x1b" and (i + 3 >= length or s[i + 3] != "\\"):
                        i += 1
                        continue
                    end = osc_find(s, i + 2)
                    i = end if end >= 0 else i + 1
                    continue
                if nxt in seven_bit_st:
                    if skip_apc and nxt == "_":
                        i += 1
                        continue
                    if i + 2 < length and s[i + 2] == "\x1b" and (i + 3 >= length or s[i + 3] != "\\"):
                        i += 1
                        continue
                    end = st_find(s, i + 2)
                    i = end if end >= 0 else i + 1
                    continue
            elif code == 0x9D:
                if i + 1 < length and s[i + 1] == "\x9d":
                    i += 1
                    continue
                end = osc_find(s, i + 1)
                i = end if end >= 0 else i + 1
                continue
            seq_end, used_two = _match_esc_or_c1_sequence_end(
                s, i, osc_scanner, st_scanner, two_byte_mode=two_byte_mode, skip_apc=skip_apc
            )
            if used_two:
                saw_two_byte = True
            i = seq_end if seq_end is not None else i + 1
            continue
        append_c(ch)
        append_s(in_starts[i])
        append_e(in_ends[i])
        i += 1
    text = "".join(out_chars)
    if text == s:
        return None, saw_two_byte
    return _MappedView(text, out_starts, out_ends), saw_two_byte


def _build_bare_control_stripped_view(view: _MappedView) -> _MappedView | None:
    """Strip CSI, nF ESC, and control-string introducers & ST WITHOUT swallowing bodies or ``\\x1b<letter>``."""
    s = view.text
    in_starts = view.orig_starts
    in_ends = view.orig_ends
    length = len(s)
    out_chars: list[str] = []
    out_starts: list[int] = []
    out_ends: list[int] = []
    append_c = out_chars.append
    append_s = out_starts.append
    append_e = out_ends.append
    seven_bit_st = _SEVEN_BIT_ST_CHARS
    _ord = ord
    i = 0
    while i < length:
        ch = s[i]
        code = _ord(ch)
        if code == 0x1B:
            if i + 1 >= length:
                i += 1
                continue
            nxt = s[i + 1]
            if nxt == "]" or nxt == "\\" or nxt in seven_bit_st:
                i += 2
                continue
            if nxt == "[":
                if s.startswith(REDACTED, i + 1):
                    i += 1
                    continue
                csi_end = _match_csi_tail_end(s, i + 2)
                i = csi_end if csi_end is not None else i + 1
                continue
            nxt_code = _ord(nxt)
            if 0x20 <= nxt_code <= 0x2F:
                j = i + 1
                limit = i + 1 + _MAX_ESC_NF_INTERMEDIATES
                if limit > length:
                    limit = length
                while j < limit and 0x20 <= _ord(s[j]) <= 0x2F:
                    j += 1
                if j > i + 1 and j < length and 0x30 <= _ord(s[j]) <= 0x7E:
                    i = j + 1
                    continue
                i += 1
                continue
            # Bare ESC before ASCII letter/symbol: strip ONLY ESC so spliced secrets stay intact.
            i += 1
            continue
        if code == 0x9B:
            csi_end = _match_csi_tail_end(s, i + 1)
            i = csi_end if csi_end is not None else i + 1
            continue
        if 0x20 <= code <= 0x7E:
            append_c(ch)
            append_s(in_starts[i])
            append_e(in_ends[i])
        elif code == 0x0D or code == 0x0A or code == 0x09 or code == 0x2028 or code == 0x2029:
            append_c(" ")
            append_s(in_starts[i])
            append_e(in_ends[i])
        elif code > 0x9F and not (0xD800 <= code <= 0xDFFF):
            append_c(ch)
            append_s(in_starts[i])
            append_e(in_ends[i])
        i += 1
    text = "".join(out_chars)
    if text == s:
        return None
    return _MappedView(text, out_starts, out_ends)


def _has_csi_or_nf_esc(s: str) -> bool:
    if "\x1b[" in s or "\x9b" in s:
        return True
    pos = s.find("\x1b")
    length = len(s)
    while pos != -1:
        if pos + 1 < length and 0x20 <= ord(s[pos + 1]) <= 0x2F:
            return True
        pos = s.find("\x1b", pos + 1)
    return False


def _build_csi_nf_bare_esc_view(view: _MappedView) -> _MappedView | None:
    """Strip CSI and nF ESC sequences and lone ESC/C0/DEL/C1 controls WITHOUT consuming ``]``/``P``/``X``/``^``/``_``."""
    s = view.text
    in_starts = view.orig_starts
    in_ends = view.orig_ends
    length = len(s)
    out_chars: list[str] = []
    out_starts: list[int] = []
    out_ends: list[int] = []
    append_c = out_chars.append
    append_s = out_starts.append
    append_e = out_ends.append
    _ord = ord
    i = 0
    while i < length:
        ch = s[i]
        code = _ord(ch)
        if code == 0x1B:
            if i + 1 >= length:
                i += 1
                continue
            nxt = s[i + 1]
            if nxt == "[":
                if s.startswith(REDACTED, i + 1):
                    i += 1
                    continue
                csi_end = _match_csi_tail_end(s, i + 2)
                i = csi_end if csi_end is not None else i + 1
                continue
            nxt_code = _ord(nxt)
            if 0x20 <= nxt_code <= 0x2F:
                j = i + 1
                limit = i + 1 + _MAX_ESC_NF_INTERMEDIATES
                if limit > length:
                    limit = length
                while j < limit and 0x20 <= _ord(s[j]) <= 0x2F:
                    j += 1
                if j > i + 1 and j < length and 0x30 <= _ord(s[j]) <= 0x7E:
                    i = j + 1
                    continue
            # Strip ONLY \x1b, preserving following characters including ']' / 'P' / 'X' / '^' / '_' / '\\'.
            i += 1
            continue
        if code == 0x9B:
            csi_end = _match_csi_tail_end(s, i + 1)
            i = csi_end if csi_end is not None else i + 1
            continue
        if 0x20 <= code <= 0x7E:
            append_c(ch)
            append_s(in_starts[i])
            append_e(in_ends[i])
        elif code == 0x0D or code == 0x0A or code == 0x09 or code == 0x2028 or code == 0x2029:
            append_c(" ")
            append_s(in_starts[i])
            append_e(in_ends[i])
        elif code > 0x9F and not (0xD800 <= code <= 0xDFFF):
            append_c(ch)
            append_s(in_starts[i])
            append_e(in_ends[i])
        i += 1
    text = "".join(out_chars)
    if text == s:
        return None
    return _MappedView(text, out_starts, out_ends)


def _build_single_char_control_stripped_view(view: _MappedView) -> _MappedView | None:
    """Strip ONLY single C0/DEL/C1 control chars and lone surrogates."""
    s = view.text
    in_starts = view.orig_starts
    in_ends = view.orig_ends
    out_chars: list[str] = []
    out_starts: list[int] = []
    out_ends: list[int] = []
    append_c = out_chars.append
    append_s = out_starts.append
    append_e = out_ends.append
    _ord = ord
    for i, ch in enumerate(s):
        code = _ord(ch)
        if 0x20 <= code <= 0x7E:
            append_c(ch)
            append_s(in_starts[i])
            append_e(in_ends[i])
        elif code == 0x0D or code == 0x0A or code == 0x09 or code == 0x2028 or code == 0x2029:
            append_c(" ")
            append_s(in_starts[i])
            append_e(in_ends[i])
        elif code > 0x9F and not (0xD800 <= code <= 0xDFFF):
            append_c(ch)
            append_s(in_starts[i])
            append_e(in_ends[i])
    text = "".join(out_chars)
    if text == s:
        return None
    return _MappedView(text, out_starts, out_ends)


def mask_key(key: str | None) -> str:
    """Return a log-safe masked representation of a Paymos key (e.g. ``pk_test_****``)."""
    if not isinstance(key, str) or not key.strip():
        return "(not configured)"
    if contains_control_char(key) or contains_lone_surrogate(key):
        return "(invalid)"
    scrubbed = scrub_control_chars(key).strip()
    if not scrubbed:
        return "(not configured)"
    for prefix in CREDENTIAL_PREFIXES:
        if _starts_with_ascii_ci(scrubbed, 0, prefix):
            return scrubbed[: len(prefix)] + "****"
    if len(scrubbed) <= 4:
        return "****"
    return scrubbed[:4] + "****"


def classify_api_key(api_key: str) -> KeyMetadata:
    """Validate and classify a Paymos Merchant API key using strict lowercase prefixes."""
    if not isinstance(api_key, str) or not api_key:
        raise ValueError("API key is required.")
    if len(api_key) > MAX_CREDENTIAL_LENGTH:
        raise ValueError("API key exceeds maximum allowed length.")
    if (
        contains_whitespace_or_control(api_key)
        or contains_lone_surrogate(api_key)
        or not _is_printable_ascii_only(api_key)
        or ":" in api_key
    ):
        raise ValueError(
            "API key must contain printable ASCII characters without ':', whitespace, or controls."
        )
    if api_key.startswith("wgt_") or _starts_with_ascii_ci(api_key, 0, "wgt_"):
        raise ValueError(
            "Widget keys (wgt_*) are public client keys and cannot sign Merchant API requests."
        )
    match = _API_KEY_RE.fullmatch(api_key)
    if match is None:
        raise ValueError(
            "API key must use a strict lowercase prefix: 'pk_live_', 'pk_test_', 'rk_live_', or 'rk_test_'."
        )
    role_prefix, env_prefix = match.group(1), match.group(2)
    role = KeyRole.PAYMENT if role_prefix == "pk" else KeyRole.PAYOUT
    env = KeyEnvironment.LIVE if env_prefix == "live" else KeyEnvironment.SANDBOX
    return KeyMetadata(role=role, environment=env, masked_key=mask_key(api_key))


def validate_api_secret(api_secret: str) -> KeyEnvironment:
    """Validate a Paymos Merchant API signing secret (``sk_live_*`` or ``sk_test_*``)."""
    if not isinstance(api_secret, str) or not api_secret:
        raise ValueError("API secret is required.")
    if len(api_secret) > MAX_CREDENTIAL_LENGTH:
        raise ValueError("API secret exceeds maximum allowed length.")
    if (
        contains_whitespace_or_control(api_secret)
        or contains_lone_surrogate(api_secret)
        or not _is_printable_ascii_only(api_secret)
    ):
        raise ValueError(
            "API secret must contain printable non-whitespace ASCII characters without controls."
        )
    match = _API_SECRET_RE.fullmatch(api_secret)
    if match is None:
        raise ValueError("API secret must use a strict lowercase prefix: 'sk_live_' or 'sk_test_'.")
    return KeyEnvironment.LIVE if match.group(1) == "live" else KeyEnvironment.SANDBOX


def validate_credential_pair(api_key: str, api_secret: str) -> KeyMetadata:
    """Validate that ``api_key`` and ``api_secret`` are valid and share the same environment."""
    meta = classify_api_key(api_key)
    secret_env = validate_api_secret(api_secret)
    if meta.environment != secret_env:
        raise ValueError(
            "API key and API secret environments must match (live with sk_live_, test with sk_test_)."
        )
    return meta


def validate_webhook_secret(secret: str) -> str:
    """Validate a Paymos webhook signing secret (``whsec_<printable-ascii>``)."""
    if not isinstance(secret, str) or not secret:
        raise ValueError("Webhook secret is required.")
    if len(secret) > MAX_CREDENTIAL_LENGTH:
        raise ValueError("Webhook secret exceeds maximum allowed length.")
    if (
        contains_whitespace_or_control(secret)
        or contains_lone_surrogate(secret)
        or not _WEBHOOK_SECRET_RE.fullmatch(secret)
    ):
        raise ValueError(
            "Webhook secret must match whsec_<printable-ascii> without whitespace or controls."
        )
    return secret


# ---------------------------------------------------------------------------
# Multi-pass O(N) escape decoder with exact original-offset span mapping
# ---------------------------------------------------------------------------


def _is_valid_percent_at(s: str, i: int) -> bool:
    return (
        i + 2 < len(s)
        and s[i] == "%"
        and _is_hex_code(ord(s[i + 1]))
        and _is_hex_code(ord(s[i + 2]))
    )


def _is_n_hex_at(s: str, start: int, count: int) -> bool:
    if start + count > len(s):
        return False
    for k in range(start, start + count):
        if not _is_hex_code(ord(s[k])):
            return False
    return True


def _parse_braced_unicode(s: str, brace_idx: int) -> tuple[int, int] | None:
    """Parse ``{000...HEX}`` with unbounded leading zeros and <= 6 significant hex digits (<= 0x10FFFF)."""
    length = len(s)
    if brace_idx >= length or s[brace_idx] != "{":
        return None
    p = brace_idx + 1
    saw_zero = False
    while p < length and s[p] == "0":
        saw_zero = True
        p += 1
    sig_start = p
    sig_digits = 0
    while p < length and sig_digits < 6 and _is_hex_code(ord(s[p])):
        p += 1
        sig_digits += 1
    if (not saw_zero and sig_digits == 0) or p >= length or s[p] != "}":
        return None
    cp = 0 if sig_digits == 0 else int(s[sig_start:p], 16)
    if cp > 0x10FFFF:
        return None
    return p, cp


def _parse_8hex_unicode(s: str, start: int) -> int | None:
    if not _is_n_hex_at(s, start, 8):
        return None
    cp = int(s[start : start + 8], 16)
    if cp > 0x10FFFF:
        return None
    return cp


def _is_nonquote_escape_target_at(s: str, pos: int) -> bool:
    if pos >= len(s):
        return False
    ch = s[pos]
    return (
        ch == "/"
        or ch in _JSON_CONTROL_ESCAPES
        or (ch in ("x", "X") and _is_n_hex_at(s, pos + 1, 2))
        or (ch == "U" and _parse_8hex_unicode(s, pos + 1) is not None)
        or (
            ch in ("u", "U")
            and (_is_n_hex_at(s, pos + 1, 4) or _parse_braced_unicode(s, pos + 1) is not None)
        )
    )


def _has_decodable_escape(s: str) -> bool:
    length = len(s)
    i = 0
    while i < length:
        ch = s[i]
        if ch == "%" and _is_valid_percent_at(s, i):
            return True
        if ch == "\\":
            run_end = i + 1
            while run_end < length and s[run_end] == "\\":
                run_end += 1
            if run_end < length:
                after = s[run_end]
                if after in ('"', "'"):
                    if (run_end - i) & 1:
                        return True
                    i = run_end + 1
                    continue
                if _is_nonquote_escape_target_at(s, run_end):
                    return True
            i = run_end
            continue
        i += 1
    return False


def _decode_one_mapped_pass(view: _MappedView) -> tuple[_MappedView, bool]:
    s = view.text
    in_starts = view.orig_starts
    in_ends = view.orig_ends
    length = len(s)

    out_chars: list[str] = []
    out_starts: list[int] = []
    out_ends: list[int] = []
    changed = False
    i = 0

    while i < length:
        ch = s[i]

        # 1. Contiguous backslash runs (preserving even runs before quotes verbatim)
        if ch == "\\":
            run_end = i + 1
            while run_end < length and s[run_end] == "\\":
                run_end += 1
            run_len = run_end - i
            after = s[run_end] if run_end < length else ""
            if after in ('"', "'"):
                if run_len & 1:
                    pairs = run_len // 2
                    for pair_idx in range(pairs):
                        p0 = i + (2 * pair_idx)
                        out_chars.append("\\")
                        out_starts.append(in_starts[p0])
                        out_ends.append(in_ends[p0 + 1])
                    out_chars.append(after)
                    out_starts.append(in_starts[run_end - 1])
                    out_ends.append(in_ends[run_end])
                    changed = True
                    i = run_end + 1
                    continue
                for j in range(i, run_end):
                    out_chars.append("\\")
                    out_starts.append(in_starts[j])
                    out_ends.append(in_ends[j])
                i = run_end
                continue
            if run_len >= 2:
                if _is_nonquote_escape_target_at(s, run_end):
                    pairs = run_len // 2
                    for pair_idx in range(pairs):
                        p0 = i + (2 * pair_idx)
                        out_chars.append("\\")
                        out_starts.append(in_starts[p0])
                        out_ends.append(in_ends[p0 + 1])
                    changed = True
                    i = i + (2 * pairs)
                    continue
                for j in range(i, run_end):
                    out_chars.append("\\")
                    out_starts.append(in_starts[j])
                    out_ends.append(in_ends[j])
                i = run_end
                continue

        # 2. Braced Unicode escape \u{000...HEX}
        if ch == "\\" and i + 1 < length and s[i + 1] in ("u", "U"):
            braced = _parse_braced_unicode(s, i + 2)
            if braced is not None:
                close_brace, cp = braced
                emitted = "\ufffd" if (cp > 0x10FFFF or 0xD800 <= cp <= 0xDFFF) else chr(cp)
                out_chars.append(emitted)
                out_starts.append(in_starts[i])
                out_ends.append(in_ends[close_brace])
                changed = True
                i = close_brace + 1
                continue

        # 3a. 8-hex Unicode escape \UXXXXXXXX (decoded BEFORE 4-hex \uXXXX)
        if ch == "\\" and i + 1 < length and s[i + 1] == "U":
            cp8 = _parse_8hex_unicode(s, i + 2)
            if cp8 is not None:
                emitted = "\ufffd" if (0xD800 <= cp8 <= 0xDFFF) else chr(cp8)
                out_chars.append(emitted)
                out_starts.append(in_starts[i])
                out_ends.append(in_ends[i + 9])
                changed = True
                i += 10
                continue

        # 3b. 4-hex Unicode escape \uXXXX (with surrogate pair combining)
        if ch == "\\" and i + 1 < length and s[i + 1] in ("u", "U") and _is_n_hex_at(s, i + 2, 4):
            code_unit = int(s[i + 2 : i + 6], 16)
            if (
                0xD800 <= code_unit <= 0xDBFF
                and i + 11 < length
                and s[i + 6] == "\\"
                and s[i + 7] in ("u", "U")
                and _is_n_hex_at(s, i + 8, 4)
            ):
                low_unit = int(s[i + 8 : i + 12], 16)
                if 0xDC00 <= low_unit <= 0xDFFF:
                    combined = 0x10000 + ((code_unit - 0xD800) << 10) + (low_unit - 0xDC00)
                    out_chars.append(chr(combined))
                    out_starts.append(in_starts[i])
                    out_ends.append(in_ends[i + 11])
                    changed = True
                    i += 12
                    continue
            emitted = "\ufffd" if (0xD800 <= code_unit <= 0xDFFF) else chr(code_unit)
            out_chars.append(emitted)
            out_starts.append(in_starts[i])
            out_ends.append(in_ends[i + 5])
            changed = True
            i += 6
            continue

        # 4. 2-hex escape \xXX
        if ch == "\\" and i + 1 < length and s[i + 1] in ("x", "X") and _is_n_hex_at(s, i + 2, 2):
            cp = int(s[i + 2 : i + 4], 16)
            out_chars.append(chr(cp))
            out_starts.append(in_starts[i])
            out_ends.append(in_ends[i + 3])
            changed = True
            i += 4
            continue

        # 5. JSON escaped slash \/, escaped quotes, and single-char control escapes
        if ch == "\\" and i + 1 < length:
            nxt = s[i + 1]
            if nxt in ("/", '"', "'"):
                out_chars.append(nxt)
                out_starts.append(in_starts[i])
                out_ends.append(in_ends[i + 1])
                changed = True
                i += 2
                continue
            ctrl_mapped = _JSON_CONTROL_ESCAPES.get(nxt)
            if ctrl_mapped is not None:
                out_chars.append(ctrl_mapped)
                out_starts.append(in_starts[i])
                out_ends.append(in_ends[i + 1])
                changed = True
                i += 2
                continue

        # 6. Percent-encoding %XX (single ASCII byte or contiguous UTF-8 byte sequence)
        if ch == "%" and _is_valid_percent_at(s, i):
            byte_val = (_hex_value(s[i + 1]) << 4) | _hex_value(s[i + 2])
            if byte_val < 0x80:
                out_chars.append(chr(byte_val))
                out_starts.append(in_starts[i])
                out_ends.append(in_ends[i + 2])
                changed = True
                i += 3
            else:
                run_start = i
                raw_bytes = bytearray()
                while i < length and _is_valid_percent_at(s, i):
                    b = (_hex_value(s[i + 1]) << 4) | _hex_value(s[i + 2])
                    if b < 0x80:
                        break
                    raw_bytes.append(b)
                    i += 3
                decoded_run = bytes(raw_bytes).decode("utf-8", errors="replace")
                span_s = in_starts[run_start]
                span_e = in_ends[i - 1]
                for dec_ch in decoded_run:
                    out_chars.append(dec_ch)
                    out_starts.append(span_s)
                    out_ends.append(span_e)
                changed = True
            continue

        out_chars.append(ch)
        out_starts.append(in_starts[i])
        out_ends.append(in_ends[i])
        i += 1

    return _MappedView("".join(out_chars), out_starts, out_ends), changed


def _append_bounded_decode_chain(
    start_view: _MappedView,
    out_views: list[_MappedView],
    seen_texts: set[str],
) -> bool:
    if "\\" not in start_view.text and "%" not in start_view.text:
        return False
    current = start_view
    for _ in range(MAX_DECODE_PASSES):
        if not _has_decodable_escape(current.text):
            return False
        nxt, changed = _decode_one_mapped_pass(current)
        if not changed or nxt.text == current.text:
            return False
        if nxt.text not in seen_texts:
            seen_texts.add(nxt.text)
            out_views.append(nxt)
        current = nxt
    if _has_decodable_escape(current.text):
        probe, probe_changed = _decode_one_mapped_pass(current)
        if probe_changed and probe.text != current.text:
            return True
    return False


def _build_mapped_views(
    text: str,
    *,
    include_control_views: bool = True,
) -> tuple[list[_MappedView], bool]:
    """Build raw + up to MAX_DECODE_PASSES mapped views + 4 control-stripped views; flag >6-pass evasion."""
    length = len(text)
    initial = _MappedView(text, list(range(length)), list(range(1, length + 1)))
    base_views: list[_MappedView] = [initial]
    seen_base: set[str] = {text}

    if _append_bounded_decode_chain(initial, base_views, seen_base):
        return base_views, True

    if not include_control_views:
        return base_views, False

    all_views: list[_MappedView] = list(base_views)
    seen_all: set[str] = set(seen_base)

    def _push_derived(candidate: _MappedView | None) -> bool:
        if candidate is None or not candidate.text or candidate.text in seen_all:
            return False
        seen_all.add(candidate.text)
        all_views.append(candidate)
        return _append_bounded_decode_chain(candidate, all_views, seen_all)

    for base in base_views:
        has_ansi, has_other_ctrl = _inspect_ctrl_kinds(base.text)
        if has_ansi:
            ansi_v1, saw_two_ansi = _build_ansi_only_stripped_view(base, two_byte_mode="all")
            if _push_derived(ansi_v1):
                return all_views, True
            if has_other_ctrl and ansi_v1 is not None:
                if _push_derived(_build_single_char_control_stripped_view(ansi_v1)):
                    return all_views, True
            if saw_two_ansi:
                for mode in ("non_alpha", "non_alnum", "none"):
                    ansi_alt, _ = _build_ansi_only_stripped_view(base, two_byte_mode=mode)
                    if _push_derived(ansi_alt):
                        return all_views, True
                    if has_other_ctrl and ansi_alt is not None:
                        if _push_derived(_build_single_char_control_stripped_view(ansi_alt)):
                            return all_views, True
            if "\x1b_" in base.text:
                ansi_no_apc, saw_two_no_apc = _build_ansi_only_stripped_view(
                    base, two_byte_mode="all", skip_apc=True
                )
                if _push_derived(ansi_no_apc):
                    return all_views, True
                if has_other_ctrl and ansi_no_apc is not None:
                    if _push_derived(_build_single_char_control_stripped_view(ansi_no_apc)):
                        return all_views, True
                if saw_two_ansi or saw_two_no_apc:
                    for mode in ("non_alpha", "non_alnum", "none"):
                        ansi_no_apc_alt, _ = _build_ansi_only_stripped_view(
                            base, two_byte_mode=mode, skip_apc=True
                        )
                        if _push_derived(ansi_no_apc_alt):
                            return all_views, True
                        if has_other_ctrl and ansi_no_apc_alt is not None:
                            if _push_derived(_build_single_char_control_stripped_view(ansi_no_apc_alt)):
                                return all_views, True
            if _push_derived(_build_bare_control_stripped_view(base)):
                return all_views, True
            if _has_csi_or_nf_esc(base.text):
                if _push_derived(_build_csi_nf_bare_esc_view(base)):
                    return all_views, True
            if _push_derived(_build_single_char_control_stripped_view(base)):
                return all_views, True
        elif has_other_ctrl:
            if _push_derived(_build_single_char_control_stripped_view(base)):
                return all_views, True

    return all_views, False


def decode_escaped_variants(text: str) -> tuple[str, ...]:
    """Return bounded multi-pass escape-decoded text variants (raw + up to 6 passes)."""
    if not isinstance(text, str) or not text:
        return ()
    views, _ = _build_mapped_views(text, include_control_views=False)
    return tuple(v.text for v in views)


# ---------------------------------------------------------------------------
# O(N) Aho-Corasick explicit secret matcher
# ---------------------------------------------------------------------------


class _AhoCorasickMatcher:
    """Linear-time multi-pattern matcher for expanded explicit caller secrets."""

    __slots__ = ("_next", "_fail", "_max_len")

    def __init__(self, patterns: Sequence[str]) -> None:
        self._next: list[dict[str, int]] = [{}]
        self._fail: list[int] = [0]
        self._max_len: list[int] = [0]

        for pattern in patterns:
            if not pattern:
                continue
            state = 0
            for ch in pattern:
                nxt = self._next[state].get(ch)
                if nxt is None:
                    nxt = len(self._next)
                    self._next[state][ch] = nxt
                    self._next.append({})
                    self._fail.append(0)
                    self._max_len.append(0)
                state = nxt
            if len(pattern) > self._max_len[state]:
                self._max_len[state] = len(pattern)

        queue: deque[int] = deque()
        for child in self._next[0].values():
            self._fail[child] = 0
            queue.append(child)

        while queue:
            current = queue.popleft()
            cur_fail = self._fail[current]
            for ch, child in self._next[current].items():
                f = cur_fail
                while f != 0 and ch not in self._next[f]:
                    f = self._fail[f]
                fail_target = self._next[f].get(ch, 0)
                self._fail[child] = fail_target
                if self._max_len[fail_target] > self._max_len[child]:
                    self._max_len[child] = self._max_len[fail_target]
                queue.append(child)

    def collect_spans(self, view: _MappedView, out_spans: list[tuple[int, int]]) -> None:
        if len(self._next) <= 1:
            return
        s = view.text
        os_ = view.orig_starts
        oe_ = view.orig_ends
        next_table = self._next
        fail_table = self._fail
        max_len_table = self._max_len
        state = 0
        for i, ch in enumerate(s):
            while state != 0 and ch not in next_table[state]:
                state = fail_table[state]
            state = next_table[state].get(ch, 0)
            match_len = max_len_table[state]
            if match_len > 0:
                start_idx = i - match_len + 1
                out_spans.append((os_[start_idx], oe_[i]))


def _expand_explicit_secrets(secrets: Sequence[str]) -> list[str]:
    variants: set[str] = set()

    def _add(candidate: str | None) -> None:
        if not candidate or len(candidate) < MIN_EXPLICIT_SECRET_LENGTH:
            return
        if not candidate.strip():
            return
        if candidate.upper() in _REDACTED_UPPER:
            return
        variants.add(candidate)

    def _expand_one(base: str) -> None:
        if len(base) < MIN_EXPLICIT_SECRET_LENGTH or not base.strip() or base.upper() in _REDACTED_UPPER:
            return
        _add(base)
        if not contains_lone_surrogate(base):
            try:
                json_utf8 = json.dumps(base, ensure_ascii=False)[1:-1]
                _add(json_utf8)
                if "/" in json_utf8:
                    _add(json_utf8.replace("/", "\\/"))
            except (TypeError, ValueError):
                pass
            try:
                json_ascii = json.dumps(base, ensure_ascii=True)[1:-1]
                _add(json_ascii)
            except (TypeError, ValueError):
                pass
        if "/" in base:
            _add(base.replace("/", "\\/"))
        if not contains_lone_surrogate(base):
            try:
                pct = quote(base, safe="")
                _add(pct)
                _add(pct.lower())
                _add(quote(pct, safe=""))
            except UnicodeEncodeError:
                pass

    def _expand_with_trim(candidate: str) -> None:
        _expand_one(candidate)
        trimmed = candidate.strip()
        if trimmed != candidate:
            _expand_one(trimmed)

    for item in secrets:
        if not isinstance(item, str) or not item:
            continue
        _expand_with_trim(item)
        if "\r" in item or "\n" in item:
            lf = item.replace("\r\n", "\n").replace("\r", "\n")
            if lf != item:
                _expand_with_trim(lf)
            crlf = lf.replace("\n", "\r\n")
            if crlf != item and crlf != lf:
                _expand_with_trim(crlf)
            cr = lf.replace("\n", "\r")
            if cr != item and cr != lf:
                _expand_with_trim(cr)
            one_space = lf.replace("\n", " ")
            _expand_with_trim(one_space)
            two_space = lf.replace("\n", "  ")
            _expand_with_trim(two_space)
            scrubbed_lf = scrub_control_chars(lf)
            if scrubbed_lf != lf:
                _expand_with_trim(scrubbed_lf)
        if contains_control_char(item) or contains_lone_surrogate(item):
            scrubbed = scrub_control_chars(item)
            if scrubbed and scrubbed != item:
                _expand_with_trim(scrubbed)

    return list(variants)


# ---------------------------------------------------------------------------
# Linear-time span scanners (executed uniformly over EVERY mapped view)
# ---------------------------------------------------------------------------


def _has_left_boundary(
    s: str,
    os_: list[int],
    oe_: list[int],
    i: int,
    *,
    allow_underscore: bool = True,
) -> bool:
    """Return True if ``s[i]`` starts on a token boundary (including across a stripped control/ANSI gap)."""
    if i == 0:
        return True
    if os_[i] > oe_[i - 1]:
        return True
    prev_code = ord(s[i - 1])
    if _is_ascii_alnum(prev_code):
        return False
    if not allow_underscore and prev_code == 0x5F:
        return False
    return True


def _is_credential_body_char(ch: str) -> bool:
    code = ord(ch)
    if code <= 0x20 or code >= 0x7F:
        return False
    return ch not in _CREDENTIAL_DELIMITERS


def _is_basic_token_char(code: int) -> bool:
    return (
        _is_ascii_alnum(code)
        or code in (0x2B, 0x2F, 0x3D, 0x3A, 0x2D, 0x5F)
    )


def _is_redacted_placeholder_token(token: str) -> bool:
    return token == REDACTED or token == f"{REDACTED}."


def _is_auth_prose_word(token: str) -> bool:
    if not token or not token.isascii() or not token.isalpha():
        return False
    if token.islower() or token.istitle() or token.isupper():
        return token.lower() in _AUTH_PROSE_STOPWORDS
    return False


def _looks_like_bearer_token(token: str) -> bool:
    if len(token) < 4 or _is_redacted_placeholder_token(token) or _is_auth_prose_word(token):
        return False
    if len(token) >= 6:
        return True
    return any(not _is_ascii_lower(ord(ch)) for ch in token)


def _looks_like_basic_token(token: str) -> bool:
    if len(token) < 4 or _is_redacted_placeholder_token(token) or _is_auth_prose_word(token):
        return False
    has_upper = False
    has_lower = False
    has_special = False
    for ch in token:
        code = ord(ch)
        if _is_ascii_upper(code):
            has_upper = True
        elif _is_ascii_lower(code):
            has_lower = True
        elif _is_ascii_digit(code) or code in (0x2B, 0x2F, 0x3D, 0x3A, 0x2D, 0x5F):
            has_special = True
        else:
            return False
    if len(token) >= 8:
        return True
    return (has_upper and has_lower) or has_special


def _match_auth_scheme_at(s: str, offset: int) -> tuple[str, int] | None:
    if offset + 5 > len(s):
        return None
    c0 = s[offset]
    c1 = s[offset + 1]
    if c0 in ("b", "B"):
        if c1 in ("e", "E") and _starts_with_ascii_ci(s, offset, "bearer"):
            return ("bearer", 6)
        if c1 in ("a", "A") and _starts_with_ascii_ci(s, offset, "basic"):
            return ("basic", 5)
        return None
    if c0 in ("t", "T"):
        if c1 in ("o", "O") and _starts_with_ascii_ci(s, offset, "token"):
            return ("token", 5)
        return None
    if c0 in ("h", "H"):
        if c1 in ("m", "M") and _starts_with_ascii_ci(s, offset, "hmac-sha256"):
            return ("hmac", 11)
        return None
    return None


def _is_adjacent_auth_scheme(s: str, pos: int, length: int) -> bool:
    matched = _match_auth_scheme_at(s, pos)
    if matched is None:
        return False
    after = pos + matched[1]
    if after >= length:
        return True
    ch = s[after]
    return ch in _AUTH_SEPARATORS or ch == ":" or not _is_credential_body_char(ch)


def _is_string_literal_prefix_before(s: str, prev_idx: int) -> bool:
    if prev_idx < 0:
        return False
    c1 = s[prev_idx].lower()
    if c1 not in ("b", "r", "f", "u"):
        return False
    if prev_idx == 0 or (not _is_ascii_alnum(ord(s[prev_idx - 1])) and s[prev_idx - 1] != "_"):
        return True
    c0 = s[prev_idx - 1].lower()
    if (c0 == "r" and c1 in ("b", "f")) or (c0 in ("b", "f") and c1 == "r"):
        if prev_idx == 1 or (not _is_ascii_alnum(ord(s[prev_idx - 2])) and s[prev_idx - 2] != "_"):
            return True
    return False


def _is_english_apostrophe_at(
    s: str,
    prev_idx: int,
    quote_idx: int,
    is_squote_open_at_level: bool,
) -> bool:
    """Exempt strict 1-2 letter English contractions and plural possessives (``users'``)."""
    length = len(s)
    if prev_idx < 0 or quote_idx >= length or s[quote_idx] != "'":
        return False
    if quote_idx + 1 < length and _is_adjacent_auth_scheme(s, quote_idx + 1, length):
        return False
    if (
        quote_idx + 1 < length
        and _is_ascii_alpha(ord(s[prev_idx]))
        and _is_ascii_alpha(ord(s[quote_idx + 1]))
    ):
        if _is_string_literal_prefix_before(s, prev_idx):
            return False
        tail_end = quote_idx + 1
        while tail_end < length and tail_end - (quote_idx + 1) < 3 and _is_ascii_alpha(ord(s[tail_end])):
            tail_end += 1
        if tail_end < length and _is_ascii_alnum(ord(s[tail_end])):
            return False
        tail = s[quote_idx + 1 : tail_end].lower()
        return tail in _ENGLISH_CONTRACTION_TAILS
    if (
        not is_squote_open_at_level
        and prev_idx >= 1
        and _is_ascii_alpha(ord(s[prev_idx - 1]))
        and s[prev_idx] in ("s", "S")
        and (quote_idx + 1 >= length or not _is_ascii_alnum(ord(s[quote_idx + 1])))
    ):
        return True
    return False


class _QuoteParityTracker:
    """Scoped O(N) quote-nesting stack keyed by exact raw escape span length."""

    __slots__ = ("_stack", "_cursor")

    def __init__(self) -> None:
        self._stack: list[tuple[str, int]] = []
        self._cursor = 0

    def _find_index(self, q: str, key: int) -> int:
        for idx in range(len(self._stack) - 1, -1, -1):
            fq, fkey = self._stack[idx]
            if fq == q and fkey == key:
                return idx
        return -1

    def _toggle(self, q: str, key: int) -> None:
        idx = self._find_index(q, key)
        if idx != -1:
            del self._stack[idx:]
        else:
            self._stack.append((q, key))

    def is_open(self, q: str, key: int) -> bool:
        if q not in ('"', "'"):
            return False
        return self._find_index(q, key) != -1

    def advance_to(self, view: _MappedView, raw_text: str, target: int) -> None:
        s = view.text
        os_ = view.orig_starts
        oe_ = view.orig_ends
        length = len(s)
        limit = target if target < length else length

        while self._cursor < limit:
            idx = self._cursor
            ch = s[idx]
            orig_span_len = oe_[idx] - os_[idx]

            # Raw-only newline reset: raw LF/CR (even if scrubbed to ' ') resets parity,
            # while decoded escapes (\n / \r / %0a, orig_span_len >= 2) do NOT.
            if orig_span_len == 1 and raw_text[os_[idx]] in ("\n", "\r"):
                self._stack.clear()
                self._cursor += 1
                continue

            if ch == "\\":
                bs_end = idx + 1
                while bs_end < limit and s[bs_end] == "\\":
                    bs_end += 1
                bs = bs_end - idx
                if bs_end < limit and s[bs_end] in ('"', "'"):
                    q = s[bs_end]
                    if (bs & 1) == 0:
                        q_raw_len = oe_[bs_end] - os_[bs_end]
                        if not (
                            q == "'"
                            and _is_english_apostrophe_at(s, idx - 1, bs_end, self.is_open("'", q_raw_len))
                        ):
                            self._toggle(q, q_raw_len)
                    elif bs == 1:
                        single_key = oe_[bs_end] - os_[idx]
                        if not (
                            q == "'"
                            and _is_english_apostrophe_at(s, idx - 1, bs_end, self.is_open("'", single_key))
                        ):
                            self._toggle(q, single_key)
                    else:
                        full_key = oe_[bs_end] - os_[idx]
                        full_idx = self._find_index(q, full_key)
                        after_char = s[bs_end + 1] if bs_end + 1 < length else ""
                        if full_idx != -1:
                            del self._stack[full_idx:]
                        else:
                            closed_outer = False
                            if bs_end + 1 >= length or after_char in _AFTER_STRING_CLOSING_CHARS:
                                raw_bs = full_key - 1
                                for stack_idx in range(len(self._stack) - 1, -1, -1):
                                    fq, open_k = self._stack[stack_idx]
                                    if fq == q and open_k >= 2:
                                        q_bs = open_k - 1
                                        if raw_bs >= q_bs and (raw_bs - q_bs) % (2 * open_k) == 0:
                                            del self._stack[stack_idx:]
                                            closed_outer = True
                                            break
                            if not closed_outer and not (
                                q == "'"
                                and _is_english_apostrophe_at(s, idx - 1, bs_end, False)
                            ):
                                self._stack.append((q, full_key))
                    self._cursor = bs_end + 1
                    continue
                self._cursor = bs_end
                continue

            if ch in ('"', "'"):
                if not (
                    ch == "'"
                    and _is_english_apostrophe_at(s, idx - 1, idx, self.is_open("'", orig_span_len))
                ):
                    self._toggle(ch, orig_span_len)
            self._cursor += 1


def _is_rfc9110_challenge_param_at(
    scheme: str,
    view: _MappedView,
    tok_start: int,
    core_end: int,
    tok_end: int,
    parity: _QuoteParityTracker,
) -> bool:
    """Strict RFC 9110 challenge parameter guard restricted ONLY to ``basic`` and ``bearer``."""
    if scheme not in ("basic", "bearer"):
        return False

    s = view.text
    os_ = view.orig_starts
    oe_ = view.orig_ends
    length = len(s)

    limit = min(core_end, tok_start + _MAX_CHALLENGE_PARAM_LEN + 1)
    eq_idx = s.find("=", tok_start, limit)
    if eq_idx <= tok_start:
        return False
    if eq_idx + 1 < length and s[eq_idx + 1] == "=":
        return False
    if s[tok_start:eq_idx].lower() not in CHALLENGE_PARAM_NAMES:
        return False

    # Unquoted challenge parameter value: MUST be strictly RFC 9110 §5.6.2 tchar.
    if eq_idx + 1 < core_end:
        if core_end != tok_end:
            return False
        val_len = core_end - (eq_idx + 1)
        if val_len <= 0 or val_len > _MAX_CHALLENGE_VALUE_LEN:
            return False
        for k in range(eq_idx + 1, core_end):
            if not _is_rfc9110_tchar(s[k]):
                return False
        return True

    if core_end >= length:
        return False
    ch = s[core_end]

    escaped_quote = False
    esc_bs_count = 0
    open_key = 0
    single_esc_key = 0
    quote_char = ""
    val_start = -1

    if ch == "\\":
        bs_limit = min(length, core_end + 32)
        bs_end = core_end + 1
        while bs_end < bs_limit and s[bs_end] == "\\":
            bs_end += 1
        esc_bs_count = bs_end - core_end
        if (esc_bs_count & 1) == 1 and bs_end < length and s[bs_end] in ('"', "'"):
            quote_char = s[bs_end]
            escaped_quote = True
            open_key = oe_[bs_end] - os_[core_end]
            single_esc_key = oe_[bs_end] - os_[bs_end - 1]
            if parity.is_open(quote_char, open_key):
                return False
            val_start = bs_end + 1
        else:
            return False
    elif ch in ('"', "'"):
        quote_char = ch
        open_key = oe_[core_end] - os_[core_end]
        if parity.is_open(quote_char, open_key):
            return False
        val_start = core_end + 1
    else:
        return False

    if val_start >= length or s[val_start] in _CHALLENGE_VALUE_BAD_START:
        return False

    scan_limit = min(length, val_start + _MAX_CHALLENGE_VALUE_LEN)
    p = val_start
    found_close = -1
    after_close = -1

    while p < scan_limit:
        c = s[p]
        code = ord(c)
        if code <= 0x1F or code >= 0x7F or c in ("{", "}", "[", "]"):
            return False
        if escaped_quote:
            if c == quote_char:
                return False
            if c == "\\":
                r_limit = min(length, p + 32)
                r_end = p + 1
                while r_end < r_limit and s[r_end] == "\\":
                    r_end += 1
                r_len = r_end - p
                if r_end < length and s[r_end] == quote_char:
                    if (r_len & 1) == 0:
                        return False
                    cand_full_key = oe_[r_end] - os_[p]
                    cand_single_key = oe_[r_end] - os_[r_end - 1]
                    if esc_bs_count == 1 and r_len >= 1 and cand_single_key == single_esc_key:
                        found_close = p
                        after_close = r_end + 1
                        break
                    if r_len == esc_bs_count and cand_full_key == open_key:
                        found_close = p
                        after_close = r_end + 1
                        break
                    if r_len < esc_bs_count:
                        return False
                    p = r_end + 1
                    continue
                p = r_end + (1 if ((r_len & 1) == 1 and r_end < length) else 0)
                continue
        elif open_key >= 2:
            if c == quote_char:
                close_key = oe_[p] - os_[p]
                if close_key == open_key or (close_key > open_key and ((close_key - open_key) & 1) == 0):
                    found_close = p
                    after_close = p + 1
                    break
                return False
            if c == "\\":
                if p + 1 < length:
                    p += 2
                    continue
                return False
        else:
            if c == "\\":
                if p + 1 < length:
                    p += 2
                    continue
                return False
            if c == quote_char:
                close_key = oe_[p] - os_[p]
                if close_key != open_key:
                    return False
                found_close = p
                after_close = p + 1
                break
        p += 1

    if found_close <= val_start:
        return False
    if after_close < length and s[after_close] not in _CHALLENGE_AFTER_CLOSE_OK:
        if not ((escaped_quote or open_key >= 2) and s[after_close] == "\\"):
            return False
    return True


def _collect_auth_scheme_spans(
    view: _MappedView,
    raw_text: str,
    out_spans: list[tuple[int, int]],
) -> None:
    """Scan ``HMAC-SHA256``, ``Bearer``, ``Basic``, and ``Token`` credentials in strict O(N) time."""
    s = view.text
    if (
        " " not in s
        and "+" not in s
        and ":" not in s
        and "\t" not in s
        and "\n" not in s
        and "\r" not in s
        and "\x0b" not in s
        and "\x0c" not in s
    ):
        return
    os_ = view.orig_starts
    oe_ = view.orig_ends
    length = len(s)
    i = 0

    parity = _QuoteParityTracker()

    cached_run_start = -1
    cached_run_end = -1
    cached_core_end = -1
    cached_basic_last_bad = -2
    cached_basic_checked_from = -1

    while i < length:
        if s[i] not in _AUTH_SCHEME_FIRST_CHARS:
            i += 1
            continue
        if not _has_left_boundary(s, os_, oe_, i, allow_underscore=False):
            i += 1
            continue

        matched = _match_auth_scheme_at(s, i)
        if matched is None:
            i += 1
            continue
        scheme, scheme_len = matched

        ws_start = i + scheme_len
        ws_end = ws_start
        saw_colon = False
        while ws_end < length:
            ch_sep = s[ws_end]
            if ch_sep in _AUTH_SEPARATORS:
                ws_end += 1
            elif ch_sep == ":" and not saw_colon:
                saw_colon = True
                ws_end += 1
            else:
                break

        if ws_end == ws_start or ws_end >= length:
            i = max(ws_end, i + 1)
            continue

        quoted = s[ws_end] in ('"', "'")
        inner_start = ws_end + 1 if quoted else ws_end
        if inner_start >= length:
            i = max(ws_end, i + 1)
            continue

        if _is_adjacent_auth_scheme(s, inner_start, length):
            i = inner_start
            continue

        if not quoted and cached_run_start <= inner_start < cached_run_end:
            tok_end = cached_run_end
            core_end = cached_core_end
        else:
            tok_end = inner_start
            while tok_end < length:
                if quoted and s[tok_end] == s[ws_end]:
                    break
                if s.startswith(REDACTED, tok_end):
                    tok_end += len(REDACTED)
                elif _is_credential_body_char(s[tok_end]):
                    tok_end += 1
                elif s[tok_end] == "\\" and tok_end + 1 < length and s[tok_end + 1] == "/":
                    tok_end += 2
                else:
                    break

            core_end = tok_end
            if (
                quoted
                or tok_end == length
                or _is_ascii_space(ord(s[tok_end]))
                or s[tok_end] in _CREDENTIAL_DELIMITERS
            ):
                while core_end > inner_start and s[core_end - 1] == ".":
                    core_end -= 1

            if not quoted:
                cached_run_start = inner_start
                cached_run_end = tok_end
                cached_core_end = core_end
                cached_basic_last_bad = -2
                cached_basic_checked_from = core_end

        if core_end > inner_start:
            if not quoted:
                parity.advance_to(view, raw_text, i)
                if _is_rfc9110_challenge_param_at(scheme, view, inner_start, core_end, tok_end, parity):
                    i = max(ws_end, i + 1)
                    continue

            if scheme == "basic":
                if not quoted:
                    if cached_basic_last_bad == -2:
                        found_bad = -1
                        for idx in range(core_end - 1, inner_start - 1, -1):
                            if not _is_basic_token_char(ord(s[idx])):
                                found_bad = idx
                                break
                        cached_basic_last_bad = found_bad
                        cached_basic_checked_from = inner_start if found_bad == -1 else found_bad
                    elif cached_basic_last_bad == -1 and inner_start < cached_basic_checked_from:
                        for idx in range(cached_basic_checked_from - 1, inner_start - 1, -1):
                            if not _is_basic_token_char(ord(s[idx])):
                                cached_basic_last_bad = idx
                                break
                        cached_basic_checked_from = inner_start
                    if cached_basic_last_bad >= inner_start:
                        i = max(ws_end, i + 1)
                        continue
                should_redact = _looks_like_basic_token(s[inner_start:core_end])
            elif scheme == "hmac":
                token = s[inner_start:core_end]
                should_redact = (
                    not _is_redacted_placeholder_token(token)
                    and not _is_auth_prose_word(token)
                    and (":" in token or len(token) >= 6)
                )
            else:
                should_redact = _looks_like_bearer_token(s[inner_start:core_end])

            if should_redact:
                out_spans.append((os_[inner_start], oe_[core_end - 1]))
                i = (
                    tok_end + 1
                    if (quoted and tok_end < length and s[tok_end] == s[ws_end])
                    else tok_end
                )
                continue

        i = inner_start if quoted else max(ws_end, i + 1)


def _collect_v1_hex_spans(view: _MappedView, out_spans: list[tuple[int, int]]) -> None:
    """Scan ``v1=<16+ hex>`` and quoted/truncated/glued ``v1=`` signatures in O(N) time."""
    s = view.text
    length = len(s)
    if length < 19 or ("1" not in s):
        return
    os_ = view.orig_starts
    oe_ = view.orig_ends

    i = 0
    while i <= length - 3:
        c0 = s[i]
        if c0 not in ("v", "V") or s[i + 1] != "1":
            i += 1
            continue
        if not _has_left_boundary(s, os_, oe_, i, allow_underscore=True):
            i += 1
            continue
        p = i + 2
        if i > 0 and s[i - 1] in ('"', "'") and p < length and s[p] == s[i - 1]:
            p += 1
        while p < length and s[p] in _V1_WHITESPACE:
            p += 1
        if p >= length or s[p] not in ("=", ":"):
            i += 2
            continue
        p += 1
        while p < length and s[p] in _V1_WHITESPACE:
            p += 1
        quoted = p < length and s[p] in ('"', "'")
        quote_char = s[p] if quoted else ""
        if quoted:
            p += 1
        hex_start = p
        while p < length and _is_hex_code(ord(s[p])):
            p += 1
        hex_len = p - hex_start
        right_ok = (
            p == length
            or (quoted and s[p] == quote_char)
            or not _is_ascii_alnum(ord(s[p]))
        )
        if hex_len >= 64 or (hex_len >= 16 and right_ok):
            out_spans.append((os_[hex_start], oe_[p - 1]))
            i = p + 1 if (quoted and p < length and s[p] == quote_char) else p
        else:
            i = hex_start if quoted else max(p, i + 2)


def _match_prefix_at(text: str, offset: int) -> str | None:
    if offset + 4 > len(text):
        return None
    c0 = text[offset]
    c1 = text[offset + 1]
    if c0 in ("p", "P"):
        if c1 not in ("k", "K") or text[offset + 2] != "_":
            return None
        if _starts_with_ascii_ci(text, offset, "pk_live_"):
            return "pk_live_"
        if _starts_with_ascii_ci(text, offset, "pk_test_"):
            return "pk_test_"
        return None
    if c0 in ("r", "R"):
        if c1 not in ("k", "K", "s", "S") or text[offset + 2] != "_":
            return None
        if _starts_with_ascii_ci(text, offset, "rk_live_"):
            return "rk_live_"
        if _starts_with_ascii_ci(text, offset, "rk_test_"):
            return "rk_test_"
        if _starts_with_ascii_ci(text, offset, "rs_live_"):
            return "rs_live_"
        if _starts_with_ascii_ci(text, offset, "rs_test_"):
            return "rs_test_"
        return None
    if c0 in ("s", "S"):
        if c1 not in ("k", "K") or text[offset + 2] != "_":
            return None
        if _starts_with_ascii_ci(text, offset, "sk_live_"):
            return "sk_live_"
        if _starts_with_ascii_ci(text, offset, "sk_test_"):
            return "sk_test_"
        return None
    if c0 in ("w", "W"):
        if c1 in ("h", "H") and _starts_with_ascii_ci(text, offset, "whsec_"):
            return "whsec_"
        if c1 in ("g", "G") and _starts_with_ascii_ci(text, offset, "wgt_"):
            return "wgt_"
        return None
    return None


_CREDENTIAL_PREFIX_SEARCH_RE = re.compile(
    r"pk_|rk_|rs_|sk_|whsec_|wgt_", re.IGNORECASE | re.ASCII
)


def _collect_credential_prefix_spans(view: _MappedView, out_spans: list[tuple[int, int]]) -> None:
    """Scan Paymos credential prefixes including ``#``, ``!``, ``@``, ``$`` and literal ``%XX`` in O(N) time."""
    s = view.text
    length = len(s)
    if length < 5 or ("_" not in s):
        return
    os_ = view.orig_starts
    oe_ = view.orig_ends
    search = _CREDENTIAL_PREFIX_SEARCH_RE.search

    pos = 0
    while pos < length:
        m = search(s, pos)
        if m is None:
            return
        i = m.start()
        if not _has_left_boundary(s, os_, oe_, i, allow_underscore=True):
            pos = i + 1
            continue
        matched_prefix = _match_prefix_at(s, i)
        if matched_prefix is None:
            pos = i + 1
            continue

        body_start = i + len(matched_prefix)
        body_end = body_start
        while body_end < length:
            ch = s[body_end]
            if ch == "%":
                if _is_valid_percent_at(s, body_end):
                    decoded_byte = (
                        (_hex_value(s[body_end + 1]) << 4) | _hex_value(s[body_end + 2])
                    )
                    if (
                        decoded_byte <= 0x20
                        or decoded_byte == 0x7F
                        or (decoded_byte < 0x80 and chr(decoded_byte) in _CREDENTIAL_DELIMITERS)
                    ):
                        break
                    body_end += 3
                    continue
                body_end += 1
            elif _is_credential_body_char(ch):
                body_end += 1
            elif ch == "\\" and body_end + 1 < length and s[body_end + 1] == "/":
                body_end += 2
            else:
                break

        core_end = body_end
        if body_end > body_start and (
            body_end == length
            or _is_ascii_space(ord(s[body_end]))
            or s[body_end] in _CREDENTIAL_DELIMITERS
        ):
            trimmed = core_end
            while trimmed > body_start and s[trimmed - 1] == ".":
                trimmed -= 1
            if trimmed > body_start:
                core_end = trimmed

        if core_end > body_start:
            stars_start = core_end
            while stars_start > body_start and s[stars_start - 1] == "*":
                stars_start -= 1
            if stars_start == body_start:
                pos = max(body_end, body_start)
                continue
            out_spans.append((os_[i], oe_[core_end - 1]))
        pos = max(body_end, body_start)


def _merge_spans(spans: list[tuple[int, int]], text_len: int) -> list[tuple[int, int]]:
    valid = [(s, e) for s, e in spans if 0 <= s < e <= text_len]
    if len(valid) <= 1:
        return valid
    valid.sort(key=lambda item: (item[0], item[1]))
    merged: list[tuple[int, int]] = [valid[0]]
    for start, end in valid[1:]:
        last_start, last_end = merged[-1]
        if start <= last_end:
            if end > last_end:
                merged[-1] = (last_start, end)
        else:
            merged.append((start, end))
    return merged


def _apply_spans(text: str, spans: list[tuple[int, int]]) -> str:
    merged = _merge_spans(spans, len(text))
    if not merged:
        return text
    parts: list[str] = []
    cursor = 0
    for start, end in merged:
        if start > cursor:
            parts.append(text[cursor:start])
        parts.append(REDACTED)
        cursor = end
    if cursor < len(text):
        parts.append(text[cursor:])
    return "".join(parts)


def _collect_all_spans_across_views(
    views: list[_MappedView],
    raw_text: str,
    explicit_matcher: _AhoCorasickMatcher | None,
) -> list[tuple[int, int]]:
    spans: list[tuple[int, int]] = []
    for view in views:
        if explicit_matcher is not None:
            explicit_matcher.collect_spans(view, spans)
        _collect_auth_scheme_spans(view, raw_text, spans)
        _collect_v1_hex_spans(view, spans)
        _collect_credential_prefix_spans(view, spans)
    return spans


def redact_secrets(text: str | None, secrets: Sequence[str] = ()) -> str:
    """Redact Paymos credentials, auth schemes, webhook ``v1=`` signatures, and explicit secrets in O(N).

    Collects ALL sensitive spans across raw text, up to 6 escape-decoded passes, and
    4 control-stripped views BEFORE mutating the string. Fails closed to ``[REDACTED]``
    on deeply nested escape evasion (> 6 passes) or any residual sensitive span.
    """
    if not isinstance(text, str) or not text:
        return ""

    expanded = _expand_explicit_secrets(secrets)
    matcher = _AhoCorasickMatcher(expanded) if expanded else None

    views, exceeded_depth = _build_mapped_views(text, include_control_views=True)
    if exceeded_depth:
        return REDACTED

    spans = _collect_all_spans_across_views(views, text, matcher)
    if not spans:
        return text
    result = _apply_spans(text, spans)

    check_views, check_exceeded = _build_mapped_views(result, include_control_views=True)
    if check_exceeded:
        return REDACTED
    residual = _collect_all_spans_across_views(check_views, result, matcher)
    if residual:
        return REDACTED
    return result


def sanitize_for_display(text: str | None, secrets: Sequence[str] = ()) -> str:
    """Redact secrets BEFORE stripping ANSI/controls/surrogates, then re-verify in O(N) time."""
    if not isinstance(text, str) or not text:
        return ""
    first_pass = redact_secrets(text, secrets)
    scrubbed = scrub_control_chars(first_pass).strip()
    if not scrubbed:
        return ""
    return redact_secrets(scrubbed, secrets)


def _compute_safe_slice_cut(sanitized: str, budget: int, *, trim_trailing_space: bool) -> int:
    cut = max(0, min(budget, len(sanitized)))
    marker_len = len(REDACTED)
    search_pos = 0
    while True:
        found = sanitized.find(REDACTED, search_pos)
        if found == -1 or found >= cut:
            break
        if found < cut < found + marker_len:
            cut = found
            break
        search_pos = found + marker_len
    if trim_trailing_space:
        while cut > 0 and sanitized[cut - 1] == " ":
            cut -= 1
    return cut


def redact_and_truncate(
    text: str | None,
    max_len: int,
    secrets: Sequence[str] = (),
    *,
    ellipsis: str = "...",
) -> str:
    """Redact secrets, scrub controls/surrogates, and truncate to ``<= max_len`` safely.

    Sanitizes ``ellipsis`` itself and runs a post-concatenation redaction check so
    combining a truncated prefix with ``ellipsis`` can never leak or synthesize a secret.
    """
    if isinstance(max_len, bool) or not isinstance(max_len, int) or max_len < 0:
        raise ValueError("max_len must be a non-negative integer.")
    if not isinstance(ellipsis, str):
        raise TypeError("ellipsis must be a string.")
    if contains_lone_surrogate(ellipsis):
        raise ValueError("ellipsis must be valid UTF-8 without lone surrogates.")
    if max_len == 0 or not isinstance(text, str) or not text:
        return ""

    sanitized = sanitize_for_display(text, secrets)
    if len(sanitized) <= max_len:
        return sanitized

    scrubbed_ellipsis = sanitize_for_display(ellipsis, secrets)
    ellipsis_was_redacted = (
        redact_secrets(ellipsis, secrets) != ellipsis
        or redact_secrets(scrub_control_chars(ellipsis), secrets) != scrub_control_chars(ellipsis)
    )
    clean_ellipsis = "..." if ellipsis_was_redacted else scrubbed_ellipsis
    eff_ellipsis = clean_ellipsis if len(clean_ellipsis) <= max_len else ""

    cut = _compute_safe_slice_cut(
        sanitized,
        max_len - len(eff_ellipsis),
        trim_trailing_space=bool(eff_ellipsis),
    )
    combined = sanitized[:cut] + eff_ellipsis
    if redact_secrets(combined, secrets) == combined:
        return combined

    if eff_ellipsis != "..." and max_len >= 3:
        fallback_cut = _compute_safe_slice_cut(sanitized, max_len - 3, trim_trailing_space=True)
        fallback = sanitized[:fallback_cut] + "..."
        if redact_secrets(fallback, secrets) == fallback:
            return fallback

    bare_cut = _compute_safe_slice_cut(sanitized, max_len, trim_trailing_space=False)
    bare = sanitized[:bare_cut]
    if redact_secrets(bare, secrets) == bare:
        return bare

    return REDACTED if len(REDACTED) <= max_len else ""
