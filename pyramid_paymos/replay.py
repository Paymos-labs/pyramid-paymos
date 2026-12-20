"""Pluggable replay protection stores with ownership tokens for Paymos webhooks.

Guarantees:
- Thread-safe bounded TTL + capacity storage (:class:`InMemoryPaymosReplayStore`).
- Strict insertion order so replaying an older ``event_id`` never refreshes its
  eviction position or evicts newer unexpired events.
- Ownership tokens (:meth:`try_acquire_lease` / :meth:`release(event_id, owner_token)`)
  so a delayed rollback from an earlier request can never delete a newer request's lease.
- Fail-closed validation rejecting empty, whitespace-only, or control-bearing ``event_id``
  values, and rejecting non-finite custom clock readings.
"""

from __future__ import annotations

import math
import secrets
import threading
import time
from collections import OrderedDict
from collections.abc import Callable
from typing import Protocol, runtime_checkable

from .redactor import contains_control_char, contains_lone_surrogate

__all__ = (
    "DEFAULT_REPLAY_MAX_ENTRIES",
    "DEFAULT_REPLAY_TTL_SECONDS",
    "MAX_EVENT_ID_LENGTH",
    "InMemoryPaymosReplayStore",
    "NoopPaymosReplayStore",
    "PaymosReplayStore",
)

DEFAULT_REPLAY_MAX_ENTRIES = 10_000
DEFAULT_REPLAY_TTL_SECONDS = 86_400.0
MAX_EVENT_ID_LENGTH = 256


def _validate_event_id(event_id: str) -> str:
    if (
        not isinstance(event_id, str)
        or not event_id
        or event_id != event_id.strip()
        or len(event_id) > MAX_EVENT_ID_LENGTH
        or contains_control_char(event_id)
        or contains_lone_surrogate(event_id)
    ):
        raise ValueError(
            "event_id must be a 1..256-char string without leading/trailing whitespace, controls, or lone surrogates."
        )
    return event_id


@runtime_checkable
class PaymosReplayStore(Protocol):
    """Protocol for webhook ``event_id`` replay protection with ownership-token leases."""

    def try_acquire_lease(
        self,
        event_id: str,
        ttl_seconds: float | None = None,
    ) -> str | None:
        """Atomically claim ``event_id`` if unseen/expired.

        Returns a unique non-empty ``owner_token`` when newly acquired, or ``None`` if
        ``event_id`` is already active. Must raise ``ValueError`` on empty/blank ``event_id``.
        """
        ...

    def release(self, event_id: str, owner_token: str | None = None) -> None:
        """Release ``event_id`` on downstream exception or HTTP ``>= 500``.

        When ``owner_token`` is supplied, only releases the entry if the stored token matches.
        """
        ...

    def has_seen(self, event_id: str) -> bool:
        """Return ``True`` iff ``event_id`` is currently active and unexpired."""
        ...


class InMemoryPaymosReplayStore:
    """Thread-safe bounded TTL + capacity replay store with per-lease ownership tokens."""

    def __init__(
        self,
        *,
        max_entries: int = DEFAULT_REPLAY_MAX_ENTRIES,
        ttl_seconds: float = DEFAULT_REPLAY_TTL_SECONDS,
        clock: Callable[[], float] | None = None,
    ) -> None:
        if isinstance(max_entries, bool) or not isinstance(max_entries, int) or max_entries < 1:
            raise ValueError("max_entries must be a positive integer.")
        if (
            isinstance(ttl_seconds, bool)
            or not isinstance(ttl_seconds, (int, float))
            or not math.isfinite(ttl_seconds)
            or ttl_seconds <= 0
        ):
            raise ValueError("ttl_seconds must be a positive finite number.")
        if clock is not None and not callable(clock):
            raise TypeError("clock must be callable or None.")
        self._max_entries = max_entries
        self._ttl_seconds = float(ttl_seconds)
        self._clock: Callable[[], float] = clock if clock is not None else time.monotonic
        # Maps event_id -> (expires_at_monotonic, owner_token)
        self._entries: OrderedDict[str, tuple[float, str]] = OrderedDict()
        self._has_custom_ttl = False
        self._seq = 0
        self._lock = threading.Lock()

    @property
    def max_entries(self) -> int:
        return self._max_entries

    @property
    def ttl_seconds(self) -> float:
        return self._ttl_seconds

    def _read_clock(self) -> float:
        now = self._clock()
        if isinstance(now, bool) or not isinstance(now, (int, float)) or not math.isfinite(now):
            raise RuntimeError("Replay store clock returned a non-finite timestamp.")
        return float(now)

    def _evict_expired_locked(self, now: float) -> None:
        if not self._entries:
            return
        if not self._has_custom_ttl:
            while self._entries:
                oldest_key, (oldest_exp, _) = next(iter(self._entries.items()))
                if oldest_exp <= now:
                    self._entries.pop(oldest_key, None)
                else:
                    break
            return
        expired = [key for key, (expires_at, _) in self._entries.items() if expires_at <= now]
        for key in expired:
            self._entries.pop(key, None)

    def try_acquire_lease(
        self,
        event_id: str,
        ttl_seconds: float | None = None,
    ) -> str | None:
        """Atomically acquire an ownership-token lease for ``event_id``, or return ``None`` on replay."""
        clean_id = _validate_event_id(event_id)
        effective_ttl = self._ttl_seconds
        if ttl_seconds is not None:
            if (
                isinstance(ttl_seconds, bool)
                or not isinstance(ttl_seconds, (int, float))
                or not math.isfinite(ttl_seconds)
                or ttl_seconds <= 0
            ):
                raise ValueError("ttl_seconds must be a positive finite number.")
            effective_ttl = float(ttl_seconds)

        with self._lock:
            now = self._read_clock()
            if effective_ttl != self._ttl_seconds:
                self._has_custom_ttl = True
            self._evict_expired_locked(now)
            existing = self._entries.get(clean_id)
            if existing is not None and existing[0] > now:
                # Never refresh insertion order on replay so old replays cannot evict fresh events.
                return None
            if clean_id in self._entries:
                self._entries.pop(clean_id, None)
            self._seq += 1
            owner_token = f"{self._seq:x}:{secrets.token_hex(12)}"
            self._entries[clean_id] = (now + effective_ttl, owner_token)
            while len(self._entries) > self._max_entries:
                self._entries.popitem(last=False)
            return owner_token

    def try_acquire(self, event_id: str, ttl_seconds: float | None = None) -> bool:
        """Convenience wrapper returning ``True`` iff ``event_id`` was newly acquired."""
        return self.try_acquire_lease(event_id, ttl_seconds=ttl_seconds) is not None

    def release(self, event_id: str, owner_token: str | None = None) -> None:
        """Release ``event_id`` (guarded by ``owner_token`` when provided)."""
        if (
            not isinstance(event_id, str)
            or not event_id
            or event_id != event_id.strip()
            or len(event_id) > MAX_EVENT_ID_LENGTH
        ):
            return
        with self._lock:
            if owner_token is None:
                self._entries.pop(event_id, None)
                return
            if not isinstance(owner_token, str) or not owner_token:
                return
            existing = self._entries.get(event_id)
            if existing is not None and existing[1] == owner_token:
                self._entries.pop(event_id, None)

    def has_seen(self, event_id: str) -> bool:
        """Return ``True`` iff ``event_id`` is currently active and unexpired."""
        if (
            not isinstance(event_id, str)
            or not event_id
            or event_id != event_id.strip()
            or len(event_id) > MAX_EVENT_ID_LENGTH
        ):
            return False
        with self._lock:
            now = self._read_clock()
            self._evict_expired_locked(now)
            existing = self._entries.get(event_id)
            return existing is not None and existing[0] > now

    def __len__(self) -> int:
        with self._lock:
            self._evict_expired_locked(self._read_clock())
            return len(self._entries)


class NoopPaymosReplayStore:
    """No-op replay store for applications managing webhook deduplication in their own database."""

    def try_acquire_lease(
        self,
        event_id: str,
        ttl_seconds: float | None = None,
    ) -> str | None:
        _validate_event_id(event_id)
        return "noop"

    def release(self, event_id: str, owner_token: str | None = None) -> None:
        return None

    def has_seen(self, event_id: str) -> bool:
        return False
