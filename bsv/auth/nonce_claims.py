"""Bounded, thread-safe nonce caches for BRC-103 replay protection (the same behaviour as go-sdk auth/nonce_claims.go)."""

import threading
from collections import OrderedDict
from typing import Optional, Protocol, runtime_checkable

DEFAULT_MAX_MESSAGE_NONCES_PER_SESSION = 100_000
DEFAULT_MAX_INITIAL_REQUEST_NONCES = 100_000
DEFAULT_MAX_FALLBACK_NONCE_SESSIONS = 10_000


@runtime_checkable
class NonceClaimer(Protocol):
    """A session manager that can claim each nonce once. Peer uses it for replay protection when it is one."""

    def claim_message_nonce(self, session_nonce: str, message_nonce: str) -> bool:
        """Claim a signed message's nonce for a session. Returns False if it was already claimed."""

    def claim_initial_request_nonce(self, identity_key: str, initial_nonce: str) -> bool:
        """Claim an initial request's nonce for an identity key. Returns False if it was already claimed."""


def _positive(name: str, value: int) -> int:
    """Return value if it is a positive int (a bool is not accepted), otherwise raise ValueError."""
    if isinstance(value, bool) or not isinstance(value, int) or value < 1:
        raise ValueError(f"{name} must be a positive integer, got {value!r}")
    return value


def _claim(seen: OrderedDict, key, capacity: int) -> bool:
    """Record key if it is new. When full, the oldest key is dropped first."""
    if key in seen:
        return False
    if len(seen) >= capacity:
        seen.popitem(last=False)
    seen[key] = None
    return True


class NonceClaims:
    """Claimed nonces: per session for signed messages, per identity key for initial requests.

    With max_sessions set (Peer's fallback, which is never told when a session is removed), a new session
    beyond the limit drops the least recently used one. Without it, sessions are dropped only by forget_session.
    """

    def __init__(
        self,
        max_sessions: Optional[int] = None,
        max_message_nonces_per_session: int = DEFAULT_MAX_MESSAGE_NONCES_PER_SESSION,
        max_initial_request_nonces: int = DEFAULT_MAX_INITIAL_REQUEST_NONCES,
    ):
        """
        Args:
            max_sessions: Most sessions remembered; beyond it the least recently used is dropped.
                None (the default) keeps every session until forget_session.
            max_message_nonces_per_session: Most nonces remembered per session; beyond it the oldest is dropped.
            max_initial_request_nonces: Most initial-request nonces remembered; beyond it the oldest is dropped.

        Raises:
            ValueError: If a limit is not a positive integer.
        """
        self._max_sessions = None if max_sessions is None else _positive("max_sessions", max_sessions)
        self._max_message_nonces_per_session = _positive(
            "max_message_nonces_per_session", max_message_nonces_per_session
        )
        self._max_initial_request_nonces = _positive("max_initial_request_nonces", max_initial_request_nonces)
        self._message_nonces: OrderedDict[str, OrderedDict[str, None]] = OrderedDict()
        self._initial_request_nonces: OrderedDict[tuple[str, str], None] = OrderedDict()
        self._lock = threading.Lock()

    def claim_message_nonce(self, session_nonce: str, message_nonce: str) -> bool:
        """
        Claim a signed message's nonce for a session.

        Args:
            session_nonce: The receiving peer's own nonce for the session.
            message_nonce: The nonce the message carries.

        Returns:
            True the first time; False for an empty argument or a nonce already claimed in that session.
        """
        if not session_nonce or not message_nonce:
            return False
        with self._lock:
            seen = self._message_nonces.get(session_nonce)
            if seen is None:
                if self._max_sessions is not None and len(self._message_nonces) >= self._max_sessions:
                    self._message_nonces.popitem(last=False)
                seen = self._message_nonces[session_nonce] = OrderedDict()
            elif self._max_sessions is not None:
                self._message_nonces.move_to_end(session_nonce)
            return _claim(seen, message_nonce, self._max_message_nonces_per_session)

    def claim_initial_request_nonce(self, identity_key: str, initial_nonce: str) -> bool:
        """
        Claim an initial request's nonce for the identity key it claims to come from.

        Args:
            identity_key: The sender's identity key, as hex.
            initial_nonce: The request's initial nonce.

        Returns:
            True the first time; False for an empty argument or a nonce already claimed for that identity key.
        """
        if not identity_key or not initial_nonce:
            return False
        with self._lock:
            return _claim(self._initial_request_nonces, (identity_key, initial_nonce), self._max_initial_request_nonces)

    def forget_session(self, session_nonce: str) -> None:
        """Forget the nonces claimed in a session, e.g. when it is removed. An unknown session is ignored."""
        with self._lock:
            self._message_nonces.pop(session_nonce, None)
