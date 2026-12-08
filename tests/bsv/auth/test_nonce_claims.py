"""NonceClaims: the bounded, thread-safe nonce caches behind BRC-103 replay protection."""

import sys
import threading

import pytest

from bsv.auth.nonce_claims import (
    NonceClaims,
)


def test_message_nonce_is_claimed_once():
    claims = NonceClaims()
    assert claims.claim_message_nonce("session", "nonce") is True
    assert claims.claim_message_nonce("session", "nonce") is False


def test_empty_arguments_are_refused():
    claims = NonceClaims()
    assert claims.claim_message_nonce("", "nonce") is False
    assert claims.claim_message_nonce("session", "") is False
    assert claims.claim_initial_request_nonce("", "nonce") is False
    assert claims.claim_initial_request_nonce("identity", "") is False


def test_same_message_nonce_in_another_session_is_accepted():
    claims = NonceClaims()
    assert claims.claim_message_nonce("session-a", "nonce") is True
    assert claims.claim_message_nonce("session-b", "nonce") is True


def test_initial_request_nonce_is_claimed_once_per_identity():
    claims = NonceClaims()
    assert claims.claim_initial_request_nonce("identity-a", "nonce") is True
    assert claims.claim_initial_request_nonce("identity-a", "nonce") is False
    assert claims.claim_initial_request_nonce("identity-b", "nonce") is True


def test_full_session_cache_evicts_its_oldest_nonce():
    claims = NonceClaims(max_message_nonces_per_session=2)
    assert claims.claim_message_nonce("session", "n1") is True
    assert claims.claim_message_nonce("session", "n2") is True
    assert claims.claim_message_nonce("session", "n3") is True  # full: n1 is dropped
    assert claims.claim_message_nonce("session", "n2") is False
    assert claims.claim_message_nonce("session", "n3") is False
    assert claims.claim_message_nonce("session", "n1") is True


def test_full_initial_request_cache_evicts_its_oldest_claim():
    claims = NonceClaims(max_initial_request_nonces=2)
    assert claims.claim_initial_request_nonce("identity", "n1") is True
    assert claims.claim_initial_request_nonce("identity", "n2") is True
    assert claims.claim_initial_request_nonce("identity", "n3") is True  # full: n1 is dropped
    assert claims.claim_initial_request_nonce("identity", "n2") is False
    assert claims.claim_initial_request_nonce("identity", "n1") is True


def test_session_limit_drops_the_least_recently_used_session():
    claims = NonceClaims(max_sessions=2)
    claims.claim_message_nonce("s1", "n")
    claims.claim_message_nonce("s2", "n")
    claims.claim_message_nonce("s1", "other")  # s1 used again, so s2 is now the least recently used
    claims.claim_message_nonce("s3", "n")  # full: s2 is dropped
    assert claims.claim_message_nonce("s1", "n") is False
    assert claims.claim_message_nonce("s2", "n") is True


def test_forget_session_drops_only_that_sessions_nonces():
    claims = NonceClaims()
    claims.claim_message_nonce("s1", "n")
    claims.claim_message_nonce("s2", "n")
    claims.forget_session("s1")
    claims.forget_session("unknown")  # no error
    assert claims.claim_message_nonce("s1", "n") is True
    assert claims.claim_message_nonce("s2", "n") is False


def test_concurrent_claims_of_one_nonce_have_exactly_one_winner():
    # Python rarely switches threads inside a short operation, so a missing lock would go
    # unnoticed at the default switch interval. Switching every microsecond makes it show.
    old_interval = sys.getswitchinterval()
    sys.setswitchinterval(1e-6)
    try:
        for _ in range(200):
            claims = NonceClaims()
            start = threading.Barrier(16)
            results = []

            def claim():
                start.wait()
                results.append(claims.claim_message_nonce("session", "nonce"))

            threads = [threading.Thread(target=claim) for _ in range(16)]
            for t in threads:
                t.start()
            for t in threads:
                t.join()
            assert results.count(True) == 1
    finally:
        sys.setswitchinterval(old_interval)


@pytest.mark.parametrize("value", [0, -1, 1.5, True])
@pytest.mark.parametrize("option", ["max_sessions", "max_message_nonces_per_session", "max_initial_request_nonces"])
def test_limits_must_be_positive_integers(option, value):
    with pytest.raises(ValueError):
        NonceClaims(**{option: value})
