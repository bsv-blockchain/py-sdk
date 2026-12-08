"""BRC-103 replay protection in Peer: every message nonce is accepted once (go-sdk auth/peer.go, ts-stack Peer.ts)."""

import copy
import json
from collections import Counter
from pathlib import Path
from types import SimpleNamespace

import pytest

from bsv.auth.auth_message import AuthMessage
from bsv.auth.nonce_claims import NonceClaimer
from bsv.auth.peer import Peer
from bsv.auth.session_manager import DefaultSessionManager, SessionManager
from bsv.keys import PrivateKey, PublicKey

from .conftest import LocalTransport

ALICE = PrivateKey(1111)
BOB = PrivateKey(2222)
REQUESTED = {"certifiers": [PrivateKey(3333).public_key().hex()], "certificate_types": {"VFRU": ["name"]}}


class SigningWallet:
    """Signs with the peer's own key and verifies with the sender's, so a tampered signature is rejected."""

    def __init__(self, private_key: PrivateKey):
        self._private_key = private_key

    def get_public_key(self, args=None, originator=None):
        return SimpleNamespace(public_key=self._private_key.public_key())

    def create_signature(self, args, originator=None):
        return SimpleNamespace(signature=self._private_key.sign(args["data"]))

    def verify_signature(self, args, originator=None):
        sender = args["counterparty"]["counterparty"]
        return SimpleNamespace(valid=sender.verify(args["signature"], args["data"]))

    def verify_hmac(self, args, originator=None):
        return SimpleNamespace(valid=True)  # session nonces are not what these tests are about


class LegacySessionManager(SessionManager):
    """A custom session manager written before nonce claims existed: it has no claim methods."""

    def __init__(self):
        self._sessions = DefaultSessionManager()

    def add_session(self, session):
        self._sessions.add_session(session)

    def update_session(self, session):
        self._sessions.update_session(session)

    def get_session(self, identifier):
        return self._sessions.get_session(identifier)

    def remove_session(self, session):
        self._sessions.remove_session(session)

    def has_session(self, identifier):
        return self._sessions.has_session(identifier)


def _connect(bob_session_manager=None):
    """Alice and Bob over a LocalTransport. Bob counts what reaches his listeners."""
    alice_transport, bob_transport = LocalTransport(), LocalTransport()
    alice_transport.connect(bob_transport)
    alice = Peer(SigningWallet(ALICE), alice_transport, None, DefaultSessionManager())
    bob = Peer(SigningWallet(BOB), bob_transport, None, bob_session_manager or DefaultSessionManager())
    heard = Counter()
    bob.listen_for_general_messages(lambda sender, payload: heard.update(["general"]))
    bob.listen_for_certificates_requested(lambda sender, requested: heard.update(["certificateRequest"]) or [])
    return alice, bob, alice_transport, bob_transport, heard


def _exchange_one_of_each(bob_session_manager=None):
    """Handshake (initialRequest/initialResponse), then one general, certificateRequest and certificateResponse."""
    alice, bob, alice_transport, bob_transport, heard = _connect(bob_session_manager)
    assert alice.to_peer(b"hello", BOB.public_key(), max_wait_time=2000) is None
    assert alice.request_certificates(BOB.public_key(), REQUESTED, 2000) is None
    assert alice.send_certificate_response(BOB.public_key(), []) is None
    assert heard == Counter(general=1, certificateRequest=1)
    return alice, bob, alice_transport, bob_transport, heard


def _sent(transport, message_type):
    return next(m for m in transport.sent_messages if m.message_type == message_type)


@pytest.mark.parametrize(
    "message_type", ["initialRequest", "initialResponse", "certificateRequest", "certificateResponse", "general"]
)
def test_replayed_message_is_rejected_without_side_effects(message_type):
    alice, bob, alice_transport, bob_transport, heard = _exchange_one_of_each()
    # Bob sent the initialResponse to Alice; Alice sent everything else to Bob.
    sender_transport, receiver = (bob_transport, alice) if message_type == "initialResponse" else (alice_transport, bob)
    replay = copy.deepcopy(_sent(sender_transport, message_type))
    heard_before = heard.copy()
    sent_before = len(alice_transport.sent_messages) + len(bob_transport.sent_messages)

    err = receiver.handle_incoming_message(replay)

    assert "replayed nonce" in str(err)
    assert heard == heard_before  # no listener ran again
    assert len(alice_transport.sent_messages) + len(bob_transport.sent_messages) == sent_before  # nothing answered


def test_forged_message_does_not_use_up_the_genuine_nonce():
    alice, bob, alice_transport, bob_transport, heard = _exchange_one_of_each()
    alice_transport.peer = None  # hold Alice's next message instead of delivering it
    assert alice.to_peer(b"held", BOB.public_key(), max_wait_time=2000) is None
    genuine = alice_transport.sent_messages[-1]
    forged = copy.deepcopy(genuine)
    forged.signature = genuine.signature[:-1] + bytes([genuine.signature[-1] ^ 1])

    assert "invalid signature" in str(bob.handle_incoming_message(forged))
    assert bob.handle_incoming_message(copy.deepcopy(genuine)) is None
    assert heard["general"] == 2


def test_session_manager_without_claim_methods_still_rejects_replays():
    legacy = LegacySessionManager()
    assert not isinstance(legacy, NonceClaimer)
    _, bob, alice_transport, _, _ = _exchange_one_of_each(bob_session_manager=legacy)

    err = bob.handle_incoming_message(copy.deepcopy(_sent(alice_transport, "general")))

    assert "replayed nonce" in str(err)


def test_ts_stack_vector_14_reused_initial_request_nonce_is_rejected():
    vectors_file = Path(__file__).parents[2] / "vectors" / "ts-stack" / "auth" / "brc31-handshake.json"
    vector = next(v for v in json.loads(vectors_file.read_text())["vectors"] if v["id"] == "auth.brc31-handshake.14")
    body = vector["input"]["body"]
    message = AuthMessage(
        version=body["version"],
        message_type=body["messageType"],
        identity_key=PublicKey(body["identityKey"]),
        initial_nonce=body["initialNonce"],
        requested_certificates=body["requestedCertificates"],
    )
    bob = Peer(SigningWallet(BOB), LocalTransport(), None, DefaultSessionManager())  # replies go nowhere

    assert bob.handle_incoming_message(copy.deepcopy(message)) is None  # "this exact nonce was already used"
    assert "replayed nonce" in str(bob.handle_incoming_message(copy.deepcopy(message)))


@pytest.mark.parametrize("message_type", ["certificateRequest", "certificateResponse", "general"])
def test_signed_message_without_a_nonce_is_rejected(message_type):
    _, bob, alice_transport, _, heard = _exchange_one_of_each()
    message = copy.deepcopy(_sent(alice_transport, message_type))
    message.nonce = ""  # SigningWallet ignores the key ID, so the signature still verifies and the nonce check runs
    heard_before = heard.copy()

    err = bob.handle_incoming_message(message)

    assert "message nonce is required" in str(err)
    assert heard == heard_before


def test_initial_request_without_a_sender_key_is_rejected():
    bob = Peer(SigningWallet(BOB), LocalTransport(), None, DefaultSessionManager())
    message = AuthMessage(
        version="0.1", message_type="initialRequest", identity_key=ALICE.public_key(), initial_nonce="bm9uY2U="
    )

    assert "identity key is required" in str(bob.handle_initial_request(message, None))
