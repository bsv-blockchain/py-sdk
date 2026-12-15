"""TS-issued certificates (tests/vectors/auth/ts_certificates.json) run through py-sdk."""

import base64
import json
from pathlib import Path
from types import SimpleNamespace

import pytest

from bsv.auth.cert_encryption import get_certificate_encryption_details
from bsv.auth.certificate import Certificate, Outpoint, _ts_field_order_key
from bsv.auth.master_certificate import MasterCertificate
from bsv.auth.peer import Peer, PeerOptions
from bsv.auth.requested_certificate_set import RequestedCertificateSet, RequestedCertificateTypeIDAndFieldList
from bsv.auth.session_manager import DefaultSessionManager
from bsv.auth.utils import get_verifiable_certificates, validate_certificates
from bsv.auth.verifiable_certificate import VerifiableCertificate
from bsv.keys import PrivateKey, PublicKey
from bsv.wallet import ProtoWallet

FIXTURE = json.loads((Path(__file__).parents[2] / "vectors" / "auth" / "ts_certificates.json").read_text())
CERTIFICATES = FIXTURE["certificates"]
CERTIFIER_KEY = PrivateKey(bytes.fromhex(FIXTURE["keys"]["certifier"]))
VERIFIER_KEY = PrivateKey(bytes.fromhex(FIXTURE["keys"]["verifier"]))
SUBJECT_KEY = PrivateKey(bytes.fromhex(FIXTURE["keys"]["subject"]))
OUTPUT_INDEX = {"field-order": 1, "default-outpoint": 0, "index-300": 300, "index-70000": 70000}


@pytest.mark.parametrize("vector", CERTIFICATES, ids=[v["id"] for v in CERTIFICATES])
def test_from_dict_reads_ts_certificate(vector):
    c = vector["certificate"]
    cert = Certificate.from_dict(c)
    assert cert.type == c["type"]
    assert cert.serial_number == c["serialNumber"]
    assert cert.subject.hex() == c["subject"]
    assert cert.certifier.hex() == c["certifier"]
    assert cert.revocation_outpoint == Outpoint(c["revocationOutpoint"][:64], OUTPUT_INDEX[vector["id"]])
    assert cert.fields == c["fields"]
    assert cert.signature == bytes.fromhex(c["signature"])


def test_from_dict_without_signature():
    c = dict(CERTIFICATES[0]["certificate"])
    del c["signature"]
    assert Certificate.from_dict(c).signature is None


@pytest.mark.parametrize("vector", CERTIFICATES, ids=[v["id"] for v in CERTIFICATES])
def test_constructor_accepts_outpoint_string(vector):
    # py-wallet-toolbox builds certificates this way, with the BRC-100 "txid.index" string.
    c = vector["certificate"]
    cert = Certificate(
        c["type"],
        c["serialNumber"],
        PublicKey(c["subject"]),
        PublicKey(c["certifier"]),
        c["revocationOutpoint"],
        c["fields"],
        bytes.fromhex(c["signature"]),
    )
    assert cert.revocation_outpoint == Outpoint(c["revocationOutpoint"][:64], OUTPUT_INDEX[vector["id"]])
    assert cert.verify() is True


@pytest.mark.parametrize("vector", CERTIFICATES, ids=[v["id"] for v in CERTIFICATES])
def test_to_binary_matches_ts_bytes(vector):
    cert = Certificate.from_dict(vector["certificate"])
    assert cert.to_binary(include_signature=False).hex() == vector["preimageHex"]
    assert cert.to_binary().hex() == vector["binaryHex"]


@pytest.mark.parametrize("vector", CERTIFICATES, ids=[v["id"] for v in CERTIFICATES])
def test_from_binary_reads_ts_bytes(vector):
    expected = Certificate.from_dict(vector["certificate"])
    cert = Certificate.from_binary(bytes.fromhex(vector["binaryHex"]))
    assert cert.revocation_outpoint == expected.revocation_outpoint
    assert cert.fields == expected.fields
    assert cert.signature == expected.signature
    assert cert.to_binary() == expected.to_binary()


@pytest.mark.parametrize("names", FIXTURE["sortedNameLists"], ids=lambda n: ",".join(n["input"]))
def test_field_names_sort_in_ts_order(names):
    assert sorted(names["input"], key=_ts_field_order_key) == names["ts"]


@pytest.mark.parametrize("vector", CERTIFICATES, ids=[v["id"] for v in CERTIFICATES])
def test_ts_certificate_verifies(vector):
    assert Certificate.from_dict(vector["certificate"]).verify() is True


@pytest.mark.parametrize("vector", CERTIFICATES, ids=[v["id"] for v in CERTIFICATES])
def test_tampered_ts_certificate_does_not_verify(vector):
    cert = Certificate.from_dict(vector["certificate"])
    name = next(iter(cert.fields))
    cert.fields[name] += "x"
    assert cert.verify() is False


@pytest.mark.parametrize(
    "signer",
    [CERTIFIER_KEY, ProtoWallet(CERTIFIER_KEY, permission_callback=lambda _: True)],
    ids=["private-key", "wallet"],
)
@pytest.mark.parametrize("vector", CERTIFICATES, ids=[v["id"] for v in CERTIFICATES])
def test_sign_reproduces_ts_signature(vector, signer):
    unsigned = dict(vector["certificate"], certifier=FIXTURE["keys"]["subjectPublic"])
    del unsigned["signature"]
    cert = Certificate.from_dict(unsigned)
    cert.sign(signer)
    assert cert.certifier.hex() == vector["certificate"]["certifier"]
    assert cert.signature == bytes.fromhex(vector["certificate"]["signature"])


def test_malformed_signature_does_not_verify():
    cert = Certificate.from_dict(dict(CERTIFICATES[0]["certificate"], signature="010203"))
    assert cert.verify() is False


def test_sign_raises_when_wallet_does_not_sign():
    class DecliningWallet:
        def get_public_key(self, args):
            return {"publicKey": FIXTURE["keys"]["certifierPublic"]}

        def create_signature(self, args):
            return {"error": "user declined"}

    unsigned = dict(CERTIFICATES[0]["certificate"])
    del unsigned["signature"]
    with pytest.raises(ValueError, match="did not sign the certificate: user declined"):
        Certificate.from_dict(unsigned).sign(DecliningWallet())


@pytest.mark.parametrize("vector", CERTIFICATES, ids=[v["id"] for v in CERTIFICATES])
def test_encryption_details_open_ts_verifier_keyring(vector):
    verifier = ProtoWallet(VERIFIER_KEY, permission_callback=lambda _: True)
    for name, encrypted_key in vector["verifierKeyring"].items():
        protocol_id, key_id = get_certificate_encryption_details(name, vector["certificate"]["serialNumber"])
        result = verifier.decrypt(
            {
                "protocolID": protocol_id,
                "keyID": key_id,
                "counterparty": vector["certificate"]["subject"],
                "ciphertext": base64.b64decode(encrypted_key),
            }
        )
        assert len(result["plaintext"]) == 32


@pytest.mark.parametrize("vector", CERTIFICATES, ids=[v["id"] for v in CERTIFICATES])
def test_master_keyring_decrypts_ts_fields(vector):
    subject = ProtoWallet(SUBJECT_KEY, permission_callback=lambda _: True)
    c = vector["certificate"]
    decrypted = MasterCertificate.decrypt_fields(subject, vector["masterKeyring"], c["fields"], c["certifier"])
    assert decrypted == vector["plaintextFields"]


@pytest.mark.parametrize("vector", CERTIFICATES, ids=[v["id"] for v in CERTIFICATES])
def test_verifiable_certificate_verifies_ts_certificate(vector):
    cert = VerifiableCertificate(Certificate.from_dict(vector["certificate"]), vector["verifierKeyring"])
    assert cert.verify() is True


@pytest.mark.parametrize("vector", CERTIFICATES, ids=[v["id"] for v in CERTIFICATES])
def test_verifiable_certificate_accepts_ts_constructor_arguments(vector):
    c = vector["certificate"]
    cert = VerifiableCertificate(
        c["type"],
        c["serialNumber"],
        c["subject"],
        c["certifier"],
        c["revocationOutpoint"],
        c["fields"],
        vector["verifierKeyring"],
        c["signature"],
    )
    assert cert.certificate.to_binary().hex() == vector["binaryHex"]
    assert cert.keyring == vector["verifierKeyring"]


@pytest.mark.parametrize("vector", CERTIFICATES, ids=[v["id"] for v in CERTIFICATES])
def test_verifier_decrypts_ts_revealed_fields(vector):
    verifier = ProtoWallet(VERIFIER_KEY, permission_callback=lambda _: True)
    cert = VerifiableCertificate(Certificate.from_dict(vector["certificate"]), vector["verifierKeyring"])
    revealed = {name: vector["plaintextFields"][name] for name in vector["verifierKeyring"]}
    assert cert.decrypt_fields(None, verifier) == revealed


def _message(vector, identity_key=None, **certificate_changes):
    certificate = {**vector["certificate"], "keyring": vector["verifierKeyring"], **certificate_changes}
    return {"identityKey": identity_key or vector["certificate"]["subject"], "certificates": [certificate]}


def _request(vector, certifiers=None, types=None):
    c = vector["certificate"]
    return {
        "certifiers": certifiers or [c["certifier"]],
        "types": types or {c["type"]: list(vector["verifierKeyring"])},
    }


def _verifier():
    return ProtoWallet(VERIFIER_KEY, permission_callback=lambda _: True)


@pytest.mark.parametrize("vector", CERTIFICATES, ids=[v["id"] for v in CERTIFICATES])
def test_validate_certificates_accepts_ts_certificate(vector):
    validate_certificates(_verifier(), _message(vector), _request(vector))
    validate_certificates(_verifier(), _message(vector))


def test_validate_certificates_accepts_verifiable_certificate_objects():
    vector = CERTIFICATES[0]
    cert = VerifiableCertificate(Certificate.from_dict(vector["certificate"]), vector["verifierKeyring"])
    message = {"identityKey": SUBJECT_KEY.public_key(), "certificates": [cert]}
    validate_certificates(_verifier(), message, _request(vector))


def test_validate_certificates_accepts_requested_certificate_set():
    vector = CERTIFICATES[0]
    c = vector["certificate"]
    requested = RequestedCertificateSet(
        certifiers=[PublicKey(c["certifier"])],
        certificate_types=RequestedCertificateTypeIDAndFieldList(
            {base64.b64decode(c["type"]): list(vector["verifierKeyring"])}
        ),
    )
    validate_certificates(_verifier(), _message(vector), requested)


VECTOR = CERTIFICATES[0]
TYPE = VECTOR["certificate"]["type"]
REJECTED = {
    "no certificates": (dict(_message(VECTOR), certificates=[]), None, "No certificates were provided"),
    "more than 100 certificates": (
        dict(_message(VECTOR), certificates=_message(VECTOR)["certificates"] * 101),
        None,
        "cannot contain more than 100 certificates",
    ),
    "subject is not the sender": (
        _message(VECTOR, identity_key=FIXTURE["keys"]["certifierPublic"]),
        None,
        "is not the same as the request sender",
    ),
    "invalid signature": (
        _message(VECTOR, fields=dict(VECTOR["certificate"]["fields"], zeta="x")),
        None,
        "is invalid",
    ),
    "unrequested certifier": (
        _message(VECTOR),
        _request(VECTOR, certifiers=[FIXTURE["keys"]["subjectPublic"]]),
        "has an unrequested certifier",
    ),
    "unrequested type": (
        _message(VECTOR),
        _request(VECTOR, types={base64.b64encode(b"x" * 32).decode(): ["email"]}),
        "was not requested",
    ),
    "revealed field not requested": (
        _message(VECTOR),
        _request(VECTOR, types={TYPE: ["email"]}),
        "did not reveal a non-empty requested field set",
    ),
    "keyring does not decrypt": (
        _message(VECTOR, keyring={"email": base64.b64encode(b"x" * 64).decode()}),
        None,
        "Wallet decryption failed",
    ),
}


@pytest.mark.parametrize("message, requested, error", REJECTED.values(), ids=REJECTED.keys())
def test_validate_certificates_rejects(message, requested, error):
    with pytest.raises(ValueError, match=error):
        validate_certificates(_verifier(), message, requested)


def test_get_verifiable_certificates_uses_ts_wallet_arguments():
    vector = CERTIFICATES[0]
    c = vector["certificate"]
    proved_with = {}

    class Wallet:
        def list_certificates(self, args):
            return {"certificates": [c]}

        def prove_certificate(self, args):
            proved_with.update(args)
            return {"keyringForVerifier": vector["verifierKeyring"]}

    requested = _request(vector)
    [cert] = get_verifiable_certificates(Wallet(), requested, FIXTURE["keys"]["verifierPublic"])

    assert proved_with["fieldsToReveal"] == list(vector["verifierKeyring"])
    assert cert.keyring == vector["verifierKeyring"]
    validate_certificates(_verifier(), {"identityKey": c["subject"], "certificates": [cert]}, requested)


class _Transport:
    def on_data(self, callback):
        pass

    def send(self, message):
        pass


def _peer(certificates_to_request=None):
    return Peer(
        PeerOptions(
            wallet=_verifier(),
            transport=_Transport(),
            certificates_to_request=certificates_to_request,
            session_manager=DefaultSessionManager(),
        )
    )


@pytest.mark.parametrize("vector", CERTIFICATES, ids=[v["id"] for v in CERTIFICATES])
def test_peer_accepts_ts_certificate(vector):
    certificates = _message(vector)["certificates"]
    assert _peer()._validate_certificates(certificates, _request(vector), SUBJECT_KEY.public_key()) is True


def test_peer_rejects_tampered_ts_certificate(caplog):
    certificates = _message(VECTOR, fields=dict(VECTOR["certificate"]["fields"], zeta="x"))["certificates"]
    assert _peer()._validate_certificates(certificates, _request(VECTOR), SUBJECT_KEY.public_key()) is False
    assert "is invalid" in caplog.text


@pytest.mark.parametrize(
    "requested, validated",
    [(None, False), (_request(VECTOR), True)],
    ids=["nothing requested", "requested"],
)
def test_peer_validates_initial_response_certificates_only_when_it_requested_some(requested, validated, caplog):
    peer = _peer(requested)
    received = []
    peer.listen_for_certificates_received(lambda sender, certificates: received.append(certificates))
    message = SimpleNamespace(certificates=_message(VECTOR)["certificates"], identity_key=SUBJECT_KEY.public_key())

    peer._process_initial_response_certificates(message, SUBJECT_KEY.public_key())

    assert len(received) == (1 if validated else 0)
    assert "Certificate validation failed" not in caplog.text
