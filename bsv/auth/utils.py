import base64
import os
from typing import Any


def verify_nonce(nonce: str, wallet: Any, counterparty: Any = None) -> bool:
    """
    Verifies that a nonce was derived from the given wallet.
    Ported from Go/TypeScript verifyNonce.
    """
    try:
        nonce_bytes = base64.b64decode(nonce)
    except Exception:
        return False
    if len(nonce_bytes) <= 16:
        return False
    data = nonce_bytes[:16]
    hmac = nonce_bytes[16:]

    # Default counterparty to 'self' if not provided (matches TypeScript)
    if counterparty is None:
        counterparty = "self"

    # FLAT structure like TypeScript, no encryption_args wrapper!
    args = {
        "protocolID": [2, "server hmac"],  # TypeScript uses [2, 'server hmac']
        "keyID": data.decode("latin1"),
        "counterparty": counterparty,
        "data": data,
        "hmac": hmac,
    }
    try:
        result = wallet.verify_hmac(args, "")
        if isinstance(result, dict):
            return bool(result.get("valid", False))
        return bool(getattr(result, "valid", False))
    except Exception:
        return False


def create_nonce(wallet: Any, counterparty: Any = None) -> str:
    """
    Creates a nonce derived from a wallet (ported from TypeScript createNonce).

    Matches TypeScript SDK exactly:
    - protocolID: [2, 'server hmac']
    - Flat structure, no encryption_args wrapper
    """
    # Generate 16 random bytes for the first half of the data
    first_half = os.urandom(16)

    # Default counterparty to 'self' if not provided (matches TypeScript)
    if counterparty is None:
        counterparty = "self"

    # Create an sha256 HMAC - FLAT structure like TypeScript, no encryption_args!
    args = {
        "protocolID": [2, "server hmac"],  # TypeScript uses [2, 'server hmac']
        "keyID": first_half.decode("latin1"),
        "counterparty": counterparty,
        "data": first_half,
    }
    result = wallet.create_hmac(args, "")
    hmac = result.get("hmac") if isinstance(result, dict) else getattr(result, "hmac", None)
    if hmac is None:
        raise RuntimeError("Failed to create HMAC for nonce")

    # Ensure hmac is bytes (it might be a list from some wallets)
    if not isinstance(hmac, bytes):
        hmac = bytes(hmac)

    nonce_bytes = first_half + hmac
    return base64.b64encode(nonce_bytes).decode("ascii")


def get_verifiable_certificates(wallet, requested_certificates, verifier_identity_key):
    """
    Retrieves an array of verifiable certificates based on the request (ported from TypeScript getVerifiableCertificates).
    """
    # Find matching certificates we have
    matching = wallet.list_certificates(
        {
            "certifiers": requested_certificates.get("certifiers", []),
            "types": list(requested_certificates.get("types", {}).keys()),
        }
    )
    certificates = matching.get("certificates", [])
    result = []
    for certificate in certificates:
        proof = wallet.prove_certificate(
            {
                "certificate": certificate,
                "fieldsToReveal": requested_certificates["types"].get(certificate["type"], []),
                "verifier": verifier_identity_key,
            }
        )
        # Construct VerifiableCertificate (assume similar constructor as TS)
        from bsv.auth.verifiable_certificate import VerifiableCertificate

        verifiable = VerifiableCertificate(
            certificate["type"],
            certificate["serialNumber"],
            certificate["subject"],
            certificate["certifier"],
            certificate["revocationOutpoint"],
            certificate["fields"],
            proof.get("keyringForVerifier", {}),
            certificate["signature"],
        )
        result.append(verifiable)
    return result


MAX_CERTIFICATES = 100


def validate_certificates(verifier_wallet, message, certificates_requested=None):
    """
    Validate certificates received from a peer with the TypeScript SDK's validateCertificates rules.
    - 1 to 100 certificates; each subject equals message.identityKey and each signature verifies (BRC-52)
    - If certificates_requested is provided, each certifier and type must have been requested
    - The verifier's keyring must decrypt, and the revealed fields must be a non-empty subset of those requested
    Certificates may be wire dicts or VerifiableCertificate objects. Raises on the first failure.
    """
    certificates = _extract_message_certificates(message)
    identity_key = _key_hex(_extract_message_identity_key(message))
    if not certificates:
        raise ValueError("No certificates were provided in the AuthMessage.")
    if len(certificates) > MAX_CERTIFICATES:
        raise ValueError(f"AuthMessage cannot contain more than {MAX_CERTIFICATES} certificates.")
    if identity_key is None:
        raise ValueError("identityKey must be provided in the AuthMessage.")

    allowed_certifiers, requested_types = _normalize_requested_for_utils(certificates_requested)

    for incoming in certificates:
        base = incoming if isinstance(incoming, dict) else getattr(incoming, "certificate", incoming)
        _ensure_subject_matches(base.get("subject") if isinstance(base, dict) else base.subject, identity_key)

        vc = _build_verifiable_certificate(incoming) if isinstance(incoming, dict) else incoming
        cert = getattr(vc, "certificate", vc)

        if not vc.verify():
            raise ValueError(f"The signature for the certificate with serial number {cert.serial_number} is invalid!")

        requested_fields = None
        if certificates_requested is not None:
            requested_fields = _enforce_requested_constraints(allowed_certifiers, requested_types, cert)

        # Decryption errors bubble up to the caller
        revealed = vc.decrypt_fields(None, verifier_wallet)
        if requested_fields is not None:
            _ensure_requested_fields_revealed(revealed, requested_fields, cert.serial_number)


# ------- Helpers below keep validate_certificates simple and testable -------
def _extract_message_certificates(message):
    return getattr(message, "certificates", None) or (
        message.get("certificates", None) if isinstance(message, dict) else None
    )


def _extract_message_identity_key(message):
    return getattr(message, "identityKey", None) or (
        message.get("identityKey", None) if isinstance(message, dict) else None
    )


def _normalize_requested_for_utils(req):  # NOSONAR - Complexity (17), requires refactoring
    allowed_certifiers = []
    requested_types = {}
    if req is None:
        return allowed_certifiers, requested_types
    try:
        # RequestedCertificateSet
        from bsv.auth.requested_certificate_set import RequestedCertificateSet

        if isinstance(req, RequestedCertificateSet):
            allowed_certifiers = list(getattr(req, "certifiers", []) or [])
            # For utils we expect plain string type keys; convert bytes keys to base64 strings
            mapping = getattr(getattr(req, "certificate_types", None), "mapping", {}) or {}
            requested_types = {base64.b64encode(k).decode("ascii"): list(v or []) for k, v in mapping.items()}
            return allowed_certifiers, requested_types
    except Exception:
        pass
    # dict-like
    if isinstance(req, dict):
        # Check for forbidden snake_case keys
        forbidden_keys = {"certificate_types": "certificateTypes"}
        for snake_key, camel_key in forbidden_keys.items():
            if snake_key in req:
                raise ValueError(
                    f"RequestedCertificateSet key '{snake_key}' is not supported. Use '{camel_key}' instead."
                )

        allowed_certifiers = req.get("certifiers") or req.get("Certifiers") or []
        types_dict = req.get("certificateTypes") or req.get("types") or {}
        # In utils tests, type keys are simple strings. Keep as-is.
        for k, v in types_dict.items():
            requested_types[str(k)] = list(v or [])
    return allowed_certifiers, requested_types


def _extract_incoming_fields(incoming):
    # Check for forbidden snake_case keys
    if "serial_number" in incoming:
        raise ValueError("Certificate key 'serial_number' is not supported. Use 'serialNumber' instead.")

    cert_type = incoming.get("type")
    serial_number = incoming.get("serialNumber")
    subject = incoming.get("subject")
    certifier = incoming.get("certifier")
    fields = incoming.get("fields") or {}
    signature = incoming.get("signature")
    keyring = incoming.get("keyring") or {}
    return cert_type, serial_number, subject, certifier, fields, signature, keyring


def _key_hex(key):
    """Return a public key (PublicKey or bytes) as hex; strings and None are returned unchanged."""
    if key is None or isinstance(key, str):
        return key
    return key.hex()


def _ensure_subject_matches(subject, identity_key):
    """Raise unless the certificate's subject is the sender's identity key."""
    subject = _key_hex(subject)
    if subject != identity_key:
        raise ValueError(
            f'The subject of one of your certificates ("{subject}") is not the same as the request sender ("{identity_key}").'
        )


def _build_verifiable_certificate(incoming):
    """Build a VerifiableCertificate from a certificate in its wire (TypeScript) form."""
    from bsv.auth.verifiable_certificate import VerifiableCertificate

    cert_type, serial_number, subject, certifier, fields, signature, keyring = _extract_incoming_fields(incoming)
    return VerifiableCertificate(
        cert_type, serial_number, subject, certifier, incoming.get("revocationOutpoint"), fields, keyring, signature
    )


def _enforce_requested_constraints(allowed_certifiers, requested_types, cert):
    """Check that the certifier and type were requested; return the fields requested for the type."""
    certifier = _key_hex(cert.certifier)
    if certifier not in [_key_hex(c) for c in allowed_certifiers]:
        raise ValueError(
            f"Certificate with serial number {cert.serial_number} has an unrequested certifier: {certifier}"
        )
    requested_fields = requested_types.get(cert.type)
    if requested_fields is None:
        raise ValueError(f"Certificate with type {cert.type} was not requested")
    return requested_fields


def _ensure_requested_fields_revealed(revealed, requested_fields, serial_number):
    """Raise unless the revealed fields are a non-empty subset of the requested fields."""
    if not revealed or not set(revealed) <= set(requested_fields):
        raise ValueError(f"Certificate {serial_number} did not reveal a non-empty requested field set")
