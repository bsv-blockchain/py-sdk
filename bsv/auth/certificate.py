import base64
from typing import Any, Dict, NamedTuple, Optional

from bsv.hash import sha256
from bsv.keys import PrivateKey, PublicKey
from bsv.utils import Reader, Writer, deserialize_ecdsa_der, serialize_ecdsa_der, unsigned_to_varint
from bsv.wallet import ProtoWallet

# Field order in the signed bytes must match the TypeScript SDK, which sorts names with localeCompare.
# For ASCII names that is the character order below, letters compared case-insensitively, and
# lowercase first when two names differ only in case.
_TS_CHARACTER_ORDER = " _-,;:!?.'\"()[]{}@*/\\&#%`^+<=>|~$0123456789abcdefghijklmnopqrstuvwxyz"
_TS_CHARACTER_RANK = {c: i for i, c in enumerate(_TS_CHARACTER_ORDER)}


def _ts_field_order_key(name: str) -> tuple[tuple[int, ...], tuple[bool, ...]]:
    """Sort key giving the TypeScript SDK's field order for ASCII names (non-ASCII names may not match)."""
    return (
        tuple(_TS_CHARACTER_RANK.get(c.lower(), len(_TS_CHARACTER_ORDER) + ord(c)) for c in name),
        tuple(c.isupper() for c in name),
    )


# Simple representation of Outpoint
class Outpoint(NamedTuple):
    txid: str  # 32byte hex string
    index: int


class Certificate:
    def __init__(
        self,
        cert_type: str,
        serial_number: str,
        subject: PublicKey,
        certifier: PublicKey,
        revocation_outpoint: Optional[Outpoint | str],
        fields: dict[str, str],
        signature: Optional[bytes] = None,
    ):
        self.type = cert_type  # base64 string
        self.serial_number = serial_number  # base64 string
        self.subject = subject
        self.certifier = certifier
        if isinstance(revocation_outpoint, str):
            # The TypeScript/BRC-100 form "<txid>.<index>"; without an index it is index 0, as TS reads it.
            txid, _, index = revocation_outpoint.partition(".")
            revocation_outpoint = Outpoint(txid, int(index or 0))
        self.revocation_outpoint = revocation_outpoint
        self.fields = fields  # {field_name: base64_encrypted_value}
        self.signature = signature

    @classmethod
    def from_binary(cls, data: bytes) -> "Certificate":
        """Parse a certificate from its binary form (the TypeScript SDK's toBinary layout)."""
        r = Reader(data)
        cert_type = base64.b64encode(r.read_bytes(32)).decode()
        serial_number = base64.b64encode(r.read_bytes(32)).decode()
        subject = PublicKey(r.read_bytes(33).hex())
        certifier = PublicKey(r.read_bytes(33).hex())
        txid = r.read_bytes(32).hex()
        index = r.read_var_int_num()
        revocation_outpoint = Outpoint(txid, index)
        num_fields = r.read_var_int_num()
        # Guard against a malformed/hostile field count. The Reader used here is
        # non-strict: read_bytes() past EOF returns b"" instead of raising, so an
        # attacker-supplied varint (up to 2**64-1) would otherwise spin this loop
        # the full declared count on a truncated certificate, exhausting CPU
        # (a DoS primitive for any consumer of this public wire-format parser).
        # Each field needs at least one byte on the wire, so a count larger than
        # the bytes remaining cannot describe a well-formed certificate.
        remaining = len(r.getvalue()) - r.tell()
        if num_fields is None or num_fields < 0 or num_fields > remaining:
            raise ValueError(f"Invalid certificate: field count {num_fields} exceeds {remaining} remaining byte(s)")
        fields = {}
        for _ in range(num_fields):
            name_len = r.read_var_int_num()
            remaining = len(r.getvalue()) - r.tell()
            if name_len is None or name_len < 0 or name_len > remaining:
                raise ValueError(
                    f"Invalid certificate: field name length {name_len} exceeds {remaining} remaining byte(s)"
                )
            name = r.read_bytes(name_len).decode()
            value_len = r.read_var_int_num()
            remaining = len(r.getvalue()) - r.tell()
            if value_len is None or value_len < 0 or value_len > remaining:
                raise ValueError(
                    f"Invalid certificate: field value length {value_len} exceeds {remaining} remaining byte(s)"
                )
            value = r.read_bytes(value_len).decode()
            fields[name] = value
        signature = r.read_bytes(72) if not r.eof() else None
        return cls(cert_type, serial_number, subject, certifier, revocation_outpoint, fields, signature)

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "Certificate":
        """Create a Certificate from its TS wire form (TS ``Certificate.fromObject``).

        ``revocationOutpoint`` is ``"<txid>.<index>"`` (parsed by the constructor). ``signature`` is optional hex.
        """
        signature = data.get("signature")
        return cls(
            data["type"],
            data["serialNumber"],
            PublicKey(data["subject"]),
            PublicKey(data["certifier"]),
            data["revocationOutpoint"],
            dict(data["fields"]),
            bytes.fromhex(signature) if signature else None,
        )

    def to_binary(self, include_signature: bool = True) -> bytes:
        """Serialize as the TypeScript SDK does: varint output index, fields in its order, then the signature."""
        w = Writer()
        w.write(base64.b64decode(self.type))
        w.write(base64.b64decode(self.serial_number))
        w.write(bytes.fromhex(self.subject.hex()))
        w.write(bytes.fromhex(self.certifier.hex()))
        w.write(bytes.fromhex(self.revocation_outpoint.txid))
        w.write_var_int_num(self.revocation_outpoint.index)
        w.write_var_int_num(len(self.fields))
        for k in sorted(self.fields, key=_ts_field_order_key):
            k_bytes = k.encode()
            v_bytes = self.fields[k].encode()
            w.write_var_int_num(len(k_bytes))
            w.write(k_bytes)
            w.write_var_int_num(len(v_bytes))
            w.write(v_bytes)
        if include_signature and self.signature:
            w.write(self.signature)
        return w.to_bytes()

    def verify(self) -> bool:
        """Check the BRC-52 signature: the certifier's key derived for "anyone", over SHA-256."""
        if not self.signature:
            raise ValueError("Certificate is not signed.")
        try:
            invoice = f"2-certificate signature-{self.type} {self.serial_number}"
            key = self.certifier.derive_child(PrivateKey(1), invoice)  # PrivateKey(1) is "anyone"
            return key.verify(self.signature, self.to_binary(include_signature=False), sha256)
        except Exception:
            return False

    def sign(self, certifier_wallet: Any) -> None:
        """Sign as the certifier (BRC-52). Takes a wallet, as TypeScript does, or a PrivateKey."""
        if self.signature:
            raise ValueError("Certificate already signed.")
        if isinstance(certifier_wallet, PrivateKey):
            certifier_wallet = ProtoWallet(certifier_wallet)
        self.certifier = PublicKey(certifier_wallet.get_public_key({"identityKey": True})["publicKey"])
        result = certifier_wallet.create_signature(
            {
                "data": self.to_binary(include_signature=False),
                "protocolID": [2, "certificate signature"],
                "keyID": f"{self.type} {self.serial_number}",
            }
        )
        if "signature" not in result:
            raise ValueError(f"Certifier wallet did not sign the certificate: {result.get('error')}")
        self.signature = bytes(result["signature"])
