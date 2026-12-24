import hashlib
import hmac
import os
from base64 import b64decode, b64encode
from typing import Callable, Optional, Tuple, Union

from .aes_cbc import aes_decrypt_with_iv, aes_encrypt_with_iv
from .base58 import base58check_encode
from .constants import NETWORK_ADDRESS_PREFIX_DICT, NETWORK_WIF_PREFIX_DICT, PUBLIC_KEY_COMPRESSED_PREFIX_LIST, Network
from .curve import Point, curve, curve_add, curve_get_y, curve_multiply, on_curve
from .hash import hash160, hash256, hmac_sha256, hmac_sha512

# ---------------------------------------------------------------------------
# Crypto backend: _bsv_native (direct libsecp256k1) → pure Python fallback
# ---------------------------------------------------------------------------
from .native import NATIVE_AVAILABLE
from .native import NATIVE_MODULE as _bsv_native
from .polynomial import KeyShares, PointInFiniteField, Polynomial
from .utils import (
    decode_wif,
    deserialize_ecdsa_der,
    deserialize_ecdsa_recoverable,
    serialize_ecdsa_der,
    stringify_ecdsa_recoverable,
    text_digest,
    unstringify_ecdsa_recoverable,
)

_CRYPTO_BACKEND = "native" if NATIVE_AVAILABLE else "python"


# ---------------------------------------------------------------------------
# Pure Python ECDSA helpers (used when _bsv_native is unavailable)
# ---------------------------------------------------------------------------


def _rfc6979_k(msg_hash: bytes, secret: bytes) -> int:
    # RFC 6979 bits2octets: the hash enters the HMAC reduced mod n, as libsecp256k1 does.
    msg_hash = (int.from_bytes(msg_hash, "big") % curve.n).to_bytes(32, "big")
    v = b"\x01" * 32
    k = b"\x00" * 32
    k = hmac.new(k, v + b"\x00" + secret + msg_hash, hashlib.sha256).digest()
    v = hmac.new(k, v, hashlib.sha256).digest()
    k = hmac.new(k, v + b"\x01" + secret + msg_hash, hashlib.sha256).digest()
    v = hmac.new(k, v, hashlib.sha256).digest()
    while True:
        v = hmac.new(k, v, hashlib.sha256).digest()
        candidate = int.from_bytes(v, "big")
        if 1 <= candidate < curve.n:
            return candidate
        k = hmac.new(k, v + b"\x00", hashlib.sha256).digest()
        v = hmac.new(k, v, hashlib.sha256).digest()


def _ecdsa_sign_recoverable_py(z: int, k: int, secret: bytes) -> bytes:
    d = int.from_bytes(secret, "big")
    R = curve_multiply(k, curve.g)
    r = R.x
    s = (pow(k, -1, curve.n) * (z + r * d)) % curve.n

    recovery_id = 0 if R.y % 2 == 0 else 1
    if s > curve.n // 2:
        s = curve.n - s
        recovery_id ^= 1

    return r.to_bytes(32, "big") + s.to_bytes(32, "big") + bytes([recovery_id])


def _ecdsa_verify_py(r: int, s: int, z: int, pubkey_point: Point) -> bool:
    if r < 1 or r >= curve.n or s < 1 or s >= curve.n:
        return False
    s_inv = pow(s, -1, curve.n)
    u1 = (z * s_inv) % curve.n
    u2 = (r * s_inv) % curve.n
    point = curve_add(curve_multiply(u1, curve.g), curve_multiply(u2, pubkey_point))
    if point is None:
        return False
    return point.x % curve.n == r


def _ecdsa_recover_py(r: int, s: int, recovery_id: int, z: int) -> Point:
    y = curve_get_y(r, recovery_id % 2 == 0)
    R = Point(r, y)
    r_inv = pow(r, -1, curve.n)
    u1 = (-z * r_inv) % curve.n
    u2 = (s * r_inv) % curve.n
    Q = curve_add(curve_multiply(u1, curve.g), curve_multiply(u2, R))
    if Q is None:
        raise ValueError("recovery failed: result is point at infinity")
    return Q


def _validate_public_key_point(point: Point) -> None:
    """Reject malformed or non-canonical secp256k1 public-key points."""
    if not isinstance(point.x, int) or not isinstance(point.y, int):
        raise ValueError("public key coordinates must be integers")
    if not (0 <= point.x < curve.p and 0 <= point.y < curve.p):
        raise ValueError("public key coordinates out of range")
    if not on_curve(point):
        raise ValueError("public key not on curve")


def _pubkey_validate_and_compress(pk: bytes) -> tuple[bytes, bytes | None]:
    if len(pk) == 33:
        prefix = pk[0]
        if prefix not in (0x02, 0x03):
            raise ValueError("invalid compressed public key prefix")
        x = int.from_bytes(pk[1:33], "big")
        if not 0 <= x < curve.p:
            raise ValueError("public key coordinates out of range")
        y = curve_get_y(x, prefix == 0x02)
        _validate_public_key_point(Point(x, y))
        return pk, None
    if len(pk) == 65:
        if pk[0] != 0x04:
            raise ValueError("invalid uncompressed public key prefix")
        x = int.from_bytes(pk[1:33], "big")
        y = int.from_bytes(pk[33:65], "big")
        _validate_public_key_point(Point(x, y))
        prefix = b"\x02" if y % 2 == 0 else b"\x03"
        return prefix + pk[1:33], pk
    raise ValueError("invalid public key length")


class PublicKey:
    def __init__(self, public_key: Union[str, bytes, Point, "PublicKey"]):
        """
        create public key from serialized hex string or bytes, or curve point, or another PublicKey
        """
        self.compressed: bool = True

        if isinstance(public_key, Point):
            self._init_from_point(public_key)
        elif isinstance(public_key, PublicKey):
            self._raw = public_key.serialize(True)
            self._raw_unc = None
            self.compressed = public_key.compressed
        else:
            self._init_from_serialized(public_key)

    def _init_from_point(self, point: Point) -> None:
        _validate_public_key_point(point)
        x_bytes = point.x.to_bytes(32, "big")
        y_bytes = point.y.to_bytes(32, "big")
        uncompressed = b"\x04" + x_bytes + y_bytes
        if _CRYPTO_BACKEND == "native":
            self._raw: bytes = _bsv_native.pubkey_serialize(uncompressed, True)
            self._raw_unc: bytes = uncompressed
        else:
            prefix = b"\x02" if point.y % 2 == 0 else b"\x03"
            self._raw = prefix + x_bytes
            self._raw_unc = uncompressed

    def _init_from_serialized(self, public_key: str | bytes) -> None:
        if isinstance(public_key, str):
            pk: bytes = bytes.fromhex(public_key)
        elif isinstance(public_key, bytes):
            pk: bytes = public_key
        else:
            raise TypeError("unsupported public key type")
        self.compressed = pk[:1] in PUBLIC_KEY_COMPRESSED_PREFIX_LIST
        if _CRYPTO_BACKEND == "native":
            _bsv_native.pubkey_parse(pk)
            self._raw = _bsv_native.pubkey_serialize(pk, True)
            self._raw_unc = None
        else:
            self._raw, self._raw_unc = _pubkey_validate_and_compress(pk)

    def point(self) -> Point:
        if _CRYPTO_BACKEND == "native":
            x, y = _bsv_native.pubkey_point(self._raw)
            return Point(x, y)
        x = int.from_bytes(self._raw[1:33], "big")
        y = curve_get_y(x, self._raw[0] == 0x02)
        return Point(x, y)

    def serialize(self, compressed: Optional[bool] = None) -> bytes:
        compressed = self.compressed if compressed is None else compressed
        if _CRYPTO_BACKEND == "native":
            return _bsv_native.pubkey_serialize(self._raw, compressed)
        if compressed:
            return self._raw
        if self._raw_unc is not None:
            return self._raw_unc
        x = int.from_bytes(self._raw[1:33], "big")
        y = curve_get_y(x, self._raw[0] == 0x02)
        self._raw_unc = b"\x04" + self._raw[1:33] + y.to_bytes(32, "big")
        return self._raw_unc

    def hex(self, compressed: Optional[bool] = None) -> str:
        return self.serialize(compressed).hex()

    def hash160(self, compressed: Optional[bool] = None) -> bytes:
        """
        :returns: public key hash corresponding to this public key
        """
        return hash160(self.serialize(compressed))

    hash = hash160

    def address(self, compressed: Optional[bool] = None, network: Network = Network.MAINNET) -> str:
        """
        :returns: P2PKH address corresponding to this public key
        """
        return base58check_encode(NETWORK_ADDRESS_PREFIX_DICT.get(network) + self.hash160(compressed))

    def verify(self, signature: bytes, message: bytes, hasher: Optional[Callable[[bytes], bytes]] = hash256) -> bool:
        """
        verify serialized ECDSA signature in bitcoin strict DER (low-s) format
        """
        if _CRYPTO_BACKEND == "native":
            msg32 = hasher(message) if hasher else message
            return _bsv_native.ecdsa_verify(signature, msg32, self.serialize())
        msg32 = hasher(message) if hasher else message
        r, s = deserialize_ecdsa_der(signature)
        return _ecdsa_verify_py(r, s, int.from_bytes(msg32, "big"), self.point())

    def verify_recoverable(
        self, signature: bytes, message: bytes, hasher: Optional[Callable[[bytes], bytes]] = hash256
    ) -> bool:
        """
        verify serialized recoverable ECDSA signature in format "r (32 bytes) + s (32 bytes) + recovery_id (1 byte)"
        """
        r, s, _ = deserialize_ecdsa_recoverable(signature)
        der = serialize_ecdsa_der((r, s))
        return self.verify(der, message, hasher) and self == recover_public_key(signature, message, hasher)

    def derive_shared_secret(self, key: "PrivateKey") -> bytes:
        if _CRYPTO_BACKEND == "native":
            result = _bsv_native.pubkey_tweak_mul(self.serialize(), key.serialize(), self.compressed)
            return result
        result_point = curve_multiply(int.from_bytes(key.serialize(), "big"), self.point())
        return PublicKey(result_point).serialize(self.compressed)

    def encrypt(self, message: bytes) -> bytes:
        """
        Electrum ECIES (aka BIE1) encryption
        """
        ephemeral_private_key = PrivateKey()
        ecdh_key: bytes = self.derive_shared_secret(ephemeral_private_key)
        key: bytes = hashlib.sha512(ecdh_key).digest()
        iv, key_e, key_m = key[0:16], key[16:32], key[32:]
        cipher: bytes = aes_encrypt_with_iv(key_e, iv, message)
        encrypted: bytes = b"BIE1" + ephemeral_private_key.public_key().serialize() + cipher
        mac: bytes = hmac.new(key_m, encrypted, hashlib.sha256).digest()
        return encrypted + mac

    def encrypt_text(self, text: str) -> str:
        """
        :returns: BIE1 encrypted text, base64 encoded
        """
        message: bytes = text.encode("utf-8")
        return b64encode(self.encrypt(message)).decode("ascii")

    def derive_child(self, private_key: "PrivateKey", invoice_number: str) -> "PublicKey":
        """
        derive a child key with BRC-42
        :param private_key: the private key of the other party
        :param invoice_number: the invoice number used to derive the child key
        :return: the derived child key
        """
        shared_key = self.derive_shared_secret(private_key)
        hashing = hmac_sha256(shared_key, invoice_number.encode("utf-8"))
        point = curve_multiply(int.from_bytes(hashing, "big"), curve.g)
        final_point = curve_add(self.point(), point)
        return PublicKey(final_point)

    def __eq__(self, o: object) -> bool:
        if isinstance(o, PublicKey):
            return self.serialize(compressed=True) == o.serialize(compressed=True)
        return super().__eq__(o)  # pragma: no cover

    def __str__(self) -> str:  # pragma: no cover
        return f"<PublicKey hex={self.hex()}>"

    def __repr__(self) -> str:  # pragma: no cover
        return self.__str__()


class PrivateKey:
    def __init__(self, private_key: str | int | bytes | None = None, network: Optional[Network] = None):
        """
        create private key from WIF (str), or int, or bytes
        random a new private key if None

        :raises ValueError: if the key is not 32 bytes in the range 1 to n-1 (n is the curve order)
        """
        self.network: Network = network or Network.MAINNET
        self.compressed: bool = True

        if private_key is None:
            self._secret: bytes = os.urandom(32)
            while not self._is_valid_secret(self._secret):
                self._secret = os.urandom(32)  # pragma: no cover
        elif isinstance(private_key, str):
            private_key_bytes, self.compressed, self.network = decode_wif(private_key)
            self._secret = private_key_bytes
        elif isinstance(private_key, int):
            # Out-of-range integers may not fit in 32 bytes; b"" fails the check below.
            self._secret = private_key.to_bytes(32, "big") if 0 < private_key < curve.n else b""
        elif isinstance(private_key, bytes):
            self._secret = private_key
        else:
            raise TypeError("unsupported private key type")

        if not self._is_valid_secret(self._secret):
            raise ValueError("private key must be 32 bytes in the range 1 to n-1")

    def _is_valid_secret(self, secret: bytes) -> bool:
        if _CRYPTO_BACKEND == "native":
            return _bsv_native.seckey_verify(secret)
        return len(secret) == 32 and int.from_bytes(secret, "big") > 0 and int.from_bytes(secret, "big") < curve.n

    def public_key(self) -> PublicKey:
        if _CRYPTO_BACKEND == "native":
            pk_bytes = _bsv_native.pubkey_from_secret(self._secret, self.compressed)
            return PublicKey(pk_bytes)
        point = curve_multiply(self.int(), curve.g)
        pk = PublicKey(point)
        pk.compressed = self.compressed
        return pk

    def address(self, compressed: Optional[bool] = None, network: Optional[Network] = None) -> str:
        """
        :returns: P2PKH address corresponding to this private key
        """
        compressed = self.compressed if compressed is None else compressed
        network = network or self.network
        return self.public_key().address(compressed, network)

    def wif(self, compressed: Optional[bool] = None, network: Optional[Network] = None) -> str:
        compressed = self.compressed if compressed is None else compressed
        network = network or self.network
        key_bytes = self.serialize()
        compressed_bytes = b"\x01" if compressed else b""
        return base58check_encode(NETWORK_WIF_PREFIX_DICT.get(network) + key_bytes + compressed_bytes)

    def int(self) -> int:
        return int.from_bytes(self._secret, "big")

    def serialize(self) -> bytes:
        return self._secret

    def hex(self) -> str:
        return self._secret.hex()

    def der(self) -> bytes:  # pragma: no cover
        raise NotImplementedError("DER export is not supported")

    def pem(self) -> bytes:  # pragma: no cover
        raise NotImplementedError("PEM export is not supported")

    def sign(
        self, message: bytes, hasher: Optional[Callable[[bytes], bytes]] = hash256, k: Optional[int] = None
    ) -> bytes:
        """
        :param k: custom nonce, for R-puzzles. Leave it out otherwise: RFC 6979 then derives a safe one.
            Anyone who knows ``k`` can compute this private key from the signature, and so can anyone who sees
            two signatures made with the same ``k``. Pass ``k`` only with a throwaway key.
        :returns: ECDSA signature in bitcoin strict DER (low-s) format
        :raises ValueError: if ``k`` is not in the range 1 to n-1 (n is the curve order)
        """
        msg32 = hasher(message) if hasher else message
        if k is not None:
            if not 0 < k < curve.n:
                raise ValueError("k must be in the range 1 to n-1")
            if _CRYPTO_BACKEND == "native":
                return _bsv_native.ecdsa_sign_with_k(msg32, self._secret, k.to_bytes(32, "big"))
            return self._sign_digest_with_k(msg32, k)
        if _CRYPTO_BACKEND == "native":
            return _bsv_native.ecdsa_sign(msg32, self._secret)
        k_val = _rfc6979_k(msg32, self._secret)
        return self._sign_digest_with_k(msg32, k_val)

    def _sign_digest_with_k(self, digest: bytes, k: int) -> bytes:
        """Sign an already-hashed message with a custom nonce in pure Python."""
        z = int.from_bytes(digest, "big")

        k = k % curve.n
        if k == 0:
            raise ValueError("Invalid nonce k")

        R = curve_multiply(k, curve.g)
        if R is None:
            raise ValueError("Invalid R value")
        r = R.x

        d = int.from_bytes(self.serialize(), "big")
        s = (pow(k, -1, curve.n) * (z + r * d)) % curve.n
        if s == 0:
            raise ValueError("Invalid s value")

        if s > curve.n // 2:
            s = curve.n - s

        r_bytes = r.to_bytes((r.bit_length() + 7) // 8, "big")
        s_bytes = s.to_bytes((s.bit_length() + 7) // 8, "big")

        if r_bytes[0] & 0x80:
            r_bytes = b"\x00" + r_bytes
        if s_bytes[0] & 0x80:
            s_bytes = b"\x00" + s_bytes

        signature = (
            b"\x30"
            + (4 + len(r_bytes) + len(s_bytes)).to_bytes(1, "big")
            + b"\x02"
            + len(r_bytes).to_bytes(1, "big")
            + r_bytes
            + b"\x02"
            + len(s_bytes).to_bytes(1, "big")
            + s_bytes
        )

        return signature

    def verify(self, signature: bytes, message: bytes, hasher: Optional[Callable[[bytes], bytes]] = hash256) -> bool:
        """
        verify ECDSA signature in bitcoin strict DER (low-s) format
        """
        return self.public_key().verify(signature, message, hasher)

    def sign_recoverable(self, message: bytes, hasher: Optional[Callable[[bytes], bytes]] = hash256) -> bytes:
        """
        :returns: serialized recoverable ECDSA signature (aka compact signature) in format
                    r (32 bytes) + s (32 bytes) + recovery_id (1 byte)
        """
        if _CRYPTO_BACKEND == "native":
            msg32 = hasher(message) if hasher else message
            return _bsv_native.ecdsa_sign_recoverable(msg32, self._secret)
        msg32 = hasher(message) if hasher else message
        z = int.from_bytes(msg32, "big")
        k_val = _rfc6979_k(msg32, self._secret)
        return _ecdsa_sign_recoverable_py(z, k_val, self._secret)

    def verify_recoverable(
        self, signature: bytes, message: bytes, hasher: Optional[Callable[[bytes], bytes]] = hash256
    ) -> bool:
        """
        verify serialized recoverable ECDSA signature in format "r (32 bytes) + s (32 bytes) + recovery_id (1 byte)"
        """
        return self.public_key().verify_recoverable(signature, message, hasher)

    def sign_text(self, text: str) -> tuple[str, str]:
        """sign arbitrary text with bitcoin private key
        :returns: (p2pkh_address, stringified_recoverable_ecdsa_signature)
        This function follows Bitcoin Signed Message Format.
        For BRC-77, use signed_message.py instead.
        """
        message: bytes = text_digest(text)
        return self.address(), stringify_ecdsa_recoverable(self.sign_recoverable(message), self.compressed)

    def derive_shared_secret(self, key: PublicKey) -> bytes:
        if _CRYPTO_BACKEND == "native":
            result = _bsv_native.pubkey_tweak_mul(key.serialize(), self.serialize(), key.compressed)
            return result
        result_point = curve_multiply(self.int(), key.point())
        return PublicKey(result_point).serialize(key.compressed)

    def decrypt(self, message: bytes) -> bytes:
        """
        Electrum ECIES (aka BIE1) decryption
        """
        assert len(message) >= 85, "invalid encrypted length"
        encrypted, mac = message[:-32], message[-32:]
        magic_bytes, ephemeral_public_key, cipher = encrypted[:4], PublicKey(encrypted[4:37]), encrypted[37:]
        assert magic_bytes.decode("utf-8") == "BIE1", "invalid magic bytes"
        ecdh_key = self.derive_shared_secret(ephemeral_public_key)
        key = hashlib.sha512(ecdh_key).digest()
        iv, key_e, key_m = key[0:16], key[16:32], key[32:]
        assert hmac.new(key_m, encrypted, hashlib.sha256).digest().hex() == mac.hex(), "incorrect hmac checksum"
        return aes_decrypt_with_iv(key_e, iv, cipher)

    def decrypt_text(self, text: str) -> str:
        """
        decrypt BIE1 encrypted, base64 encoded text
        """
        message: bytes = b64decode(text)
        return self.decrypt(message).decode("utf-8")

    def encrypt(self, message: bytes) -> bytes:  # pragma: no cover
        """
        Electrum ECIES (aka BIE1) encryption
        """
        return self.public_key().encrypt(message)

    def encrypt_text(self, text: str) -> str:  # pragma: no cover
        """
        :returns: BIE1 encrypted text, base64 encoded
        """
        return self.public_key().encrypt_text(text)

    def derive_child(self, public_key: PublicKey, invoice_number: str) -> "PrivateKey":
        """
        derive a child key with BRC-42
        :param public_key: the public key of the other party
        :param invoice_number: the invoice number used to derive the child key
        :return: the derived child key
        """
        shared_key = self.derive_shared_secret(public_key)
        hashing = hmac_sha256(shared_key, invoice_number.encode("utf-8"))
        return PrivateKey((self.int() + int.from_bytes(hashing, "big")) % curve.n)

    def __eq__(self, o: object) -> bool:
        if isinstance(o, PrivateKey):
            return self._secret == o._secret
        return super().__eq__(o)  # pragma: no cover

    def __str__(self) -> str:  # pragma: no cover
        return f"<PrivateKey wif={self.wif()} int={self.int()}>"

    def __repr__(self) -> str:  # pragma: no cover
        return self.__str__()

    @classmethod
    def from_hex(cls, octets: str | bytes) -> "PrivateKey":
        b: bytes = octets if isinstance(octets, bytes) else bytes.fromhex(octets)
        return PrivateKey(b)

    @classmethod
    def from_der(cls, octets: str | bytes) -> "PrivateKey":  # pragma: no cover
        raise NotImplementedError("DER import is not supported")

    @classmethod
    def from_pem(cls, octets: str | bytes) -> "PrivateKey":  # pragma: no cover
        raise NotImplementedError("PEM import is not supported")

    def to_key_shares(self, threshold: int, total_shares: int) -> "KeyShares":
        """
        Split the private key into shares using Shamir's Secret Sharing Scheme.

        Args:
            threshold: The minimum number of shares required to reconstruct the private key
            total_shares: The total number of shares to generate

        Returns:
            A KeyShares object containing the generated shares

        Raises:
            ValueError: If threshold or total_shares are invalid
        """

        # Input validation
        if not isinstance(threshold, int) or not isinstance(total_shares, int):
            raise ValueError("threshold and totalShares must be numbers")
        if threshold < 2:
            raise ValueError("threshold must be at least 2")
        if total_shares < 2:
            raise ValueError("totalShares must be at least 2")
        if threshold > total_shares:
            raise ValueError("threshold should be less than or equal to totalShares")

        # Create polynomial from private key
        poly = Polynomial.from_private_key(self.int(), threshold)

        # Generate shares
        points = []
        used_x_coordinates = set()

        seed = os.urandom(64)

        for i in range(total_shares):
            x = None
            attempts = 0

            while x is None or x == 0 or x in used_x_coordinates:
                counter = [i, attempts, *list(os.urandom(32))]
                counter_bytes = bytes(counter)

                h = hmac_sha512(seed, counter_bytes)
                x = int.from_bytes(h, "big") % curve.p

                attempts += 1
                if attempts > 5:
                    raise ValueError("Failed to generate unique x coordinate after 5 attempts")

            used_x_coordinates.add(x)
            y = poly.value_at(x)

            points.append(PointInFiniteField(x, y))

        integrity = self.public_key().hash160().hex()[:8]

        return KeyShares(points, threshold, integrity)

    def to_backup_shares(self, threshold: int, total_shares: int) -> list:
        """
        Creates a backup of the private key by splitting it into shares.

        Args:
            threshold: The number of shares which will be required to reconstruct the private key
            total_shares: The number of shares to generate for distribution

        Returns:
            List of share strings in backup format
        """
        key_shares = self.to_key_shares(threshold, total_shares)
        return key_shares.to_backup_format()

    @staticmethod
    def from_backup_shares(shares: list) -> "PrivateKey":
        """
        Reconstructs a private key from backup shares.

        Args:
            shares: List of share strings in backup format

        Returns:
            The reconstructed PrivateKey object

        Raises:
            ValueError: If shares are invalid or inconsistent
        """
        return PrivateKey.from_key_shares(KeyShares.from_backup_format(shares))

    @staticmethod
    def from_key_shares(key_shares: "KeyShares") -> "PrivateKey":
        """
        Combines shares to reconstruct the private key.

        Args:
            key_shares: A KeyShares object containing the shares

        Returns:
            The reconstructed PrivateKey object

        Raises:
            ValueError: If not enough shares are provided or shares are invalid
        """

        points = key_shares.points
        threshold = key_shares.threshold
        integrity = key_shares.integrity

        # Validate inputs
        if threshold < 2:
            raise ValueError("threshold must be at least 2")
        if len(points) < threshold:
            raise ValueError(f"At least {threshold} shares are required to reconstruct the private key")

        # Check for duplicate x values
        for i in range(threshold):
            for j in range(i + 1, threshold):
                if points[i].x == points[j].x:
                    raise ValueError("Duplicate share detected, each must be unique.")

        # Create polynomial from points
        poly = Polynomial(points[:threshold], threshold)

        # Evaluate polynomial at x=0 to get the private key
        secret_value = poly.value_at(0)

        # Create private key from secret value
        private_key = PrivateKey(secret_value)

        # Verify integrity by comparing hash of public key
        reconstructed_integrity = private_key.public_key().hash160().hex()[:8]
        if reconstructed_integrity != integrity:
            raise ValueError("Integrity hash mismatch")

        return private_key


def verify_signed_text(
    text: str, address: str, signature: str, hasher: Optional[Callable[[bytes], bytes]] = hash256
) -> bool:
    """
    verify signed arbitrary text
    """
    serialized_recoverable, compressed = unstringify_ecdsa_recoverable(signature)
    r, s, _ = deserialize_ecdsa_recoverable(serialized_recoverable)
    message: bytes = text_digest(text)
    public_key: PublicKey = recover_public_key(serialized_recoverable, message, hasher)
    der: bytes = serialize_ecdsa_der((r, s))
    return public_key.verify(der, message, hasher) and public_key.address(compressed=compressed) == address


def recover_public_key(
    signature: bytes, message: bytes, hasher: Optional[Callable[[bytes], bytes]] = hash256
) -> PublicKey:
    """
    recover public key from serialized recoverable ECDSA signature in format
      "r (32 bytes) + s (32 bytes) + recovery_id (1 byte)"
    """
    if _CRYPTO_BACKEND == "native":
        msg32 = hasher(message) if hasher else message
        pk_bytes = _bsv_native.ecdsa_recover(signature, msg32, True)
        return PublicKey(pk_bytes)
    msg32 = hasher(message) if hasher else message
    r_int, s_int, recovery_id = deserialize_ecdsa_recoverable(signature)
    z = int.from_bytes(msg32, "big")
    point = _ecdsa_recover_py(r_int, s_int, recovery_id, z)
    return PublicKey(point)
