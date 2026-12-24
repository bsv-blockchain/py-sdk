"""Input checks must not disappear when Python runs with -O, which strips assert statements."""

import subprocess
import sys
import textwrap

import pytest

from bsv.keys import PrivateKey


def test_ecies_decrypt_rejects_a_modified_message():
    key = PrivateKey(7)
    message = bytearray(key.public_key().encrypt(b"A" * 64))
    message[60] ^= 1
    with pytest.raises(ValueError, match="incorrect hmac checksum"):
        key.decrypt(bytes(message))


def test_checks_are_preserved_under_python_optimization():
    code = textwrap.dedent("""\
        from bsv.curve import Point, curve_multiply
        from bsv.hd.bip32 import Xprv
        from bsv.hd.bip39 import mnemonic_from_entropy, validate_mnemonic
        from bsv.keys import PrivateKey

        if __debug__:
            raise RuntimeError("subprocess is not running with optimization enabled")

        key = PrivateKey(7)
        message = bytearray(key.public_key().encrypt(b"A" * 64))
        if key.decrypt(bytes(message)) != b"A" * 64:
            raise RuntimeError("valid ECIES message was not decrypted")
        message[60] ^= 1

        for name, call in {
            "modified ECIES message": lambda: key.decrypt(bytes(message)),
            "mnemonic with a wrong checksum": lambda: validate_mnemonic(" ".join(["abandon"] * 12)),
            "entropy of 32 bits": lambda: mnemonic_from_entropy(bytes(4)),
            "extended key of a wrong length": lambda: Xprv(bytes(77)),
            "point off the curve": lambda: curve_multiply(2, Point(10, 13)),
        }.items():
            try:
                call()
            except ValueError:
                pass
            else:
                raise RuntimeError(f"accepted: {name}")
        """)

    result = subprocess.run([sys.executable, "-O", "-c", code], capture_output=True, text=True, check=False)

    assert result.returncode == 0, result.stderr
