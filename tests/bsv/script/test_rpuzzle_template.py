"""
Tests for RPuzzle script template implementation.

Translated from TS SDK RPuzzle template tests.
"""

import subprocess
import sys
import textwrap
from pathlib import Path

import pytest

from bsv.curve import curve, curve_multiply
from bsv.hash import hash160, hash256, sha1, sha256
from bsv.keys import PrivateKey
from bsv.script.spend import Spend
from bsv.script.type import P2PKH, RPuzzle
from bsv.transaction import Transaction, TransactionInput, TransactionOutput


class TestRPuzzleTemplate:
    """Test RPuzzle script template matching TS SDK tests."""

    def test_should_create_raw_rpuzzle_locking_script(self):
        """Test that lock creates raw RPuzzle locking script."""
        r_value = b"\x01" * 32  # 32-byte R value

        rpuzzle = RPuzzle("raw")
        locking_script = rpuzzle.lock(r_value)

        assert locking_script is not None
        assert len(locking_script.to_bytes()) > 0

    def test_should_create_sha256_rpuzzle_locking_script(self):
        """Test that lock creates SHA256 RPuzzle locking script."""
        r_value = b"\x01" * 32
        r_hash = sha256(r_value)

        rpuzzle = RPuzzle("SHA256")
        locking_script = rpuzzle.lock(r_hash)

        assert locking_script is not None
        assert len(locking_script.to_bytes()) > 0

    def test_should_create_sha1_rpuzzle_locking_script(self):
        """Test that lock creates SHA1 RPuzzle locking script."""
        r_value = b"\x01" * 32
        r_hash = sha1(r_value)

        rpuzzle = RPuzzle("SHA1")
        locking_script = rpuzzle.lock(r_hash)

        assert locking_script is not None
        assert len(locking_script.to_bytes()) > 0

    def test_should_create_hash160_rpuzzle_locking_script(self):
        """Test that lock creates HASH160 RPuzzle locking script."""
        r_value = b"\x01" * 32
        r_hash = hash160(r_value)

        rpuzzle = RPuzzle("HASH160")
        locking_script = rpuzzle.lock(r_hash)

        assert locking_script is not None
        assert len(locking_script.to_bytes()) > 0

    def test_should_create_unlocking_script_template(self):
        """Test that unlock creates unlocking script template."""
        from bsv.curve import curve

        k_value = 12345  # K value for R-puzzle
        private_key = PrivateKey()
        r_value = b"\x01" * 32

        rpuzzle = RPuzzle("raw")
        _ = rpuzzle.lock(r_value)
        unlocker = rpuzzle.unlock(k_value, private_key)

        assert unlocker is not None
        assert hasattr(unlocker, "sign")
        assert hasattr(unlocker, "estimated_unlocking_byte_length")

    def test_should_estimate_unlocking_script_length(self):
        """Test that unlocker estimates unlocking script length."""
        from bsv.curve import curve

        k_value = 12345
        private_key = PrivateKey()

        rpuzzle = RPuzzle("raw")
        unlocker = rpuzzle.unlock(k_value, private_key)

        length = unlocker.estimated_unlocking_byte_length()
        assert length > 0
        # RPuzzle unlocking script should be ~108 bytes
        assert length >= 100

    def test_import_creates_no_unlock_key(self):
        """Importing bsv.script.type builds no PrivateKey for RPuzzle.unlock()."""
        repo_root = Path(__file__).resolve().parents[3]
        probe = textwrap.dedent("""\
            import sys
            import types
            from pathlib import Path

            root = Path(sys.argv[1]).resolve()
            package = types.ModuleType("bsv")
            package.__path__ = [str(root / "bsv")]
            package.__package__ = "bsv"
            sys.modules["bsv"] = package

            import bsv.keys as keys

            created = []
            original_init = keys.PrivateKey.__init__

            def counting_init(self, *args, **kwargs):
                created.append(1)
                return original_init(self, *args, **kwargs)

            keys.PrivateKey.__init__ = counting_init

            import bsv.script.type as type_mod

            default = type_mod.RPuzzle.unlock.__defaults__[0]
            if default is not None:
                raise SystemExit(
                    f"import stored a {type(default).__name__} on RPuzzle.unlock"
                )
            if created:
                raise SystemExit(
                    f"importing bsv.script.type constructed PrivateKey {len(created)} time(s)"
                )
            print("import-ok")
            """)
        completed = subprocess.run(
            [sys.executable, "-c", probe, str(repo_root)],
            cwd=repo_root,
            capture_output=True,
            text=True,
            check=False,
        )
        assert completed.returncode == 0, f"{completed.stdout}\n{completed.stderr}"
        assert "import-ok" in completed.stdout

        assert RPuzzle.unlock.__defaults__[0] is None

    def test_omitted_unlock_key_is_new_per_signature(self):
        """One template signing two inputs without a key uses a different key for each."""
        tx, source_tx = _sign_two_rpuzzle_inputs(private_key=None)

        pubkeys = [inp.unlocking_script.chunks[1].data for inp in tx.inputs]
        assert pubkeys[0] != pubkeys[1]
        for i in range(2):
            assert _spend(tx, source_tx, i).validate()

    def test_explicit_unlock_key_signs_every_input(self):
        """A key passed to unlock() is used for every signature."""
        private_key = PrivateKey()
        tx, source_tx = _sign_two_rpuzzle_inputs(private_key=private_key)

        expected = private_key.public_key().serialize()
        assert [inp.unlocking_script.chunks[1].data for inp in tx.inputs] == [expected, expected]
        for i in range(2):
            assert _spend(tx, source_tx, i).validate()


def _sign_two_rpuzzle_inputs(private_key):
    """Spend two R-puzzle outputs with one unlocking template and sign the transaction."""
    k = PrivateKey().int()
    r = curve_multiply(k, curve.g).x % curve.n
    r_bytes = r.to_bytes((r.bit_length() + 8) // 8, "big")  # DER integer bytes, as the signature carries r

    source_tx = Transaction(
        [], [TransactionOutput(locking_script=RPuzzle().lock(r_bytes), satoshis=100) for _ in range(2)]
    )
    template = RPuzzle().unlock(k, private_key)
    tx = Transaction(
        [
            TransactionInput(
                source_transaction=source_tx,
                source_txid=source_tx.txid(),
                source_output_index=i,
                unlocking_script_template=template,
            )
            for i in range(2)
        ],
        [TransactionOutput(locking_script=P2PKH().lock(PrivateKey().address()), satoshis=150)],
    )
    tx.sign()
    return tx, source_tx


def _spend(tx, source_tx, i):
    """Build a Spend that runs input i of tx against the output it spends."""
    tx_input = tx.inputs[i]
    source_output = source_tx.outputs[tx_input.source_output_index]
    return Spend(
        {
            "sourceTXID": tx_input.source_txid,
            "sourceOutputIndex": tx_input.source_output_index,
            "sourceSatoshis": source_output.satoshis,
            "lockingScript": source_output.locking_script,
            "transactionVersion": tx.version,
            "otherInputs": [inp for j, inp in enumerate(tx.inputs) if j != i],
            "inputIndex": i,
            "unlockingScript": tx_input.unlocking_script,
            "outputs": tx.outputs,
            "inputSequence": tx_input.sequence,
            "lockTime": tx.locktime,
        }
    )
