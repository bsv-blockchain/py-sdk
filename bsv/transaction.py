import math
from contextlib import suppress
from io import BytesIO
from typing import Any, Dict, List, Optional, Union

from .broadcaster import Broadcaster, BroadcastResponse
from .broadcasters import default_broadcaster
from .chaintracker import ChainTracker
from .chaintrackers import default_chain_tracker
from .constants import (
    SIGHASH,
    TRANSACTION_FEE_RATE,
    TRANSACTION_LOCKTIME,
    TRANSACTION_VERSION,
)
from .fee_models import LivePolicy
from .hash import hash256
from .merkle_path import MerklePath
from .native import NATIVE_AVAILABLE as _USE_NATIVE_TX
from .native import NATIVE_MODULE as _bsv_native
from .script.script import Script
from .script.type import P2PKH
from .transaction_input import TransactionInput, txid_to_bytes_le
from .transaction_output import TransactionOutput
from .transaction_preimage import _outputs_to_bytes_for_input, build_verification_context, tx_preimage, tx_preimages
from .utils import Reader, Writer, unsigned_to_varint


# Lazy import to avoid circular dependency
def Spend(params):  # NOSONAR - Matches TS SDK naming (class Spend)
    from .script.spend import Spend as SpendClass

    return SpendClass(params)


class InsufficientFunds(ValueError):
    pass


class Transaction:
    def __init__(
        self,
        tx_inputs: Optional[list[TransactionInput]] = None,
        tx_outputs: Optional[list[TransactionOutput]] = None,
        version: int = TRANSACTION_VERSION,
        locktime: int = TRANSACTION_LOCKTIME,
        merkle_path: Optional[MerklePath] = None,
        **kwargs,
    ):
        self.inputs: list[TransactionInput] = tx_inputs or []
        self.outputs: list[TransactionOutput] = tx_outputs or []
        self.version: int = version
        self.locktime: int = locktime
        self.merkle_path = merkle_path

        self.kwargs: dict[str, Any] = dict(**kwargs) or {}

        self._cached_hash: Optional[bytes] = None
        self._cached_txid: Optional[str] = None
        self._preimage_cache: Optional[list[bytes]] = None
        self._preimage_scripts: Optional[list[Script]] = None

    def serialize(self) -> bytes:
        if (
            _USE_NATIVE_TX
            and all(type(i) is TransactionInput for i in self.inputs)
            and all(type(o) is TransactionOutput for o in self.outputs)
        ):
            inputs = [
                {
                    "source_txid": tx_input.source_txid,
                    "source_output_index": tx_input.source_output_index,
                    "unlocking_script": (tx_input.unlocking_script.serialize() if tx_input.unlocking_script else b""),
                    "sequence": tx_input.sequence,
                }
                for tx_input in self.inputs
            ]
            outputs = [
                {
                    "satoshis": tx_output.satoshis,
                    "locking_script": tx_output.locking_script.serialize(),
                }
                for tx_output in self.outputs
            ]
            return _bsv_native.tx_to_bytes(
                self.version,
                inputs,
                outputs,
                self.locktime,
            )

        return self._serialize_python()

    def _serialize_python(self) -> bytes:
        """Serialize using the pure-Python fallback."""
        raw = self.version.to_bytes(4, "little")
        raw += unsigned_to_varint(len(self.inputs))
        for tx_input in self.inputs:
            raw += tx_input.serialize()
        raw += unsigned_to_varint(len(self.outputs))
        for tx_output in self.outputs:
            raw += tx_output.serialize()
        raw += self.locktime.to_bytes(4, "little")
        return raw

    def _invalidate_hash_cache(self):
        self._cached_hash = None
        self._cached_txid = None

    def add_input(self, tx_input: TransactionInput) -> "Transaction":  # pragma: no cover
        if isinstance(tx_input, TransactionInput):
            self.inputs.append(tx_input)
            self._invalidate_hash_cache()
        else:
            raise TypeError("unsupported transaction input type")
        return self

    def add_inputs(self, tx_inputs: list[TransactionInput]) -> "Transaction":
        for tx_input in tx_inputs:
            self.add_input(tx_input)
        return self

    def add_output(self, tx_output: TransactionOutput) -> "Transaction":  # pragma: no cover
        self.outputs.append(tx_output)
        self._invalidate_hash_cache()
        return self

    def add_outputs(self, tx_outputs: list[TransactionOutput]) -> "Transaction":
        for tx_output in tx_outputs:
            self.add_output(tx_output)
        return self

    def hex(self) -> str:  # pragma: no cover
        return self.serialize().hex()

    raw = hex

    def hash(self) -> bytes:
        if self._cached_hash is None:
            self._cached_hash = hash256(self.serialize())
        return self._cached_hash

    def txid(self) -> str:
        if self._cached_txid is None:
            self._cached_txid = self.hash()[::-1].hex()
        return self._cached_txid

    def preimage(self, index: int) -> bytes:
        """
        :returns: digest of the input specified by index
        """
        if not isinstance(index, int) or not 0 <= index < len(self.inputs):
            raise ValueError(f"index out of range [0, {len(self.inputs)})")
        if self._preimage_cache is not None and self._preimage_scripts[index] is self.inputs[index].locking_script:
            return self._preimage_cache[index]
        return tx_preimage(index, self.inputs, self.outputs, self.version, self.locktime)

    def calc_input_signature_hash(
        self, input_index: int, hash_type: int, script_code: Script, prev_satoshis: int = 0
    ) -> bytes:
        """
        Calculate the signature hash for a specific input using the appropriate algorithm.

        :param input_index: Index of the input to calculate the signature hash for
        :param hash_type: 32-bit unsigned integer specifying the hash type (including ForkID bit)
        :param script_code: The script code to use for hashing
        :param prev_satoshis: The satoshis value of the previous output (for BIP143)
        :returns: The signature hash digest (32 bytes)
        """
        # Ensure hash_type is treated as uint32
        hash_type = hash_type & 0xFFFFFFFF

        if SIGHASH.use_otda(hash_type):
            preimage = self._calc_input_preimage_legacy(input_index, hash_type)
        else:
            preimage = self._calc_input_preimage_bip143(input_index, hash_type, script_code, prev_satoshis)
        return hash256(preimage)

    def _calc_input_preimage_bip143(
        self, input_index: int, hash_type: int, _script_code: Script, prev_satoshis: int
    ) -> bytes:
        """
        Calculate BIP143/ForkID preimage for signature hashing.
        Uses tx_input.locking_script as the script_code (parameter kept for interface compatibility).
        """
        if _USE_NATIVE_TX:
            return self._calc_input_preimage_bip143_native(input_index, hash_type, prev_satoshis)

        tx_input = self.inputs[input_index]

        # Calculate BIP143 hash components
        hash_prevouts = self._calc_hash_prevouts(hash_type)
        hash_sequence = self._calc_hash_sequence(hash_type)
        hash_outputs = self._calc_hash_outputs(hash_type, input_index)

        # Build the preimage
        return self._build_bip143_preimage(
            tx_input, hash_prevouts, hash_sequence, hash_outputs, hash_type, prev_satoshis
        )

    def _calc_input_preimage_bip143_native(self, input_index: int, hash_type: int, prev_satoshis: int) -> bytes:
        input_tuples = []
        for i, inp in enumerate(self.inputs):
            sh = hash_type if i == input_index else int(inp.sighash)
            sats = prev_satoshis if (prev_satoshis != 0 and i == input_index) else (inp.satoshis or 0)
            # The signing input's scriptCode enters the digest, so it must be present
            # (parity with the pure-Python _build_bip143_preimage). A non-signing input's
            # script never enters this digest, so a missing one is replaced with b"".
            if i == input_index or inp.locking_script:
                script = inp.locking_script.serialize()
            else:
                script = b""
            input_tuples.append(
                (
                    inp.source_txid,
                    inp.source_output_index,
                    script,
                    sats,
                    inp.sequence,
                    sh,
                )
            )
        output_bytes = _outputs_to_bytes_for_input(self.outputs, input_index, hash_type)
        preimages = _bsv_native.tx_preimages(self.version, self.locktime, input_tuples, output_bytes)
        return preimages[input_index]

    def _calc_hash_prevouts(self, hash_type: int) -> bytes:
        """Calculate hashPrevouts component for BIP143."""
        if hash_type & int(SIGHASH.ANYONECANPAY):
            return b"\x00" * 32

        prevouts_data = b""
        for inp in self.inputs:
            prevouts_data += txid_to_bytes_le(inp.source_txid)
            prevouts_data += inp.source_output_index.to_bytes(4, "little")
        return hash256(prevouts_data)

    def _calc_hash_sequence(self, hash_type: int) -> bytes:
        """Calculate hashSequence component for BIP143."""
        if (
            hash_type & int(SIGHASH.ANYONECANPAY)
            or (hash_type & 0x1F) == int(SIGHASH.SINGLE)
            or (hash_type & 0x1F) == int(SIGHASH.NONE)
        ):
            return b"\x00" * 32

        sequence_data = b""
        for inp in self.inputs:
            sequence_data += inp.sequence.to_bytes(4, "little")
        return hash256(sequence_data)

    def _calc_hash_outputs(self, hash_type: int, input_index: int) -> bytes:
        """Calculate hashOutputs component for BIP143."""
        sighash_type = hash_type & 0x1F
        if sighash_type == int(SIGHASH.SINGLE) and input_index < len(self.outputs):
            return hash256(self.outputs[input_index].serialize())
        elif sighash_type == int(SIGHASH.NONE):
            return b"\x00" * 32
        else:
            outputs_data = b""
            for out in self.outputs:
                outputs_data += out.serialize()
            return hash256(outputs_data)

    def _build_bip143_preimage(
        self,
        tx_input,
        hash_prevouts: bytes,
        hash_sequence: bytes,
        hash_outputs: bytes,
        hash_type: int,
        prev_satoshis: int,
    ) -> bytes:
        """Build the final BIP143 preimage."""
        from io import BytesIO

        from .utils import unsigned_to_varint

        stream = BytesIO()
        # 1. nVersion (4-byte little endian)
        stream.write(self.version.to_bytes(4, "little"))
        # 2. hashPrevouts (32 bytes)
        stream.write(hash_prevouts)
        # 3. hashSequence (32 bytes)
        stream.write(hash_sequence)
        # 4. outpoint (32-byte hash + 4-byte little endian)
        stream.write(txid_to_bytes_le(tx_input.source_txid))
        stream.write(tx_input.source_output_index.to_bytes(4, "little"))
        # 5. scriptCode (varint length + bytes)
        script_bytes = tx_input.locking_script.serialize()
        stream.write(unsigned_to_varint(len(script_bytes)))
        stream.write(script_bytes)
        # 6. value of output (8-byte little endian)
        prev_sats = prev_satoshis if prev_satoshis != 0 else (tx_input.satoshis or 0)
        stream.write(prev_sats.to_bytes(8, "little"))
        # 7. nSequence of input (4-byte little endian)
        stream.write(tx_input.sequence.to_bytes(4, "little"))
        # 8. hashOutputs (32 bytes)
        stream.write(hash_outputs)
        # 9. nLocktime (4-byte little endian)
        stream.write(self.locktime.to_bytes(4, "little"))
        # 10. sighash type (4-byte little endian) - full uint32
        stream.write(hash_type.to_bytes(4, "little"))

        return stream.getvalue()

    def _calc_input_preimage_legacy(self, input_index: int, hash_type: int) -> bytes:
        """
        Calculate legacy preimage for signature hashing.
        Implements the original Bitcoin signature hashing algorithm with SIGHASH_SINGLE bug.
        """
        # Handle SIGHASH_SINGLE out-of-range bug
        if self._is_sighash_single_out_of_range(hash_type, input_index):
            return b"\x01" + (b"\x00" * 31)

        tx_copy = self._create_transaction_copy_for_signing(input_index)
        self._apply_sighash_modifications(tx_copy, input_index, hash_type)

        return self._serialize_modified_transaction(tx_copy, hash_type)

    def _is_sighash_single_out_of_range(self, hash_type: int, input_index: int) -> bool:
        """Check if SIGHASH_SINGLE is out of range (legacy bug)."""
        return (hash_type & 0x1F) == int(SIGHASH.SINGLE) and input_index >= len(self.outputs)

    def _create_transaction_copy_for_signing(self, input_index: int) -> "Transaction":
        """Create a copy of the transaction for signing modifications."""
        from io import BytesIO

        tx_copy = Transaction(
            tx_inputs=[
                inp.__class__(
                    source_transaction=inp.source_transaction,
                    source_txid=inp.source_txid,
                    source_output_index=inp.source_output_index,
                    unlocking_script=Script.from_bytes(b""),  # Clear unlocking scripts
                    sequence=inp.sequence,
                )
                for inp in self.inputs
            ],
            version=self.version,
            locktime=self.locktime,
        )
        tx_copy.outputs = self.outputs.copy()

        # Set the script for the input we're signing
        tx_copy.inputs[input_index].unlocking_script = self.inputs[input_index].locking_script

        return tx_copy

    def _apply_sighash_modifications(self, tx_copy: "Transaction", input_index: int, hash_type: int) -> None:
        """Apply sighash type modifications to the transaction copy."""
        if hash_type & int(SIGHASH.NONE):
            self._apply_sighash_none(tx_copy, input_index)
        elif hash_type & int(SIGHASH.SINGLE):
            self._apply_sighash_single(tx_copy, input_index)

        if hash_type & int(SIGHASH.ANYONECANPAY):
            self._apply_sighash_anyonecanpay(tx_copy, input_index)

    def _apply_sighash_none(self, tx_copy: "Transaction", input_index: int) -> None:
        """Apply SIGHASH_NONE modifications."""
        tx_copy.outputs.clear()
        # Clear sequences for other inputs
        for i, inp in enumerate(tx_copy.inputs):
            if i != input_index:
                inp.sequence = 0

    def _apply_sighash_single(self, tx_copy: "Transaction", input_index: int) -> None:
        """Apply SIGHASH_SINGLE modifications."""
        tx_copy.outputs = tx_copy.outputs[: input_index + 1]
        # Null out outputs before the input index
        for i in range(input_index):
            tx_copy.outputs[i].satoshis = 0xFFFFFFFFFFFFFFFF  # -1 as underflow
            tx_copy.outputs[i].locking_script = Script.from_bytes(b"")
        # Clear sequences for other inputs
        for i, inp in enumerate(tx_copy.inputs):
            if i != input_index:
                inp.sequence = 0

    def _apply_sighash_anyonecanpay(self, tx_copy: "Transaction", input_index: int) -> None:
        """Apply SIGHASH_ANYONECANPAY modifications."""
        # Only keep the input we're signing
        tx_copy.inputs = [tx_copy.inputs[input_index]]

    def _serialize_modified_transaction(self, tx_copy: "Transaction", hash_type: int) -> bytes:
        """Serialize the modified transaction and append hash type."""
        return tx_copy.serialize() + hash_type.to_bytes(4, "little")

    def sign(self, bypass: bool = True) -> "Transaction":
        """
        :bypass: if True then ONLY sign inputs which unlocking script is None, otherwise sign all the inputs
        sign all inputs according to their script type
        """
        for out in self.outputs:
            if out.satoshis is None:
                if out.change:
                    raise ValueError(
                        "There are still change outputs with uncomputed amounts. Use the fee() method to compute the change amounts and transaction fees prior to signing."
                    )
                else:
                    raise ValueError(
                        "One or more transaction outputs is missing an amount. Ensure all output amounts are provided before signing."
                    )

        needs_signing = any(inp.unlocking_script is None or not bypass for inp in self.inputs)
        if needs_signing:
            self._preimage_cache = self._batch_preimages()
            self._preimage_scripts = [inp.locking_script for inp in self.inputs]
        try:
            for i in range(len(self.inputs)):
                tx_input = self.inputs[i]
                if tx_input.unlocking_script is None or not bypass:
                    tx_input.unlocking_script = tx_input.unlocking_script_template.sign(self, i)
        finally:
            self._preimage_cache = None
            self._preimage_scripts = None
        self._invalidate_hash_cache()
        return self

    def _batch_preimages(self) -> list[bytes]:
        """Compute all input preimages in a single O(N) pass."""
        has_otda = any(SIGHASH.use_otda(inp.sighash) for inp in self.inputs)

        if not has_otda:
            return tx_preimages(self.inputs, self.outputs, self.version, self.locktime)

        if all(SIGHASH.use_otda(inp.sighash) for inp in self.inputs):
            return [
                tx_preimage(i, self.inputs, self.outputs, self.version, self.locktime) for i in range(len(self.inputs))
            ]

        bip143 = tx_preimages(self.inputs, self.outputs, self.version, self.locktime)
        return [
            (
                tx_preimage(i, self.inputs, self.outputs, self.version, self.locktime)
                if SIGHASH.use_otda(self.inputs[i].sighash)
                else bip143[i]
            )
            for i in range(len(self.inputs))
        ]

    def total_value_in(self) -> int:
        return sum([tx_input.satoshis for tx_input in self.inputs])

    def total_value_out(self) -> int:
        return sum([tx_output.satoshis for tx_output in self.outputs])

    def get_fee(self) -> int:
        """
        :returns: actual fee paid of this transaction under the current state
        """
        return self.total_value_in() - self.total_value_out()

    def byte_length(self) -> int:
        """
        :returns: actual byte length of this transaction under the current state
        """
        return len(self.serialize())

    size = byte_length

    def estimated_byte_length(self) -> int:
        """
        :returns: estimated byte length of this transaction after signing
        if transaction has already signed, it will return the same value as function byte_length
        """
        estimated_length = (
            4 + len(unsigned_to_varint(len(self.inputs))) + len(unsigned_to_varint(len(self.outputs))) + 4
        )
        for tx_input in self.inputs:
            if tx_input.unlocking_script is not None:
                # unlocking script already set
                estimated_length += len(tx_input.serialize())
            else:
                estimated_length += 41 + tx_input.unlocking_script_template.estimated_unlocking_byte_length()
        for tx_output in self.outputs:
            estimated_length += (
                8 + len(tx_output.locking_script.byte_length_varint()) + tx_output.locking_script.byte_length()
            )
        return estimated_length

    estimated_size = estimated_byte_length

    def fee(self, model_or_fee=None, change_distribution="equal"):
        """
        Computes the transaction fee and adjusts the change outputs accordingly.
        This method can be called synchronously or from async contexts.

        :param model_or_fee: A fee model or a fee amount. If not provided, it defaults to an instance
            of `LivePolicy` that fetches the latest mining fees.
        :param change_distribution: Method of distributing change ('equal' or 'random'). Defaults to 'equal'.
        """
        if model_or_fee is None:
            # Retrieve the default fee model
            model_or_fee = LivePolicy.get_instance(fallback_sat_per_kb=int(TRANSACTION_FEE_RATE))

        # If the fee is provided as a fixed value (synchronous)
        if isinstance(model_or_fee, int):
            self._apply_fee_amount(model_or_fee, change_distribution)
            return model_or_fee

        # Compute the fee using the fee model
        fee_estimate = model_or_fee.compute_fee(self)

        # Apply the fee directly
        self._apply_fee_amount(fee_estimate, change_distribution)
        return fee_estimate

    def _apply_fee_amount(self, fee: int, change_distribution: str):
        change = 0
        for tx_in in self.inputs:
            if not tx_in.source_transaction:
                raise ValueError("Source transactions are required for all inputs during fee computation")
            change += tx_in.source_transaction.outputs[tx_in.source_output_index].satoshis

        change -= fee

        change_count = 0
        for out in self.outputs:
            if not out.change:
                change -= out.satoshis
            else:
                change_count += 1

        if change <= change_count:
            # Not enough change to distribute among the change outputs.
            # Remove all change outputs and leave the extra for the miners.
            self.outputs = [out for out in self.outputs if not out.change]
            self._invalidate_hash_cache()
            return

        # Distribute change among change outputs
        if change_distribution == "random":
            """Random change distribution not yet implemented."""
            raise NotImplementedError("Random change distribution is not yet implemented")
        elif change_distribution == "equal":
            per_output = change // change_count
            for out in self.outputs:
                if out.change:
                    out.satoshis = per_output
        self._invalidate_hash_cache()
        return None

    async def broadcast(
        self, broadcaster: Broadcaster = default_broadcaster(), _check_fee: bool = True
    ) -> BroadcastResponse:  # pragma: no cover
        return await broadcaster.broadcast(self)

    @classmethod
    def from_hex(cls, stream: str | bytes | Reader) -> Optional["Transaction"]:
        """Parse a transaction from hex string, bytes, or Reader.

        Returns None only for invalid hex format, raises exception for parse errors.
        """
        try:
            if isinstance(stream, str):
                return cls.from_reader(Reader(bytes.fromhex(stream)))
            elif isinstance(stream, bytes):
                return cls.from_reader(Reader(stream))
            return cls.from_reader(stream)
        except ValueError:
            # Invalid hex string
            return None

    @classmethod
    def from_beef(cls, stream: str | bytes | Reader, txid: Optional[str] = None) -> "Transaction":
        """
        Parse BEEF V1, V2 or Atomic BEEF and return one transaction linked to its source
        transactions and merkle paths (TS Transaction.fromBEEF).

        Returns the transaction with txid, else the Atomic BEEF subject, else the last transaction.
        Source transactions missing from the BEEF are left unset. A Reader is consumed to its end.
        """
        from .transaction.beef import new_beef_from_bytes

        if isinstance(stream, Reader):
            data = stream.read() or b""
        else:
            data = stream if isinstance(stream, bytes) else bytes.fromhex(stream)
        beef = new_beef_from_bytes(data)
        if not beef.txs:
            raise ValueError("beef must include at least one transaction.")
        target = txid or beef.atomic_txid or next(reversed(beef.txs))
        tx = beef.find_atomic_transaction(target)
        if tx is None:
            raise ValueError(f"Transaction with TXID {target} not found in BEEF data.")
        return tx

    @classmethod
    def from_atomic_beef(cls, data: str | bytes) -> "Transaction":
        """Parse Atomic BEEF (BRC-95) and return its subject transaction (TS Transaction.fromAtomicBEEF)."""
        from .transaction.beef import new_beef_from_bytes

        beef = new_beef_from_bytes(data if isinstance(data, bytes) else bytes.fromhex(data))
        if beef.atomic_txid is None:
            raise ValueError("beef must conform to BRC-95 and must contain the subject txid.")
        tx = beef.find_atomic_transaction(beef.atomic_txid)
        if tx is None:
            raise ValueError(f"Transaction with TXID {beef.atomic_txid} not found in BEEF data.")
        return tx

    def to_ef(self) -> bytes:
        writer = Writer()
        writer.write_uint32_le(self.version)
        writer.write(bytes.fromhex("0000000000ef"))
        writer.write_var_int_num(len(self.inputs))

        for i in self.inputs:
            if i.source_transaction is None:
                raise ValueError("All inputs must have source transactions when serializing to EF format")
            if i.source_txid and i.source_txid != "00" * 32:
                writer.write(txid_to_bytes_le(i.source_txid))
            else:
                writer.write(i.source_transaction.hash())
            writer.write_uint32_le(i.source_output_index)
            script_bin = i.unlocking_script.serialize()
            writer.write_var_int_num(len(script_bin))
            writer.write(script_bin)
            writer.write_uint32_le(i.sequence)
            writer.write_uint64_le(i.source_transaction.outputs[i.source_output_index].satoshis)
            locking_script_bin = i.source_transaction.outputs[i.source_output_index].locking_script.serialize()
            writer.write_var_int_num(len(locking_script_bin))
            writer.write(locking_script_bin)

        writer.write_var_int_num(len(self.outputs))
        for o in self.outputs:
            writer.write_uint64_le(o.satoshis)
            script_bin = o.locking_script.serialize()
            writer.write_var_int_num(len(script_bin))
            writer.write(script_bin)

        writer.write_uint32_le(self.locktime)
        return writer.to_bytes()

    @staticmethod
    def _find_or_combine_bump(bumps: list, merkle_path: "MerklePath") -> Optional[int]:
        """Return the index of an existing bump matching merkle_path, combining when roots match."""
        for i, bump in enumerate(bumps):
            if bump == merkle_path:
                return i
            if bump.block_height == merkle_path.block_height:
                root_a = bump.compute_root()
                root_b = merkle_path.compute_root()
                if root_a == root_b:
                    bump.combine(merkle_path)
                    return i
        return None

    def _collect_beef_entries(self, bumps: list, txs: list, seen: set, allow_partial: bool) -> None:
        """Append this transaction after its ancestors, each txid once (TS writeSerializedBEEF)."""
        txid = self.txid()
        if txid in seen:
            return
        obj = {"tx": self}
        if isinstance(self.merkle_path, MerklePath):
            index = Transaction._find_or_combine_bump(bumps, self.merkle_path)
            if index is None:
                index = len(bumps)
                bumps.append(self.merkle_path)
            obj["path_index"] = index
        else:
            for tx_input in reversed(self.inputs):
                if isinstance(tx_input.source_transaction, Transaction):
                    tx_input.source_transaction._collect_beef_entries(bumps, txs, seen, allow_partial)
                elif not allow_partial:
                    raise ValueError("A required source transaction is missing!")
        seen.add(txid)
        txs.append(obj)

    def to_beef(self, allow_partial: bool = False) -> bytes:
        """
        Serialize this transaction with its ancestors and their merkle paths as BEEF V1 (BRC-62).

        Args:
            allow_partial: leave out missing source transactions instead of raising ValueError.
        """
        writer = Writer()
        writer.write_uint32_le(4022206465)
        bumps = []
        txs = []
        self._collect_beef_entries(bumps, txs, set(), allow_partial)

        writer.write_var_int_num(len(bumps))
        for b in bumps:
            writer.write(b.to_binary())
        writer.write_var_int_num(len(txs))
        for t in txs:
            writer.write(t["tx"].serialize())
            if "path_index" in t:
                writer.write_uint8(1)
                writer.write_var_int_num(t["path_index"])
            else:
                writer.write_uint8(0)
        return writer.to_bytes()

    def to_atomic_beef(self, allow_partial: bool = False) -> bytes:
        """Serialize as Atomic BEEF (BRC-95): 0x01010101, this txid, then to_beef()."""
        return b"\x01\x01\x01\x01" + self.hash() + self.to_beef(allow_partial)

    @classmethod
    def from_reader(cls, reader: Reader) -> "Transaction":
        """Parse a transaction from a Reader.

        Raises ValueError if data is invalid or incomplete.
        """
        if _USE_NATIVE_TX:
            native_tx = cls._from_reader_native(reader)
            if native_tx is not None:
                return native_tx

        t = cls()
        t.version = reader.read_uint32_le()
        if t.version is None:
            raise ValueError("Incomplete data: cannot read transaction version")

        inputs_count = reader.read_var_int_num()
        if inputs_count is None:
            raise ValueError("Incomplete data: cannot read inputs count")

        for i in range(inputs_count):
            _input = TransactionInput.from_hex(reader)
            if _input is None:
                raise ValueError(f"Failed to parse input {i}")
            t.inputs.append(_input)

        outputs_count = reader.read_var_int_num()
        if outputs_count is None:
            raise ValueError("Incomplete data: cannot read outputs count")

        for i in range(outputs_count):
            _output = TransactionOutput.from_hex(reader)
            if _output is None:
                raise ValueError(f"Failed to parse output {i}")
            t.outputs.append(_output)

        t.locktime = reader.read_uint32_le()
        if t.locktime is None:
            raise ValueError("Incomplete data: cannot read locktime")

        return t

    @classmethod
    def _from_reader_native(cls, reader: Reader) -> Optional["Transaction"]:
        """Try parsing via the native backend; return None to fall back to pure Python."""
        pos_before = reader.tell()
        remaining = reader.getvalue()[pos_before:]
        if not remaining:
            return None
        try:
            d = _bsv_native.tx_from_bytes(remaining)
            reader.seek(pos_before + d["bytes_read"])
            return cls._from_native_dict(d)
        except ValueError:
            reader.seek(pos_before)
            return None

    @classmethod
    def _from_native_dict(cls, d: dict) -> "Transaction":
        """Construct a Transaction from the dict returned by _bsv_native.tx_from_bytes."""
        t = cls()
        t.version = d["version"]
        t.locktime = d["locktime"]
        for inp_d in d["inputs"]:
            t.inputs.append(
                TransactionInput(
                    source_txid=inp_d["source_txid"],
                    source_output_index=inp_d["source_output_index"],
                    unlocking_script=Script(inp_d["unlocking_script"]),
                    sequence=inp_d["sequence"],
                )
            )
        for out_d in d["outputs"]:
            t.outputs.append(
                TransactionOutput(
                    locking_script=Script(out_d["locking_script"]),
                    satoshis=out_d["satoshis"],
                )
            )
        return t

    async def verify(self, chaintracker: Optional[ChainTracker] = default_chain_tracker(), scripts_only=False) -> bool:
        if self.merkle_path and not scripts_only:
            proof_valid = await self.merkle_path.verify(self.txid(), chaintracker)
            if proof_valid:
                return True

        source_outputs = []
        source_transactions = []
        for i, tx_input in enumerate(self.inputs):
            if not tx_input.source_transaction:
                raise ValueError(
                    f"Verification failed because the input at index {i} of transaction {self.txid()} "
                    f"is missing an associated source transaction. "
                    f"This source transaction is required for transaction verification because there is no "
                    f"merkle proof for the transaction spending a UTXO it contains."
                )
            if not tx_input.unlocking_script:
                raise ValueError(
                    f"Verification failed because the input at index {i} of transaction {self.txid()} "
                    f"is missing an associated unlocking script. "
                    f"This script is required for transaction verification because there is no "
                    f"merkle proof for the transaction spending the UTXO."
                )

            source_output = tx_input.source_transaction.outputs[tx_input.source_output_index]
            # Scripts are validated before ancestors now, so a malformed source
            # output is reached even when an ancestor would have failed first.
            # Report it as missing data rather than letting it surface as a
            # TypeError/AttributeError from inside the script engine.
            if source_output.locking_script is None or source_output.satoshis is None:
                raise ValueError(
                    f"Verification failed because the input at index {i} of transaction {self.txid()} "
                    f"refers to a source output that is missing its locking script or amount."
                )
            source_outputs.append(source_output)
            source_transactions.append(tx_input.source_transaction)

        if not self.inputs:
            return True

        # Scripts first, ancestors second. Script validation only needs the source
        # outputs, not their provenance, and it is synchronous. Checking scripts
        # first rejects a transaction with a bad signature before any source
        # transaction is verified. The whole loop runs without an await, so the
        # shared context cannot observe a transaction mutated mid-pass.
        ctx = build_verification_context(self.inputs, self.outputs)

        for i, tx_input in enumerate(self.inputs):
            try:
                Spend(
                    {
                        "sourceTXID": tx_input.source_txid or tx_input.source_transaction.txid(),
                        "sourceOutputIndex": tx_input.source_output_index,
                        "sourceSatoshis": source_outputs[i].satoshis,
                        "lockingScript": source_outputs[i].locking_script,
                        "transactionVersion": self.version,
                        "otherInputs": [],
                        "inputIndex": i,
                        "unlockingScript": tx_input.unlocking_script,
                        "outputs": self.outputs,
                        "inputSequence": tx_input.sequence,
                        "lockTime": self.locktime,
                        "allInputs": ctx.all_inputs,
                        "verificationContext": ctx,
                    }
                ).validate()
            except RuntimeError:
                return False

        # Release before recursing: the ancestor walk below is recursive, so a
        # context held here would be held once per level of the chain.
        del ctx, source_outputs

        for source_transaction in source_transactions:
            if not await source_transaction.verify(chaintracker, scripts_only=scripts_only):
                return False

        return True

    def signature_hash(self, index: int) -> bytes:
        """
        Calculate the signature hash for the input at the specified index.
        This is the hash that gets signed for transaction signing.
        """
        preimage = self.preimage(index)
        return hash256(preimage)

    def to_json(self) -> str:
        """
        Convert the transaction to a JSON string representation.
        """
        import json

        tx_dict = {
            "txid": self.txid(),
            "version": self.version,
            "lockTime": self.locktime,
            "hex": self.hex(),
            "inputs": [
                {
                    "txid": inp.source_txid if hasattr(inp, "source_txid") and inp.source_txid else "",
                    "vout": inp.source_output_index if hasattr(inp, "source_output_index") else 0,
                    "sequence": inp.sequence,
                    "unlockingScript": inp.unlocking_script.hex() if inp.unlocking_script else "",
                    "satoshis": inp.satoshis if hasattr(inp, "satoshis") else 0,
                }
                for inp in self.inputs
            ],
            "outputs": [
                {
                    "satoshis": out.satoshis,
                    "lockingScript": out.locking_script.hex(),
                }
                for out in self.outputs
            ],
        }

        return json.dumps(tx_dict, indent=2)

    @classmethod
    def from_json(cls, json_str: str) -> "Transaction":
        """
        Create a Transaction from a JSON string representation.
        """
        import json

        tx_dict = json.loads(json_str)

        # If hex is provided, use it directly
        if "hex" in tx_dict:
            return cls.from_hex(tx_dict["hex"])

        # Otherwise, construct from components
        # Create inputs
        inputs = []
        for inp_dict in tx_dict.get("inputs", []):
            inp = TransactionInput(
                source_txid=inp_dict.get("txid", ""),
                source_output_index=inp_dict.get("vout", 0),
                sequence=inp_dict.get("sequence", 0xFFFFFFFF),
            )
            if "satoshis" in inp_dict:
                inp.satoshis = inp_dict["satoshis"]
            if inp_dict.get("unlockingScript"):
                from .script.script import Script

                inp.unlocking_script = Script(bytes.fromhex(inp_dict["unlockingScript"]))
            inputs.append(inp)

        # Create outputs
        outputs = []
        for out_dict in tx_dict.get("vout", tx_dict.get("outputs", [])):
            from .script.script import Script

            out = TransactionOutput(
                satoshis=out_dict["satoshis"],
                locking_script=Script(bytes.fromhex(out_dict.get("lockingScript", out_dict.get("scriptPubKey", "")))),
            )
            outputs.append(out)

        return cls(
            tx_inputs=inputs,
            tx_outputs=outputs,
            version=tx_dict.get("version", 1),
            locktime=tx_dict.get("lockTime", tx_dict.get("locktime", 0)),
        )

    @classmethod
    def parse_script_offsets(cls, octets: bytes | str) -> dict[str, list[dict[str, int]]]:
        """
        Since the validation of blockchain data is atomically transaction data validation,
        any application seeking to validate data in output scripts must store the entire transaction as well.
        Since the transaction data includes the output script data, saving a second copy of potentially
        large scripts can bloat application storage requirements.

        This function efficiently parses binary transaction data to determine the offsets and lengths of each script.
        This supports the efficient retrieval of script data from transaction data.

        @param octets: binary transaction data or hex string
        @returns: {
            inputs: { vin: number, offset: number, length: number }[]
            outputs: { vout: number, offset: number, length: number }[]
        }
        """
        if isinstance(octets, str):
            octets = bytes.fromhex(octets)

        br = Reader(octets)
        inputs: list[dict[str, int]] = []
        outputs: list[dict[str, int]] = []

        br.read(4)  # skip version
        inputs_length = br.read_var_int_num()
        for i in range(inputs_length):
            br.read(36)  # skip txid and vout
            script_length = br.read_var_int_num()
            inputs.append({"vin": i, "offset": br.tell(), "length": script_length})
            br.read(script_length + 4)  # script and sequence

        outputs_length = br.read_var_int_num()
        for i in range(outputs_length):
            br.read(8)
            script_length = br.read_var_int_num()
            outputs.append({"vout": i, "offset": br.tell(), "length": script_length})
            br.read(script_length)  # skip script

        return {"inputs": inputs, "outputs": outputs}
