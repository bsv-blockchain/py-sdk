import copy
from dataclasses import dataclass, field
from io import BytesIO
from typing import List, Optional

from .constants import SIGHASH
from .hash import hash256
from .native import NATIVE_AVAILABLE as _USE_NATIVE
from .native import NATIVE_MODULE as _bsv_native
from .transaction_input import TransactionInput, txid_to_bytes_le
from .transaction_output import TransactionOutput

_ZEROES_32 = b"\x00" * 32


@dataclass(slots=True)
class SignatureHashCache:
    # BIP143 hashes shared by every input of one transaction.
    hash_prevouts: bytes
    hash_sequence: bytes
    hash_outputs_all: bytes
    hash_outputs_single: dict[int, bytes] = field(default_factory=dict)


@dataclass(slots=True)
class PreparedVerificationContext:
    # Owned by a single verify() pass; never stored on Transaction.
    all_inputs: tuple
    native_inputs: tuple
    serialized_outputs: list
    sighash_cache: SignatureHashCache

    @property
    def shared_hashes(self) -> bytes:
        c = self.sighash_cache
        return c.hash_prevouts + c.hash_sequence + c.hash_outputs_all


def build_verification_context(
    inputs: list[TransactionInput],
    outputs: list[TransactionOutput],
) -> PreparedVerificationContext:
    # Same fallback as the Spend params in Transaction.verify(): an input whose
    # source transaction was attached after construction has no source_txid.
    txids = [inp.source_txid or inp.source_transaction.txid() for inp in inputs]
    hash_prevouts = hash256(
        b"".join(
            txid_to_bytes_le(txid) + inp.source_output_index.to_bytes(4, "little")
            for txid, inp in zip(txids, inputs, strict=True)
        )
    )
    hash_sequence = hash256(b"".join(inp.sequence.to_bytes(4, "little") for inp in inputs))
    serialized_outputs = [out.serialize() for out in outputs]
    hash_outputs_all = hash256(b"".join(serialized_outputs))

    cache = SignatureHashCache(
        hash_prevouts=hash_prevouts,
        hash_sequence=hash_sequence,
        hash_outputs_all=hash_outputs_all,
    )

    native_inputs = tuple(
        _input_to_tuple(inp, inp.locking_script.serialize() if inp.locking_script else b"", txid)
        for txid, inp in zip(txids, inputs, strict=True)
    )

    return PreparedVerificationContext(
        # The Python OTDA preimage serializes sibling outpoints from these, so they
        # need the resolved txid too. Copy rather than set it on the caller's input.
        all_inputs=tuple(
            inp if inp.source_txid else _with_source_txid(inp, txid) for txid, inp in zip(txids, inputs, strict=True)
        ),
        native_inputs=native_inputs,
        serialized_outputs=serialized_outputs,
        sighash_cache=cache,
    )


def _with_source_txid(inp: TransactionInput, txid: str) -> TransactionInput:
    resolved = copy.copy(inp)
    resolved.source_txid = txid
    return resolved


def tx_preimage_cached(
    input_index: int,
    current_input: TransactionInput,
    all_inputs: tuple,
    outputs: list[TransactionOutput],
    serialized_outputs: list,
    tx_version: int,
    tx_locktime: int,
    sighash_cache: SignatureHashCache,
) -> bytes:
    sighash = int(current_input.sighash)

    if SIGHASH.use_otda(sighash):
        inputs = list(all_inputs)
        inputs[input_index] = current_input
        return _preimage_otda(input_index, inputs, outputs, tx_version, tx_locktime)

    if not (sighash & SIGHASH.ANYONECANPAY):
        hash_prevouts = sighash_cache.hash_prevouts
    else:
        hash_prevouts = _ZEROES_32

    base = sighash & 0x1F
    if not (sighash & SIGHASH.ANYONECANPAY) and base != SIGHASH.SINGLE and base != SIGHASH.NONE:
        hash_sequence = sighash_cache.hash_sequence
    else:
        hash_sequence = _ZEROES_32

    if base != SIGHASH.SINGLE and base != SIGHASH.NONE:
        hash_outputs = sighash_cache.hash_outputs_all
    elif base == SIGHASH.SINGLE and input_index < len(serialized_outputs):
        cached = sighash_cache.hash_outputs_single.get(input_index)
        if cached is not None:
            hash_outputs = cached
        else:
            hash_outputs = hash256(serialized_outputs[input_index])
            sighash_cache.hash_outputs_single[input_index] = hash_outputs
    else:
        hash_outputs = _ZEROES_32

    return _preimage(current_input, tx_version, tx_locktime, hash_prevouts, hash_sequence, hash_outputs)


def _preimage(
    tx_input: TransactionInput,
    tx_version: int,
    tx_locktime: int,
    hash_prevouts: bytes,
    hash_sequence: bytes,
    hash_outputs: bytes,
) -> bytes:
    """
    BIP-143 https://github.com/bitcoin/bips/blob/master/bip-0143.mediawiki
     1. nVersion of the transaction (4-byte little endian)
     2. hashPrevouts (32-byte hash)
     3. hashSequence (32-byte hash)
     4. outpoint (32-byte hash + 4-byte little endian)
     5. scriptCode of the input (serialized as scripts inside CTxOuts)
     6. value of the output spent by this input (8-byte little endian)
     7. nSequence of the input (4-byte little endian)
     8. hashOutputs (32-byte hash)
     9. nLocktime of the transaction (4-byte little endian)
    10. sighash type of the signature (4-byte little endian)
    """
    stream = BytesIO()
    # 1
    stream.write(tx_version.to_bytes(4, "little"))
    # 2
    stream.write(hash_prevouts)
    # 3
    stream.write(hash_sequence)
    # 4
    stream.write(txid_to_bytes_le(tx_input.source_txid))
    stream.write(tx_input.source_output_index.to_bytes(4, "little"))
    # 5
    stream.write(tx_input.locking_script.byte_length_varint())
    stream.write(tx_input.locking_script.serialize())
    # 6
    stream.write(tx_input.satoshis.to_bytes(8, "little"))
    # 7
    stream.write(tx_input.sequence.to_bytes(4, "little"))
    # 8
    stream.write(hash_outputs)
    # 9
    stream.write(tx_locktime.to_bytes(4, "little"))
    # 10
    stream.write(tx_input.sighash.to_bytes(4, "little"))
    return stream.getvalue()


def _input_to_tuple(inp: TransactionInput, script: bytes, txid: Optional[str] = None) -> tuple:
    return (
        txid or inp.source_txid,
        inp.source_output_index,
        script,
        inp.satoshis or 0,
        inp.sequence,
        int(inp.sighash),
    )


def _inputs_to_tuples(inputs: list[TransactionInput]) -> list[tuple]:
    """Input tuples for the native batch preimage of ALL inputs.

    Every input is the signing input of its own preimage, so each locking_script
    enters a digest; a missing one is a caller error, surfaced here exactly as
    the pure-Python batch path does.
    """
    return [_input_to_tuple(inp, inp.locking_script.serialize()) for inp in inputs]


def _inputs_to_tuples_for_input(inputs: list[TransactionInput], signing_index: int) -> list[tuple]:
    """Input tuples for the native preimage of ONE signing input.

    Only ``inputs[signing_index]``'s locking_script enters the digest (BIP143
    scriptCode / OTDA scriptSig), so a missing one is surfaced as an error, matching
    the pure-Python single-input path. The other inputs' scripts never enter this
    digest — they contribute only outpoints (hashPrevouts) and sequences
    (hashSequence) — so a missing one is replaced with ``b""`` instead of crashing.
    This restores parity with the 2.2.x pure-Python behaviour for a tx parsed from
    raw hex where only the signing input's prev-output has been restored (issue #187).
    """
    return [
        _input_to_tuple(
            inp,
            inp.locking_script.serialize() if (i == signing_index or inp.locking_script) else b"",
        )
        for i, inp in enumerate(inputs)
    ]


def _outputs_to_bytes(outputs: list[TransactionOutput]) -> list[bytes]:
    return [out.serialize() for out in outputs]


def _serialize_output_for_preimage(out: TransactionOutput, committed: bool) -> bytes:
    """Serialize a single output for a native single-input preimage.

    ``committed`` outputs (the ones the signing input's sighash actually digests)
    are serialized as-is, so a genuinely missing amount still surfaces as an
    error — matching the pure-Python path and avoiding a silently-wrong signature.
    A *non-committed* output whose amount is not yet set (``satoshis is None``,
    e.g. a change output restored from wire or awaiting ``fee()``) is serialized
    with a zero-satoshis placeholder so the native path does not crash on a value
    that never enters this input's digest.
    """
    if committed or out.satoshis is not None:
        return out.serialize()
    return b"".join(
        [
            (0).to_bytes(8, "little"),
            out.locking_script.byte_length_varint(),
            out.locking_script.serialize(),
        ]
    )


def _outputs_to_bytes_for_input(outputs: list[TransactionOutput], input_index: int, sighash: int) -> list[bytes]:
    """Serialize outputs for the native preimage of one signing input.

    Mirrors the BIP143/OTDA output commitment of a single signing input:
    SIGHASH_ALL digests every output, SIGHASH_SINGLE only ``outputs[input_index]``,
    SIGHASH_NONE none. Only the committed outputs are serialized strictly; the
    rest are serialized defensively (see :func:`_serialize_output_for_preimage`)
    so an unfunded output elsewhere in the tx cannot crash the native path on an
    amount this input never signs. For already-funded transactions this returns
    exactly the same bytes as :func:`_outputs_to_bytes`.
    """
    base = sighash & 0x1F
    commits_all = base != int(SIGHASH.NONE) and base != int(SIGHASH.SINGLE)
    return [
        _serialize_output_for_preimage(out, commits_all or (base == int(SIGHASH.SINGLE) and i == input_index))
        for i, out in enumerate(outputs)
    ]


def tx_preimages(
    inputs: list[TransactionInput],
    outputs: list[TransactionOutput],
    tx_version: int,
    tx_locktime: int,
) -> list[bytes]:
    """
    :returns: the digests of unsigned transaction
    """
    if _USE_NATIVE:
        return _bsv_native.tx_preimages(tx_version, tx_locktime, _inputs_to_tuples(inputs), _outputs_to_bytes(outputs))

    _hash_prevouts = hash256(
        b"".join(txid_to_bytes_le(_in.source_txid) + _in.source_output_index.to_bytes(4, "little") for _in in inputs)
    )
    _hash_sequence = hash256(b"".join(_in.sequence.to_bytes(4, "little") for _in in inputs))
    _hash_outputs = hash256(b"".join(tx_output.serialize() for tx_output in outputs))
    digests = []
    for i in range(len(inputs)):
        sighash = inputs[i].sighash
        # hash previous outs
        if not sighash & SIGHASH.ANYONECANPAY:
            # if anyone can pay is not set
            hash_prevouts = _hash_prevouts
        else:
            hash_prevouts = b"\x00" * 32
        # hash sequence
        if not sighash & SIGHASH.ANYONECANPAY and sighash & 0x1F != SIGHASH.SINGLE and sighash & 0x1F != SIGHASH.NONE:
            # if none of anyone can pay, single, none is set
            hash_sequence = _hash_sequence
        else:
            hash_sequence = b"\x00" * 32
        # hash outputs
        if sighash & 0x1F != SIGHASH.SINGLE and sighash & 0x1F != SIGHASH.NONE:
            # if neither single nor none
            hash_outputs = _hash_outputs
        elif sighash & 0x1F == SIGHASH.SINGLE and i < len(outputs):
            # if single and the input index is smaller than the number of outputs
            hash_outputs = hash256(outputs[i].serialize())
        else:
            hash_outputs = b"\x00" * 32
        digests.append(_preimage(inputs[i], tx_version, tx_locktime, hash_prevouts, hash_sequence, hash_outputs))
    return digests


def _otda_serialize_input(stream, inp: TransactionInput, idx: int, input_index: int, base_type: int) -> None:
    """Serialize a single input for the OTDA preimage."""
    # outpoint
    stream.write(txid_to_bytes_le(inp.source_txid))
    stream.write(inp.source_output_index.to_bytes(4, "little"))
    # scriptSig: only for the signing input
    if idx == input_index:
        script_bytes = inp.locking_script.serialize()
        _write_varint(stream, len(script_bytes))
        stream.write(script_bytes)
    else:
        _write_varint(stream, 0)
    # sequence: zero for other inputs with NONE/SINGLE
    if idx != input_index and base_type in (int(SIGHASH.NONE), int(SIGHASH.SINGLE)):
        stream.write((0).to_bytes(4, "little"))
    else:
        stream.write(inp.sequence.to_bytes(4, "little"))


def _otda_serialize_outputs(stream, outputs: list[TransactionOutput], input_index: int, base_type: int) -> None:
    """Serialize outputs for the OTDA preimage based on sighash base type."""
    if base_type == int(SIGHASH.NONE):
        _write_varint(stream, 0)
        return
    if base_type == int(SIGHASH.SINGLE):
        if input_index >= len(outputs):
            raise ValueError("SIGHASH_SINGLE with input_index >= len(outputs) in OTDA path")
        out_count = input_index + 1
        _write_varint(stream, out_count)
        for i in range(out_count):
            if i < input_index:
                stream.write((0xFFFFFFFFFFFFFFFF).to_bytes(8, "little"))
                _write_varint(stream, 0)
            else:
                stream.write(outputs[i].serialize())
        return
    _write_varint(stream, len(outputs))
    for out in outputs:
        stream.write(out.serialize())


def _preimage_otda(
    input_index: int,
    inputs: list[TransactionInput],
    outputs: list[TransactionOutput],
    tx_version: int,
    tx_locktime: int,
) -> bytes:
    """
    OTDA (Original Transaction Digest Algorithm) preimage for Chronicle.
    This is the pre-ForkID original Bitcoin signature digest algorithm.
    Serializes the transaction directly (no hash commitments like BIP143).
    """
    sighash = inputs[input_index].sighash
    base_type = sighash & 0x1F

    stream = BytesIO()

    # nVersion
    stream.write(tx_version.to_bytes(4, "little"))

    # Serialize inputs (ANYONECANPAY: only include the signing input)
    if sighash & SIGHASH.ANYONECANPAY:
        tx_inputs = [(input_index, inputs[input_index])]
    else:
        tx_inputs = list(enumerate(inputs))

    _write_varint(stream, len(tx_inputs))
    for idx, inp in tx_inputs:
        _otda_serialize_input(stream, inp, idx, input_index, base_type)

    # Serialize outputs
    _otda_serialize_outputs(stream, outputs, input_index, base_type)

    # nLockTime
    stream.write(tx_locktime.to_bytes(4, "little"))

    # Sighash type (4 bytes LE)
    stream.write(sighash.to_bytes(4, "little"))

    return stream.getvalue()


def _write_varint(stream, n: int) -> None:
    """Write a Bitcoin varint to a stream."""
    if n < 0xFD:
        stream.write(n.to_bytes(1, "little"))
    elif n <= 0xFFFF:
        stream.write(b"\xfd")
        stream.write(n.to_bytes(2, "little"))
    elif n <= 0xFFFFFFFF:
        stream.write(b"\xfe")
        stream.write(n.to_bytes(4, "little"))
    else:
        stream.write(b"\xff")
        stream.write(n.to_bytes(8, "little"))


def tx_preimage(
    input_index: int,
    inputs: list[TransactionInput],
    outputs: list[TransactionOutput],
    tx_version: int,
    tx_locktime: int,
) -> bytes:
    """
    Calculates and returns the preimage for a specific input index.
    Routes to BIP143 or OTDA based on sighash flags.
    """
    sighash = inputs[input_index].sighash

    if SIGHASH.use_otda(sighash):
        if _USE_NATIVE:
            return _bsv_native.tx_preimage_otda(
                input_index,
                tx_version,
                tx_locktime,
                _inputs_to_tuples_for_input(inputs, input_index),
                _outputs_to_bytes_for_input(outputs, input_index, sighash),
            )
        return _preimage_otda(input_index, inputs, outputs, tx_version, tx_locktime)

    if _USE_NATIVE:
        preimages = _bsv_native.tx_preimages(
            tx_version,
            tx_locktime,
            _inputs_to_tuples_for_input(inputs, input_index),
            _outputs_to_bytes_for_input(outputs, input_index, sighash),
        )
        return preimages[input_index]

    # BIP143 path
    # hash previous outs
    if not sighash & SIGHASH.ANYONECANPAY:
        hash_prevouts = hash256(
            b"".join(
                txid_to_bytes_le(_in.source_txid) + _in.source_output_index.to_bytes(4, "little") for _in in inputs
            )
        )
    else:
        hash_prevouts = b"\x00" * 32

    # hash sequence
    if not sighash & SIGHASH.ANYONECANPAY and sighash & 0x1F != SIGHASH.SINGLE and sighash & 0x1F != SIGHASH.NONE:
        hash_sequence = hash256(b"".join(_in.sequence.to_bytes(4, "little") for _in in inputs))
    else:
        hash_sequence = b"\x00" * 32

    # hash outputs
    if sighash & 0x1F != SIGHASH.SINGLE and sighash & 0x1F != SIGHASH.NONE:
        hash_outputs = hash256(b"".join(tx_output.serialize() for tx_output in outputs))
    elif sighash & 0x1F == SIGHASH.SINGLE and input_index < len(outputs):
        hash_outputs = hash256(outputs[input_index].serialize())
    else:
        hash_outputs = b"\x00" * 32

    return _preimage(inputs[input_index], tx_version, tx_locktime, hash_prevouts, hash_sequence, hash_outputs)
