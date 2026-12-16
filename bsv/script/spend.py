from contextlib import suppress
from typing import Literal

from ..constants import OPCODE_VALUE_NAME_DICT, SIGHASH, OpCode
from ..curve import curve
from ..hash import hash160, hash256, ripemd160, sha1, sha256
from ..keys import PublicKey
from ..native import NATIVE_AVAILABLE as _USE_NATIVE_VM
from ..native import NATIVE_MODULE as _bsv_native
from ..transaction_input import TransactionInput
from ..transaction_preimage import tx_preimage, tx_preimage_cached
from ..utils import deserialize_ecdsa_der, encode_pushdata, serialize_ecdsa_der, unsigned_to_bytes
from .script import Script, ScriptChunk


class ScriptNumberOverflow(ValueError):
    """A stack element is too wide to be read as a script number."""


MAX_SCRIPT_ELEMENT_SIZE = 1024 * 1024 * 1024
# Chronicle script-number ceiling, as returned by the node's
# MaxScriptNumLength() for the post-Chronicle era.
MAX_SCRIPT_NUMBER_LENGTH_AFTER_CHRONICLE = 32 * 1024 * 1024
MAX_MULTISIG_KEY_COUNT = pow(2, 31) - 1
REQUIRE_MINIMAL_PUSH = True
REQUIRE_PUSH_ONLY_UNLOCKING_SCRIPTS = True
REQUIRE_LOW_S_SIGNATURES = True
REQUIRE_CLEAN_STACK = True


def _signature_push(sig: bytes) -> Script:
    """The push the node's FindAndDelete removes for a signature: `CScript() <<
    sig`, the shortest length prefix then the bytes, also for a 1-byte value
    (never OP_1..OP_16, unlike `Script.write_bin`). Same rule as the C VM."""
    return Script(encode_pushdata(sig, minimal_push=False))


class Spend:
    def __init__(self, params):
        """
        Constructs a Spend object with necessary transaction details.

        :param str params['sourceTXID']: The transaction ID of the source UTXO.
        :param int params['sourceOutputIndex']: The index of the output in the source transaction.
        :param BigNumber params['sourceSatoshis']: The amount of satoshis in the source UTXO.
        :param LockingScript params['lockingScript']: The locking script associated with the UTXO.
        :param int params['transactionVersion']: The version of the current transaction.
        :param list params['otherInputs']: An array of other inputs in the transaction.
        :param list params['outputs']: The outputs of the current transaction.
        :param int params['inputIndex']: The index of this input in the current transaction.
        :param UnlockingScript params['unlockingScript']: The unlocking script for this spend.
        :param int params['inputSequence']: The sequence number of this input.
        :param int params['lockTime']: The lock time of the transaction.

        Example:
        spend = Spend({
            'sourceTXID': "abcd1234",  # sourceTXID
            'sourceOutputIndex': 0,  # sourceOutputIndex
            'sourceSatoshis': BigNumber(1000),  # sourceSatoshis
            'lockingScript': LockingScript.from_asm("OP_DUP OP_HASH160 abcd1234... OP_EQUALVERIFY OP_CHECKSIG"),
            'transactionVersion': 1,  # transactionVersion
            'otherInputs': [{'sourceTXID': "abcd1234", 'sourceOutputIndex': 1, 'sequence': 0xffffffff}],  # otherInputs
            'outputs': [{'satoshis': BigNumber(500), 'lockingScript': LockingScript.from_asm("OP_DUP...")}],  # outputs
            'inputIndex': 0,  # inputIndex
            'unlockingScript': UnlockingScript.from_asm("3045... 02ab..."),
            'inputSequence': 0xffffffff,  # inputSequence
            'lockTime': 0  # lockTime
        })
        """
        self.source_txid = params["sourceTXID"]
        self.source_output_index = params["sourceOutputIndex"]
        self.source_satoshis = params["sourceSatoshis"]
        # Evaluate the scripts' bytes, as the node does. The chunks a Script was
        # built from need not encode back to its bytes (from_asm pushes `0f` as
        # OP_15 but keeps a `0f` data chunk), and the subscript is signed from
        # the chunks (#247).
        self.locking_script: Script = Script(params["lockingScript"].serialize())
        self.transaction_version = params["transactionVersion"]
        self.other_inputs = params["otherInputs"]
        self.outputs = params["outputs"]
        self.input_index = params["inputIndex"]
        self.unlocking_script: Script = Script(params["unlockingScript"].serialize())
        self.input_sequence = params["inputSequence"]
        self.lock_time = params["lockTime"]
        self.all_inputs = params.get("allInputs")
        self._verification_context = params.get("verificationContext")
        # Checked once here so the native and pure-Python paths agree: each would
        # otherwise fail differently, or not at all, for an index outside allInputs.
        if self.all_inputs is not None and not 0 <= self.input_index < len(self.all_inputs):
            raise IndexError(f"inputIndex {self.input_index} out of range for {len(self.all_inputs)} allInputs")

        self.context: Literal["UnlockingScript", "LockingScript"] = "UnlockingScript"
        self.program_counter = 0
        self.last_code_separator = None
        self.stack = []
        self.alt_stack = []
        self.if_stack = []
        # Whether each open conditional has already seen its OP_ELSE.
        self.else_stack = []
        # Set by an OP_RETURN reached inside a conditional: execution stops but
        # the scan continues so unbalanced conditionals are still caught.
        self.non_top_level_return = False

    def step(self) -> None:
        # If the context is UnlockingScript, and we have reached the end,
        # set the context to LockingScript and zero the program counter
        if self.context == "UnlockingScript" and self.program_counter >= len(self.unlocking_script.chunks):
            if self.if_stack:
                self.script_evaluation_error(
                    "Every OP_IF, OP_NOTIF, or OP_ELSE must be terminated with "
                    "OP_ENDIF prior to the end of the unlocking script."
                )
            self.alt_stack = []
            self.if_stack = []
            self.else_stack = []
            self.last_code_separator = None
            self.non_top_level_return = False
            self.context = "LockingScript"
            self.program_counter = 0

        if self.context == "UnlockingScript":
            operation = self.unlocking_script.chunks[self.program_counter]
        else:
            operation = self.locking_script.chunks[self.program_counter]

        # Read instruction
        current_opcode = operation.op
        # After an OP_RETURN inside a conditional nothing runs but a further
        # OP_RETURN; the conditional opcodes are still tracked below.
        is_script_executing = (b"" not in self.if_stack) and (
            not self.non_top_level_return or current_opcode == OpCode.OP_RETURN
        )
        if current_opcode not in OPCODE_VALUE_NAME_DICT and not (b"\x01" <= current_opcode < OpCode.OP_PUSHDATA1):
            self.script_evaluation_error(f"An opcode is missing in this chunk of the {self.context}!")
        if operation.data is not None and len(operation.data) > MAX_SCRIPT_ELEMENT_SIZE:
            _m = f"It's not currently possible to push data larger than {MAX_SCRIPT_ELEMENT_SIZE} bytes."
            self.script_evaluation_error(_m)
        if is_script_executing and self.is_op_disabled(current_opcode):
            self.script_evaluation_error("This opcode is currently disabled.")

        if is_script_executing and OpCode.OP_0 <= current_opcode <= OpCode.OP_PUSHDATA4:
            if not self.is_relaxed() and REQUIRE_MINIMAL_PUSH and not self.is_chunk_minimal(operation):
                self.script_evaluation_error("This data is not minimally-encoded.")
            if operation.data is None:
                self.stack.append(b"")
            else:
                self.stack.append(operation.data)
        elif is_script_executing or (OpCode.OP_IF <= current_opcode <= OpCode.OP_ENDIF):
            if current_opcode in [
                OpCode.OP_1NEGATE,
                OpCode.OP_1,
                OpCode.OP_2,
                OpCode.OP_3,
                OpCode.OP_4,
                OpCode.OP_5,
                OpCode.OP_6,
                OpCode.OP_7,
                OpCode.OP_8,
                OpCode.OP_9,
                OpCode.OP_10,
                OpCode.OP_11,
                OpCode.OP_12,
                OpCode.OP_13,
                OpCode.OP_14,
                OpCode.OP_15,
                OpCode.OP_16,
            ]:
                n = int.from_bytes(current_opcode, "big") - (int.from_bytes(OpCode.OP_1, "big") - 1)
                self.stack.append(self.minimally_encode(n))

            elif current_opcode == OpCode.OP_VER:
                # Push transaction version as 4-byte little-endian
                self.stack.append(self.transaction_version.to_bytes(4, "little"))

            elif current_opcode in [OpCode.OP_VERIF, OpCode.OP_VERNOTIF]:
                f_value = False
                # These land in the OP_IF..OP_ENDIF range, so they are reached
                # inside a skipped branch too. Only the conditional stack may be
                # touched there -- consuming an operand would desynchronise the
                # data stack against the branch that was actually taken.
                if is_script_executing:
                    if len(self.stack) < 1:
                        self.script_evaluation_error("OP_VERIF/OP_VERNOTIF requires at least one item on the stack.")
                    buf = self.stack.pop()
                    if len(buf) == 4:
                        ver_bytes = self.transaction_version.to_bytes(4, "little")
                        f_value = buf == ver_bytes
                    if current_opcode == OpCode.OP_VERNOTIF:
                        f_value = not f_value
                self.if_stack.append(self.encode_bool(f_value))
                self.else_stack.append(False)

            elif current_opcode in [
                OpCode.OP_NOP,
                OpCode.OP_NOP1,
                OpCode.OP_NOP2,
                OpCode.OP_NOP3,
                OpCode.OP_NOP9,
                OpCode.OP_NOP10,
            ]:
                pass

            elif current_opcode in [OpCode.OP_IF, OpCode.OP_NOTIF]:
                f = False
                if is_script_executing:
                    if len(self.stack) < 1:
                        _m = "OP_IF and OP_NOTIF require at least one item on the stack when they are used!"
                        self.script_evaluation_error(_m)
                    octets = self.stacktop(-1)
                    if not self.is_relaxed():
                        # BIP141 MINIMALIF: only empty (false) or 0x01 (true); v2+ relaxes via is_relaxed().
                        if len(octets) > 1:
                            self.script_evaluation_error(
                                "OP_IF/OP_NOTIF condition is not minimally encoded (length must be 0 or 1)."
                            )
                        if len(octets) == 1 and octets[0] != 1:
                            self.script_evaluation_error(
                                "OP_IF/OP_NOTIF condition is not minimally encoded (must be empty or 0x01)."
                            )
                    f = self.cast_to_bool(octets)
                    if current_opcode == OpCode.OP_NOTIF:
                        f = not f
                    self.stack.pop()
                self.if_stack.append(self.encode_bool(f))
                self.else_stack.append(False)

            elif current_opcode == OpCode.OP_ELSE:
                if len(self.if_stack) == 0:
                    self.script_evaluation_error("OP_ELSE requires a preceeding OP_IF.")
                # Post-Genesis grammar: one OP_ELSE per OP_IF. The node rejects
                # the second with SCRIPT_ERR_UNBALANCED_CONDITIONAL.
                if self.else_stack and self.else_stack[-1]:
                    self.script_evaluation_error("OP_ELSE may only be used once for each OP_IF or OP_NOTIF.")
                if self.else_stack:
                    self.else_stack[-1] = True
                f = not self.cast_to_bool(self.if_stack[-1])
                self.if_stack[-1] = self.encode_bool(f)

            elif current_opcode == OpCode.OP_ENDIF:
                if len(self.if_stack) == 0:
                    self.script_evaluation_error("OP_ENDIF requires a preceeding OP_IF.")
                self.if_stack.pop()
                if self.else_stack:
                    self.else_stack.pop()

            elif current_opcode == OpCode.OP_VERIFY:
                if len(self.stack) < 1:
                    self.script_evaluation_error("OP_VERIFY requires at least one item to be on the stack.")
                f = self.cast_to_bool(self.stacktop(-1))
                if f:
                    self.stack.pop()
                else:
                    self.script_evaluation_error("OP_VERIFY requires the top stack value to be truthy.")

            elif current_opcode == OpCode.OP_RETURN:
                if self.if_stack:
                    # Inside a conditional the script keeps being scanned so the
                    # grammar is still checked; only execution stops.
                    self.non_top_level_return = True
                else:
                    # At the top level evaluation ends here, and nothing after it
                    # affects validity -- not even unbalanced OP_IFs.
                    if self.context == "UnlockingScript":
                        self.program_counter = len(self.unlocking_script.chunks)
                    else:
                        self.program_counter = len(self.locking_script.chunks)
                    return  # don't increment the counter

            elif current_opcode == OpCode.OP_TOALTSTACK:
                if len(self.stack) < 1:
                    self.script_evaluation_error("OP_TOALTSTACK requires at least one item to be on the stack.")
                self.alt_stack.append(self.stack.pop())

            elif current_opcode == OpCode.OP_FROMALTSTACK:
                if len(self.alt_stack) < 1:
                    self.script_evaluation_error("OP_FROMALTSTACK requires at least one item to be on the stack.")
                self.stack.append(self.alt_stack.pop())

            elif current_opcode == OpCode.OP_2DROP:
                if len(self.stack) < 2:
                    self.script_evaluation_error("OP_2DROP requires at least two items to be on the stack.")
                self.stack.pop()
                self.stack.pop()

            elif current_opcode == OpCode.OP_2DUP:
                if len(self.stack) < 2:
                    self.script_evaluation_error("OP_2DUP requires at least two items to be on the stack.")
                x1 = self.stacktop(-2)
                x2 = self.stacktop(-1)
                self.stack.append(x1)
                self.stack.append(x2)

            elif current_opcode == OpCode.OP_3DUP:
                if len(self.stack) < 3:
                    self.script_evaluation_error("OP_3DUP requires at least three items to be on the stack.")
                x1 = self.stacktop(-3)
                x2 = self.stacktop(-2)
                x3 = self.stacktop(-1)
                self.stack.append(x1)
                self.stack.append(x2)
                self.stack.append(x3)

            elif current_opcode == OpCode.OP_2OVER:
                if len(self.stack) < 4:
                    self.script_evaluation_error("OP_2OVER requires at least four items to be on the stack.")
                x1 = self.stacktop(-4)
                x2 = self.stacktop(-3)
                self.stack.append(x1)
                self.stack.append(x2)

            elif current_opcode == OpCode.OP_2ROT:
                if len(self.stack) < 6:
                    self.script_evaluation_error("OP_2ROT requires at least six items to be on the stack.")
                x1 = self.stack.pop(-6)
                x2 = self.stack.pop(-5)
                self.stack.append(x1)
                self.stack.append(x2)

            elif current_opcode == OpCode.OP_2SWAP:
                if len(self.stack) < 4:
                    self.script_evaluation_error("OP_2SWAP requires at least four items to be on the stack.")
                x1 = self.stack.pop(-4)
                x2 = self.stack.pop(-3)
                self.stack.append(x1)
                self.stack.append(x2)

            elif current_opcode == OpCode.OP_IFDUP:
                if len(self.stack) < 1:
                    self.script_evaluation_error("OP_IFDUP requires at least one item to be on the stack.")
                octets = self.stacktop(-1)
                f = self.cast_to_bool(octets)
                if f:
                    self.stack.append(octets)

            elif current_opcode == OpCode.OP_DEPTH:
                self.stack.append(self.minimally_encode(len(self.stack)))

            elif current_opcode == OpCode.OP_DROP:
                if len(self.stack) < 1:
                    self.script_evaluation_error("OP_DROP requires at least one item to be on the stack.")
                self.stack.pop()

            elif current_opcode == OpCode.OP_DUP:
                if len(self.stack) < 1:
                    self.script_evaluation_error("OP_DUP requires at least one item to be on the stack.")
                self.stack.append(self.stacktop(-1))

            elif current_opcode == OpCode.OP_NIP:
                if len(self.stack) < 2:
                    self.script_evaluation_error("OP_NIP requires at least two items to be on the stack.")
                self.stack.pop(-2)

            elif current_opcode == OpCode.OP_OVER:
                if len(self.stack) < 2:
                    self.script_evaluation_error("OP_OVER requires at least two items to be on the stack.")
                self.stack.append(self.stacktop(-2))

            elif current_opcode in [OpCode.OP_PICK, OpCode.OP_ROLL]:
                _codename = OPCODE_VALUE_NAME_DICT[current_opcode]
                if len(self.stack) < 2:
                    self.script_evaluation_error(f"{_codename} requires at least two items to be on the stack.")
                n = self.read_script_number(self.stacktop(-1))
                self.stack.pop()
                if n < 0 or n >= len(self.stack):
                    _m = (
                        f"{_codename} requires the top stack element to be 0 or "
                        "a positive number less than the current size of the stack."
                    )
                    self.script_evaluation_error(_m)
                octets = self.stacktop(-n - 1)
                if current_opcode == OpCode.OP_ROLL:
                    octets = self.stack.pop(len(self.stack) - n - 1)
                self.stack.append(octets)

            elif current_opcode == OpCode.OP_ROT:
                if len(self.stack) < 3:
                    self.script_evaluation_error("OP_ROT requires at least three items to be on the stack.")
                x1 = self.stacktop(-3)
                x2 = self.stacktop(-2)
                x3 = self.stacktop(-1)
                self.stack[-3] = x2
                self.stack[-2] = x3
                self.stack[-1] = x1

            elif current_opcode == OpCode.OP_SWAP:
                if len(self.stack) < 2:
                    self.script_evaluation_error("OP_SWAP requires at least two items to be on the stack.")
                x1 = self.stacktop(-2)
                x2 = self.stacktop(-1)
                self.stack[-2] = x2
                self.stack[-1] = x1

            elif current_opcode == OpCode.OP_TUCK:
                if len(self.stack) < 2:
                    self.script_evaluation_error("OP_TUCK requires at least two items to be on the stack.")
                x1 = self.stack.pop(-2)
                x2 = self.stack.pop(-1)
                self.stack.append(x2)
                self.stack.append(x1)
                self.stack.append(x2)

            elif current_opcode == OpCode.OP_SIZE:
                if len(self.stack) < 1:
                    self.script_evaluation_error("OP_SIZE requires at least one item to be on the stack.")
                n = len(self.stacktop(-1))
                self.stack.append(self.minimally_encode(n))

            elif current_opcode in [OpCode.OP_AND, OpCode.OP_OR, OpCode.OP_XOR]:
                _codename = OPCODE_VALUE_NAME_DICT[current_opcode]
                if len(self.stack) < 2:
                    self.script_evaluation_error(f"{_codename} requires at least one item to be on the stack.")
                x1 = self.stack.pop(-2)
                x2 = self.stack.pop(-1)
                if len(x1) != len(x2):
                    self.script_evaluation_error(f"{_codename} requires the top two stack items to be the same size.")
                if current_opcode == OpCode.OP_AND:
                    sig = bytes([a & b for a, b in zip(x1, x2, strict=True)])
                elif current_opcode == OpCode.OP_OR:
                    sig = bytes([a | b for a, b in zip(x1, x2, strict=True)])
                else:
                    sig = bytes([a ^ b for a, b in zip(x1, x2, strict=True)])
                self.stack.append(sig)

            elif current_opcode == OpCode.OP_INVERT:
                if len(self.stack) < 1:
                    self.script_evaluation_error("OP_INVERT requires at least one item to be on the stack.")
                x = self.stack.pop()
                # Bug fix (independent of Chronicle): ~b produces negative ints in Python,
                # b ^ 0xFF correctly gives the bitwise complement as unsigned bytes.
                x = bytes([b ^ 0xFF for b in x])
                self.stack.append(x)

            elif current_opcode in [OpCode.OP_LSHIFT, OpCode.OP_RSHIFT]:
                _codename = OPCODE_VALUE_NAME_DICT[current_opcode]
                if len(self.stack) < 2:
                    self.script_evaluation_error(f"{_codename} requires at least two items to be on the stack.")
                n = self.read_script_number(self.stack.pop(-1))
                if n < 0:
                    self.script_evaluation_error(f"{_codename} requires the top stack item to be non-negative.")
                x = self.stack.pop(-1)
                if len(x) == 0:
                    self.stack.append(b"")
                else:
                    width = len(x) * 8
                    # A shift wider than the operand clears every bit, so an
                    # out-of-range count must not build an oversized intermediate.
                    if n >= width:
                        v = 0
                    elif current_opcode == OpCode.OP_LSHIFT:
                        v = (int.from_bytes(x, "big") << n) & ((1 << width) - 1)
                    else:
                        v = int.from_bytes(x, "big") >> n
                    self.stack.append(v.to_bytes(len(x), "big"))

            elif current_opcode in [OpCode.OP_EQUAL, OpCode.OP_EQUALVERIFY]:
                _codename = OPCODE_VALUE_NAME_DICT[current_opcode]
                if len(self.stack) < 2:
                    self.script_evaluation_error(f"{_codename} requires at least two items to be on the stack.")
                x1 = self.stack.pop(-2)
                x2 = self.stack.pop(-1)
                f = x1 == x2
                self.stack.append(self.encode_bool(f))
                if current_opcode == OpCode.OP_EQUALVERIFY:
                    if f:
                        self.stack.pop()
                    else:
                        self.script_evaluation_error("OP_EQUALVERIFY requires the top two stack items to be equal.")

            elif current_opcode in [
                OpCode.OP_1ADD,
                OpCode.OP_1SUB,
                OpCode.OP_NEGATE,
                OpCode.OP_ABS,
                OpCode.OP_NOT,
                OpCode.OP_0NOTEQUAL,
            ]:
                _codename = OPCODE_VALUE_NAME_DICT[current_opcode]
                if len(self.stack) < 1:
                    self.script_evaluation_error(f"{_codename} requires at least one items to be on the stack.")
                x = self.read_script_number(self.stack.pop())
                if current_opcode == OpCode.OP_1ADD:
                    x += 1
                elif current_opcode == OpCode.OP_1SUB:
                    x -= 1
                elif current_opcode == OpCode.OP_NEGATE:
                    x = -x
                elif current_opcode == OpCode.OP_ABS:
                    x = abs(x)
                elif current_opcode == OpCode.OP_NOT:
                    x = 1 if x == 0 else 0
                else:
                    x = 1 if x != 0 else 0
                self.stack.append(self.minimally_encode(x))

            elif current_opcode in [OpCode.OP_2MUL, OpCode.OP_2DIV]:
                _codename = OPCODE_VALUE_NAME_DICT[current_opcode]
                if len(self.stack) < 1:
                    self.script_evaluation_error(f"{_codename} requires at least one item to be on the stack.")
                x = self.read_script_number(self.stack.pop())
                if current_opcode == OpCode.OP_2MUL:
                    x = x * 2
                else:
                    # Integer division truncating toward zero
                    x = int(x / 2) if x >= 0 else -int(-x / 2)
                self.stack.append(self.minimally_encode(x))

            elif current_opcode in [OpCode.OP_LSHIFTNUM, OpCode.OP_RSHIFTNUM]:
                _codename = OPCODE_VALUE_NAME_DICT[current_opcode]
                if len(self.stack) < 2:
                    self.script_evaluation_error(f"{_codename} requires at least two items on the stack.")
                shift = self.read_script_number(self.stack.pop())
                value = self.read_script_number(self.stack.pop())
                if shift < 0:
                    self.script_evaluation_error(f"{_codename}: shift amount must be non-negative.")
                if current_opcode == OpCode.OP_LSHIFTNUM:
                    value_size = len(self.minimally_encode(value))
                    if value_size + shift // 8 > MAX_SCRIPT_NUMBER_LENGTH_AFTER_CHRONICLE:
                        self.script_evaluation_error("script number overflow")
                    result = value << shift
                    encoded = self.minimally_encode(result)
                    if len(encoded) > MAX_SCRIPT_NUMBER_LENGTH_AFTER_CHRONICLE:
                        self.script_evaluation_error("script number overflow")
                    self.stack.append(encoded)
                else:
                    # The node shifts by a C int: bsv::bint::operator>>= fails
                    # above INT_MAX whatever the value (OP_LSHIFTNUM fails
                    # earlier, on the result size).
                    if shift > 0x7FFFFFFF:
                        self.script_evaluation_error(f"{_codename}: shift amount must not exceed 2^31 - 1.")
                    if value < 0:
                        result = -((-value) >> shift)
                    else:
                        result = value >> shift
                    self.stack.append(self.minimally_encode(result))

            elif current_opcode in [
                OpCode.OP_ADD,
                OpCode.OP_SUB,
                OpCode.OP_MUL,
                OpCode.OP_MOD,
                OpCode.OP_DIV,
                OpCode.OP_BOOLAND,
                OpCode.OP_BOOLOR,
                OpCode.OP_NUMEQUAL,
                OpCode.OP_NUMEQUALVERIFY,
                OpCode.OP_NUMNOTEQUAL,
                OpCode.OP_LESSTHAN,
                OpCode.OP_GREATERTHAN,
                OpCode.OP_LESSTHANOREQUAL,
                OpCode.OP_GREATERTHANOREQUAL,
                OpCode.OP_MIN,
                OpCode.OP_MAX,
            ]:
                _codename = OPCODE_VALUE_NAME_DICT[current_opcode]
                if len(self.stack) < 2:
                    self.script_evaluation_error(f"{_codename} requires at least two items to be on the stack.")
                x1 = self.read_script_number(self.stack.pop(-2))
                x2 = self.read_script_number(self.stack.pop())
                if current_opcode == OpCode.OP_ADD:
                    x = x1 + x2
                elif current_opcode == OpCode.OP_SUB:
                    x = x1 - x2
                elif current_opcode == OpCode.OP_MUL:
                    x = x1 * x2
                elif current_opcode == OpCode.OP_DIV:
                    if x2 == 0:
                        self.script_evaluation_error("OP_DIV cannot divide by zero!")
                    # Truncate toward zero, not floor: `//` would round -7 // 2
                    # to -4 where the TS/Go SDKs give -3.
                    x = abs(x1) // abs(x2)
                    if (x1 < 0) != (x2 < 0):
                        x = -x
                elif current_opcode == OpCode.OP_MOD:
                    if x2 == 0:
                        self.script_evaluation_error("OP_MOD cannot divide by zero!")
                    # Remainder takes the dividend's sign, not the divisor's.
                    x = abs(x1) % abs(x2)
                    if x1 < 0:
                        x = -x
                elif current_opcode == OpCode.OP_BOOLAND:
                    x = 1 if x1 != 0 and x2 != 0 else 0
                elif current_opcode == OpCode.OP_BOOLOR:
                    x = 1 if x1 != 0 or x2 != 0 else 0
                elif current_opcode == OpCode.OP_NUMEQUAL or current_opcode == OpCode.OP_NUMEQUALVERIFY:
                    x = 1 if x1 == x2 else 0
                elif current_opcode == OpCode.OP_NUMNOTEQUAL:
                    x = 1 if x1 != x2 else 0
                elif current_opcode == OpCode.OP_LESSTHAN:
                    x = 1 if x1 < x2 else 0
                elif current_opcode == OpCode.OP_GREATERTHAN:
                    x = 1 if x1 > x2 else 0
                elif current_opcode == OpCode.OP_LESSTHANOREQUAL:
                    x = 1 if x1 <= x2 else 0
                elif current_opcode == OpCode.OP_GREATERTHANOREQUAL:
                    x = 1 if x1 >= x2 else 0
                elif current_opcode == OpCode.OP_MIN:
                    x = min(x1, x2)
                else:
                    x = max(x1, x2)
                self.stack.append(self.minimally_encode(x))

                if current_opcode == OpCode.OP_NUMEQUALVERIFY:
                    if self.cast_to_bool(self.stacktop(-1)):
                        self.stack.pop()
                    else:
                        self.script_evaluation_error("OP_NUMEQUALVERIFY requires the top stack item to be truthy.")

            elif current_opcode == OpCode.OP_WITHIN:
                if len(self.stack) < 3:
                    self.script_evaluation_error("OP_WITHIN requires at least three items to be on the stack.")
                x1 = self.read_script_number(self.stack.pop(-3))
                x2 = self.read_script_number(self.stack.pop(-2))
                x3 = self.read_script_number(self.stack.pop())
                f = x2 <= x1 < x3
                self.stack.append(self.encode_bool(f))

            elif current_opcode in [
                OpCode.OP_RIPEMD160,
                OpCode.OP_SHA1,
                OpCode.OP_SHA256,
                OpCode.OP_HASH160,
                OpCode.OP_HASH256,
            ]:
                _codename = OPCODE_VALUE_NAME_DICT[current_opcode]
                if len(self.stack) < 1:
                    self.script_evaluation_error(f"{_codename} requires at least one item to be on the stack.")
                sig = self.stack.pop()
                if current_opcode == OpCode.OP_RIPEMD160:
                    sig = ripemd160(sig)
                elif current_opcode == OpCode.OP_SHA1:
                    sig = sha1(sig)
                elif current_opcode == OpCode.OP_SHA256:
                    sig = sha256(sig)
                elif current_opcode == OpCode.OP_HASH160:
                    sig = hash160(sig)
                else:
                    sig = hash256(sig)
                self.stack.append(sig)

            elif current_opcode == OpCode.OP_CODESEPARATOR:
                self.last_code_separator = self.program_counter

            elif current_opcode in [OpCode.OP_CHECKSIG, OpCode.OP_CHECKSIGVERIFY]:
                _codename = OPCODE_VALUE_NAME_DICT[current_opcode]
                if len(self.stack) < 2:
                    self.script_evaluation_error(f"{_codename} requires at least two items to be on the stack.")
                sig = self.stack.pop(-2)
                pub_key = self.stack.pop()
                if not self.check_signature_encoding(sig) or not self.check_public_key_encoding(pub_key):
                    _m = f"{_codename} requires correct encoding for the public key and signature."
                    self.script_evaluation_error(_m)

                sub_script = self.subscript_after_code_separator()

                if len(sig) > 0 and not (sig[-1] & SIGHASH.FORKID):
                    sub_script = Script.find_and_delete(sub_script, _signature_push(sig))

                f = self.verify_signature(sig, pub_key, sub_script)

                if not self.is_relaxed() and not f and len(sig) > 0:
                    self.script_evaluation_error(
                        f"{_codename} failed to verify the signature, "
                        "and requires an empty signature when verification fails."
                    )
                self.stack.append(self.encode_bool(f))

                if current_opcode == OpCode.OP_CHECKSIGVERIFY:
                    if f:
                        self.stack.pop()
                    else:
                        self.script_evaluation_error("OP_CHECKSIGVERIFY requires that a valid signature is provided.")

            elif current_opcode in [OpCode.OP_CHECKMULTISIG, OpCode.OP_CHECKMULTISIGVERIFY]:
                _codename = OPCODE_VALUE_NAME_DICT[current_opcode]
                i = 1
                if len(self.stack) < i:
                    self.script_evaluation_error(f"{_codename} requires at least 1 item to be on the stack.")

                keys_count = self.read_script_number(self.stacktop(-i), max_length=4)
                if keys_count < 0 or keys_count > MAX_MULTISIG_KEY_COUNT:
                    _m = f"${_codename} requires a key count between 0 and {MAX_MULTISIG_KEY_COUNT}."
                    self.script_evaluation_error(_m)
                i += 1
                i_key = i
                i += keys_count

                # ikey2 is the position of last non-signature item in the stack. Top stack item = 1.
                # With SCRIPT_VERIFY_NULLFAIL, this is used for cleanup if operation fails.
                i_key2 = keys_count + 2

                if len(self.stack) < i:
                    _m = f"{_codename} requires the number of stack items not to be less than the number of keys used."
                    self.script_evaluation_error(_m)

                sigs_count = self.read_script_number(self.stacktop(-i), max_length=4)
                if sigs_count < 0 or sigs_count > keys_count:
                    _m = f"{_codename} requires the number of signatures to be no greater than the number of keys."
                    self.script_evaluation_error(_m)
                i += 1
                i_sig = i
                i += sigs_count
                if len(self.stack) < i:
                    _m = (
                        f"{_codename} requires the number of stack items "
                        "not to be less than the number of signatures provided."
                    )
                    self.script_evaluation_error(_m)

                sub_script = self.subscript_after_code_separator()

                for j in range(sigs_count):
                    buf = self.stacktop(-i_sig - j)
                    if len(buf) > 0 and not (buf[-1] & SIGHASH.FORKID):
                        sub_script = Script.find_and_delete(sub_script, _signature_push(buf))

                f = True
                while f and sigs_count > 0:
                    buf_sig = self.stacktop(-i_sig)
                    buf_pub_key = self.stacktop(-i_key)

                    if not self.check_signature_encoding(buf_sig) or not self.check_public_key_encoding(buf_pub_key):
                        _m = f"{_codename} requires correct encoding for the public key and signature."
                        self.script_evaluation_error(_m)

                    f_verify = self.verify_signature(buf_sig, buf_pub_key, sub_script)

                    if f_verify:
                        i_sig += 1
                        sigs_count -= 1
                    i_key += 1
                    keys_count -= 1

                    # If there are more signatures left than keys left, then too many signatures have failed
                    if sigs_count > keys_count:
                        f = False

                # Clean up stack of actual arguments
                while i > 1:
                    # NULLFAIL: once the keys are exhausted the remaining items
                    # are the signatures, and a failed check requires every one
                    # of them to be empty. Chronicle relaxes this for
                    # transaction version > 1, as it does for OP_CHECKSIG.
                    if not f and not self.is_relaxed() and i_key2 == 0 and len(self.stacktop(-1)) > 0:
                        self.script_evaluation_error(f"{_codename} requires a failed signature to be the empty vector.")
                    if i_key2 > 0:
                        i_key2 -= 1

                    self.stack.pop()
                    i -= 1

                # A bug causes CHECKMULTISIG to consume one extra argument whose contents were not checked in any way.
                #
                # Unfortunately this is a potential source of mutability,
                # so optionally verify it is exactly equal to zero prior
                # to removing it from the stack.
                if len(self.stack) < 1:
                    self.script_evaluation_error(f"{_codename} requires an extra item to be on the stack.")
                if not self.is_relaxed() and len(self.stacktop(-1)) > 0:
                    self.script_evaluation_error(f"{_codename} requires the extra stack item to be empty.")
                self.stack.pop()

                self.stack.append(self.encode_bool(f))

                if current_opcode == OpCode.OP_CHECKMULTISIGVERIFY:
                    if f:
                        self.stack.pop()
                    else:
                        _m = "OP_CHECKMULTISIGVERIFY requires a sufficient number of valid signatures are provided."
                        self.script_evaluation_error(_m)

            elif current_opcode == OpCode.OP_CAT:
                if len(self.stack) < 2:
                    self.script_evaluation_error("OP_CAT requires at least two items to be on the stack.")
                x1 = self.stack.pop(-2)
                x2 = self.stack.pop()
                if len(x1) + len(x2) > MAX_SCRIPT_ELEMENT_SIZE:
                    self.script_evaluation_error(
                        f"It's not currently possible to push data larger than {MAX_SCRIPT_ELEMENT_SIZE} bytes."
                    )
                self.stack.append(x1 + x2)

            elif current_opcode == OpCode.OP_SPLIT:
                if len(self.stack) < 2:
                    self.script_evaluation_error("OP_SPLIT requires at least two items to be on the stack.")
                x1 = self.stack.pop(-2)
                #  Make sure the split point is appropriate.
                n = self.read_script_number(self.stack.pop())
                if n < 0 or n > len(x1):
                    self.script_evaluation_error(
                        "OP_SPLIT requires the first stack item to be a non-negative number "
                        "less than or equal to the size of the second-from-top stack item."
                    )
                self.stack.append(x1[:n])
                self.stack.append(x1[n:])

            elif current_opcode == OpCode.OP_SUBSTR:
                if len(self.stack) < 3:
                    self.script_evaluation_error("OP_SUBSTR requires at least three items on the stack.")
                length = self.read_script_number(self.stack.pop())
                start = self.read_script_number(self.stack.pop())
                data = self.stack.pop()
                if len(data) == 0:
                    self.script_evaluation_error("OP_SUBSTR: source string is empty.")
                if length < 0:
                    self.script_evaluation_error("OP_SUBSTR: length is negative.")
                # Bound against the remaining bytes, matching the TS/Go range
                # check; start == len(data) is out of range even for length 0.
                if start < 0 or start >= len(data) or length > len(data) - start:
                    self.script_evaluation_error("OP_SUBSTR: specified range exceeds source string.")
                self.stack.append(data[start : start + length])

            elif current_opcode == OpCode.OP_LEFT:
                if len(self.stack) < 2:
                    self.script_evaluation_error("OP_LEFT requires at least two items on the stack.")
                length = self.read_script_number(self.stack.pop())
                data = self.stack.pop()
                if length < 0 or length > len(data):
                    self.script_evaluation_error("OP_LEFT: length out of range.")
                self.stack.append(data[:length])

            elif current_opcode == OpCode.OP_RIGHT:
                if len(self.stack) < 2:
                    self.script_evaluation_error("OP_RIGHT requires at least two items on the stack.")
                length = self.read_script_number(self.stack.pop())
                data = self.stack.pop()
                if length < 0 or length > len(data):
                    self.script_evaluation_error("OP_RIGHT: length out of range.")
                self.stack.append(data[len(data) - length :])

            elif current_opcode == OpCode.OP_NUM2BIN:
                if len(self.stack) < 2:
                    self.script_evaluation_error("OP_NUM2BIN requires at least two items to be on the stack.")
                size = self.read_script_number(self.stack.pop())
                if size < 0 or size > 0x7FFFFFFF:
                    self.script_evaluation_error("OP_NUM2BIN: requested size out of range.")
                # The value is not a script number: the node normalises its bytes
                # (MinimallyEncode), so it need not be minimal or within the
                # script-number length. Only the size goes through CScriptNum.
                n = self.bin2num_unchecked(self.stack.pop())
                x = bytearray(self.minimally_encode(n))

                # Try to see if we can fit that number in the number of byte requested.
                if len(x) > size:
                    _m = (
                        "OP_NUM2BIN requires that the size expressed in the top stack item "
                        "is large enough to hold the value expressed in the second-from-top stack item."
                    )
                    self.script_evaluation_error(_m)

                # Already the requested width: the sign bit needs no relocating,
                # and returning here keeps the zero-length case off the code
                # below, which indexes the last byte.
                if len(x) == size:
                    self.stack.append(x)
                else:
                    msb = 0
                    if len(x) > 0:
                        msb = x[-1] & 0x80
                        x[-1] &= 0x7F
                    octets = x + b"\x00" * (size - len(x))
                    octets[-1] |= msb
                    self.stack.append(octets)

            elif current_opcode == OpCode.OP_BIN2NUM:
                if len(self.stack) < 1:
                    self.script_evaluation_error("OP_BIN2NUM requires at least one item to be on the stack.")
                x = self.stack.pop()
                encoded = self.minimally_encode(self.bin2num_unchecked(x))
                if len(encoded) > MAX_SCRIPT_NUMBER_LENGTH_AFTER_CHRONICLE:
                    self.script_evaluation_error("script number overflow")
                self.stack.append(encoded)

            else:
                self.script_evaluation_error("Invalid opcode!")

        # Finally, increment the program counter
        self.program_counter += 1

    def validate(self) -> bool:
        """
        Validates the spend action by interpreting the locking and unlocking scripts.
        Returns true if the scripts are valid and the spend is legitimate, otherwise false.
        """
        if _USE_NATIVE_VM:
            return self._validate_native()
        return self._validate_python()

    def _validate_native(self) -> bool:
        # The C VM takes chunk data as bytes only; the Python VM also accepts bytearray.
        def to_native(chunks):
            return [
                (int.from_bytes(c.op, "big"), bytes(c.data) if isinstance(c.data, bytearray) else c.data)
                for c in chunks
            ]

        unlock_chunks = to_native(self.unlocking_script.chunks)
        lock_chunks = to_native(self.locking_script.chunks)

        ctx = self._verification_context
        if ctx is not None:
            return _bsv_native.spend_validate(
                unlock_chunks,
                lock_chunks,
                self.transaction_version,
                self.source_txid,
                self.source_output_index,
                self.lock_time,
                self.input_index,
                self.input_sequence,
                self.source_satoshis,
                [],
                ctx.serialized_outputs,
                ctx.shared_hashes,
                ctx.native_inputs,
            )

        # Mirror verify_signature(): allInputs without a context is authoritative,
        # otherwise native would digest a short input list and disagree with the
        # pure-Python path on the very same signature.
        if self.all_inputs is not None:
            siblings = [inp for i, inp in enumerate(self.all_inputs) if i != self.input_index]
        else:
            siblings = self.other_inputs

        other_inputs_tuples = [
            (
                inp.source_txid,
                inp.source_output_index,
                inp.locking_script.serialize() if inp.locking_script else b"",
                inp.satoshis or 0,
                inp.sequence,
                int(inp.sighash),
            )
            for inp in siblings
        ]
        outputs_bytes = [out.serialize() for out in self.outputs]

        return _bsv_native.spend_validate(
            unlock_chunks,
            lock_chunks,
            self.transaction_version,
            self.source_txid,
            self.source_output_index,
            self.lock_time,
            self.input_index,
            self.input_sequence,
            self.source_satoshis,
            other_inputs_tuples,
            outputs_bytes,
        )

    def _validate_python(self) -> bool:
        if not self.is_relaxed() and REQUIRE_PUSH_ONLY_UNLOCKING_SCRIPTS and not self.unlocking_script.is_push_only():
            self.script_evaluation_error("Unlocking scripts can only contain push operations, and no other opcodes.")

        while True:
            try:
                self.step()
            except ScriptNumberOverflow as e:
                # bin2num is a classmethod and cannot raise a script error itself.
                self.script_evaluation_error(str(e))
            if self.context == "LockingScript" and self.program_counter >= len(self.locking_script.chunks):
                break

        if len(self.if_stack) > 0:
            self.script_evaluation_error("Every OP_IF must be terminated prior to the end of the script.")

        if not self.is_relaxed() and REQUIRE_CLEAN_STACK:
            if len(self.stack) != 1:
                self.script_evaluation_error(
                    "The clean stack rule requires exactly one item to be on the stack after script execution."
                )

        # An empty stack reaches here whenever the clean-stack rule is relaxed;
        # indexing it would surface a raw IndexError instead of a script error.
        if len(self.stack) < 1 or not self.cast_to_bool(self.stacktop(-1)):
            self.script_evaluation_error("The top stack element must be truthy after script evaluation.")

        return True

    def subscript_after_code_separator(self) -> Script:
        """The script a signature commits to: everything past the last OP_CODESEPARATOR.

        The separator itself is excluded, as in the C++ node — including it
        would change the sighash preimage and break signatures across SDKs.

        Post-Chronicle, when CHECKSIG executes inside the unlocking script the
        committed scriptCode is the unlocking-script tail (after the last
        codeseparator) concatenated with the full locking script.  This matches
        the C++ node's ``checksigData`` path in ``EvalScript``.
        """
        chunks = self.unlocking_script.chunks if self.context == "UnlockingScript" else self.locking_script.chunks
        start = 0 if self.last_code_separator is None else self.last_code_separator + 1
        sub = Script.from_chunks(chunks[start:])
        if self.context == "UnlockingScript":
            sub = Script(sub.serialize() + self.locking_script.serialize())
        return sub

    def stacktop(self, i: int) -> bytes:
        return self.stack[len(self.stack) + i]

    def script_evaluation_error(self, message: str) -> None:
        raise RuntimeError(
            f"Script evaluation error: {message}\n\n"
            f"Source TXID: {self.source_txid}\n"
            f"Source output index: {self.source_output_index}\n"
            f"Context: {self.context}\n"
            f"Program counter: {self.program_counter}\n"
            f"Stack size: {len(self.stack)}\n"
            f"Alt stack size: {len(self.alt_stack)}"
        )

    @staticmethod
    def cast_to_bool(val: bytes) -> bool:
        for i in range(len(val)):
            if val[i] != 0:
                # can be negative zero
                if i == len(val) - 1 and val[i] == 0x80:
                    return False
                return True
        return False

    def is_relaxed(self) -> bool:
        """Chronicle: tx version > 1 relaxes malleability restrictions."""
        return self.transaction_version > 1

    @classmethod
    def is_op_disabled(cls, opcode: bytes) -> bool:
        """Check if an opcode is disabled.

        After the Chronicle network upgrade (MainNet block 943,816), NO opcodes
        are disabled for ANY transaction version. Opcode restoration is network-wide
        at activation height — it is NOT gated by tx version. Only malleability
        restrictions (clean stack, push-only unlocking, etc.) are version-gated
        via is_relaxed() (tx version > 1).

        This is distinct from pre-Chronicle behavior where OP_VER, OP_VERIF,
        OP_VERNOTIF, OP_2MUL, and OP_2DIV were disabled.
        """
        return False

    @classmethod
    def is_chunk_minimal(cls, chunk: ScriptChunk) -> bool:
        data = chunk.data
        op = chunk.op
        if data is None:
            return True
        if len(data) == 0:
            return op == OpCode.OP_0
        if len(data) == 1 and 1 <= data[0] <= 16:
            return op == OpCode.OP_1 + (int.from_bytes(data, "big") - 1).to_bytes(1, "big")
        if len(data) == 1 and data[0] == 0x81:
            return op == OpCode.OP_1NEGATE
        if len(data) <= 75:
            return op == len(data).to_bytes(1, "big")
        if len(data) <= 255:
            return op == OpCode.OP_PUSHDATA1
        if len(data) <= 65535:
            return op == OpCode.OP_PUSHDATA2
        return op == OpCode.OP_PUSHDATA4

    @classmethod
    def minimally_encode(cls, num: int) -> bytes:
        if num == 0:
            return b""
        negative: bool = num < 0
        octets: bytearray = bytearray(unsigned_to_bytes(-num if negative else num, "little"))
        if octets[-1] & 0x80:
            octets += b"\x00"
        if negative:
            octets[-1] |= 0x80
        return octets

    @staticmethod
    def is_minimally_encoded_number(octets: bytes) -> bool:
        """Whether an element is the shortest encoding of its value."""
        if len(octets) == 0:
            return True
        # A zero most-significant byte (sign bit aside) is redundant unless the
        # byte below it needs the extra room for its own sign bit.
        if (octets[-1] & 0x7F) == 0 and (len(octets) <= 1 or (octets[-2] & 0x80) == 0):
            return False
        return True

    def read_script_number(self, octets: bytes, *, max_length: int | None = None) -> int:
        """Read a stack element as a numeric operand under the era's rules.

        ``max_length`` overrides the default era ceiling (e.g. 4 for
        CHECKMULTISIG key/sig counts, which the node always parses with
        ``CScriptNum::MAXIMUM_ELEMENT_SIZE``).
        """
        if not self.is_relaxed() and REQUIRE_MINIMAL_PUSH and not self.is_minimally_encoded_number(octets):
            self.script_evaluation_error("non-minimally encoded script number")
        return self.bin2num(octets, max_length=max_length)

    @classmethod
    def bin2num_unchecked(cls, octets: bytes) -> int:
        """Convert script-number bytes to int without length checks."""
        if len(octets) == 0:
            return 0
        negative = octets[-1] & 0x80
        octets = bytearray(octets)
        octets[-1] &= 0x7F
        n = int.from_bytes(octets, "little")
        return -n if negative else n

    @classmethod
    def bin2num(cls, octets: bytes, *, max_length: int | None = None) -> int:
        if len(octets) == 0:
            return 0
        ceiling = max_length if max_length is not None else MAX_SCRIPT_NUMBER_LENGTH_AFTER_CHRONICLE
        if len(octets) > ceiling:
            raise ScriptNumberOverflow("script number overflow")
        return cls.bin2num_unchecked(octets)

    def check_signature_encoding(self, octets: bytes) -> bool:
        if octets == b"":
            return True

        if not SIGHASH.validate(octets[-1]):
            self.script_evaluation_error("Invalid SIGHASH flag")

        if not self._is_valid_signature_encoding(octets):
            self.script_evaluation_error("The signature format is invalid.")

        sig = octets[:-1]
        _, s = deserialize_ecdsa_der(sig)
        if not self.is_relaxed() and REQUIRE_LOW_S_SIGNATURES and s > curve.n // 2:
            self.script_evaluation_error("The signature must have a low S value.")
        return True

    @staticmethod
    def _is_valid_signature_encoding(sig: bytes) -> bool:
        """Strict DER check matching the C++ node's IsValidSignatureEncoding."""
        n = len(sig)
        if n < 9 or n > 73:
            return False
        if sig[0] != 0x30:
            return False
        if sig[1] != n - 3:
            return False
        len_r = sig[3]
        if 5 + len_r >= n:
            return False
        len_s = sig[5 + len_r]
        if len_r + len_s + 7 != n:
            return False
        if sig[2] != 0x02:
            return False
        if len_r == 0:
            return False
        if sig[4] & 0x80:
            return False
        if len_r > 1 and sig[4] == 0x00 and not (sig[5] & 0x80):
            return False
        if sig[len_r + 4] != 0x02:
            return False
        if len_s == 0:
            return False
        if sig[len_r + 6] & 0x80:
            return False
        if len_s > 1 and sig[len_r + 6] == 0x00 and not (sig[len_r + 7] & 0x80):
            return False
        return True

    @classmethod
    def check_public_key_encoding(cls, octets: bytes) -> bool:
        with suppress(Exception):
            PublicKey(octets)
            return True
        return False

    @staticmethod
    def normalize_low_s(der: bytes) -> bytes:
        """Fold a high-S signature to its low-S equivalent.

        Both encode the same valid signature, but `PublicKey.verify` rejects the
        high-S form outright. Whether high-S is *allowed* is a policy question
        `check_signature_encoding` already answers -- Chronicle relaxes it for
        transaction version > 1 -- so verification itself must not re-impose it.
        The native VM normalizes here too, via `secp256k1_ecdsa_signature_normalize`.
        """
        try:
            r, s = deserialize_ecdsa_der(der)
        except ValueError:
            return der
        if s <= curve.n // 2:
            return der
        return serialize_ecdsa_der((r, curve.n - s))

    _SIGHASH_SINGLE_BUG_HASH = b"\x01" + b"\x00" * 31

    def verify_signature(self, sig: bytes, pub_key: bytes, sub_script: Script) -> bool:
        if sig == b"":
            return False

        sighash_byte = sig[-1]
        base_type = sighash_byte & 0x1F

        if SIGHASH.use_otda(sighash_byte) and base_type == SIGHASH.SINGLE and self.input_index >= len(self.outputs):
            return PublicKey(pub_key).verify(self.normalize_low_s(sig[:-1]), self._SIGHASH_SINGLE_BUG_HASH, hasher=None)

        current_input = TransactionInput(
            source_txid=self.source_txid,
            source_output_index=self.source_output_index,
            unlocking_script=self.unlocking_script,
            sequence=self.input_sequence,
            sighash=SIGHASH(sighash_byte),
        )
        current_input.locking_script = sub_script
        current_input.satoshis = self.source_satoshis

        ctx = self._verification_context
        if ctx is not None:
            preimage = tx_preimage_cached(
                self.input_index,
                current_input,
                ctx.all_inputs,
                self.outputs,
                ctx.serialized_outputs,
                self.transaction_version,
                self.lock_time,
                ctx.sighash_cache,
            )
        elif self.all_inputs is not None:
            # allInputs without a context: honour it rather than silently falling
            # back to otherInputs, which would build a wrong (short) preimage.
            inputs = list(self.all_inputs)
            inputs[self.input_index] = current_input
            preimage = tx_preimage(self.input_index, inputs, self.outputs, self.transaction_version, self.lock_time)
        else:
            inputs = self.other_inputs[:]
            inputs.insert(self.input_index, current_input)
            preimage = tx_preimage(self.input_index, inputs, self.outputs, self.transaction_version, self.lock_time)

        return PublicKey(pub_key).verify(self.normalize_low_s(sig[:-1]), preimage)

    @classmethod
    def encode_bool(cls, f: bool) -> bytes:
        return b"\x01" if f else b""
