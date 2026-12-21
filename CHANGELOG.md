# CHANGELOG

All notable changes to this project will be documented in this file. The format is based
on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/), and this project adheres
to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## Table of Contents

- [Unreleased](#unreleased)
- [2.5.1 - 2026-11-18](#251---2026-11-18)
- [2.5.0 - 2026-11-17](#250---2026-11-17)
- [2.4.0 - 2026-08-28](#240---2026-08-28)
- [2.3.3 - 2026-07-23](#233---2026-07-23)
- [2.3.1 - 2026-07-22](#231---2026-07-22)
- [2.3.0 - 2026-07-21](#230---2026-07-21)
- [2.2.1 - 2026-06-12](#221---2026-06-12)
- [2.2.0 - 2026-06-10](#220---2026-06-10)
- [2.1.5 - 2026-06-05](#215---2026-06-05)
- [2.1.4 - 2026-05-27](#214---2026-05-27)
- [2.1.2 - 2026-05-20](#212---2026-05-20)
- [2.1.1 - 2026-05-19](#211---2026-05-19)
- [2.1.0 - 2026-04-07](#210---2026-04-07)
- [2.0.0b1 - 2026-01-20](#200b1---2026-01-20)
- [1.0.11 - 2025-11-23](#1011---2025-11-23)
- [1.0.10 - 2025-10-30](#1010---2025-10-30)
- [1.0.9 - 2025-09-30](#109---2025-09-30)
- [1.0.8 - 2025-08-13](#108---2025-08-13)
- [1.0.7.1- 2025-07-28](#1071---2025-07-28)
- [1.0.7- 2025-07-28](#107---2025-07-28)
- [1.0.6.1- 2025-07-03](#1061---2025-07-03)
- [1.0.6- 2025-06-30](#106---2025-06-30)
- [1.0.5- 2025-05-30](#105---2025-05-30)
- [1.0.4- 2025-04-28](#104---2025-04-28)
- [1.0.3 - 2025-03-26](#103---2025-03-26)
- [1.0.2 - 2025-02-28](#102---2025-02-28)
- [1.0.1 - 2025-01-09](#101---2025-01-09)
- [1.0.1 - 2025-01-09](#101---2025-01-09)
- [1.0.0 - 2024-12-23](#100---2024-12-23)
- [0.5.2 - 2024-09-02](#052---2024-09-02)
- [0.1.0 - 2024-04-09](#010---2024-04-09)

---

## [Unreleased]

### Security

- **`Peer` validates certificates with the TypeScript SDK's rules** (#258) — `Peer` reported every certificate as invalid, including genuine ones: a certificate received as JSON failed the subject check and had its signature skipped, and a keyring that does not decrypt passed the field checks. `Peer` now uses `bsv.auth.utils.validate_certificates`, which applies the rules of TypeScript's `validateCertificates`: 1 to 100 certificates, subject equal to the sender, a valid BRC-52 signature, a requested certifier and type, a keyring that decrypts, and revealed fields within those requested. As in TypeScript, certificates in an `initialResponse` are ignored when the peer requested no certifiers. `Peer` still only logs a warning when validation fails (#256).

### Changed

- **`Transaction.verify()` is linear in the number of inputs** (#261) — the BIP143 data every input shares (hashPrevouts, hashSequence, hashOutputs, the serialized outputs, and the inputs in the C extension's format) is prepared once per call instead of once per input, and the C extension no longer parses every other input for each BIP143 signature. A 2,000-input P2PKH transaction verifies about 18 times faster with the C extension and about 11 times faster with the Python script VM. Each input's scripts are now validated before any source transaction is verified, so a transaction with a wrong signature is rejected before its source transactions are checked; the result is the same. Missing input data (source transaction, unlocking script, or a source output without a locking script or amount) raises `ValueError` before anything is validated.
- **Certificates use BRC-52 signatures and the TypeScript byte format** (#258) — `Certificate.sign` and `verify` used the certifier's raw key over double SHA-256, a 4-byte output index and fields in insertion order, so py-sdk and the TypeScript SDK rejected each other's certificates. They now use the certifier's key derived for "anyone" over SHA-256, a varint output index and the TypeScript field order (exact for ASCII field names). **Certificates signed by earlier py-sdk versions no longer verify.** `sign` also accepts a wallet; `Certificate` also accepts the revocation outpoint as a `"txid.index"` string, and `Certificate.from_dict` reads the TypeScript wire form; `VerifiableCertificate` also accepts the TypeScript constructor arguments. `MasterCertificate` and `VerifiableCertificate.decrypt_fields` now work with `ProtoWallet` (security level 2, camelCase arguments), and `get_verifiable_certificates` uses the BRC-100 argument names `fieldsToReveal` and `keyringForVerifier`.

### Fixed

- **`RPuzzle.unlock()` no longer creates a private key at import** (#252) — `private_key` defaults to `None`, and a fresh `PrivateKey` is created only when `unlock()` is called without one. Separate calls no longer share one function-default key.
- **`Transaction.verify()` with inputs whose source transaction was attached later** (#261) — an input built without `source_txid` and given its `source_transaction` afterwards now verifies with any number of inputs; with more than one such input, verification raised.

---

## [2.5.1] - 2026-11-18

### Security

- **HMAC verification no longer prints the expected HMAC** (#251) — `bsv.auth.utils.verify_nonce()` and `ProtoWallet.verify_hmac()` (and its alias `WalletImpl`) wrote the HMAC they received and the HMAC computed with the wallet's key ("Expected HMAC") to standard output on every call. `Peer` calls `verify_nonce()` in every mutual authentication handshake, so anyone who could read the process output learned a valid HMAC for that nonce's data and could build a nonce that passes `verify_nonce()`. The private key itself was not printed. Affects 2.1.1 to 2.5.0.

### Fixed

- **No more debug output on standard output** (#251) — the SDK no longer prints trace output from `ProtoWallet` (`create_action()`, signing funding inputs, including the address of each signing key, ARC and WhatsOnChain broadcasting, including the raw transaction hex, and `list_outputs()`), `SignedMessage.verify()` (the derived signing public key), PushDrop decoding and `PushDropUnlocker`, or `LocalKVStore`. `ProtoWallet` no longer calls `logging.basicConfig(level=logging.DEBUG)` when it builds a transaction, which switched the application's root logger to DEBUG. Why an ARC broadcast fell back to WhatsOnChain is now logged at DEBUG level on the `bsv.wallet.wallet_impl` logger. Output that is switched on explicitly is unchanged: `BSV_DEBUG=1` for `ProtoWallet` and the `debug` option of `Historian`.

---

## [2.5.0] - 2026-11-17

### Added

- **`Transaction` BEEF API matches the TS SDK** (#238) — `Transaction.from_beef()` reads BEEF V1, V2 and Atomic BEEF and takes an optional `txid`; it returns that transaction, else the Atomic subject, else the last one. `Transaction.from_atomic_beef()` and `Transaction.to_atomic_beef()` are new, and `to_beef()` / `to_atomic_beef()` take `allow_partial`.
- **`Beef` API** (#238) — `Beef.from_binary()`, `Beef.from_string()` (hex or base64), `Beef.sort_txs()`, and `Beef.atomic_txid` (set when parsed from Atomic BEEF). `Beef.merge_beef()` also accepts serialized bytes, which fixes `BeefParty.merge_beef_from_party()` for bytes.
- **`MerklePath(..., legal_offsets_only=True)`** (#238) — BEEF readers pass `False`, so BUMPs extended by `add_computed_leaves()` can be read, as in the TS SDK.
- **`PATENTS` file** (#244) — added at the repository root and shipped in the sdist and wheel alongside `LICENSE` and `NOTICE`. It states that the license covers copyright only and that the BSV Association holds no patent rights and will not assert patent rights against users of this software.

### Changed

- **HMAC key for `create_hmac()` / `verify_hmac()`** (#237) — `ProtoWallet` (and its alias `WalletImpl`) now keys HMAC-SHA256 with the derived symmetric key without its leading zero bytes (minimal-length big-endian), as the TS SDK does and as the BRC-56 vectors in [bsv-blockchain/BRCs#362](https://github.com/bsv-blockchain/BRCs/pull/362) specify. `KeyDeriver.derive_symmetric_key()` is unchanged, and `encrypt()` / `decrypt()` still use the full 32-byte key. **Compatibility:** about 1 in 256 protocol ID / key ID / counterparty combinations derive a key that starts with a zero byte. For those keys only, `create_hmac()` returns a different HMAC than 2.4.0 and earlier, and `verify_hmac()` returns `{"valid": False}` for an HMAC made by 2.4.0 or earlier; HMACs stored or exchanged with older versions must be recomputed. For those keys, 2.5.0 now matches the TS SDK, and older py-sdk versions do not. The same applies to nonces from `bsv.auth.utils.create_nonce()`, which `verify_nonce()` checks with `verify_hmac()`.
- **Relicensed under the Apache License 2.0** (#243) — the project moves from the Open BSV License to the Apache License, Version 2.0. `LICENSE` replaces `LICENSE.txt`, a `NOTICE` file is added, and the package metadata declares `Apache-2.0` and ships `LICENSE` and `NOTICE`.
- **Arcade broadcaster renamed to `BsvBroadcaster`** (#236) (`bsv/broadcasters/bsv_broadcaster.py`) — follows the service's rename to BSV Broadcaster ([bsv-blockchain/broadcaster](https://github.com/bsv-blockchain/broadcaster)). `BsvBroadcasterConfig`, `BSV_BROADCASTER_*_TX_STATUSES` and `bsv_broadcaster_post_data_indicates_failure` replace the `Arcade*` names. Behaviour, the `ARCADE_TX_STATUS` failure code and the `arcade_json` result key are unchanged. The guide moved to `docs/bsv_broadcaster.md`.
- **`allow_txid_only` follows the TS SDK** (#232, #238) — with `allow_txid_only=True`, TxIDOnly entries are treated as known-valid parents whether or not a BUMP proves them, and `get_valid_txids()` includes them. Without it, a Beef holding any TxIDOnly entry is not valid, even one a BUMP proves.
- **`Beef()` defaults to `BEEF_V2`** (#238), as in the TS SDK.
- **`Beef.to_binary()` sorts transactions like TS `Beef.sortTxs`** (#238) before writing, so a Beef built or parsed in any order serializes to the same bytes as the TS SDK.
- **`Beef.merge_beef_tx()` replaces only TxIDOnly entries** (#238) — an existing transaction is kept, as in the TS SDK. `Beef.merge_bump()` records the bump index (and sets the leaf's txid flag) on every transaction the merged BUMP proves, including when it is combined with an existing BUMP. `trim_known_txids()` also drops BUMPs no transaction references.
- **Consumers read V2 and Atomic BEEF** (#238) — the registry client reads each listed output from its own transaction in the listOutputs BEEF, `LookupResolver` returns an Atomic BEEF per output (TS `extractAtomicOutputs`), `LocalKVStore` reads the transaction named by the output's outpoint, and `WalletImpl` recognises V2 and Atomic BEEF.
- **Wallet wire** (#238) — the listOutputs result uses the BRC-100 key `BEEF` (was `beef`). The createAction result is serialized in the Go `SerializeCreateActionResult` layout (txid, tx, noSendChange, sendWithResults, signableTransaction). signAction and createAction results accept a hex txid string and a `list[int]` tx.

### Deprecated

- **`Arcade`, `ArcadeConfig` and `bsv.broadcasters.arcade`** (#236) — still work as aliases of the new names, and emit `DeprecationWarning` when constructed. Use `BsvBroadcaster` / `BsvBroadcasterConfig`.

### Fixed

- **`Spend` verifies signatures against the locking script's own bytes** (#248) — `Spend.validate()`, and so `Transaction.verify()`, rebuilt the signed scriptCode from parsed chunks with minimal pushes. For a locking script with a top-level `OP_RETURN <data>` the `0x6a` became a push length, and non-minimal pushes such as `01 05` or `4c 03 …` were shortened, so the sighash differed from the node's: a correct signature was rejected and a signature over the rewritten bytes was accepted, with and without the C extension. `Script.from_chunks()` now writes each chunk with its own opcode and length field, as the TS SDK does, and the C VM does the same. `Spend` also evaluates each script's own bytes instead of the chunks it was built from, so a script from `Script.from_asm()` with a small value such as `0f` (pushed as `OP_15`) is checked as the node sees it. Removing a signature without FORKID from the scriptCode now matches only the node's push of it (`CScript() << sig`) in both VMs: the C VM removed any push holding the same bytes and the Python VM looked for a 1-byte value as `OP_1`–`OP_16`, so with CHECKMULTISIG the two could disagree. `Script.from_asm()` output is unchanged. Affects 2.1.0 to 2.4.0.
- **Script VM agrees with the node on numeric operands** (#249) — found by comparing both VMs with GoBDK, the bitcoin-sv interpreter Teranode validates with. `OP_RSHIFTNUM` with a shift count above 2^31 − 1 now fails, as in the node, which shifts by a C `int`; both VMs returned 0, so a script the node rejects in a block passed `Spend.validate()`. With the C extension, the counts of `OP_PICK`, `OP_ROLL`, `OP_LSHIFT` and `OP_RSHIFT` must be minimally encoded in a version 1 transaction, as in the node and the Python VM; the C VM read them unchecked. The value of `OP_NUM2BIN` is no longer read as a script number in either VM: the node only normalises its bytes, so a non-minimal value such as `0100` was rejected in a version 1 transaction that the node accepts.
- **C extension input checks** (#241) — `Spend.validate()` with the C extension accepts `bytearray` chunk data as the Python VM does, instead of reading past its end; the C VM raises `TypeError` for other chunk data and `ValueError` for an opcode outside 0–255 (`2**32 + 0x51` was narrowed to `OP_1`) or a `sourceTXID` that is not 64 hex characters (it read past the end of a short one). The OTDA preimage with `SIGHASH_SINGLE` budgets its 9-byte null outputs, so serialized outputs shorter than that no longer overflow the buffer. `serialize_chunks()` raises `ValueError` for an opcode outside 0–255 instead of truncating it, and `TypeError` instead of `SystemError` for a non-integer opcode, as the pure-Python path does.
- **C extension memory and bounds** (#233) — with the C extension, `Spend.validate()` raises `IndexError` when `inputIndex` is negative or greater than the number of `otherInputs`, instead of reading past the end of `otherInputs`. `Transaction.verify()` always passes a valid index and is not affected. Stack buffers are no longer leaked when growing the script stack fails, and the secp256k1 context is destroyed when the extension module is freed.
- **`Beef.to_binary()` honours the version** (#232) — `Beef(BEEF_V1)` now serializes in the V1 layout instead of writing a V2 body under a V1 header, so a BEEF can be converted between V1 and V2 by parsing it, changing `version`, and calling `to_binary()`. Serializing TxIDOnly entries as V1, or an unknown version, raises `ValueError`.
- **`Transaction.to_beef()` writes each ancestor once** (#238) — a transaction shared by several inputs was written once per path. A partial BEEF no longer raises `KeyError` in `from_beef()`; missing source transactions are left unset.
- **`MerklePath.compute_root()`** (#238, #245) handles a block with a single transaction and compound paths that hold every txid at level 0 (TS SDK). Constructing a `MerklePath` checks every leaf against one shared offset index and memo (TS `computeRootCached`) instead of rebuilding the sibling subtrees for each leaf, which took 90 s for a BUMP of 2,048 level-0 leaves from an untrusted BEEF.
- **`MerklePath.compute_root()` with the C extension** (#241, #245) — paths of 32 or more levels are computed in Python. The C walker holds offsets in a C `long`, so it returned a wrong root for paths of 64+ levels and could raise `SystemError` on an offset that does not fit; such errors now fall back to Python. The C walker itself no longer shifts by 64 bits or more (undefined behaviour in C).
- **SHIP broadcasting** (#238) — `X-Topics` is sent as a JSON array, which overlay-express parses with `JSON.parse`, and sending off-chain values no longer raises `AttributeError`.
- **AuthFetch payments** (#238) — the payment is the signed `tx` from `createAction`, also when the wallet returns it as `list[int]`. The unsigned `signableTransaction` is no longer sent as a payment.
- **`build_beef_v2_from_raw_hexes()`** (#238) writes the transaction count after skipping entries that are not hex.

### Security

- **Native transaction parser no longer crashes on an oversized script length** (#241) — with the C extension, `Transaction.from_hex()`, `Transaction.from_reader()`, `Transaction.from_beef()` and BEEF parsing crashed the process (segmentation fault) on a transaction whose input or output script length is close to 2^63: the bounds check overflowed and the failed allocation was not checked. Such input now fails to parse like any other truncated transaction. Affects 2.3.2 to 2.4.0.
- **`Certificate.from_binary()` no longer loops on an over-declared field count** (#239) — the parser reads past the end of its input as empty bytes, so a certificate of about 171 bytes that declared a huge field count and carried no field data kept the CPU busy for that many iterations. The field count and each field name and value length are now checked against the bytes remaining, and a certificate that declares more raises `ValueError`. This affects any code that parses a peer-supplied certificate with `Certificate.from_binary()` or `VerifiableCertificate.from_binary()`. Valid certificates parse as before. Affects every earlier release that includes `bsv.auth.certificate`, up to 2.4.0.
- **V1 BEEF verification** (#232) — `new_beef_from_bytes()` and `parse_beef()` now keep every transaction and BUMP of a V1 (BRC-62) BEEF, including V1 wrapped in Atomic BEEF. Previously only the subject transaction was kept, so `Beef.verify()` and `Beef.is_valid()` returned `True` without consulting the `ChainTracker`. Entries without transaction data are now reported as not valid instead of being skipped.
- **BEEF proofs go through the bump index** (#232) — as in the TS SDK, a transaction counts as proven only through its bump index. A raw transaction whose txid merely appears among the level-0 hashes of a BUMP is no longer treated as proven without its root being checked. Every bump index now also contributes the computed root of its leaf, so a bump index that points at a leaf without the txid flag still goes to the `ChainTracker`.
- **Atomic BEEF is checked like the TS SDK** (#238) — `parse_beef_ex()` raises `ValueError` when an Atomic BEEF does not contain its subject transaction, instead of returning another transaction or `None`, and Atomic BEEF nested inside Atomic BEEF is rejected. `Beef.to_binary_atomic()` raises for a txid that is not in the Beef and leaves out transactions sorted after the subject.
- **Coinbase maturity** (#238, #245) — `MerklePath.verify()` returns `False` for the transaction at offset 0 of a block until it is 100 blocks deep, as in the TS SDK. This calls `ChainTracker.current_height()`. A path holding a single leaf is only valid at offset 0 (TS `assertSingleTransactionOffset`), so the coinbase of a one-transaction block cannot claim another offset to skip this check.

---

## [2.4.0] - 2026-08-28

### Added

- **Native acceleration diagnostics** (#210) — exposed `bsv.NATIVE_AVAILABLE` and `bsv.native_status()` for reporting the active cryptographic backend and native-extension version.
- **Python 3.14 support** (#211) — added CPython 3.14 testing, package metadata, and native wheel builds. Free-threaded builds are not yet included.

### Changed

- **Native fallback and build reporting** (#210, #215) — native capability detection is now centralized; unavailable or failed native builds emit a `RuntimeWarning`; `BSV_NO_NATIVE=1` suppresses the warning for intentional pure-Python use; and source-distribution checks verify that the extension can be built from generated sources.
- **Optimization-safe API validation** (#216, #218, #219) — P2PKH, P2PK, BareMultisig, and RPuzzle script templates, hardened extended-public-key and absolute-path BIP32 derivation, and `Transaction.preimage()` input-index checks now use explicit exceptions and remain active under `python -O`.

### Fixed

- **Fee calculation at CompactSize boundaries** (#190) — `SatoshisPerKilobyte` now uses the correct encoded sizes at 253, 65,536, and 4,294,967,296 bytes, preventing transaction-size and fee underestimation.
- **Native transaction encoding parity** (#190) — native serialization and preimage generation now reject invalid uint32 fields, script values, and source transaction IDs instead of silently wrapping or coercing them. The serializer continues to use the Python fallback for custom input and output serialization overrides.
- **Script VM parity with BSV Node** (#209) — corrected 22 consensus and safety mismatches across the pure-Python and native validators, covering opcode semantics, numeric and slice bounds, conditional and script-boundary state, signature rules, opcode validity, and OTDA `SIGHASH_SINGLE` behavior. Malformed scripts now fail predictably instead of risking excessive allocation, out-of-bounds native reads, or process aborts.
- **Native detection in source checkouts** (#215) — a source-only `_bsv_native` namespace package is no longer mistaken for the compiled extension, preventing `AttributeError` crashes and preserving the pure-Python fallback.
- **Pure-Python public-key validation** (#213) — `PublicKey` now rejects malformed, non-canonical, out-of-range, and off-curve secp256k1 coordinates when constructed from serialized keys or `Point` objects.
- **Pure-Python prehashed signing** (#214) — `PrivateKey.sign()` now supports prehashed messages with `hasher=None`, invokes the selected hasher exactly once when one is provided, and preserves custom-nonce signing behavior.
- **Transaction source-output validation** (#220) — `TransactionInput.source_output_index` is now validated as a uint32 when an input is created and, when a source transaction is provided, must reference an existing output. Negative indexes can no longer select the final output implicitly.

### Performance

- **O(N) multi-input BIP143 signing** (#211) — `Transaction.sign()` now computes shared preimage commitments once, instead of recomputing them for every input, while safely bypassing the cache when the locking script changes.
- **Faster native RIPEMD-160 and HASH160** (#211, #215) — moved the project-maintained RIPEMD-160 implementation into a dedicated, audited C unit and removed Python/C boundary crossings from native `OP_RIPEMD160` and `OP_HASH160` execution.

---

## [2.3.3] - 2026-07-23

### Fixed

- **Native `tx_preimage` no longer crashes on inputs/outputs the signature does not commit to** (#187, #188) — `Transaction.preimage(i)` raised `AttributeError: 'NoneType' object has no attribute 'serialize'` on the native (`_bsv_native`) path when another input's `locking_script` was `None` (e.g. a transaction parsed with `Transaction.from_hex()` where only the signing input's prev-output had been restored). This was a regression versus the 2.2.x pure-Python path. The single-input preimage now replaces only a *non-signing* input's missing script with `b""` (it never enters the BIP143/OTDA digest — it contributes only outpoints and sequences) while still requiring the *signing* input's script, and serializes only the outputs the sighash commits to (defensively zero-filling a *non-committed* unfunded amount). A committed missing script/amount still raises on both paths, so no silently-wrong signatures. The native path stays byte-identical to the pure-Python path for every funded, restored transaction.
- **`verify_broadcast_log` path-resolution hardening** (#186) — severed CLI-argument taint in the broadcast-log path resolution (SonarCloud `pythonsecurity:S8707`).

---

## [2.3.1] - 2026-07-22

Re-release of v2.3.0 for PyPI — the v2.3.0 tag build failed due to an invalid `license` field in `pyproject.toml`. This release includes the license metadata fix; no other code changes beyond v2.3.0.

### Fixed

- Fixed `license = {text = "MIT"}` → `license = "LicenseRef-Open-BSV-4"` (PEP 639 compliant format + correct license name) — resolves `InvalidDistribution: unrecognized or malformed field 'license-file'` in twine check.

---

## [2.3.0] - 2026-07-21

### Added

- **Native C extension (`_bsv_native`)** — libsecp256k1 statically linked via CPython C extension for ECDSA sign/verify/recover, SHA256/hash256, public key operations, ECDH, Schnorr signatures, and BRC-42 key derivation. Falls back to pure Python ECDSA when the extension is unavailable.
- **ARC broadcaster format selection** — `ARCConfig(format=...)` enables three submission formats: `"json"` (default, backward compatible), `"raw"` (application/octet-stream + binary), and `"beef"` (application/beef + BEEF binary).
- **Arcade broadcaster** (`bsv/broadcasters/arcade.py`) — Teranode-native, ARC-compatible broadcaster. Root-level `/tx` endpoints, EF submission preferred, separate from `ARC` class mirroring the TS SDK design.
- **Binary send path in HTTP client** — `DefaultHttpClient.fetch()` and `SyncHttpClient.fetch()` now accept `raw_data` for binary payloads alongside the existing JSON `data` path.
- **CI wheel pipeline** — cibuildwheel builds for Linux (x86_64/aarch64), macOS (x86_64/arm64), and Windows (AMD64) with pure Python fallback verification.

### Changed

- **Removed `coincurve` dependency** — replaced by the native C extension with pure Python ECDSA fallback. No external cryptographic library required at runtime.
- **Script Engine consolidation** — removed the `bsv/script/interpreter/` Engine (~9,100 lines). All script validation is now handled by `Spend`, eliminating the dual-implementation.

### Performance

- **`txid()` / `hash()` caching** — transaction hash is computed once and cached; invalidated automatically on `add_input()` / `add_output()`. Avoids redundant serialize + SHA256 on repeated calls.

---

## [2.2.1] - 2026-06-12

Re-release of v2.2.0 for PyPI — the original v2.2.0 package was published before #166 was merged, so PyPI's v2.2.0 is missing the fixes below. This release includes no additional code changes beyond v2.2.0 (tag `adaa031`).

### Fixed (included since PyPI v2.2.0)

- Fixed strict DER encoding in `_sign_custom_k()` — R and S values are now encoded with minimal byte length per DER rules, fixing intermittent `ValueError: The DER-encoded signature could not be parsed` in R-puzzle signing.
- Fixed Black/Ruff lint violations in `wallet_impl.py` and `verifiable_certificate.py`.

---

## [2.2.0] - 2026-06-10

### Changed

- **Breaking:** Removed `WalletInterface` inheritance from `ProtoWallet` — now a standalone class with only cryptographic operations, aligning with TS/Go SDK architecture.
- Added `DeprecationWarning` to 21 non-crypto `ProtoWallet` methods (`create_action`, `sign_action`, `internalize_action`, `list_actions`, `list_outputs`, `list_certificates`, etc.). Use `Wallet` from `py-wallet-toolbox` instead.
- `IdentityClient` and `ContactsManager` no longer silently create a dummy `ProtoWallet` when no wallet is provided — they now raise `ValueError("wallet is required")`.

### Fixed

- Replaced local dummy `WalletInterface` class in `verifiable_certificate.py` with proper import from `bsv.wallet.wallet_interface`.

---

## [2.1.5] - 2026-06-05

### Fixed

- Fixed JSON response path in `HTTPSOverlayLookupFacilitator.lookup()` discarding parsed data — `response.json()` result was being thrown away, always returning an empty `LookupAnswer`. Added `_parse_json_response()` to properly construct output-list from JSON responses.
- Added `_coerce_bytes()` to handle `beef`/`context` encoding differences across overlay server implementations: TS overlay-express sends `number[]`, Go overlay-services sends base64 strings (Go `[]byte` JSON default), hex strings also accepted.
- Fixed binary lookup response parser: replaced `read_var_int()` with `read_var_int_num()` and added per-output BEEF reconstruction from the trailing combined BEEF.

### Documentation

- Added Ruff/Black linting instructions to `CLAUDE.md`, `CONTRIBUTING.md`, and `.github/pull_request_template.md` for external contributors and AI tools.

---

## [2.1.4] - 2026-05-27

### Fixed

- Reclassified `SEEN_IN_ORPHAN_MEMPOOL` as warning instead of terminal failure — orphan mempool means the parent tx has not yet propagated to the node, not that the broadcast failed. Moved from `ARC_TERMINAL_FAILURE_TX_STATUSES` to `ARC_WARNING_TX_STATUSES`; `categorize_transaction_status()` now returns `"warning"` instead of `"rejected"`.
- Fixed `KeyError` risk in `ARC.broadcast()` when ARC response lacks `data` key — now uses `.get("data", {})` consistent with `sync_broadcast()`.
- Fixed `is_broadcast_failure()` always returning `False` for ARC — now accepts both `"error"` (TeraNode/WoC/SHIP) and `"failure"` (ARC) status strings.
- Fixed Pylance `reportGeneralTypeIssues` error — `HttpClient.fetch()` abstract method now correctly declared as `async def`.
- Fixed Pylance `reportArgumentType` error — `ARC.__init__` config parameter now typed as `str | ARCConfig | None`.
- Fixed Pylance `reportIncompatibleMethodOverride` — unified `broadcast()` parameter name to `tx` across `Broadcaster`, `ARC`, `Teranode`, and `WhatsOnChain`.
- Unified error handling between `broadcast()` and `sync_broadcast()`: 408/503 special cases, helper function usage, and error description extraction are now consistent.
- Removed dead code: unused `to_hex()` function and `_arc_broadcast_failure_description()` helper.
- Removed unused `Dict`, `Union` imports and redundant `response.ok` + status code range check.

### Documentation

- Added [ARC Broadcasting and Transaction Status](docs/broadcasting_and_tx_status.md) guide — explains what "broadcast success" means, status categories, finality, and confirmation depth recommendations.
- Added docstrings to `arc_post_data_indicates_failure()` explaining that warning statuses (e.g. `DOUBLE_SPEND_ATTEMPTED`) are intentionally not flagged as failure on POST.
- Improved `check_transaction_status()` docstring to document the dual return schema (success vs failure shapes).
- Added docstrings to `broadcast()` and `sync_broadcast()` clarifying that `status="success"` means accepted for relay, not mined.
- Added parameterized tests covering all `txStatus` values for `categorize_transaction_status()` and `arc_post_data_indicates_failure()`.

---

## [2.1.2] - 2026-05-20

### Changed

- Updated README: removed beta warning, updated Python version (3.10+), test count (5,400+), badge URLs
- Deleted `requirements.txt` — resolves Dependabot false-positive vulnerability alerts
- Raised `pytest` lower bound to `>=9.0.3` (CVE-2025-71176)
- Modernized type annotations: `Union[X, Y]` → `X | Y`, `zip()` strict mode (ruff UP007, B905)
- Updated `update_coverage.py` org URL and fixed idempotency bug

---

## [2.1.1] - 2026-05-19

### Added

- Python 3.13 support — verified full test suite (5,413 tests) on Python 3.13

### Changed

- **Dropped Python 3.9 support** — minimum version is now Python 3.10 (required by `requests>=2.34.0`)
- Consolidated dependency management to `pyproject.toml` as single source of truth (PEP 621):
  - Migrated all metadata (author, description, classifiers, URLs) from `setup.cfg` → `pyproject.toml`
  - Migrated `[options.extras_require]` (test/dev) → `[project.optional-dependencies]`
  - Migrated `[options.package_data]` → `[tool.setuptools.package-data]`
  - Deleted `setup.cfg`; minimized `setup.py` to bare shim
  - Deleted `requirements.txt` (redundant; resolved Dependabot false-positive alerts)
  - Added `uv.lock` for reproducible dependency pinning
- Updated `target-version` from `py39` → `py310` for `black` and `ruff`
- Updated all dependencies to latest stable versions:
  - `coincurve` 20.0.0 → 21.0.0
  - `pycryptodomex` 3.21.0 → 3.23.0
  - `aiohttp` 3.12.14 → 3.13.5
  - `requests` 2.32.3 → 2.34.2
  - `pytest` 8.3.4 → 8.4.2
  - `pytest-asyncio` 0.24.0 → 1.3.0
  - `pytest-cov` 6.0.0 → 7.1.0
  - `cryptography` 42.0.0 → 48.0.0
  - `black` 24.1.0 → 26.5.1
  - `ruff` 0.1.0 → 0.15.13
  - `setuptools` 78.1.1 → 82.0.1

### Fixed

- Added missing `typing_extensions` to dependencies (was required at runtime but not declared)
- Fixed version mismatch: `bsv/__init__.py` was `2.0.0b1`, now correctly `2.1.1`

---

## [2.1.0] - 2026-04-07

Added

- **Chronicle Network Upgrade Support** — Full implementation of the Chronicle consensus changes:
  - Restored opcodes: `OP_VER`, `OP_VERIF`, `OP_VERNOTIF`, `OP_2MUL`, `OP_2DIV`, `OP_SUBSTR`, `OP_LEFT`, `OP_RIGHT`, `OP_LSHIFTNUM`, `OP_RSHIFTNUM`
  - `SIGHASH_CHRONICLE` flag with OTDA (Output-Transaction-Digest-Algorithm) preimage support
  - `MAX_SCRIPT_NUMBER_LENGTH` increased from 750 KB to 32 MB (network-wide at activation)
  - Malleability relaxation for transaction version > 1 (clean-stack, push-only, etc.)
  - `SIGHASH.use_otda()` static method for consolidated BIP143/OTDA routing
- Comprehensive Chronicle test suite: 250+ mock tests and 98 live testnet broadcast tests covering all 12 sighash flags, P2PKH/P2PK/Multisig, Chronicle opcodes, and cross-configuration scenarios

### Changed

- Graduated from beta (2.0.0b1) to stable release — no breaking changes from 2.0.0b1

### Fixed

- `BroadcastResponse` isinstance mismatch between old and new import paths — `bsv/broadcaster.py` now re-exports from `bsv.broadcasters.broadcaster`
- `OP_INVERT` bug fix: corrected `~b` to `b ^ 0xFF` for proper bitwise NOT behavior
- Removed `ecdsa` dependency (unused, had unfixed vulnerability)

---

## [2.0.0b1] - 2026-01-20

> **⚠️ Beta Release**
>
> This is a **beta version** for BRC-100 compliance support.
> If you are using `bsv-wallet-toolbox` or `bsv-middleware`, please use this version.
>
> **Installation:**
>
> ```bash
> pip install bsv-sdk==2.0.0b1
> # or to install the latest pre-release version:
> pip install bsv-sdk --pre
> ```
>
> For the stable version (1.0.x), use: `pip install bsv-sdk`

### Notes

- **No breaking changes** - All existing APIs remain fully compatible
- Legacy tests continue to pass but have been superseded by new comprehensive test structure
- Test organization now follows a more modular and maintainable structure under `tests/bsv/`
- Added extensive test coverage across all modules ensuring code quality and reliability

### Added

- Complete Wallet infrastructure with serializers, substrates, and implementations for full wallet functionality
- Authentication system including peer authentication, certificates, session management, and HTTP transport
- Enhanced BEEF infrastructure with dedicated builder, serializer, and validator modules for advanced transaction management
- Script interpreter with comprehensive opcode support, stack operations, and script execution engine
- Storage interfaces and implementations for data upload/download with encryption support
- Overlay tools including lookup resolver, SHIP broadcaster, historian, and host reputation tracker
- Registry client for overlay network management
- Identity client with contacts manager for identity and contact management
- Headers client for blockchain header synchronization
- Keystore with local key-value store implementation supporting encrypted storage
- Additional cryptographic primitives: Schnorr signatures, DRBG (Deterministic Random Bit Generator), AES-GCM encryption
- Compatibility modules for BSM (Bitcoin Signed Message) and ECIES encryption
- TOTP (Time-based One-Time Password) support for two-factor authentication
- BIP-276 payment destination encoding support
- PushDrop token protocol implementation
- Teranode broadcaster support

### Changed

- Refactored `bsv/utils.py` monolithic module into organized submodules under `bsv/utils/` for better maintainability
- Enhanced broadcaster implementations with improved error handling and status categorization
- Updated chain trackers with block headers service integration
- Improved transaction handling with extended BEEF support and validation
- Reorganized entire test suite into `tests/bsv/` structure with comprehensive coverage tests (455 files changed, 74,468+ additions)

---

## [1.0.11] - 2025-11-23

### Changed

- Converted `LivePolicy` fee model from asynchronous to synchronous implementation
- Replaced `default_http_client()` (async) with `default_sync_http_client()` (sync) in `LivePolicy`
- **`Transaction.fee()` can now be called from both synchronous and asynchronous functions without any special handling**
- Removed unused `asyncio` and `inspect` imports from `transaction.py`
- Simplified `Transaction.fee()` implementation by removing async helper methods

### Fixed

- Updated all `LivePolicy` tests to use synchronous mocks instead of `AsyncMock`
- Fixed `test_transaction_fee_with_default_rate` to use explicit fee model for deterministic testing
- Removed `asyncio.run()` calls from `LivePolicy` test suite

### Notes

- This change is transparent to users - `tx.fee()` works seamlessly in both sync and async contexts without any API changes
- You can call `tx.fee()` inside `async def` functions or regular `def` functions - it works the same way
- All existing code and documentation remain compatible with no modifications required

---

## [1.0.10] - 2025-10-30

### Changed

- Updated Script ASM output to use BRC-106 compliant format (outputs `OP_FALSE` instead of `OP_0` for better human readability)
- Converted `test_arc_ef_or_rawhex.py` from unittest.TestCase to pytest style for better async test handling

### Fixed

- Added missing test dependencies to requirements.txt: `ecdsa~=0.19.0` and `pytest-cov~=6.0.0`
- Fixed pytest configuration by adding `asyncio_default_fixture_loop_scope` to eliminate deprecation warnings
- Updated test expectations in `test_scripts.py` to match BRC-106 compliant ASM output
- Resolved all pytest warnings for a clean test output (154 tests passing with zero warnings)

---

## [1.0.9] - 2025-09-30

### Added

- Integrated `LivePolicy` for dynamic fee computations with caching and fallback mechanisms.
  [ts-sdk#343](https://github.com/bsv-blockchain/ts-sdk/pull/343).

---

## [1.0.8] - 2025-08-13

### Security

- Applied measures for vulnerability reported on [ts-sdk#334](https://github.com/bsv-blockchain/ts-sdk/issues/334).

---

## [1.0.7.1] - 2025-07-28

### Changed

- Incremented version in `__init__.py` to 1.0.7.1.

### Security

- Updated `aiohttp` and `setuptools` dependencies to use minimum version constraints.
- Redacted private key in threshold signature example for security.

---

## [1.0.7] - 2025-07-28

### Fixed

- Implemented default broadcasters for GorillaPool mainnet and testnet.
- - Updated examples to use new broadcaster functions.

### Added

- Introduced `default_broadcaster` with configurable options for testnet and custom ARC configurations.
- Added function to set API key from constant.py for Taal mainnet and testnet (`taal_broadcaster`, `taal_testnet_broadcaster`).

## [1.0.6.1] - 2025-07-03

### Fixed

Bug Fix default_http_client and add async ARC broadcasting example

- Replaced `default_sync_http_client` with `DefaultHttpClient` in `default_http_client`.
- Introduced a new `test_async_arc.py` example demonstrating asynchronous ARC broadcasting and transaction status checking.

## [1.0.6] - 2025-06-30

### Added

- Introduced `SyncHttpClient` for synchronous HTTP operations
- Extended ARC broadcaster with synchronous methods: `sync_broadcast`, `check_transaction_status`, and `categorize_transaction_status`
- Updated ARC configuration to include optional `SyncHttpClient` support
- Added examples, tests, and utilities for synchronous transactions

### Changed

- Updated `SyncHttpClient` to inherit from `HttpClient` for consistency
- Refactored `fetch` into higher-level HTTP methods: `get` and `post`
- Simplified ARC broadcaster by using `get` and `post` methods for sync operations
- Enhanced error handling and response processing in ARC transactions
- Updated tests and examples to align with refactored `SyncHttpClient`

---

## [1.0.5] - 2025-05-30

### Added

Introducing an implementation of Shamir's Secret Sharing scheme for securely splitting and recovering private keys.

The update includes the following:

- KeyShares, Polynomial, and PointInFiniteField classes to manage key splitting logic
- Integrity verification for share validation
- Robust error handling during reconstruction
- Comprehensive unit tests
- Examples demonstrating the use and behavior of the implemented methods

The implementation is designed to follow the functionality and interface of the existing TypeScript SDK. Compatibility has been verified.

---

## [1.0.4] - 2025-04-28

### Fixed

Remove debug print statement from MerklePath.trim() method and unnecessary import statement

### Added

add step-by-step guide for sending BSV & minting NFTs

Adds a beginner-friendly tutorial that covers:

* environment setup and dependency installation
* key / address generation
* sending BSV transactions
* creating & broadcasting 1Sat Ordinals NFTs
* explanation of inputs, outputs and key terms

### Changed

Enable regular hex format broadcasting when source transactions are unavailable
Enhance the ARC broadcaster to dynamically select between EF and regular hex formats based on the availability of source transactions. This update addresses scenarios such as receiving raw hex via P2P payment destination Paymail capabilities.
Additionally, unit tests have been added to cover this feature.

---

## [1.0.3] - 2025-03-26

### Fixed

Previously, the default fee rate was hardcoded to 10 satoshis per kilobyte. This update allows users to configure the default fee rate via the TRANSACTION_FEE_RATE variable in constants.py or through the environment file.

### Added

A test for the default fee rate has also been added.

### Changed

Optimized transaction preimage calculation by refactoring the tx_preimage function to directly compute the preimage for a specified input, avoiding unnecessary computation for all inputs
Achieved a 3× performance improvement in scenarios with 250 inputs, based on benchmarking

## [1.0.2] - 2025-02-28

### Added

- BIP32_DERIVATION_PATH environment variable for customizing default derivation paths
- Dedicated BIP32 derivation functions with clearer interface
- BIP44-specific functions that build on the BIP32 foundation
- Comprehensive tests for HD wallet key derivation consistency
- Enhanced error messages for hardened key derivation attempts from xpub keys

### Fixed

- PUSHDATA opcode length parsing now uses unsigned integer reading methods (read_uint8, read_uint16_le, read_uint32_le) instead of signed integer methods to prevent incorrect chunk parsing with large data lengths
- Proper handling of edge cases in Script parsing including length 0 and incomplete length specifications
- Serialization/deserialization consistency for various PUSHDATA operations

### Changed

- Refined HD wallet key derivation interface while maintaining backward compatibility
- Improved error messages for invalid derivation attempts
- Marked legacy derivation functions as deprecated while maintaining compatibility

---

## [1.0.1] - 2025-01-09

### Added

- Enhanced WhatsOnChainBroadcaster network handling:
- Added support for Network enum initialization (Network.MAINNET/Network.TESTNET)
- Added robust backward compatibility for string network parameters ('main'/'test'/'mainnet'/'testnet')
- Added input validation and clear error messages for invalid network parameters
- Added type hints and docstrings for better code clarity
- Added comprehensive test suite for WhatsOnChainBroadcaster:
- Added test cases for Network enum initialization
- Added test cases for string-based network parameters
- Added validation tests for invalid network inputs
- Added URL construction validation tests

---

## [1.0.0] - 2024-12-23

### Added

- Fixed miner-related bugs.
- Improved documentation and updated the PyPI version.
- Implemented bug fixes and improvements based on feedback from the Yenpoint user test.

---

## [0.5.2] - 2024-09-02

### Added

- Basic functions developed by the Script team.

---

## [0.1.0] - 2024-04-09

### Added

- Initial release.

---

### Template for New Releases

Replace `X.X.X` with the new version number and `YYYY-MM-DD` with the release date:
