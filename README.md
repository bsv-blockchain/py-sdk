<div align="center">

# BSV SDK

**An updated, unified Python layer for scalable applications on the BSV Blockchain.**

A peer-to-peer SDK that follows SPV, built for privacy and scalability.

<br/>

<a href="https://pypi.org/project/bsv-sdk"><img src="https://img.shields.io/pypi/v/bsv-sdk?style=flat-square" alt="PyPI version"></a>
<a href="https://pypi.org/project/bsv-sdk"><img src="https://img.shields.io/pypi/pyversions/bsv-sdk?style=flat-square&logo=python&logoColor=white" alt="Python versions"></a>
<a href="LICENSE"><img src="https://img.shields.io/github/license/bsv-blockchain/py-sdk?style=flat-square&color=blue&v=2" alt="License"></a>

<br/>

<table align="center" border="0">
  <tr>
    <td align="right">
       <code>CI / CD</code> &nbsp;&nbsp;
    </td>
    <td align="left">
       <a href="https://github.com/bsv-blockchain/py-sdk/actions/workflows/build.yml"><img src="https://img.shields.io/github/actions/workflow/status/bsv-blockchain/py-sdk/build.yml?branch=master&label=build&logo=github&style=flat-square" alt="Build"></a>
       <a href="https://github.com/bsv-blockchain/py-sdk/actions/workflows/script-oracle.yml"><img src="https://img.shields.io/github/actions/workflow/status/bsv-blockchain/py-sdk/script-oracle.yml?branch=master&label=script%20oracle&logo=github&style=flat-square" alt="Script oracle"></a>
       <a href="https://github.com/bsv-blockchain/py-sdk/commits/master"><img src="https://img.shields.io/github/last-commit/bsv-blockchain/py-sdk?style=flat-square&logo=git&logoColor=white&label=last%20update" alt="Last update"></a>
    </td>
    <td align="right">
       &nbsp;&nbsp;&nbsp;&nbsp; <code>Quality</code> &nbsp;&nbsp;
    </td>
    <td align="left">

[![Coverage](https://img.shields.io/badge/coverage-84.6%25-green)](https://github.com/bsv-blockchain/py-sdk/actions/workflows/build.yml)

    </td>
  </tr>
  <tr>
    <td align="right">
       <code>Community</code> &nbsp;&nbsp;
    </td>
    <td align="left" colspan="3">
       <a href="https://github.com/bsv-blockchain/py-sdk/graphs/contributors"><img src="https://img.shields.io/github/contributors/bsv-blockchain/py-sdk?style=flat-square&color=orange" alt="Contributors"></a>
    </td>
  </tr>
</table>

</div>

<br/>
<br/>

<div align="center">

### <code>Project Navigation</code>

</div>

<table align="center">
  <tr>
    <td align="center" width="33%">
       🚀&nbsp;<a href="#-installation"><code>Installation</code></a>
    </td>
    <td align="center" width="33%">
       ⚡&nbsp;<a href="#-quick-start"><code>Quick&nbsp;Start</code></a>
    </td>
    <td align="center" width="33%">
       ✨&nbsp;<a href="#-features"><code>Features</code></a>
    </td>
  </tr>
  <tr>
    <td align="center">
       🧭&nbsp;<a href="#-how-it-works"><code>How&nbsp;It&nbsp;Works</code></a>
    </td>
    <td align="center">
       📚&nbsp;<a href="#-documentation"><code>Documentation</code></a>
    </td>
    <td align="center">
       🧰&nbsp;<a href="#-development"><code>Development</code></a>
    </td>
  </tr>
  <tr>
    <td align="center">
       🧪&nbsp;<a href="#-examples--tests"><code>Examples&nbsp;&&nbsp;Tests</code></a>
    </td>
    <td align="center">
       🔐&nbsp;<a href="#-security"><code>Security</code></a>
    </td>
    <td align="center">
       🤝&nbsp;<a href="#-contributing"><code>Contributing</code></a>
    </td>
  </tr>
  <tr>
    <td align="center">
       👥&nbsp;<a href="#-maintainers"><code>Maintainers</code></a>
    </td>
    <td align="center" colspan="2">
       📝&nbsp;<a href="#-license"><code>License</code></a>
    </td>
  </tr>
</table>

<br/>
<br/>

**Welcome to the BSV Blockchain Libraries Project, the comprehensive Python SDK designed to provide an updated and unified layer for developing scalable applications on the BSV Blockchain.** This SDK addresses the limitations of previous tools by offering a fresh, peer-to-peer approach, adhering to SPV, and ensuring privacy and scalability.

The BSV Blockchain Libraries Project aims to structure and maintain a middleware layer of the BSV Blockchain technology stack. By facilitating the development and maintenance of core libraries, it serves as an essential toolkit for developers looking to build on the BSV Blockchain.

<br/>

## 🚀 Installation

### Requirements

- Python 3.10 or higher
- pip package manager

<br>

### Install

```bash
pip install bsv-sdk
```

<br>

### Development setup

For contributors and developers, install with test and dev dependencies:

```bash
pip install -e .[test,dev]
```

This installs the package in development mode along with all testing and development dependencies.

<br/>

## ⚡ Quick Start

```python
import asyncio
from bsv import (
    PrivateKey, P2PKH, Transaction, TransactionInput, TransactionOutput
)


# Replace with your private key (WIF format)
PRIVATE_KEY = 'KyEox4cjFbwR---------VdgvRNQpDv11nBW2Ufak'

# Replace with your source tx which contains UTXO that you want to spend (raw hex format)
SOURCE_TX_HEX = '01000000018128b0286d9c6c7b610239bfd8f6dcaed43726ca57c33aa43341b2f360430f23020000006b483045022100b6a60f7221bf898f48e4a49244e43c99109c7d60e1cd6b1f87da30dce6f8067f02203cac1fb58df3d4bf26ea2aa54e508842cb88cc3b3cec9b644fb34656ff3360b5412102cdc6711a310920d8fefbe8ee73b591142eaa7f8668e6be44b837359bfa3f2cb2ffffffff0201000000000000001976a914dd2898df82e086d729854fc0d35a449f30f3cdcc88acce070000000000001976a914dd2898df82e086d729854fc0d35a449f30f3cdcc88ac00000000'

async def create_and_broadcast_transaction():
    priv_key = PrivateKey(PRIVATE_KEY)
    source_tx = Transaction.from_hex(SOURCE_TX_HEX)

    tx_input = TransactionInput(
        source_transaction=source_tx,
        source_txid=source_tx.txid(),
        source_output_index=1,
        unlocking_script_template=P2PKH().unlock(priv_key),
    )

    tx_output = TransactionOutput(
        locking_script=P2PKH().lock(priv_key.address()),
        change=True
    )

    tx = Transaction([tx_input], [tx_output], version=1)

    tx.fee()
    tx.sign()

    await tx.broadcast()

    print(f"Transaction ID: {tx.txid()}")
    print(f"Raw hex: {tx.hex()}")

if __name__ == "__main__":
    asyncio.run(create_and_broadcast_transaction())
```

For a more detailed tutorial and advanced examples, check our [Documentation](#-documentation).

<br/>

## ✨ Features

Features and deliverables:

### Advanced Transaction Building

- Support for P2PKH, P2PK, OP_RETURN, and BareMultisig scripts
- Automated fee calculation and change output management
- Custom script development
- Support for various SIGHASH types

### HD Wallet Capabilities

- Full BIP32/39/44 implementation for hierarchical deterministic wallets
- Multiple language support for mnemonic phrases (English, Chinese)
- Advanced key derivation and management

### SPV & Validation

- Built-in SPV verification with BEEF format support
- Merkle proof validation
- Efficient transaction broadcast with Arc
- Support for chain tracking and verification

### Wallet Infrastructure

- Complete wallet implementation with BIP270 payment protocols
- Action serializers for creating, signing, and broadcasting transactions
- Substrate support for various wallet backends (HTTP, Wire protocol)
- Key derivation with caching for performance

### Authentication & Security

- Peer-to-peer authentication with certificate management
- Session handling with automatic renewal
- Multiple transport protocols (HTTP, simplified transports)
- Encrypted communications with AES-GCM

### Script Interpreter

- Full Bitcoin script execution engine
- Comprehensive opcode support (arithmetic, crypto, stack operations)
- Configurable script flags for different validation modes
- Thread-based execution for complex scripts

### Storage & Overlay Services

- Upload/download interfaces with encryption support
- Overlay network tools (SHIP broadcaster, lookup resolver)
- Historian for tracking overlay data
- Host reputation tracking
- Registry client for overlay management

### Identity & Registry

- Identity client with certificate management
- Contacts manager for identity relationships
- Registry services for overlay network coordination
- Headers client for blockchain synchronization

### Enhanced Cryptography & Protocols

- Schnorr signatures for advanced signing schemes
- DRBG (Deterministic Random Bit Generator)
- BSM (Bitcoin Signed Message) compatibility
- ECIES encryption compatibility
- TOTP (Time-based One-Time Password) 2FA support
- BIP-276 payment destination encoding
- PushDrop token protocol implementation
- Teranode broadcaster support

<br/>

## 🧭 How It Works

The SDK is the middleware layer of the BSV Blockchain technology stack. The [quick start](#-quick-start) spends a UTXO in four steps:

1. Load a private key in WIF format and the source transaction in raw hex. That source transaction contains the UTXO to spend.
2. Build an input from the source transaction, its txid, the output index, and an unlocking script template such as `P2PKH().unlock`.
3. Build an output with a locking script such as `P2PKH().lock`. Mark the change output with `change=True`.
4. Call `fee()` for automated fee calculation and change output management, `sign()` to sign the inputs, and `broadcast()` to send the transaction.

SPV and validation cover BEEF format support, merkle proof validation, and chain tracking. Transaction building covers P2PKH, P2PK, OP_RETURN, BareMultisig, custom scripts, and various SIGHASH types. Broadcast support includes Arc and the Teranode broadcaster.

<br/>

## 📚 Documentation

Detailed documentation of the SDK with code examples can be found at the [BSV Skills Center](https://docs.bsvblockchain.org/guides/sdks/py).

| Document | Description |
| --- | --- |
| **[BSV Skills Center](https://docs.bsvblockchain.org/guides/sdks/py)** | Detailed documentation of the SDK with code examples |
| **[Dynamic fee models](./docs/fee_models.md)** | Dynamic fee models |
| **[User Test Report](./docs/Py-SDK%20User%20Test%20Report.pdf)** | Insights and feedback from [Yenpoint](https://yenpoint.jp/) |
| **[Beginner tutorial](./docs/beginner_tutorial.md)** | Step-by-step guide to sending BSV and creating NFTs |

You can also refer to the [User Test Report](./docs/Py-SDK%20User%20Test%20Report.pdf) for insights and feedback provided by
[Yenpoint](https://yenpoint.jp/).

### Beginner tutorial

#### [Step-by-Step BSV Tutorial: Sending BSV and NFTs](./docs/beginner_tutorial.md)

This beginner-friendly guide will walk you through sending BSV (Bitcoin SV) and creating NFTs using the BSV Python SDK. We'll take it step-by-step so you can learn at your own pace.

<br/>

## 🧰 Development

Python 3.10 or higher and pip are required. For contributors and developers, install in development mode with test and dev dependencies:

```bash
pip install -e .[test,dev]
```

This installs the package in development mode along with all testing and development dependencies.

Automated testing runs with GitHub Actions CI/CD ([`build.yml`](https://github.com/bsv-blockchain/py-sdk/actions/workflows/build.yml) on the `master` branch). Python 3.10, 3.11, 3.12, and 3.13 are supported.

Test commands, coverage, and the Chronicle live suite are in [Examples & Tests](#-examples--tests). The contribution steps are in [Contributing](#-contributing), and the full guidelines are in [CONTRIBUTING.md](./CONTRIBUTING.md).

<br/>

## 🧪 Examples & Tests

This project maintains high code quality standards with comprehensive test coverage:

- **5,400+ tests** covering core functionality
- **84.6%+ code coverage** across the entire codebase
- Automated testing with GitHub Actions CI/CD
- Python 3.10, 3.11, 3.12, and 3.13 supported

### Running tests and coverage

```bash
# Install test dependencies
pip install -e .[test]

# Run all tests
pytest

# Run tests with coverage analysis (includes branch coverage)
pytest --cov=bsv --cov-branch --cov-report=html --cov-report=term

# View detailed coverage report
xdg-open htmlcov/index.html
```

We welcome contributions that improve test coverage, especially in currently under-tested areas.

<br>

### Chronicle live tests

The SDK includes a comprehensive live test suite for the Chronicle network upgrade, located in `tests/bsv/live/`. These tests validate real transaction building, signing, script execution, and broadcasting across all sighash flag combinations and script types.

#### Mock tests (no network required)

250 tests that build real `Transaction` objects, sign them with real keys, and validate every input through the `Spend` script interpreter — without touching the network:

```bash
# Run all mock live tests
pytest tests/bsv/live/ -v -m "not testnet"
```

| Test File | Tests | Coverage |
| --- | --- | --- |
| `test_live_sighash_matrix.py` | 102 | All 12 sighash flags x 2 tx versions x P2PKH/P2PK/Multisig |
| `test_live_chronicle_opcodes.py` | 43 | 10 restored opcodes (OP_VER, OP_VERIF, OP_2MUL, OP_SUBSTR, etc.) x BIP143 + OTDA |
| `test_live_standard_opcodes.py` | 93 | Stack, arithmetic, bitwise, crypto, flow control opcodes |
| `test_live_malleability.py` | 12 | 6 malleability restrictions x v1-rejects/v2-relaxes pairs |

#### Testnet broadcast tests (requires funded key)

98 tests that broadcast real transactions to BSV testnet via ARC, verifying end-to-end correctness:

```bash
# Set funded testnet private key
export FUNDED_TESTNET_WIF="cYourTestnetWifHere"

# Run testnet broadcast tests
pytest tests/bsv/live/test_live_testnet.py -v
```

#### Mainnet broadcast tests (optional, real funds)

Same structure as testnet, but uses mainnet APIs and `.utxo_pool_mainnet.json`. **Costs real BSV**; use a dedicated key.

```bash
export FUNDED_MAINNET_WIF="YourMainnetWifHere"
pytest tests/bsv/live/test_live_mainnet.py -v -m mainnet
```

**How it works:**

1. **UTXO Fan-out**: A single funded UTXO is split into ~130 small outputs via a fan-out transaction
2. **Two-step transactions**: For non-P2PKH scripts (P2PK, Multisig, custom opcodes), a setup tx converts the P2PKH UTXO into the test script type, then a second tx spends it with the target sighash
3. **Spend pre-validation**: Every test tx is validated through the `Spend` interpreter before broadcasting
4. **UTXO persistence**: The UTXO pool is saved to `.utxo_pool.json` between test runs. Failed broadcasts automatically return UTXOs to the pool
5. **ARC headers**: Uses `X-SkipScriptValidation` header to bypass ARC's script validator (which may lag behind the node's Chronicle support)

| Test Class | Tests | Coverage |
| --- | --- | --- |
| `TestTestnetP2PKH` | 24 | P2PKH x 12 sighash flags x 2 tx versions |
| `TestTestnetP2PK` | 24 | P2PK x 12 sighash flags x 2 tx versions |
| `TestTestnetMultisig` | 24 | 2-of-3 BareMultisig x 12 sighash flags x 2 tx versions |
| `TestTestnetChronicleOpcodes` | 20 | 10 Chronicle opcodes x BIP143 + OTDA paths |
| `TestTestnetStandardOpcodes` | 7 | ADD, SUB, MUL, CAT, HASH160, IF/ELSE, CHECKSIGVERIFY |

**Sighash flags tested** (all 12):

| Flag | Value | Algorithm |
| --- | --- | --- |
| `ALL_FORKID` | 0x41 | BIP143 |
| `NONE_FORKID` | 0x42 | BIP143 |
| `SINGLE_FORKID` | 0x43 | BIP143 |
| `ALL_ANYONECANPAY_FORKID` | 0xC1 | BIP143 |
| `NONE_ANYONECANPAY_FORKID` | 0xC2 | BIP143 |
| `SINGLE_ANYONECANPAY_FORKID` | 0xC3 | BIP143 |
| `ALL_FORKID_CHRONICLE` | 0x61 | OTDA |
| `NONE_FORKID_CHRONICLE` | 0x62 | OTDA |
| `SINGLE_FORKID_CHRONICLE` | 0x63 | OTDA |
| `ALL_ANYONECANPAY_FORKID_CHRONICLE` | 0xE1 | OTDA |
| `NONE_ANYONECANPAY_FORKID_CHRONICLE` | 0xE2 | OTDA |
| `SINGLE_ANYONECANPAY_FORKID_CHRONICLE` | 0xE3 | OTDA |

<br/>

## 🔐 Security

The SDK's authentication and security support covers:

- Peer-to-peer authentication with certificate management
- Session handling with automatic renewal
- Multiple transport protocols (HTTP, simplified transports)
- Encrypted communications with AES-GCM

For questions, bug reports, or feature requests, open an issue on GitHub or contact the [maintainers](#-maintainers) directly.

<br/>

## 🤝 Contributing

We're always looking for contributors to help us improve the project. Whether it's bug reports, feature requests, or pull requests — all contributions are welcome.

1. **Fork & Clone**: Fork this repository and clone it to your local machine.
2. **Set Up**: Install in development mode with test dependencies:

   ```bash
   pip install -e .[test]
   ```

3. **Make Changes**: Create a new branch and make your changes.
4. **Test**: Ensure all tests pass and check code coverage:

   ```bash
   # Run tests with coverage report
   pytest --cov=bsv --cov-report=html --cov-report=term

   # View detailed HTML coverage report
   open htmlcov/index.html  # or xdg-open htmlcov/index.html on Linux
   ```

   Help us improve coverage by adding tests for uncovered areas!

5. **Commit**: Commit your changes and push to your fork.
6. **Pull Request**: Open a pull request from your fork to this repository.

For more details, check the [contribution guidelines](./CONTRIBUTING.md). Please also follow the [code of conduct](./CODE_OF_CONDUCT.md).

<br/>

## 👥 Maintainers

| Role | People |
| --- | --- |
| Project owners | Thomas Giacomo and Darren Kellenschwiler |
| Development team lead | sCrypt |
| Maintainers | Ken Sato @ Yenpoint inc. & Yosuke Sato @ Yenpoint inc. |

For questions, bug reports, or feature requests, please open an issue on GitHub or contact us directly.

<br/>

## 📝 License

The license for the code in this repository is the Apache License 2.0. Refer to [LICENSE](LICENSE) for the license text.

[![License](https://img.shields.io/github/license/bsv-blockchain/py-sdk.svg?style=flat&v=2)](LICENSE)

Thank you for being a part of the BSV Blockchain ecosystem. Let's build the future of BSV Blockchain together!
