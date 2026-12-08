"""ts-stack BRC-31 authrite signature vectors (tests/vectors/ts-stack/, see the README there) run through ProtoWallet."""

import json
from pathlib import Path

import pytest

from bsv.keys import PrivateKey
from bsv.wallet import ProtoWallet

VECTORS = json.loads(
    (Path(__file__).parents[2] / "vectors" / "ts-stack" / "messaging" / "brc31" / "authrite-signature.json").read_text()
)["vectors"]


def _args(raw: dict) -> dict:
    args = dict(raw)
    args["data"] = bytes.fromhex(args["data"])
    if "signature" in args:
        args["signature"] = bytes.fromhex(args["signature"])
    return args


@pytest.mark.parametrize("vector", VECTORS, ids=[v["id"] for v in VECTORS])
def test_authrite_signature_vector(vector):
    if vector.get("skip"):
        pytest.skip(vector["skip_reason"])
    wallet = ProtoWallet(PrivateKey(bytes.fromhex(vector["input"]["root_key"])), permission_callback=lambda _: True)
    args = _args(vector["input"]["args"])
    expected = vector["expected"]
    method = vector["input"]["method"]

    if method == "createSignature":
        assert wallet.create_signature(args) == {"signature": bytes.fromhex(expected["signature"])}
    elif method == "verifySignature":
        result = wallet.verify_signature(args)
        if expected.get("error"):
            # TS throws when verification fails; ProtoWallet reports it in the result instead.
            assert result.get("valid") is not True
        else:
            assert result == {"valid": expected["valid"]}
    else:
        pytest.fail(f"unknown method: {method}")
