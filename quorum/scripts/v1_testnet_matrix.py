#!/usr/bin/env python3
"""Collect, validate and render v1.0.0 live-testnet signature evidence.

collect  reads receipts over JSON-RPC and writes a deterministic manifest
validate checks a manifest offline and fails closed
render   writes the Markdown "Glaux Signature Selection" report

The tool never signs or broadcasts, and takes no private keys. Missing
measurements are reported as unmeasured and are never interpolated.
"""

from __future__ import annotations

import argparse
import contextlib
import http.client
import json
import math
import os
import re
import tempfile
import urllib.error
import urllib.request
from dataclasses import dataclass
from pathlib import Path

SCHEMA_VERSION = 1
MANIFEST_KIND = "glaux-v1-testnet-evidence"
BASE_GAS = 21_000
GOSSIP_LIMIT = 128 * 1024
FOCIL_LIMIT = 8 * 1024
MAX_FILE_BYTES = 8 * 1024 * 1024
MAX_RPC_BYTES = 8 * 1024 * 1024
MAX_ROWS = 1024
RPC_TIMEOUT = 60
UNMEASURED = "TBD (unmeasured)"
PRIVATE_TEXT_RE = re.compile(
    r"/(?:Users|home)/[^\s,;\x22\x27]*"
    r"|\b[DF]-[0-9]+\b"
    r"|\b(?:claude|codex|gpt|gemini|grok|deepseek|sonnet|opus|haiku)\b",
    re.IGNORECASE,
)

SEPOLIA = 11_155_111
NETWORKS = {
    SEPOLIA: ("Ethereum Sepolia", "https://sepolia.etherscan.io/tx/"),
    421_614: ("Arbitrum Sepolia", "https://sepolia.arbiscan.io/tx/"),
    84_532: ("Base Sepolia", "https://sepolia.basescan.org/tx/"),
    11_155_420: ("OP Sepolia", "https://sepolia-optimism.etherscan.io/tx/"),
}

# Signatures covered by one transaction. Merge takes any count from 256.
REGIMES = {
    "direct_1sig": 1,
    "direct_2sig": 2,
    "stark_n2": 2,
    "stark_n16": 16,
    "stark_n64": 64,
    "stark_n128": 128,
    "stark_merge_256plus": None,
}
DIRECT = ("direct_1sig", "direct_2sig")
STARK = tuple(name for name in REGIMES if name not in DIRECT)
MERGE_MIN = 256
FIXTURE_MODES = ("distinct_keys", "repeated_witness")


@dataclass(frozen=True)
class Scheme:
    """Non-gas facts from specifications and this repository, not from receipts."""

    summary: str
    state: str
    public_key: int | None
    signatures: tuple[int, ...]
    ergonomics: str
    side_channel: str
    standard: str
    roadmap: str


SCHEMES = {
    "slh-dsa-sha2-128s": Scheme(
        "NIST FIPS 205, stateless, SHA-256",
        "Stateless",
        32,
        (7_856,),
        "32 B key fits one small QR; slow signing and a large signature to export",
        "No floating point; hash-based, secret seeds and fault attacks still need care",
        "NIST FIPS 205 (final)",
        "EIP-8141 is scheme-agnostic; SHA-256 gains nothing from an EIP-8563 Keccak-f "
        "opcode; not a leanVM target",
    ),
    "leansphincs-160": Scheme(
        "EF non-NIST draft, stateless, Keccak-256",
        "Stateless, bounded signature budget per key (130,687 in the standard profile)",
        40,
        (6_772,),
        "40 B key fits one small QR; large signature to export",
        "No floating point; hash-based, secret seeds and fault attacks still need care",
        "EF non-NIST draft",
        "EIP-8141 is scheme-agnostic; EIP-8563 could cut execution gas but not the "
        "calldata floor; lean-consensus lineage, not the leanVM XMSS target",
    ),
    "falcon-512": Scheme(
        "NIST Round-3 / draft FIPS 206, stateless, NTRU lattice",
        "Stateless",
        897,
        (666,),
        "897 B key needs a dense or animated QR; small signature",
        "Signing uses floating-point Gaussian sampling; high side-channel sensitivity",
        "NIST Round-3; FIPS 206 (FN-DSA) draft",
        "EIP-8141 is scheme-agnostic; the SHAKE variant could use EIP-8563; not a leanVM target",
    ),
    "ml-dsa-65": Scheme(
        "NIST FIPS 204 Category 3, stateless, module lattice",
        "Stateless",
        1_952,
        (3_309,),
        "1,952 B key strains wallet screens, QR codes and roster data",
        "Integer only; rejection sampling; hardware signers need side-channel masking",
        "NIST FIPS 204 (final)",
        "EIP-8141 is scheme-agnostic; its SHAKE hashing could use EIP-8563; not a leanVM target",
    ),
    "calendar-shrincs": Scheme(
        "EXPERIMENTAL / PROTOTYPE / NON-NIST / STATEFUL+STATELESS FALLBACK",
        "STATEFUL fast path with stateless fallback",
        40,
        (2_261, 6_834),
        "40 B key; needs durable write-before-sign storage, one owner per replica "
        "and a monotonic clock",
        "No floating point; reusing a one-time leaf after a restore or clone breaks security",
        "EXPERIMENTAL / PROTOTYPE / NON-NIST",
        "EIP-8141 is scheme-agnostic; EIP-8563 applies to its Keccak hashing; "
        "not a leanVM target",
    ),
    "lean-xmss-poseidon2": Scheme(
        "EF leanSig / EIP-8310, STATEFUL, Poseidon2",
        "STATEFUL (one-time XMSS keys)",
        None,
        (),
        "State must survive backups and never be shared between devices",
        "No floating point; reusing a one-time key breaks security",
        "EF leanSig research, non-NIST (EIP-8310)",
        "Intended for leanVM aggregation; EVM cost depends on future Poseidon2 support",
    ),
}

ROW_FIELDS = {
    "scheme",
    "regime",
    "chainId",
    "txHash",
    "blockNumber",
    "status",
    "gasUsed",
    "to",
    "codeHash",
    "codeBytes",
    "selector",
    "successCheck",
    "txType",
    "calldataBytes",
    "zeroBytes",
    "nonzeroBytes",
    "calldataTokens",
    "eip7623FloorGas",
    "rlpBytes",
    "exceeds128KiB",
    "fixture_mode",
    "distinctKeys",
    "signers",
}
# Copied from L2 receipts only when the RPC returns them.
L2_FIELDS = {"l1FeeWei": "l1Fee", "l1GasUsed": "l1GasUsed", "gasUsedForL1": "gasUsedForL1"}
PLAN_FIELDS = {
    "scheme",
    "regime",
    "chainId",
    "txHash",
    "fixture_mode",
    "distinctKeys",
    "successCheck",
}
PLAN_OPTIONAL = {"signers", "proverCommand"}


# --- Keccak-256, RLP and transaction encoding -------------------------------

_MASK = (1 << 64) - 1
_ROUNDS = (
    0x0000000000000001, 0x0000000000008082, 0x800000000000808A, 0x8000000080008000,
    0x000000000000808B, 0x0000000080000001, 0x8000000080008081, 0x8000000000008009,
    0x000000000000008A, 0x0000000000000088, 0x0000000080008009, 0x000000008000000A,
    0x000000008000808B, 0x800000000000008B, 0x8000000000008089, 0x8000000000008003,
    0x8000000000008002, 0x8000000000000080, 0x000000000000800A, 0x800000008000000A,
    0x8000000080008081, 0x8000000000008080, 0x0000000080000001, 0x8000000080008008,
)  # fmt: skip
_ROTATIONS = (
    0, 1, 62, 28, 27, 36, 44, 6, 55, 20, 3, 10, 43, 25, 39, 41, 45, 15, 21, 8, 18, 2, 61, 56, 14,
)  # fmt: skip


def _rotate(word: int, by: int) -> int:
    return ((word << by) | (word >> (64 - by))) & _MASK


def keccak256(data: bytes) -> bytes:
    """Ethereum Keccak-256. hashlib only has SHA3-256, which pads differently."""
    padded = bytearray(data)
    padded.append(0x01)
    padded.extend(bytes(-len(padded) % 136))
    padded[-1] |= 0x80
    state = [0] * 25
    for start in range(0, len(padded), 136):
        for lane in range(17):
            offset = start + 8 * lane
            state[lane] ^= int.from_bytes(padded[offset : offset + 8], "little")
        for constant in _ROUNDS:
            c = [
                state[x] ^ state[x + 5] ^ state[x + 10] ^ state[x + 15] ^ state[x + 20]
                for x in range(5)
            ]
            d = [c[x - 1] ^ _rotate(c[(x + 1) % 5], 1) for x in range(5)]
            moved = [0] * 25
            for x in range(5):
                for y in range(5):
                    i = x + 5 * y
                    moved[y + 5 * ((2 * x + 3 * y) % 5)] = _rotate(state[i] ^ d[x], _ROTATIONS[i])
            for y in range(0, 25, 5):
                row = moved[y : y + 5]
                for x in range(5):
                    state[y + x] = row[x] ^ (~row[(x + 1) % 5] & row[(x + 2) % 5])
            state[0] ^= constant
    return b"".join(word.to_bytes(8, "little") for word in state[:4])


def _rlp_prefix(offset: int, length: int) -> bytes:
    if length <= 55:
        return bytes((offset + length,))
    size = length.to_bytes((length.bit_length() + 7) // 8, "big")
    return bytes((offset + 55 + len(size),)) + size


def rlp_encode(item: int | bytes | list) -> bytes:
    if isinstance(item, int):
        item = item.to_bytes((item.bit_length() + 7) // 8, "big")
    if isinstance(item, bytes):
        if len(item) == 1 and item[0] < 0x80:
            return item
        return _rlp_prefix(0x80, len(item)) + item
    payload = b"".join(map(rlp_encode, item))
    return _rlp_prefix(0xC0, len(payload)) + payload


def quantity(value: object, what: str) -> int:
    if not isinstance(value, str) or not re.fullmatch(r"0x[0-9a-fA-F]{1,64}", value):
        raise ValueError(f"RPC returned an invalid {what}")
    return int(value, 16)


def rpc_bytes(value: object, what: str, length: int | None = None) -> bytes:
    if not isinstance(value, str) or not re.fullmatch(r"0x(?:[0-9a-fA-F]{2})*", value):
        raise ValueError(f"RPC returned invalid {what}")
    data = bytes.fromhex(value[2:])
    if length is not None and len(data) != length:
        raise ValueError(f"RPC returned invalid {what}")
    return data


def signed_transaction(tx: dict) -> bytes:
    """Rebuild the signed wire encoding from an eth_getTransactionByHash object."""
    kind = quantity(tx.get("type", "0x0"), "transaction type")
    if kind not in (0, 1, 2, 4):
        raise ValueError(f"unsupported transaction type {kind}")

    def number(name: str) -> int:
        return quantity(tx.get(name), name)

    to = rpc_bytes(tx.get("to"), "to", 20)
    body = [to, number("value"), rpc_bytes(tx.get("input"), "input")]
    signature = [number("r"), number("s")]
    if kind == 0:
        head = [number("nonce"), number("gasPrice"), number("gas")]
        return rlp_encode(head + body + [number("v")] + signature)

    fees = ("gasPrice",) if kind == 1 else ("maxPriorityFeePerGas", "maxFeePerGas")
    head = [number("chainId"), number("nonce"), *map(number, fees), number("gas")]
    access_raw = tx.get("accessList")
    if access_raw is None:
        access_raw = []
    if type(access_raw) is not list:
        raise ValueError("RPC returned invalid accessList")
    access = []
    for entry in access_raw:
        if type(entry) is not dict or type(entry.get("storageKeys")) is not list:
            raise ValueError("RPC returned invalid accessList entry")
        access.append(
            [
                rpc_bytes(entry.get("address"), "access address", 20),
                [rpc_bytes(key, "storage key", 32) for key in entry["storageKeys"]],
            ]
        )
    extra = [access]
    if kind == 4:
        auth_raw = tx.get("authorizationList")
        if auth_raw is None:
            auth_raw = []
        if type(auth_raw) is not list:
            raise ValueError("RPC returned invalid authorizationList")
        auth_list = []
        for auth in auth_raw:
            if type(auth) is not dict:
                raise ValueError("RPC returned invalid authorizationList entry")
            auth_parity = (
                auth.get("yParity") if auth.get("yParity") is not None else auth.get("v")
            )
            auth_list.append(
                [
                    quantity(auth.get("chainId"), "authorization chainId"),
                    rpc_bytes(auth.get("address"), "authorization address", 20),
                    quantity(auth.get("nonce"), "authorization nonce"),
                    quantity(auth_parity, "authorization yParity"),
                    quantity(auth.get("r"), "authorization r"),
                    quantity(auth.get("s"), "authorization s"),
                ]
            )
        extra.append(auth_list)
    parity = number("yParity" if tx.get("yParity") is not None else "v")
    return bytes((kind,)) + rlp_encode(head + body + extra + [parity] + signature)


def calldata_metrics(data: bytes) -> dict:
    zeros = data.count(0)
    nonzeros = len(data) - zeros
    tokens = zeros + 4 * nonzeros
    return {
        "calldataBytes": len(data),
        "zeroBytes": zeros,
        "nonzeroBytes": nonzeros,
        "calldataTokens": tokens,
        "eip7623FloorGas": BASE_GAS + 10 * tokens,
    }


# --- Success checks ----------------------------------------------------------

# A transaction calling a view verifier has status 1 even when it returns false,
# so these results are confirmed with eth_call.
CHECK_RESULTS = {
    "returns_true": bytes(31) + b"\x01",
    "erc1271": bytes.fromhex("1626ba7e") + bytes(28),
    "reverts_on_failure": None,
}


def selector(signature: str) -> str:
    return "0x" + keccak256(signature.encode())[:4].hex()


QUORUM_SELECTOR = selector("verifyQuorum(bytes32,bytes32,uint256,bytes)")
QUORUM_PROOF_SELECTOR = selector("verifyQuorumProof(bytes32,uint256,bytes)")
VERIFY_PURE_SELECTOR = selector("verifyPure(bytes,bytes,bytes,bytes)")
VERIFY_SELECTOR = selector("verify(bytes,bytes32,bytes)")
ERC1271_SELECTOR = selector("isValidSignature(bytes32,bytes)")
# DirectFalcon512Verifier.
VERIFY_BYTES_SELECTOR = selector("verify(bytes,bytes,bytes)")
# CalendarShrincsL2Verifier, MlDsa65L2Verifier and LeanSphincsL2Verifier.
L2_PROOF_SELECTOR = selector("verifyProof(bytes32,bytes32,uint256,bytes)")
# LeanXmssL2Verifier.
L2_QUORUM_PROOF_SELECTOR = selector("verifyQuorumProof(bytes32,bytes32,uint256,bytes)")
# MergeTreeL2Verifier.
MERGE_PROOF_SELECTOR = selector("verifyMergeProof(bytes32,bytes)")
# IStarkBatchVerifier.
BATCH_PROOF_SELECTOR = selector("verifyProof(bytes32,bytes)")

# View verifiers return false without reverting. Their result must come from eth_call.
VIEW_SIGNATURES = (
    "verifyQuorum(bytes32,bytes32,uint256,bytes)",
    "verifyQuorumProof(bytes32,uint256,bytes)",
    "verifyQuorumProof(bytes32,bytes32,uint256,bytes)",
    "verifyProof(bytes32,bytes32,uint256,bytes)",
    "verifyProof(bytes32,bytes)",
    "verifyMergeProof(bytes32,bytes)",
    "verifyPure(bytes,bytes,bytes,bytes)",
    "verify(bytes,bytes32,bytes)",
    "verify(bytes,bytes,bytes)",
)
# State-changing entry points that revert on a rejected proof. No other selector
# may declare reverts_on_failure.
REVERTING_SIGNATURES = (
    # ZeroDkgQuorumController
    "execute((uint64,address,uint256,uint64,bytes32,uint64,uint64),bytes,bytes)",
    "cancelNonce(uint64,uint64,bytes)",
    "rotateRoster((uint64,bytes32,bytes16,uint256,uint64,uint64),bytes)",
    # StarkBatchAggregator
    "submitBatch((uint32,uint64,address,address,uint64,bytes32,uint32,bytes32,uint48,"
    + "bytes32,bytes32),bytes)",
)
VIEW_SELECTORS = frozenset(map(selector, VIEW_SIGNATURES))
REVERTING_SELECTORS = frozenset(map(selector, REVERTING_SIGNATURES))
EXECUTE_SELECTOR = selector(REVERTING_SIGNATURES[0])
REQUIRED_CHECKS = {
    **dict.fromkeys(VIEW_SELECTORS, "returns_true"),
    ERC1271_SELECTOR: "erc1271",
    **dict.fromkeys(REVERTING_SELECTORS, "reverts_on_failure"),
}
if len(REQUIRED_CHECKS) != len(VIEW_SIGNATURES) + len(REVERTING_SIGNATURES) + 1:
    raise RuntimeError("two known function signatures share a selector")

COUNTERFACTUAL_OFFSETS = {
    QUORUM_SELECTOR: 36,  # actionDigest
    QUORUM_PROOF_SELECTOR: 4,  # statementHash
    L2_PROOF_SELECTOR: 36,  # actionDigest
    L2_QUORUM_PROOF_SELECTOR: 36,  # actionDigest
    MERGE_PROOF_SELECTOR: 4,  # publicInputsHash
    BATCH_PROOF_SELECTOR: 4,  # publicInputsHash
    VERIFY_SELECTOR: 36,  # digest
    ERC1271_SELECTOR: 4,  # hash
}
# Selectors whose first argument is a dynamic public key, with their minimum calldata size.
PUBLIC_KEY_FIRST = {VERIFY_PURE_SELECTOR: 132, VERIFY_BYTES_SELECTOR: 100}


def check_success_check(function: str, check: str, what: str) -> None:
    """Fail unless this selector may be recorded with this successCheck.

    A known selector has exactly one valid check. An unknown selector may not use
    reverts_on_failure, because nothing shows that it reverts on a bad proof.
    """
    required = REQUIRED_CHECKS.get(function)
    if required is not None:
        if check != required:
            raise ValueError(f"{what}: selector {function} requires successCheck {required}")
    elif check == "reverts_on_failure":
        raise ValueError(
            f"{what}: selector {function} is not an allowlisted reverting entry point; "
            "use returns_true or erc1271"
        )


def mutate_calldata(data: bytes, function: str) -> bytes | None:
    """Flip one bit in an authenticated input byte to catch always-true stubs."""
    if len(data) <= 4:
        return None
    mutated = bytearray(data)
    if function in PUBLIC_KEY_FIRST and len(data) >= PUBLIC_KEY_FIRST[function]:
        pk_offset = int.from_bytes(data[4:36], "big")
        pk_head = 4 + pk_offset
        if pk_head + 32 <= len(data):
            pk_len = int.from_bytes(data[pk_head : pk_head + 32], "big")
            if pk_len > 0 and pk_head + 32 < len(data):
                mutated[pk_head + 32] ^= 0x01
                return bytes(mutated)
    index = COUNTERFACTUAL_OFFSETS.get(function)
    if index is not None and index < len(data):
        mutated[index] ^= 0x01
        return bytes(mutated)
    target = 35 if len(data) >= 36 else len(data) - 1
    mutated[target] ^= 0x01
    return bytes(mutated)


# --- Strict input handling ---------------------------------------------------


def unique_fields(pairs: list) -> dict:
    item = dict(pairs)
    if len(pairs) != len(item):
        raise ValueError("duplicate JSON field")
    return item


def reject_constant(name: str) -> None:
    raise ValueError(f"non-finite number {name}")


def finite_float(token: str) -> float:
    value = float(token)
    if not math.isfinite(value):
        raise ValueError("non-finite number")
    return value


def read_json(path: Path) -> object:
    if path.name.startswith(".env") or path.resolve().name.startswith(".env"):
        raise ValueError("refusing to read an environment file")
    if not path.is_file():
        raise ValueError(f"not a regular file: {path.name}")
    with path.open("rb") as stream:
        data = stream.read(MAX_FILE_BYTES + 1)
    if len(data) > MAX_FILE_BYTES:
        raise ValueError(f"{path.name} exceeds {MAX_FILE_BYTES} bytes")
    try:
        return json.loads(
            data.decode("utf-8"),
            object_pairs_hook=unique_fields,
            parse_constant=reject_constant,
            parse_float=finite_float,
        )
    except (ValueError, RecursionError) as exc:
        raise ValueError(f"invalid JSON in {path.name}: {str(exc)[:80]}") from exc


def check_fields(item: object, required: set, optional: set, what: str) -> dict:
    if type(item) is not dict:
        raise ValueError(f"{what} must be an object")
    missing = sorted(required - item.keys())
    unknown = sorted(item.keys() - required - optional)
    if missing or unknown:
        raise ValueError(f"{what}: missing fields {missing}, unknown fields {unknown}")
    return item


def integer(value: object, what: str, minimum: int = 0) -> int:
    if type(value) is not int or value < minimum:
        raise ValueError(f"{what} must be an integer >= {minimum}")
    return value


def hex_string(value: object, size: int, what: str) -> str:
    if not isinstance(value, str) or not re.fullmatch(rf"0x[0-9a-fA-F]{{{2 * size}}}", value):
        raise ValueError(f"{what} must be 0x followed by {2 * size} hex digits")
    return value


def choice(value: object, allowed, what: str):
    if type(value) not in (str, int) or value not in allowed:
        raise ValueError(f"{what} must be one of {', '.join(map(str, allowed))}")
    return value


# --repeat, --repeat=N, --repeat-witness and --repeat_witness, bare, quoted, or shell-delimited.
REPEAT_FLAG_RE = re.compile(r"(?<![A-Za-z0-9_-])--repeat(?![A-Za-z0-9])")


def check_distinct(mode: str, distinct: bool, command: object, what: str) -> None:
    """A repeated witness must be declared. It can never pass as distinct keys."""
    if command is not None and not isinstance(command, str):
        raise ValueError(f"{what}: proverCommand must be a string")
    repeated = command is not None and REPEAT_FLAG_RE.search(command)
    if mode == "distinct_keys":
        if distinct is not True:
            raise ValueError(
                f'{what}: distinctKeys must be true, or tag "fixture_mode": "repeated_witness"'
            )
        if repeated:
            raise ValueError(f"{what}: --repeat output cannot be tagged distinct_keys")
    elif distinct is not False:
        raise ValueError(f"{what}: repeated_witness rows require distinctKeys false")


def check_identity(row: dict, what: str) -> None:
    """Fields shared by plan rows and manifest rows."""
    choice(row["scheme"], SCHEMES, f"{what}: scheme")
    regime = choice(row["regime"], REGIMES, f"{what}: regime")
    choice(row["chainId"], NETWORKS, f"{what}: chainId")
    hex_string(row["txHash"], 32, f"{what}: txHash")
    mode = choice(row["fixture_mode"], FIXTURE_MODES, f"{what}: fixture_mode")
    check_distinct(mode, row["distinctKeys"], row.get("proverCommand"), what)
    choice(row["successCheck"], CHECK_RESULTS, f"{what}: successCheck")
    expected = REGIMES[regime]
    if "signers" in row or expected is None:
        signers = integer(row.get("signers"), f"{what}: signers", 1)
        if expected is None and signers < MERGE_MIN:
            raise ValueError(f"{what}: {regime} needs signers >= {MERGE_MIN}")
        if expected is not None and signers != expected:
            raise ValueError(f"{what}: {regime} covers exactly {expected} signatures")


def check_unique(rows: list) -> None:
    hashes, slots = set(), set()
    for row in rows:
        key = (row["chainId"], row["txHash"].lower())
        slot = (row["scheme"], row["regime"], row["chainId"], row["fixture_mode"])
        if key in hashes:
            raise ValueError(f"transaction {key[1]} is used twice")
        if slot in slots:
            raise ValueError(f"duplicate measurement slot {slot}")
        hashes.add(key)
        slots.add(slot)


def validate_row(row: object, what: str) -> None:
    check_fields(row, ROW_FIELDS, set(L2_FIELDS) | {"proverCommand"}, what)
    check_identity(row, what)
    integer(row["signers"], f"{what}: signers", 1)
    integer(row["blockNumber"], f"{what}: blockNumber", 1)
    if type(row["status"]) is not int or row["status"] != 1:
        raise ValueError(f"{what}: status must be 1 (successful receipt)")
    integer(row["gasUsed"], f"{what}: gasUsed", 1)
    hex_string(row["to"], 20, f"{what}: to")
    hex_string(row["codeHash"], 32, f"{what}: codeHash")
    integer(row["codeBytes"], f"{what}: codeBytes", 1)
    if row["selector"] != "0x":
        hex_string(row["selector"], 4, f"{what}: selector")
    check_success_check(row["selector"].lower(), row["successCheck"], what)
    choice(row["txType"], (0, 1, 2, 4), f"{what}: txType")

    size = integer(row["calldataBytes"], f"{what}: calldataBytes", 1)
    zeros = integer(row["zeroBytes"], f"{what}: zeroBytes")
    nonzeros = integer(row["nonzeroBytes"], f"{what}: nonzeroBytes")
    tokens = integer(row["calldataTokens"], f"{what}: calldataTokens")
    floor = integer(row["eip7623FloorGas"], f"{what}: eip7623FloorGas")
    if zeros + nonzeros != size or tokens != zeros + 4 * nonzeros:
        raise ValueError(f"{what}: calldata byte and token counts disagree")
    if floor != BASE_GAS + 10 * tokens:
        raise ValueError(f"{what}: eip7623FloorGas must be {BASE_GAS} + 10 * tokens")
    rlp = integer(row["rlpBytes"], f"{what}: rlpBytes", 1)
    if rlp <= size:
        raise ValueError(f"{what}: rlpBytes must exceed calldataBytes")
    if row["exceeds128KiB"] is not (rlp > GOSSIP_LIMIT):
        raise ValueError(f"{what}: exceeds128KiB disagrees with rlpBytes")
    for name in L2_FIELDS:
        if name in row:
            if row["chainId"] == SEPOLIA:
                raise ValueError(f"{what}: {name} is only valid on an L2")
            integer(row[name], f"{what}: {name}")


def validate_manifest(manifest: object) -> list:
    check_fields(manifest, {"schema_version", "kind", "rows"}, set(), "manifest")
    if type(manifest["schema_version"]) is not int or manifest["schema_version"] != SCHEMA_VERSION:
        raise ValueError(f"schema_version must be {SCHEMA_VERSION}")
    if manifest["kind"] != MANIFEST_KIND:
        raise ValueError(f"kind must be {MANIFEST_KIND}")
    rows = manifest["rows"]
    if not isinstance(rows, list) or len(rows) > MAX_ROWS:
        raise ValueError(f"rows must be a list of at most {MAX_ROWS} items")
    for index, row in enumerate(rows):
        validate_row(row, f"row {index}")
    check_unique(rows)
    return rows


def validate_plan(plan: object) -> list:
    check_fields(plan, {"schema_version", "rows"}, set(), "plan")
    if type(plan["schema_version"]) is not int or plan["schema_version"] != SCHEMA_VERSION:
        raise ValueError(f"schema_version must be {SCHEMA_VERSION}")
    rows = plan["rows"]
    if not isinstance(rows, list) or not 1 <= len(rows) <= MAX_ROWS:
        raise ValueError(f"plan rows must be a list of 1 to {MAX_ROWS} items")
    for index, row in enumerate(rows):
        check_fields(row, PLAN_FIELDS, PLAN_OPTIONAL, f"plan row {index}")
        check_identity(row, f"plan row {index}")
    check_unique(rows)
    return rows


# --- Collection --------------------------------------------------------------


RPC_DETAIL_LIMIT = 120
URL_TEXT_RE = re.compile(r"[a-z][a-z0-9+.-]*://\S+", re.IGNORECASE)


def rpc_url_parts(url: str) -> list:
    """Host, path, query and userinfo parts of an RPC URL. Any of them may be a key."""
    rest = url.split("://", 1)[-1]
    parts = {part for part in re.split(r"[/?&=#@:]", rest) if len(part) >= 4}
    return sorted(parts, key=len, reverse=True)


def redact_rpc_text(text: str, urls: list) -> str:
    """Strip URLs and every part of the given RPC URLs from node-supplied text.

    Nodes and gateways echo the request URL in quota and auth errors, with or
    without the scheme. The text is redacted first and capped afterwards, so the
    cap cannot cut a key in half and leave a prefix behind.
    """
    text = URL_TEXT_RE.sub("[url]", text)
    for url in urls:
        for part in rpc_url_parts(url):
            text = re.sub(re.escape(part), "[redacted]", text, flags=re.IGNORECASE)
    text = "".join(char if char.isprintable() else " " for char in text)
    return text[:RPC_DETAIL_LIMIT]


class RpcError(ValueError):
    """JSON-RPC error response returned by the node."""

    def __init__(self, method: str, code: object, detail: str, revert: bool | None = None):
        self.code = code
        self.detail = detail
        # Decided on the raw node message, before redaction can change it.
        self.revert = (code == 3 or "revert" in detail.lower()) if revert is None else revert
        super().__init__(f"RPC {method} returned an error: {detail}".rstrip(": "))

    def is_revert(self) -> bool:
        return self.revert


class Rpc:
    """Read-only JSON-RPC. Errors never echo the URL, which may hold an API key."""

    def __init__(self, url: str):
        if not url.lower().startswith(("https://", "http://")):
            raise ValueError("--rpc must be an http(s) URL")
        self.url = url

    def call(self, method: str, *params: object) -> object:
        body = json.dumps({"jsonrpc": "2.0", "id": 1, "method": method, "params": list(params)})
        try:
            request = urllib.request.Request(
                self.url,
                data=body.encode(),
                headers={"Content-Type": "application/json", "User-Agent": "v1-testnet-matrix"},
            )
            with urllib.request.urlopen(request, timeout=RPC_TIMEOUT) as response:
                data = response.read(MAX_RPC_BYTES + 1)
        except urllib.error.HTTPError as exc:
            # The error owns the response body. A failing close must not replace
            # the sanitized message below.
            with contextlib.suppress(Exception):
                exc.close()
            raise ValueError(f"RPC {method} failed with HTTP {exc.code}") from None
        except (urllib.error.URLError, OSError, http.client.HTTPException, ValueError) as exc:
            raise ValueError(f"RPC {method} failed ({type(exc).__name__})") from None
        if len(data) > MAX_RPC_BYTES:
            raise ValueError(f"RPC {method} response is too large")
        try:
            reply = json.loads(data)
        except (ValueError, RecursionError):
            raise ValueError(f"RPC {method} returned invalid JSON") from None
        if not isinstance(reply, dict) or reply.get("error") or "result" not in reply:
            error = reply.get("error") if isinstance(reply, dict) else None
            code = error.get("code") if isinstance(error, dict) else None
            message = str(error.get("message", "")) if isinstance(error, dict) else ""
            revert = code == 3 or "revert" in message.lower()
            raise RpcError(method, code, redact_rpc_text(message, [self.url]), revert)
        return reply["result"]


# Byte offset of the policy word in the calldata of each selector that takes one.
POLICY_OFFSETS = {
    QUORUM_SELECTOR: 68,
    QUORUM_PROOF_SELECTOR: 36,
    L2_PROOF_SELECTOR: 68,
    L2_QUORUM_PROOF_SELECTOR: 68,
}
# Policy encoding of each scheme's C16 L2 verifier. Its ERC-8569 adapter forwards
# the word unchanged, so verifyQuorum sees the same encoding.
#   count         the whole word is the signer count      CalendarShrincsL2Verifier
#   count192      the low 192 bits are the signer count   LeanSphincsL2Verifier
#   v1-c16        version-1 word, capacity 16             MlDsa65L2Verifier
#   v1-c16-count  version-1 word, capacity 16, count mode LeanXmssL2Verifier
L2_POLICY_FORMATS = {
    (L2_PROOF_SELECTOR, "calendar-shrincs"): "count",
    (L2_PROOF_SELECTOR, "leansphincs-160"): "count192",
    (L2_PROOF_SELECTOR, "ml-dsa-65"): "v1-c16",
    (L2_QUORUM_PROOF_SELECTOR, "lean-xmss-poseidon2"): "v1-c16-count",
}
ADAPTER_COUNT_FORMATS = {"calendar-shrincs": "count", "leansphincs-160": "count192"}
L2_MAX_SIGNERS = 16


def parse_v1_policy(policy: int) -> tuple | None:
    """Return (mode, capacity, threshold) of a canonical version-1 word, or None.

    Mirrors QuorumWire.capacity: version 1, mode 0 or 1, roster depth 7, capacity
    16, 64 or 128, zero reserved bits, non-zero threshold and epoch, low 96 bits zero.
    """
    mode = (policy >> 240) & 0xFF
    cap = (policy >> 224) & 0xFF
    threshold = (policy >> 160) & 0xFFFFFFFF
    epoch = (policy >> 96) & 0xFFFFFFFFFFFFFFFF
    if (
        policy >> 248 != 1
        or mode > 1
        or (policy >> 232) & 0xFF != 7
        or cap not in (16, 64, 128)
        or (policy >> 192) & 0xFFFFFFFF != 0
        or threshold == 0
        or epoch == 0
        or policy & ((1 << 96) - 1) != 0
    ):
        return None
    return mode, cap, threshold


def check_policy(
    scheme: str, function: str, data: bytes, regime: str, signers: int | None, what: str
) -> None:
    """Fail unless the policy word in the calldata commits to the regime's signer count.

    The word is decoded by scheme and selector. A word in no known format is
    rejected, never skipped. Selectors without a policy word are left alone.
    """
    offset = POLICY_OFFSETS.get(function)
    if offset is None:
        return
    if len(data) < offset + 32:
        raise ValueError(f"{what}: calldata too short for policy word")
    policy = int.from_bytes(data[offset : offset + 32], "big")
    unknown = ValueError(f"{what}: unknown policy format for {scheme} selector {function}")

    if function in (L2_PROOF_SELECTOR, L2_QUORUM_PROOF_SELECTOR):
        # A C16 STARK L2 verifier: never a direct regime, and one encoding per scheme.
        layout = L2_POLICY_FORMATS.get((function, scheme))
        if layout is None or regime in DIRECT:
            raise unknown
    elif regime in DIRECT:
        layout = "v1-count"
    else:
        layout = "v1"
        compact = ADAPTER_COUNT_FORMATS.get(scheme)
        # A canonical version-1 word has a non-zero epoch above bit 96, so it is
        # never a valid compact count, and a compact count is never canonical.
        if function == QUORUM_SELECTOR and compact and parse_v1_policy(policy) is None:
            layout = compact

    if layout in ("count", "count192"):
        count = policy if layout == "count" else policy & ((1 << 192) - 1)
        if not 1 <= count <= L2_MAX_SIGNERS:
            raise unknown
        if count != signers:
            raise ValueError(f"{what}: policy signer count {count} does not match the regime")
        return

    parsed = parse_v1_policy(policy)
    if parsed is None:
        raise unknown
    mode, cap, threshold = parsed
    if layout == "v1-count":
        if mode != 0 or threshold != signers:
            raise ValueError(f"{what}: policy threshold {threshold} does not match the regime")
        return
    if layout in ("v1-c16", "v1-c16-count") and (
        cap != L2_MAX_SIGNERS or (layout == "v1-c16-count" and mode != 0)
    ):
        raise unknown
    if regime != "stark_merge_256plus" and cap < signers:
        raise ValueError(f"{what}: policy capacity {cap} is below regime signers {signers}")
    if mode != 0:
        raise ValueError(f"{what}: a weighted policy does not commit to a signer count")
    if threshold != signers:
        raise ValueError(f"{what}: policy threshold {threshold} does not match the regime")


def collect_row(rpc: Rpc, item: dict) -> dict:
    wanted = item["txHash"].lower()
    what = f"transaction {wanted}"
    receipt = rpc.call("eth_getTransactionReceipt", wanted)
    tx = rpc.call("eth_getTransactionByHash", wanted)
    if type(receipt) is not dict or type(tx) is not dict:
        raise ValueError(f"{what}: no receipt (pending, unknown or wrong chain)")
    if quantity(receipt.get("status"), "status") != 1:
        raise ValueError(f"{what}: receipt status is not 1")
    if str(receipt.get("transactionHash")).lower() != wanted:
        raise ValueError(f"{what}: receipt belongs to another transaction")
    if "hash" in tx and str(tx.get("hash")).lower() != wanted:
        raise ValueError(f"{what}: transaction object belongs to another transaction")
    if tx.get("to") is None:
        raise ValueError(f"{what}: contract creation is not a verification")

    # Binds calldata and RLP size to the hash instead of trusting the RPC fields.
    encoded = signed_transaction(tx)
    if "0x" + keccak256(encoded).hex() != wanted:
        raise ValueError(f"{what}: re-encoded transaction does not hash to txHash")
    tx_type = quantity(tx.get("type", "0x0"), "transaction type")
    if "chainId" in tx and tx["chainId"] is not None:
        if quantity(tx["chainId"], "chainId") != item["chainId"]:
            raise ValueError(f"{what}: transaction chainId differs from the plan")
    elif tx_type != 0:
        raise ValueError(f"{what}: transaction is missing chainId")
    if tx_type == 0:
        v = quantity(tx.get("v"), "v")
        if v >= 35 and (v - 35) // 2 != item["chainId"]:
            raise ValueError(f"{what}: legacy EIP-155 chainId differs from the plan")

    block = integer(quantity(receipt.get("blockNumber"), "blockNumber"), "blockNumber", 1)
    if tx.get("blockNumber") is None or quantity(tx["blockNumber"], "tx blockNumber") != block:
        raise ValueError(f"{what}: transaction blockNumber disagrees with receipt (pending or reorg)")
    block_hash = hex_string(receipt.get("blockHash"), 32, f"{what}: receipt blockHash").lower()
    tx_block_hash = hex_string(tx.get("blockHash"), 32, f"{what}: tx blockHash").lower()
    if tx_block_hash != block_hash:
        raise ValueError(f"{what}: transaction blockHash disagrees with receipt (reorg)")

    tag = hex(block)
    to = "0x" + rpc_bytes(tx["to"], "to", 20).hex()
    if "to" in receipt and (
        receipt["to"] is None or "0x" + rpc_bytes(receipt["to"], "receipt to", 20).hex() != to
    ):
        raise ValueError(f"{what}: receipt target disagrees with transaction")
    code = rpc_bytes(rpc.call("eth_getCode", to, tag), "code")
    if not code or code.startswith(b"\xef\x01"):
        raise ValueError(f"{what}: target has no contract code at block {block}")

    data = rpc_bytes(tx.get("input"), "input")
    if not data:
        raise ValueError(f"{what}: empty calldata")
    function = "0x" + data[:4].hex() if len(data) >= 4 else "0x"
    check = item["successCheck"]
    check_success_check(function, check, what)

    signers = item.get("signers", REGIMES[item["regime"]])
    check_policy(item["scheme"], function, data, item["regime"], signers, what)

    if CHECK_RESULTS[check] is not None:
        sender = "0x" + rpc_bytes(tx.get("from"), "from", 20).hex()
        call = {
            "from": sender,
            "to": to,
            "data": tx["input"],
            "gas": tx.get("gas"),
            "value": tx.get("value"),
        }
        result = rpc_bytes(rpc.call("eth_call", call, tag), "eth_call result")
        if result != CHECK_RESULTS[check]:
            raise ValueError(f"{what}: eth_call did not return success for {check}")
        mutated = mutate_calldata(data, function)
        if mutated is not None:
            bad_call = {**call, "data": "0x" + mutated.hex()}
            try:
                bad_result = rpc_bytes(
                    rpc.call("eth_call", bad_call, tag), "counterfactual eth_call result"
                )
            except RpcError as exc:
                if not exc.is_revert():
                    raise
            else:
                if bad_result == CHECK_RESULTS[check]:
                    raise ValueError(
                        f"{what}: tautological verifier also returned success on mutated input"
                    )

    canonical = rpc.call("eth_getBlockByNumber", tag, False)
    if (
        type(canonical) is not dict
        or hex_string(canonical.get("hash"), 32, f"{what}: canonical block hash").lower()
        != block_hash
    ):
        raise ValueError(f"{what}: canonical block hash changed during collection (reorg)")

    gas_used = integer(quantity(receipt.get("gasUsed"), "gasUsed"), "gasUsed", 1)
    row = {
        "scheme": item["scheme"],
        "regime": item["regime"],
        "chainId": item["chainId"],
        "txHash": wanted,
        "blockNumber": block,
        "status": 1,
        "gasUsed": gas_used,
        "to": to,
        "codeHash": "0x" + keccak256(code).hex(),
        "codeBytes": len(code),
        "selector": function,
        "successCheck": check,
        "txType": tx_type,
        **calldata_metrics(data),
        "rlpBytes": len(encoded),
        "exceeds128KiB": len(encoded) > GOSSIP_LIMIT,
        "fixture_mode": item["fixture_mode"],
        "distinctKeys": item["distinctKeys"],
        "signers": signers,
    }
    if "proverCommand" in item:
        row["proverCommand"] = item["proverCommand"]
    if item["chainId"] != SEPOLIA:
        for name, source in L2_FIELDS.items():
            if receipt.get(source) is not None:
                row[name] = quantity(receipt[source], source)
    return row


def row_order(row: dict) -> tuple:
    return (
        list(SCHEMES).index(row["scheme"]),
        list(REGIMES).index(row["regime"]),
        list(NETWORKS).index(row["chainId"]),
        FIXTURE_MODES.index(row["fixture_mode"]),
    )


def collect(urls: list, plan: object) -> dict:
    items = validate_plan(plan)
    clients = {}
    for url in urls:
        client = Rpc(url)
        chain = quantity(client.call("eth_chainId"), "chainId")
        if chain not in NETWORKS:
            raise ValueError(f"chain {chain} is not an accepted testnet")
        if chain in clients:
            raise ValueError(f"two --rpc URLs serve chain {chain}")
        clients[chain] = client
    missing = sorted({item["chainId"] for item in items} - clients.keys())
    if missing:
        raise ValueError(f"no --rpc URL for chain {', '.join(map(str, missing))}")
    rows = sorted((collect_row(clients[i["chainId"]], i) for i in items), key=row_order)
    manifest = {"schema_version": SCHEMA_VERSION, "kind": MANIFEST_KIND, "rows": rows}
    validate_manifest(manifest)
    return manifest


# --- Prover metrics ----------------------------------------------------------

METRICS = (
    "l0_prove_s",
    "l1a_prove_s",
    "l1b_prove_s",
    "l2_prove_s",
    "peak_rss_kib",
    "verify_ms",
    "proof_bytes",
    "johnson_bits",
)
RUN_FIELDS = {"approvals", "capacity", "distinct_keys", "command", "hardware", *METRICS}


def measurement(value: object, what: str) -> int | float | None:
    if value is None:
        return None
    if type(value) not in (int, float) or not math.isfinite(value) or value < 0:
        raise ValueError(f"{what} must be a non-negative number or null")
    return value


def from_bench(bench: object, what: str) -> dict:
    """Map one `quorum-prover bench --json` object. Skipped or resumed work stays null."""
    if type(bench) is not dict:
        raise ValueError(f"{what}: bench must be an object")
    for name in ("approvals", "capacity", "skip_l2"):
        if name not in bench:
            raise ValueError(f"{what}: bench output is missing {name}")
    if type(bench["skip_l2"]) is not bool:
        raise ValueError(f"{what}: skip_l2 must be a boolean")

    def seconds(name: str) -> float | None:
        value = measurement(bench.get(name), f"{what}: {name}")
        return None if value is None else value / 1000

    skipped = bench["skip_l2"] is not False
    proved = bench.get("l0_real_proved")
    resumed = proved is not None and (type(proved) is not int or proved != bench["approvals"])
    pad_proved = bench.get("l0_padding_proved")
    padding_resumed = pad_proved is not None and (
        type(bench["capacity"]) is not int
        or type(bench["approvals"]) is not int
        or type(pad_proved) is not int
        or pad_proved != bench["capacity"] - bench["approvals"]
    )
    hardware = bench.get("hardware")
    if isinstance(hardware, dict):
        system, arch, threads = (hardware.get(k) for k in ("os", "arch", "cpu_threads"))
        base_hw = f"{system}/{arch}" if system and arch else str(system or arch or "")
        hardware = f"{base_hw}, {threads} threads" if threads is not None else (base_hw or None)
    return {
        "approvals": bench["approvals"],
        "capacity": bench["capacity"],
        "distinct_keys": bench.get("distinct_keys"),
        "hardware": hardware,
        "l0_prove_s": None if resumed else seconds("l0_real_prove_ms"),
        "l1a_prove_s": None if (resumed or padding_resumed) else seconds("l1a_prove_total_ms"),
        "l1b_prove_s": seconds("l1b_prove_ms"),
        "l2_prove_s": None if skipped else seconds("l2_wrap_prove_ms"),
        "peak_rss_kib": None if (resumed or padding_resumed) else bench.get("peak_rss_kib"),
        # With --skip-l2 the bench verifies L1b only, which is a different measurement.
        "verify_ms": None if skipped else bench.get("verify_ms"),
        "proof_bytes": None if skipped else bench.get("wire_bytes"),
    }


def validate_run(item: object, what: str) -> dict:
    check_fields(item, {"scheme", "fixture_mode"}, RUN_FIELDS | {"bench"}, what)
    scheme = choice(item["scheme"], SCHEMES, f"{what}: scheme")
    mode = choice(item["fixture_mode"], FIXTURE_MODES, f"{what}: fixture_mode")
    if "bench" in item:
        extra = item.keys() - {"scheme", "fixture_mode", "bench", "johnson_bits", "command"}
        if extra:
            raise ValueError(f"{what}: {sorted(extra)} cannot be combined with bench")
        if scheme != "slh-dsa-sha2-128s":
            raise ValueError(f"{what}: quorum-prover only proves slh-dsa-sha2-128s")
        item = {**from_bench(item["bench"], what), **{k: v for k, v in item.items() if k != "bench"}}
    approvals = integer(item.get("approvals"), f"{what}: approvals", 1)
    capacity = item.get("capacity")
    if capacity is not None and integer(capacity, f"{what}: capacity", 1) < approvals:
        raise ValueError(f"{what}: capacity is below approvals")
    distinct = item.get("distinct_keys")
    if distinct is not None and (type(distinct) is not int or distinct != approvals):
        raise ValueError(f"{what}: distinct_keys must equal approvals or be null")
    check_distinct(mode, distinct is not None, item.get("command"), what)
    hardware = item.get("hardware")
    if hardware is not None and not isinstance(hardware, str):
        raise ValueError(f"{what}: hardware must be a string")
    values = {name: measurement(item.get(name), f"{what}: {name}") for name in METRICS}
    return {
        "scheme": scheme,
        "fixture_mode": mode,
        "approvals": approvals,
        "capacity": capacity,
        "hardware": hardware,
        **values,
    }


def prover_runs(data: object) -> list:
    if isinstance(data, dict) and "l0_prove_total_ms" in data and "runs" not in data:
        data = {
            "schema_version": SCHEMA_VERSION,
            "runs": [
                {"scheme": "slh-dsa-sha2-128s", "fixture_mode": "distinct_keys", "bench": data}
            ],
        }
    check_fields(data, {"schema_version", "runs"}, set(), "prover JSON")
    if type(data["schema_version"]) is not int or data["schema_version"] != SCHEMA_VERSION:
        raise ValueError(f"prover schema_version must be {SCHEMA_VERSION}")
    if not isinstance(data["runs"], list) or len(data["runs"]) > MAX_ROWS:
        raise ValueError(f"prover runs must be a list of at most {MAX_ROWS} items")
    runs = [validate_run(item, f"prover run {i}") for i, item in enumerate(data["runs"])]
    keys = [(r["scheme"], r["approvals"], r["fixture_mode"]) for r in runs]
    if len(keys) != len(set(keys)):
        raise ValueError("duplicate prover run for one scheme, N and fixture_mode")
    return runs


# --- Rendering ---------------------------------------------------------------


def break_even_t(stark: int, direct: int, direct_signers: int, base: int) -> int | None:
    """Smallest t where t signatures, priced linearly from one direct transaction,
    strictly exceed the STARK transaction."""
    marginal = direct - base
    if marginal <= 0:
        return None
    return max(1, (stark - base) * direct_signers // marginal + 1)


def number(value: float | None, digits: int = 0) -> str:
    if value is None:
        return UNMEASURED
    # Format wei-sized integers exactly. A float conversion would round them.
    if type(value) is int and digits == 0:
        return f"{value:,}"
    return f"{value:,.{digits}f}"


def plain(text: str) -> str:
    """Keep external strings from breaking out of a table cell."""
    text = PRIVATE_TEXT_RE.sub("redacted", text)
    return re.sub(r"[^\w .,/:()+-]", "", text)[:80]


def table(headers: list, rows: list) -> list:
    lines = ["| " + " | ".join(headers) + " |", "| " + " | ".join("---" for _ in headers) + " |"]
    lines.extend("| " + " | ".join(row) + " |" for row in rows)
    return lines


def tx_link(row: dict) -> str:
    return f"[`{row['txHash'][:10]}…`]({NETWORKS[row['chainId']][1]}{row['txHash']})"


def receipt_cells(row: dict) -> tuple[str, str, str, str, str]:
    """calldata B, RLP B, over 128 KiB, l1Fee and L1 data gas."""
    if row["chainId"] == SEPOLIA:
        fee = gas = "n/a (L1)"
    else:
        fee = number(row["l1FeeWei"]) if "l1FeeWei" in row else "not returned"
        gas = "not returned"
        for name in ("l1GasUsed", "gasUsedForL1"):
            if name in row:
                gas = f"{row[name]:,} ({name})"
                break
    return (
        f"{row['calldataBytes']:,}",
        f"{row['rlpBytes']:,}",
        "**yes**" if row["exceeds128KiB"] else "no",
        fee,
        gas,
    )


def direct_rows(slots: dict, networks: list) -> list:
    result = []
    for scheme in SCHEMES:
        for regime in DIRECT:
            for chain in networks:
                name = NETWORKS[chain][0] if chain else "L2 Sepolia"
                row = slots.get((scheme, regime, chain))
                if row is None:
                    cells = [UNMEASURED] * 7
                else:
                    cells = [f"{row['gasUsed']:,}", *receipt_cells(row), tx_link(row)]
                result.append([f"`{scheme}`", f"`{regime}`", name, *cells])
    return result


def stark_rows(slots: dict, networks: list) -> list:
    result = []
    for scheme in SCHEMES:
        for regime in STARK:
            for chain in networks:
                name = NETWORKS[chain][0] if chain else "L2 Sepolia"
                lead = [f"`{scheme}`", f"`{regime}`", name]
                row = slots.get((scheme, regime, chain))
                if row is None:
                    result.append(lead + [UNMEASURED] * 10)
                    continue
                crossings = []
                for field, base in (("gasUsed", BASE_GAS), ("calldataBytes", 0)):
                    pair = []
                    for direct in DIRECT:
                        raw = slots.get((scheme, direct, chain))
                        t = None
                        if raw is not None:
                            t = break_even_t(row[field], raw[field], raw["signers"], base)
                        mark = "†" if t is not None and t > row["signers"] else ""
                        pair.append(number(t) + mark)
                    crossings.append(" / ".join(pair))
                calldata, rlp, over, fee, _ = receipt_cells(row)
                result.append(
                    lead
                    + [
                        f"{row['signers']:,}",
                        f"{row['gasUsed']:,}",
                        number(row["gasUsed"] / row["signers"], 1),
                        calldata,
                        rlp,
                        over,
                        fee,
                        *crossings,
                        tx_link(row),
                    ]
                )
    return result


def rss(kib: float | None) -> str:
    if kib is None:
        return UNMEASURED
    if kib >= 1 << 20:
        return f"{kib / (1 << 20):,.2f} GiB"
    return f"{kib / 1024:,.1f} MiB"


def prover_cells(run: dict) -> list:
    return [
        number(run["capacity"]),
        *(number(run[name], 2) for name in METRICS[:4]),
        rss(run["peak_rss_kib"]),
        number(run["verify_ms"], 3),
        number(run["proof_bytes"]),
        number(run["johnson_bits"], 2),
        plain(run["hardware"]) if run["hardware"] else UNMEASURED,
    ]


def prover_rows(runs: list) -> list:
    result = []
    sizes = [REGIMES[name] for name in STARK if REGIMES[name]]
    for scheme in SCHEMES:
        mine = {r["approvals"]: r for r in runs if r["scheme"] == scheme}
        for n in sorted(set(sizes) | mine.keys()):
            cells = prover_cells(mine[n]) if n in mine else [UNMEASURED] * 10
            result.append([f"`{scheme}`", f"{n:,}", *cells])
        if not any(n >= MERGE_MIN for n in mine):
            result.append([f"`{scheme}`", f"Merge {MERGE_MIN}+", *[UNMEASURED] * 10])
    return result


def decision_rows() -> list:
    result = []
    for name, scheme in SCHEMES.items():
        if scheme.signatures:
            size = " / ".join(f"{s:,}" for s in scheme.signatures)
            focil = " / ".join(f"{100 * s / FOCIL_LIMIT:.1f}%" for s in scheme.signatures)
        else:
            size = focil = "TBD (not in this tree)"
        key = f"{scheme.public_key:,}" if scheme.public_key else "TBD (not in this tree)"
        result.append(
            [
                f"`{name}`",
                scheme.summary,
                scheme.state,
                key,
                size,
                focil,
                scheme.ergonomics,
                scheme.side_channel,
                scheme.standard,
                scheme.roadmap,
            ]
        )
    return result


def render(manifest: object, prover: object = None) -> str:
    rows = sorted(validate_manifest(manifest), key=row_order)
    runs = [] if prover is None else prover_runs(prover)
    distinct_rows = [r for r in rows if r["fixture_mode"] == "distinct_keys"]
    present = {row["chainId"] for row in distinct_rows}
    layer_two = [c for c in NETWORKS if c != SEPOLIA and c in present] or [None]
    networks = [SEPOLIA, *layer_two]
    slots = {(r["scheme"], r["regime"], r["chainId"]): r for r in distinct_rows}
    total = len(SCHEMES) * len(REGIMES) * len(networks)

    lines = [
        "# Glaux Signature Selection",
        "",
        (
            "> **UNAUDITED research evidence.** Do not use any contract, prover or signer measured "
            "here to protect real funds. `calendar-shrincs` is EXPERIMENTAL / PROTOTYPE / NON-NIST / "
            "STATEFUL+STATELESS FALLBACK. This report orders no scheme and recommends none."
        ),
        "",
        (
            f"Distinct-key receipt slots measured: **{len(slots)} of {total}**. "
            f"Cells marked `{UNMEASURED}` have no measurement and are not interpolated. "
            "Signer counts and `distinctKeys` are operator attestations; a receipt does not prove them. "
            "This render checks the manifest's consistency and does not query a chain."
        ),
    ]
    for chain, label in ((SEPOLIA, "Ethereum Sepolia"), (None, "L2 Sepolia")):
        found = SEPOLIA in present if chain else layer_two != [None]
        if not found:
            lines.extend(["", f"**Incomplete: no {label} receipt is recorded.**"])

    lines.extend(["", "## Table A: direct verification receipts (`distinct_keys`)", ""])
    lines.extend(
        table(
            [
                "Scheme",
                "Regime",
                "Network",
                "gasUsed",
                "Calldata B",
                "RLP B",
                "> 128 KiB",
                "l1Fee (wei)",
                "L1 data gas",
                "Tx",
            ],
            direct_rows(slots, networks),
        )
    )

    lines.extend(["", "## Table B: STARK-aggregated receipts (`distinct_keys`)", ""])
    lines.extend(
        table(
            [
                "Scheme",
                "Regime",
                "Network",
                "N",
                "gasUsed",
                "gas/sig",
                "Calldata B",
                "RLP B",
                "> 128 KiB",
                "l1Fee (wei)",
                "t*_gas (vs 1-sig / 2-sig)",
                "t*_cd (vs 1-sig / 2-sig)",
                "Tx",
            ],
            stark_rows(slots, networks),
        )
    )
    lines.extend(
        [
            "",
            (
                "`t*` is the smallest signature count at which direct verification strictly exceeds "
                "the STARK transaction on the same network. It is a linear model from one direct "
                "receipt: `t*_gas = floor(k × (G_stark − 21,000) / (G_direct − 21,000)) + 1` and "
                "`t*_cd = floor(k × C_stark / C_direct) + 1`, where `k` is the direct receipt's "
                "signature count. Fixed ABI framing is counted as per-signature cost, and contract "
                "signer caps are ignored. `†` marks a value above the N that receipt proves. On an "
                "L2, `gasUsed` and `t*_gas` do not price `l1Fee`, and Arbitrum's `gasUsed` includes "
                "an L1 data component."
            ),
            "",
            "## Repeated-witness fixtures",
            "",
            (
                "**Not distinct-signer evidence.** These receipts are excluded from Tables A and B "
                "and from every break-even."
            ),
            "",
        ]
    )
    repeated = [r for r in rows if r["fixture_mode"] == "repeated_witness"]
    if repeated:
        lines.extend(
            table(
                [
                    "Scheme",
                    "Regime",
                    "Network",
                    "gasUsed",
                    "Calldata B",
                    "RLP B",
                    "> 128 KiB",
                    "l1Fee (wei)",
                    "L1 data gas",
                    "Tx",
                ],
                [
                    [
                        f"`{r['scheme']}`",
                        f"`{r['regime']}`",
                        NETWORKS[r["chainId"]][0],
                        f"{r['gasUsed']:,}",
                        *receipt_cells(r),
                        tx_link(r),
                    ]
                    for r in repeated
                ],
            )
        )
    else:
        lines.append("None recorded.")

    headers = [
        "Scheme",
        "N",
        "C",
        "L0 prove s",
        "L1a prove s",
        "L1b prove s",
        "L2 prove s",
        "Peak RSS",
        "Verify ms",
        "Proof B",
        "Classical Johnson bits",
        "Hardware",
    ]
    lines.extend(["", "## Table C: off-chain prover metrics (`distinct_keys`)", ""])
    fresh = [r for r in runs if r["fixture_mode"] == "distinct_keys"]
    lines.extend(table(headers, prover_rows(fresh)))
    lines.extend(
        [
            "",
            (
                "Prover figures are copied from the supplied JSON, not reproduced here. L0 is the sum "
                "over real signers and excludes signing, preprocessing and padding slots."
            ),
        ]
    )
    padded = [r for r in runs if r["fixture_mode"] == "repeated_witness"]
    if padded:
        lines.extend(["", "### Repeated-witness prover runs (not distinct-signer evidence)", ""])
        lines.extend(
            table(
                headers,
                [[f"`{r['scheme']}`", f"{r['approvals']:,}", *prover_cells(r)] for r in padded],
            )
        )

    lines.extend(["", "## Table D: non-gas decision matrix for personal self-custody", ""])
    lines.extend(
        table(
            [
                "Scheme",
                "Summary",
                "Signing state",
                "Pubkey B",
                "Sig B",
                "Sig / FOCIL 8 KiB",
                "Hardware wallet and QR",
                "Floating point and side channels",
                "Standardization",
                "2029+ alignment (Hegota / EIP-8563 / EIP-8141 / leanVM)",
            ],
            decision_rows(),
        )
    )
    lines.extend(
        [
            "",
            (
                "Table D comes from specifications and repository documents, not from testnet "
                "receipts. The alignment column is a forward-looking judgement about proposals that "
                "can change; check each EIP's current status. The FOCIL ratio covers signature bytes "
                "only, without the public key or transaction envelope."
            ),
            "",
            "## Receipt provenance",
            "",
        ]
    )
    if rows:
        lines.extend(
            table(
                [
                    "Scheme",
                    "Regime",
                    "Network",
                    "fixture_mode",
                    "Block",
                    "Target",
                    "Code hash",
                    "Success check",
                    "Tx hash",
                ],
                [
                    [
                        f"`{r['scheme']}`",
                        f"`{r['regime']}`",
                        NETWORKS[r["chainId"]][0],
                        r["fixture_mode"],
                        str(r["blockNumber"]),
                        f"`{r['to']}`",
                        f"`{r['codeHash']}`",
                        r["successCheck"],
                        f"`{r['txHash']}`",
                    ]
                    for r in rows
                ],
            )
        )
    else:
        lines.append("No receipts recorded.")
    return "\n".join(lines) + "\n"


def summary(rows: list) -> str:
    modes = ", ".join(
        f"{mode} {sum(r['fixture_mode'] == mode for r in rows)}" for mode in FIXTURE_MODES
    )
    networks = ", ".join(
        f"{name} {count}"
        for chain, (name, _) in NETWORKS.items()
        if (count := sum(r["chainId"] == chain for r in rows))
    )
    return f"valid: {len(rows)} rows ({modes}); networks: {networks or 'none'}"


# --- Command line ------------------------------------------------------------


def write_output(path: Path, content: str, inputs: list) -> None:
    """Atomically replace a regular file that is not one of the inputs."""
    if path.name.startswith(".env") or path.is_symlink():
        raise ValueError("invalid output path or symlinked file")
    if path.exists():
        if not path.is_file():
            raise ValueError("output must be a regular file")
        if any(os.path.samefile(path, other) for other in [*inputs, Path(__file__)]):
            raise ValueError("output must differ from the inputs and this script")
    temp = None
    try:
        with tempfile.NamedTemporaryFile(
            mode="w", encoding="utf-8", newline="\n", dir=path.parent, delete=False
        ) as stream:
            temp = Path(stream.name)
            stream.write(content)
        os.replace(temp, path)
    finally:
        if temp is not None:
            temp.unlink(missing_ok=True)


class Parser(argparse.ArgumentParser):
    def error(self, message):
        message = PRIVATE_TEXT_RE.sub("[redacted]", message)
        summary_text = " ".join(message[:240].split())
        self.exit(2, f"{self.prog}: error: {summary_text}\n")


def main(argv=None) -> int:
    parser = Parser(description=__doc__, allow_abbrev=False)
    commands = parser.add_subparsers(dest="command", required=True, parser_class=Parser)
    check = commands.add_parser("validate", help="check a manifest offline", allow_abbrev=False)
    check.add_argument("manifest", type=Path)
    gather = commands.add_parser("collect", help="read receipts over JSON-RPC", allow_abbrev=False)
    gather.add_argument(
        "--rpc", action="append", required=True, help="testnet RPC URL; repeat once per chain"
    )
    gather.add_argument("--plan", type=Path, required=True)
    gather.add_argument("--out", type=Path, required=True)
    report = commands.add_parser("render", help="write the Markdown report", allow_abbrev=False)
    report.add_argument("manifest", type=Path)
    report.add_argument("--prover-json", type=Path)
    report.add_argument("--out", type=Path, required=True)
    args = parser.parse_args(argv)
    try:
        if args.command == "validate":
            print(summary(validate_manifest(read_json(args.manifest))))
        elif args.command == "collect":
            manifest = collect(args.rpc, read_json(args.plan))
            text = json.dumps(manifest, indent=2, sort_keys=True) + "\n"
            write_output(args.out, text, [args.plan])
        else:
            prover = None if args.prover_json is None else read_json(args.prover_json)
            inputs = [p for p in (args.manifest, args.prover_json) if p is not None]
            write_output(args.out, render(read_json(args.manifest), prover), inputs)
    except (KeyError, TypeError, OverflowError, RecursionError) as exc:
        parser.error(f"malformed input ({type(exc).__name__}: {exc})")
    except OSError as exc:
        parser.error(exc.strerror or "file operation failed")
    except ValueError as exc:
        parser.error(str(exc))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
