#!/usr/bin/env python3
"""Aggregate the six-scheme wallet comparison offline (Python 3.10+).

Each input is a JSON object with schema_version: 1 and the arrays below.
Omit unmeasured rows or optional fields. Input SHA-256 digests and row indices
identify the artifacts used to build the report.

--direct-json: rows with scheme, n (1 or 2), exec_gas (net of refunds),
    calldata_bytes (full encoded call), zero_bytes. Optional tx_gas,
    refund_gas, gas_limit, rlp_bytes (measured signed transaction size),
    code_hash, source_sha256 (digest of the original measurement artifact).
--stark-json: rows in the same format, with verifier and optional model_id.
    verifier is fp4-single-statement-l2 or merge-tree-l2. N counts actual
    signatures for N wallet transactions, one signature per transaction.
    Optional models are capacity declarations with scheme, id, verifier,
    payload_mode (linear_headers or root_commitment), min_n, max_n,
    fixed_proof_bytes, fixed_calldata_overhead_bytes, fixed_zero_bytes,
    per_tx_header_bytes, per_tx_zero_bytes, fixed_exec_gas, per_tx_exec_gas.
    Optional supported_n enumerates allowed counts within the bounds.
    Otherwise Single-Statement permits every count through C128, and
    MergeTreeL2Verifier uses its full four-way counts from C16 to C16384.
    Optional fixed_refund_gas, per_tx_refund_gas and source_sha256.
    Each term is an exact coefficient within its declared domain. Fixed
    overhead includes the ABI and any fixed padding. Use separate models
    for changes in padding, byte mix, proof geometry or execution cost.
--offchain-json: rows with scheme, regime (direct or stark), n, distinct_keys.
    Direct fields: sign_ms, verify_ms (elapsed for all n signatures).
    STARK fields: prover_wall_s (end to end), peak_rss_mb (decimal MB),
    verify_ms (native proof verification), johnson_bits, conjectured_bits
    (supplied proof soundness figures). For a matched STARK run, supply
    the same verifier and model_id as the on-chain row. Optional source_sha256 and
    environment_sha256 identify the original artifact and benchmark setup.
--testnet-receipts-json: either the v1_testnet_matrix.py collect manifest,
    or rows with scheme, regime (direct or stark), n, chain_id, tx_hash,
    block_number, status (1), success_check (v1 collector terminology),
    code_hash, gas_used, calldata_bytes,
    zero_bytes, rlp_bytes, distinct_keys. STARK receipts identify verifier
    or match the measurement's code_hash. Optional gas_limit and
    l1_fee_wei (rollup receipts). Use the normalized form for STARK N=1
    or multiple counts in the legacy merge regime.
    Record success_check only after confirming the verification result.
    A successful transaction status alone does not confirm a view result.

Rows and models accept synthetic (boolean), repeat (boolean), fixture_mode
(distinct_keys or repeated_witness), and command (for checking --repeat).
Repeated inputs require an explicit synthetic tag or repeated_witness mode.
Commands and input paths never appear in reports. Canonical scheme IDs match
v1_testnet_matrix.py and the v1.0.0 selection dossier ("leansphincs-160",
"lean-xmss-poseidon2"); "lean-sphincs-160" is accepted as an alias for
"leansphincs-160", and only the legacy v1 manifest importer maps
"lean-xmss-poseidon" to "lean-xmss-poseidon2".

--require-complete requires --eth-usd, every direct and STARK sweep slot,
matching Sepolia receipts, all off-chain fields, and a matching capacity
model for each STARK row. Synthetic evidence is rejected in strict mode.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import math
import re
import sys
from bisect import bisect_left
from dataclasses import asdict, dataclass, replace
from pathlib import Path

import v1_schema_adapter as schema_adapter
import v1_testnet_matrix as testnet
import verify_v1_testnet_receipts as receipt_verifier
from bench_quorum_comparison import (
    BASE_GAS,
    ENVELOPE,
    GAS_CAP,
    GOSSIP_LIMIT,
    path_key,
    rlp_tx_bytes,
    write_reports,
)

SCHEMES = (
    "slh-dsa-sha2-128s",
    "leansphincs-160",
    "falcon-512",
    "ml-dsa-65",
    "calendar-shrincs",
    "lean-xmss-poseidon2",
)
SCHEME_ALIASES = {"lean-sphincs-160": "leansphincs-160"}
LEGACY_RECEIPT_IDS = {"lean-xmss-poseidon": "lean-xmss-poseidon2"}
ARBITRUM_SEPOLIA = 421_614
BASE_SEPOLIA = 84_532
OP_SEPOLIA = 11_155_420
EIP7623_CHAINS = frozenset({testnet.SEPOLIA, BASE_SEPOLIA, OP_SEPOLIA})
EIP7825_CHAINS = frozenset({testnet.SEPOLIA, BASE_SEPOLIA, OP_SEPOLIA})
SWEEP = (1, 2, 16, 64, 128, 256, 1024, 4096, 16384)
BATCHES = {"direct": (1, 2), "stark": SWEEP}
SINGLE_L2 = "fp4-single-statement-l2"
MERGE_L2 = "merge-tree-l2"
VERIFIERS = (SINGLE_L2, MERGE_L2)
# QuorumFp4Wire.capacity and MergeTreeL2Verifier's constructor/validStatement.
SINGLE_L2_MAX = 128
MERGE_COUNTS = tuple(4**depth for depth in range(2, 8))
FLAGS = {"synthetic", "repeat", "fixture_mode", "command"}
IDENTITY = {"scheme", "n"}
CALL_FIELDS = {"exec_gas", "calldata_bytes", "zero_bytes"}
CALL_OPTIONAL = {
    "tx_gas",
    "refund_gas",
    "gas_limit",
    "rlp_bytes",
    "code_hash",
    "source_sha256",
}
OFFCHAIN_FIELDS = {
    "direct": ("sign_ms", "verify_ms"),
    "stark": (
        "prover_wall_s",
        "peak_rss_mb",
        "verify_ms",
        "johnson_bits",
        "conjectured_bits",
    ),
}
MODEL_FIELDS = {
    "id",
    "verifier",
    "payload_mode",
    "min_n",
    "max_n",
    "fixed_proof_bytes",
    "fixed_calldata_overhead_bytes",
    "fixed_zero_bytes",
    "per_tx_header_bytes",
    "per_tx_zero_bytes",
    "fixed_exec_gas",
    "per_tx_exec_gas",
}
MODEL_OPTIONAL = {"supported_n", "fixed_refund_gas", "per_tx_refund_gas"}
RECEIPT_FIELDS = {
    "chain_id",
    "tx_hash",
    "block_number",
    "status",
    "success_check",
    "code_hash",
    "gas_used",
    "calldata_bytes",
    "zero_bytes",
    "rlp_bytes",
    "distinct_keys",
}
REPEAT = re.compile(r"(?<![A-Za-z0-9_-])--repeat(?![A-Za-z0-9])")
INCOMPLETE_PROVER = re.compile(
    r"(?<![A-Za-z0-9_-])--(?:skip-l2|checkpoint-dir)(?![A-Za-z0-9])"
)
PENDING = "PENDING"
ASSUMPTIONS = (
    (
        "Gas models use a plain call with no deployment or access-list surcharge. EIP-7623 "
        "charged gas uses net execution. Osaka feasibility also reserves the supplied refund gas."
    ),
    (
        "The 128 KiB ceiling applies to the signed transaction. Capacity uses the repository's "
        "Type 2 envelope at the Osaka gas limit. Sweep rows prefer measured signed sizes."
    ),
    (
        "Capacity is exact within each declared model and supported count range. Model outputs "
        "are projections. Proof size, byte mix and gas may vary across verifier keys and payloads."
    ),
    (
        "One STARK signature represents one wallet transaction. Distinct-key inputs and wallet "
        "authentication coverage are evidence-provider attestations. The merge verifier fixture "
        "in this revision proves externally authenticated records."
    ),
    (
        "Break-even uses a strict inequality against two direct workloads. The amortized call "
        "pays 21,000 gas plus N times the marginal gas per signature from a measured 1- or "
        "2-signature call. Separate direct transactions pay the full 1-signature cost N times."
    ),
    (
        "USD scenarios price the same EIP-7623 gas on L1 and L2 at the supplied rates. "
        "Rollup data fees and network-specific pricing are separate from these scenarios."
    ),
    (
        "Johnson and conjectured figures are supplied proof soundness metadata. "
        "Off-chain timings depend on the recorded benchmark environment."
    ),
    (
        "Receipt validation is offline. Sepolia receipts are matched to the modeled "
        "Ethereum gas and calldata. Other testnet receipts retain their own network gas and fees."
    ),
)


def eip7623(exec_gas: int, calldata_bytes: int, zero_bytes: int) -> dict:
    tokens = zero_bytes + 4 * (calldata_bytes - zero_bytes)
    floor = BASE_GAS + 10 * tokens
    standard = BASE_GAS + exec_gas + 4 * tokens
    return {
        "calldata_tokens": tokens,
        "standard_calldata_gas": 4 * tokens,
        "eip7623_floor_gas": floor,
        "tx_gas": max(floor, standard),
    }


def fits_eip7825(gas_limit: int) -> bool:
    return gas_limit <= GAS_CAP


def usd_cost(tx_gas: int, gwei: float, eth_usd: float, n: int = 1) -> float:
    return tx_gas / n * (gwei / 1_000_000_000) * eth_usd


@dataclass(frozen=True)
class CapacityModel:
    id: str
    verifier: str
    payload_mode: str
    min_n: int
    max_n: int
    fixed_proof_bytes: int
    fixed_calldata_overhead_bytes: int
    fixed_zero_bytes: int
    per_tx_header_bytes: int
    per_tx_zero_bytes: int
    fixed_exec_gas: int
    per_tx_exec_gas: int
    fixed_refund_gas: int = 0
    per_tx_refund_gas: int = 0
    supported_n: tuple[int, ...] = ()

    def counts(self) -> range | tuple[int, ...]:
        return self.supported_n or range(self.min_n, self.max_n + 1)

    def usage(self, n: int) -> dict:
        return {
            "calldata_bytes": (
                self.fixed_proof_bytes
                + self.fixed_calldata_overhead_bytes
                + self.per_tx_header_bytes * n
            ),
            "zero_bytes": self.fixed_zero_bytes + self.per_tx_zero_bytes * n,
            "exec_gas": self.fixed_exec_gas + self.per_tx_exec_gas * n,
            "refund_gas": self.fixed_refund_gas + self.per_tx_refund_gas * n,
        }

    def branches(self) -> tuple[tuple[int, int], tuple[int, int]]:
        fixed = (
            4 * (self.fixed_proof_bytes + self.fixed_calldata_overhead_bytes)
            - 3 * self.fixed_zero_bytes
        )
        marginal = 4 * self.per_tx_header_bytes - 3 * self.per_tx_zero_bytes
        return (
            (self.fixed_exec_gas + 4 * fixed, self.per_tx_exec_gas + 4 * marginal),
            (10 * fixed, 10 * marginal),
        )

    def quote(self, n: int) -> dict:
        usage = self.usage(n)
        calldata = (usage["calldata_bytes"], usage["zero_bytes"])
        gas = eip7623(usage["exec_gas"], *calldata)
        reserved = eip7623(usage["exec_gas"] + usage["refund_gas"], *calldata)
        return {
            **usage,
            **gas,
            "minimum_gas_limit": reserved["tx_gas"],
            "rlp_bytes": rlp_tx_bytes(calldata[0], single_zero=calldata == (1, 1)),
        }


def max_txs_per_stark(model: CapacityModel) -> dict:
    """Find both inclusive bounds on the model's count domain."""
    counts = model.counts()
    bounds = {}
    endpoints = {}
    for field, cap, label in (
        ("minimum_gas_limit", GAS_CAP, "osaka_gas"),
        ("rlp_bytes", GOSSIP_LIMIT, "signed_rlp"),
    ):
        lo, hi = 0, len(counts)
        while lo < hi:
            mid = (lo + hi) // 2
            if model.quote(counts[mid])[field] <= cap:
                lo = mid + 1
            else:
                hi = mid
        if lo and model.quote(counts[lo - 1])[field] > cap:
            raise ValueError(f"{label} capacity exceeds its limit")
        if lo < len(counts) and model.quote(counts[lo])[field] <= cap:
            raise ValueError(f"{label} capacity is not maximal")
        bounds[label] = lo
        endpoints[label] = counts[lo - 1] if lo else 0
    end = min(bounds.values())
    n = counts[end - 1] if end else 0
    return {
        "max_txs_per_stark": n,
        "max_signatures_per_stark": n,
        "gas_max_n": endpoints["osaka_gas"],
        "rlp_max_n": endpoints["signed_rlp"],
        "binding_limits": (
            ["supported_counts"]
            if end == len(counts)
            else [label for label, bound in bounds.items() if bound == end]
        ),
        "at_capacity": model.quote(n) if n else None,
        "next_supported_n": counts[end] if end < len(counts) else None,
        "at_next_supported_n": model.quote(counts[end]) if end < len(counts) else None,
    }


def break_even_t(
    model: CapacityModel,
    direct_tx_gas: int,
    direct_signers: int = 1,
    max_n: int | None = None,
    *,
    standalone: bool = False,
) -> int | None:
    """First supported N where both STARK gas branches beat direct gas."""
    if direct_signers < 1:
        raise ValueError("direct_signers must be positive")
    counts = model.counts()
    lo = counts[0]
    hi = counts[-1] if max_n is None else min(max_n, counts[-1])
    base = 0 if standalone else BASE_GAS
    for intercept, slope in model.branches():
        # Each strict affine inequality can cross at most once.
        offset = (intercept + BASE_GAS - base) * direct_signers
        gain = direct_tx_gas - base - slope * direct_signers
        if gain <= 0:
            return None
        lo = max(lo, offset // gain + 1)
    if lo > hi:
        return None
    index = bisect_left(counts, lo)
    return counts[index] if counts[index] <= hi else None


def fields(item: object, required: set, optional: set, context: str) -> dict:
    if type(item) is not dict:
        raise ValueError(f"{context} must be an object")
    missing = required - item.keys()
    if missing:
        raise ValueError(f"{context} missing {', '.join(sorted(missing))}")
    if item.keys() - required - optional:
        raise ValueError(f"{context} has unknown fields")
    return item


def enum(value: object, options, context: str):
    if type(value) not in (str, int) or value not in options:
        raise ValueError(f"{context} has an unknown value")
    return value


def scheme_id(value: object, context: str) -> str:
    if type(value) is str:
        value = SCHEME_ALIASES.get(value, value)
    return enum(value, SCHEMES, context)


def digest(value: object, context: str) -> str | None:
    if value is not None and (
        not isinstance(value, str) or not re.fullmatch(r"[a-fA-F0-9]{64}", value)
    ):
        raise ValueError(f"{context} must be a SHA-256 hex digest")
    return value.lower() if value is not None else None


def number(value: object, context: str) -> int | float | None:
    try:
        if value is None or (
            type(value) in (float, int) and math.isfinite(value) and value >= 0
        ):
            return value
    except OverflowError:
        pass
    raise ValueError(f"{context} must be a finite nonnegative number or null")


def synthetic(item: dict, context: str) -> bool:
    mode = enum(
        item.get("fixture_mode", "distinct_keys"),
        testnet.FIXTURE_MODES,
        f"{context} fixture_mode",
    )
    for flag in ("repeat", "synthetic"):
        if flag in item and type(item[flag]) is not bool:
            raise ValueError(f"{context} {flag} must be a boolean")
    command = item.get("command", "")
    if not isinstance(command, str):
        raise TypeError(f"{context} command must be a string")
    if item.get("synthetic") is False and mode == "repeated_witness":
        raise ValueError(f"{context} repeated_witness cannot set synthetic false")
    tagged = item.get("synthetic", False) or mode == "repeated_witness"
    if (item.get("repeat") or REPEAT.search(command)) and not tagged:
        raise ValueError(f"{context} --repeat requires synthetic evidence")
    return tagged


def distinct_keys(item: dict, n: int, is_synthetic: bool, context: str) -> int:
    count = testnet.integer(item["distinct_keys"], f"{context} distinct_keys", 1)
    if count > n or (count != n and not is_synthetic):
        raise ValueError(f"{context} fixture requires {n} distinct keys")
    return count


def row_identity(item: dict, regime: str, context: str) -> tuple[str, int]:
    return (
        scheme_id(item["scheme"], f"{context} scheme"),
        enum(item["n"], BATCHES[regime], f"{context} n"),
    )


def verifier_id(value: object, n: int, context: str) -> str:
    verifier = enum(value, VERIFIERS, f"{context} verifier")
    if (verifier == SINGLE_L2 and n > SINGLE_L2_MAX) or (
        verifier == MERGE_L2 and n not in MERGE_COUNTS
    ):
        raise ValueError(f"{context} unsupported count for verifier")
    return verifier


def model_id(value: object, context: str) -> str:
    if not isinstance(value, str) or not re.fullmatch(r"[a-z][a-z0-9-]{0,47}", value):
        raise ValueError(
            f"{context} model ID must use lowercase letters, digits and hyphens"
        )
    return value


def checked_gas(gas: object, floor: int, context: str) -> int:
    gas = testnet.integer(gas, f"{context} tx_gas")
    if gas < floor:
        raise ValueError(f"{context} tx_gas below EIP-7623 floor")
    if not fits_eip7825(gas):
        raise ValueError(f"{context} tx_gas above EIP-7825 cap")
    return gas


def tx_size(item: dict, context: str) -> tuple[int, int]:
    size = testnet.integer(item["calldata_bytes"], f"{context} calldata_bytes", 1)
    zeros = testnet.integer(item["zero_bytes"], f"{context} zero_bytes")
    if zeros > size:
        raise ValueError(f"{context} zero_bytes exceeds calldata_bytes")
    return size, zeros


def measured_call(item: dict, regime: str, context: str) -> dict:
    is_stark = regime == "stark"
    required = IDENTITY | CALL_FIELDS | ({"verifier"} if is_stark else set())
    optional = CALL_OPTIONAL | FLAGS | ({"model_id"} if is_stark else set())
    fields(item, required, optional, context)
    size, zeros = tx_size(item, context)
    execution = testnet.integer(item["exec_gas"], f"{context} exec_gas")
    refund = testnet.integer(item.get("refund_gas", 0), f"{context} refund_gas")
    metrics = eip7623(execution, size, zeros)
    gas = checked_gas(
        item.get("tx_gas", metrics["tx_gas"]), metrics["eip7623_floor_gas"], context
    )
    if gas != metrics["tx_gas"]:
        raise ValueError(f"{context} tx_gas disagrees with EIP-7623 formula")
    required_limit = eip7623(execution + refund, size, zeros)["tx_gas"]
    gas_limit = testnet.integer(
        item.get("gas_limit", required_limit), f"{context} gas_limit", required_limit
    )
    if not fits_eip7825(gas_limit):
        raise ValueError(f"{context} gas_limit above EIP-7825 cap")
    rlp = item.get("rlp_bytes")
    if rlp is not None:
        testnet.integer(rlp, f"{context} rlp_bytes", size + 1)
    result = {
        "exec_gas": execution,
        "refund_gas": refund,
        "calldata_bytes": size,
        "zero_bytes": zeros,
        **metrics,
        "minimum_gas_limit": required_limit,
        "gas_limit": item.get("gas_limit"),
        "rlp_bytes": rlp,
        "code_hash": item.get("code_hash"),
        "source_sha256": digest(item.get("source_sha256"), context),
    }
    if result["code_hash"] is not None:
        result["code_hash"] = testnet.hex_string(
            result["code_hash"], 32, f"{context} code_hash"
        ).lower()
    if is_stark:
        n = enum(item["n"], SWEEP, f"{context} n")
        result["verifier"] = verifier_id(item["verifier"], n, context)
        result["model_id"] = (
            model_id(item["model_id"], context) if "model_id" in item else None
        )
    return result


def parse_model(item: dict, context: str) -> CapacityModel:
    fields(
        item,
        MODEL_FIELDS | {"scheme"},
        FLAGS | MODEL_OPTIONAL | {"source_sha256"},
        context,
    )
    values = {key: item[key] for key in MODEL_FIELDS}
    for key in MODEL_FIELDS - {"id", "verifier", "payload_mode"}:
        minimum = int(key in {"min_n", "max_n", "fixed_proof_bytes"})
        values[key] = testnet.integer(values[key], f"{context} {key}", minimum)
    for key in ("fixed_refund_gas", "per_tx_refund_gas"):
        values[key] = testnet.integer(item.get(key, 0), f"{context} {key}")
    values["id"] = model_id(values["id"], context)
    enum(values["verifier"], VERIFIERS, f"{context} verifier")
    enum(
        values["payload_mode"],
        ("linear_headers", "root_commitment"),
        f"{context} payload_mode",
    )
    lo, hi = values["min_n"], values["max_n"]
    if hi < lo or hi > sys.maxsize - 1:
        raise ValueError(f"{context} invalid count range")
    if "supported_n" in item:
        sizes = item["supported_n"]
        if (
            not isinstance(sizes, list)
            or not sizes
            or any(type(n) is not int or not lo <= n <= hi for n in sizes)
        ):
            raise ValueError(
                f"{context} supported_n must contain counts within the model range"
            )
        if sizes != sorted(set(sizes)):
            raise ValueError(f"{context} supported_n must be strictly increasing")
        values["supported_n"] = tuple(sizes)
    if values["verifier"] == SINGLE_L2 and hi > SINGLE_L2_MAX:
        raise ValueError(f"{context} exceeds the Single-Statement proof capacity")
    if values["verifier"] == MERGE_L2:
        supported = values.get(
            "supported_n", tuple(n for n in MERGE_COUNTS if lo <= n <= hi)
        )
        if (
            not supported
            or hi > MERGE_COUNTS[-1]
            or any(n not in MERGE_COUNTS for n in supported)
        ):
            raise ValueError(
                f"{context} requires full merge-tree counts from C16 to C16384"
            )
        values["supported_n"] = supported
    model = CapacityModel(**values)
    if (
        model.fixed_zero_bytes
        > model.fixed_proof_bytes + model.fixed_calldata_overhead_bytes
    ):
        raise ValueError(f"{context} fixed zero count exceeds fixed calldata bytes")
    if model.per_tx_zero_bytes > model.per_tx_header_bytes:
        raise ValueError(f"{context} header zero count exceeds header bytes")
    if (model.payload_mode == "root_commitment") != (model.per_tx_header_bytes == 0):
        raise ValueError(f"{context} header bytes disagree with payload_mode")
    return model


def finite_float(token: str) -> float:
    value = float(token)
    if not math.isfinite(value):
        raise ValueError("non-finite number")
    return value


def is_env_path(path: Path) -> bool:
    return any(
        part.startswith(".env")
        for name in (path, path.resolve())
        for part in name.parts
    )


def read_input(path: Path) -> tuple[dict, str]:
    if is_env_path(path):
        raise ValueError("environment paths cannot be used for evidence")
    if not path.is_file():
        raise ValueError("evidence input must be a regular file")
    with path.open("rb") as stream:
        raw = stream.read(testnet.MAX_FILE_BYTES + 1)
    if len(raw) > testnet.MAX_FILE_BYTES:
        raise ValueError("evidence file exceeds the input size limit")
    try:
        data = json.loads(
            raw.decode("utf-8"),
            object_pairs_hook=testnet.unique_fields,
            parse_constant=testnet.reject_constant,
            parse_float=finite_float,
        )
    except (ValueError, RecursionError):
        raise ValueError("invalid evidence JSON") from None
    return data, hashlib.sha256(raw).hexdigest()


def input_rows(data: dict, context: str, optional: set = frozenset()) -> list:
    fields(data, {"schema_version", "rows"}, optional, context)
    if type(data["schema_version"]) is not int or data["schema_version"] != 1:
        raise ValueError(f"{context} schema_version must be 1")
    rows = data["rows"]
    if not isinstance(rows, list) or len(rows) > testnet.MAX_ROWS:
        raise ValueError(
            f"{context} rows must be a list of at most {testnet.MAX_ROWS} items"
        )
    return rows


def legacy_receipts(data: dict) -> list:
    try:
        rows = testnet.validate_manifest(data)
    except ValueError:
        raise ValueError(
            "invalid v1 testnet manifest; validate it with v1_testnet_matrix.py"
        ) from None
    return [
        {
            "scheme": LEGACY_RECEIPT_IDS.get(row["scheme"], row["scheme"]),
            "regime": "direct" if row["regime"] in testnet.DIRECT else "stark",
            "n": row["signers"],
            "chain_id": row["chainId"],
            "tx_hash": row["txHash"],
            "block_number": row["blockNumber"],
            "status": row["status"],
            "code_hash": row["codeHash"],
            "success_check": row["successCheck"],
            "gas_used": row["gasUsed"],
            "calldata_bytes": row["calldataBytes"],
            "zero_bytes": row["zeroBytes"],
            "rlp_bytes": row["rlpBytes"],
            "distinct_keys": row["signers"] if row["distinctKeys"] else None,
            "fixture_mode": row["fixture_mode"],
            "command": row.get("proverCommand") or "",
            **({"l1_fee_wei": row["l1FeeWei"]} if "l1FeeWei" in row else {}),
        }
        for row in rows
    ]


RECEIPT_SUMMARY_KIND = "glaux-v1-testnet-receipt-summary"


def verified_summary_receipts(data: dict) -> list:
    if type(data.get("schema_version")) is not int or data["schema_version"] != 1:
        raise ValueError("receipt summary schema_version must be 1")
    rows = data.get("verified_receipts")
    if not isinstance(rows, list) or len(rows) > testnet.MAX_ROWS:
        raise ValueError(
            f"receipt summary verified_receipts must be a list of at most {testnet.MAX_ROWS} items"
        )
    normalized = []
    for index, row in enumerate(rows):
        context = f"receipt summary row {index}"
        fields(
            row,
            IDENTITY
            | RECEIPT_FIELDS
            | {"regime", "fixture_mode"},
            {"matrix_regime", "l1_fee_wei", "gas_limit", "verifier"} | receipt_verifier.SUBMISSION_FIELDS,
            context,
        )
        for required_field in ("code_hash", "success_check", "rlp_bytes"):
            if row[required_field] is None:
                raise ValueError(
                    f"{context} missing {required_field} required for capacity aggregation"
                )
        item = {k: v for k, v in row.items() if k != "matrix_regime"}
        normalized.append(item)
    return normalized


def offchain_bench_rows(data: dict) -> list:
    """Adapt a scripts/bench_offchain_distinct_keys.py receipt into offchain rows."""
    fields(data, schema_adapter.RECEIPT_KEYS, set(), "offchain receipt")
    if (
        not isinstance(data["recorded_utc"], str)
        or not schema_adapter.UTC_RE.fullmatch(data["recorded_utc"])
    ):
        raise ValueError("offchain receipt recorded_utc must be YYYY-MM-DDTHH:MM:SSZ")
    if (
        not isinstance(data["git_sha"], str)
        or not schema_adapter.GIT_SHA_RE.fullmatch(data["git_sha"])
    ):
        raise ValueError("offchain receipt git_sha must be a 40- or 64-char hex hash")
    if type(data["git_dirty"]) is not bool:
        raise ValueError("offchain receipt git_dirty must be a boolean")
    host, max_rss_mb = schema_adapter.validate_offchain_host(data["host"])
    env_sha = hashlib.sha256(
        json.dumps(host, sort_keys=True, separators=(",", ":")).encode("utf-8")
    ).hexdigest()
    schemes = data["schemes"]
    if type(schemes) is not dict:
        raise ValueError("offchain receipt schemes must be an object")
    for name in sorted(schemes):
        schema_adapter.check_scheme_name(name, f"offchain scheme {name!r}")
    missing_schemes = [name for name in SCHEMES if name not in schemes]
    if missing_schemes:
        raise ValueError(f"offchain receipt schemes missing {missing_schemes}")
    seen_evidence_dirs: set[str] = set()
    rows = []
    for name in SCHEMES:
        entry = schemes[name]
        what = f"offchain scheme {name}"
        fields(entry, schema_adapter.BENCH_ENTRY_KEYS, set(), what)
        status = enum(entry.get("status"), ("MEASURED", "PARTIAL", "UNMEASURED"), f"{what} status")
        if status == "UNMEASURED":
            if entry["samples"] != [] or any(
                entry[key] is not None for key in schema_adapter.BENCH_METRICS
            ):
                raise ValueError(f"{what} UNMEASURED entry contains measurements")
            continue
        slots = testnet.integer(entry.get("slot_count"), f"{what} slot_count", 1)
        distinct = testnet.integer(
            entry.get("distinct_keys_count"), f"{what} distinct_keys_count", 1
        )
        if distinct != slots:
            raise ValueError(f"{what} distinct_keys_count must equal slot_count")
        digests = entry.get("pubkey_digests")
        if digests is not None:
            if (
                type(digests) is not list
                or len(digests) != slots
                or not all(
                    isinstance(d, str) and schema_adapter.HEX64_RE.fullmatch(d) for d in digests
                )
            ):
                raise ValueError(f"{what} pubkey_digests must list {slots} lowercase SHA-256 digests")
            if len(set(digests)) != slots:
                raise ValueError(f"{what} duplicate pubkey digest indicates a repeated key")
        # The row built below drops the command, so its distinct-key rules apply here.
        schema_adapter.check_bench_command(name, entry, slots, digests, what)
        schema_adapter.check_bench_measurement(entry, max_rss_mb, seen_evidence_dirs, what)
        if status != "MEASURED" or slots not in SWEEP:
            continue
        rows.append(
            {
                "scheme": name,
                "regime": "stark",
                "n": slots,
                "distinct_keys": distinct,
                "prover_wall_s": entry["total_s"]["median"],
                "peak_rss_mb": entry["peak_rss_mb"],
                "johnson_bits": entry["soundness_bits"],
                "environment_sha256": env_sha,
            }
        )
    return rows


def dossier_offchain_rows(data: dict) -> list:
    """Adapt offchain_prover_distinct_keys from a pq-selection-dossier/1 bundle."""
    fields(data, {"schema", "release", "schemes"}, set(), "dossier")
    if data["release"] != schema_adapter.DOSSIER_RELEASE:
        raise ValueError(f"dossier release must be {schema_adapter.DOSSIER_RELEASE}")
    schemes = data["schemes"]
    if type(schemes) is not dict:
        raise ValueError("dossier schemes must be an object")
    for name in sorted(schemes):
        schema_adapter.check_scheme_name(name, f"dossier scheme {name!r}")
    missing_schemes = [name for name in SCHEMES if name not in schemes]
    if missing_schemes:
        raise ValueError(f"dossier schemes missing {missing_schemes}")
    rows = []
    for name in SCHEMES:
        entry = schemes[name]
        if type(entry) is not dict:
            raise ValueError(f"dossier scheme {name} must be an object")
        section = entry.get("offchain_prover_distinct_keys")
        if section is None:
            continue
        if type(section) is not dict:
            raise ValueError(f"dossier {name}.offchain_prover_distinct_keys must be an object")
        unknown_caps = set(section) - set(schema_adapter.CAPACITIES)
        if unknown_caps:
            raise ValueError(f"dossier {name} unknown capacities {sorted(unknown_caps)}")
        for cap in schema_adapter.CAPACITIES:
            cell = section.get(cap)
            if cell is None:
                continue
            what = f"dossier {name}.{cap}"
            required = {
                "source",
                "soundness_bits",
                "signature_verification",
                "distinct_keys",
                "runs",
                "hardware",
                "prover_median_s",
                "peak_rss_mb",
            }
            optional = {"signing_path"} if name == schema_adapter.SIGNING_PATH_SCHEME else set()
            fields(cell, required, optional, what)
            n = int(cap[1:])
            hardware = cell["hardware"]
            if not isinstance(hardware, str) or not hardware.strip():
                raise ValueError(f"{what} hardware must be non-empty text")
            rows.append(
                {
                    "scheme": name,
                    "regime": "stark",
                    "n": n,
                    "distinct_keys": cell["distinct_keys"],
                    "prover_wall_s": cell["prover_median_s"],
                    "peak_rss_mb": cell["peak_rss_mb"],
                    "johnson_bits": cell["soundness_bits"],
                    "environment_sha256": hashlib.sha256(hardware.encode("utf-8")).hexdigest(),
                }
            )
    return rows


def parse_receipts(data: dict) -> dict:
    legacy = isinstance(data, dict) and data.get("kind") == testnet.MANIFEST_KIND
    from_summary = isinstance(data, dict) and data.get("kind") == RECEIPT_SUMMARY_KIND
    if legacy:
        rows = legacy_receipts(data)
    elif from_summary:
        rows = verified_summary_receipts(data)
    else:
        rows = input_rows(data, "receipts")
    result = {}
    hashes = set()
    for index, item in enumerate(rows):
        context = f"receipt row {index}"
        fields(
            item,
            IDENTITY | RECEIPT_FIELDS | {"regime"},
            FLAGS | {"gas_limit", "l1_fee_wei", "verifier"} | receipt_verifier.SUBMISSION_FIELDS,
            context,
        )
        regime = enum(item["regime"], BATCHES, f"{context} regime")
        scheme = scheme_id(item["scheme"], f"{context} scheme")
        n = testnet.integer(item["n"], f"{context} n", 1)
        if not (legacy or from_summary) or regime == "direct":
            row_identity(item, regime, context)
        chain = enum(item["chain_id"], testnet.NETWORKS, f"{context} chain_id")
        if type(item["status"]) is not int or item["status"] != 1:
            raise ValueError(f"{context} status must be 1")
        enum(item["success_check"], testnet.CHECK_RESULTS, f"{context} success_check")
        is_synthetic = synthetic(item, context)
        if item["distinct_keys"] is not None or not is_synthetic:
            distinct_keys(item, n, is_synthetic, context)
        size, zeros = tx_size(item, context)
        gas = testnet.integer(item["gas_used"], f"{context} gas_used", 1)
        metrics = eip7623(0, size, zeros)
        if chain in EIP7623_CHAINS:
            if gas < metrics["eip7623_floor_gas"]:
                raise ValueError(f"{context} tx_gas below EIP-7623 floor")
        else:
            standard_intrinsic = BASE_GAS + metrics["standard_calldata_gas"]
            if gas < standard_intrinsic:
                raise ValueError(
                    f"{context} gas_used below standard intrinsic gas floor"
                )
        if chain in EIP7825_CHAINS and not fits_eip7825(gas):
            raise ValueError(f"{context} tx_gas above EIP-7825 cap")
        if "gas_limit" in item:
            limit = testnet.integer(item["gas_limit"], f"{context} gas_limit", gas)
            if chain in EIP7825_CHAINS and not fits_eip7825(limit):
                raise ValueError(f"{context} gas_limit above EIP-7825 cap")
        if "l1_fee_wei" in item:
            if chain == testnet.SEPOLIA:
                raise ValueError(
                    f"{context} l1_fee_wei applies only to rollup receipts"
                )
            testnet.integer(item["l1_fee_wei"], f"{context} l1_fee_wei")
        verifier = item.get("verifier")
        if "verifier" in item:
            if regime != "stark":
                raise ValueError(f"{context} verifier applies only to STARK receipts")
            verifier_id(verifier, n, context)
        tx_hash = testnet.hex_string(item["tx_hash"], 32, f"{context} tx_hash").lower()
        code_hash = testnet.hex_string(
            item["code_hash"], 32, f"{context} code_hash"
        ).lower()
        testnet.integer(item["block_number"], f"{context} block_number", 1)
        wire = testnet.integer(item["rlp_bytes"], f"{context} rlp_bytes", size + 1)
        submission = {name: item[name] for name in receipt_verifier.SUBMISSION_FIELDS if name in item}
        if (submission or from_summary and wire > GOSSIP_LIMIT) and (
            wire <= GOSSIP_LIMIT or regime != "stark"
            or submission.get("over_128kib_mempool_cap") is not True
            or submission.get("submission_channel") != receipt_verifier.BUILDER_CHANNEL
        ):
            raise ValueError(f"{context} invalid oversized receipt classification")
        slot = (scheme, regime, n)
        key = (chain, tx_hash)
        entries = result.setdefault(slot, {})
        if key in hashes or chain in entries:
            raise ValueError(f"{context} duplicate receipt slot or transaction")
        hashes.add(key)
        entries[chain] = {
            **{
                name: item.get(name)
                for name in RECEIPT_FIELDS - {"tx_hash", "code_hash"}
            },
            "gas_limit": item.get("gas_limit"),
            "l1_fee_wei": item.get("l1_fee_wei"),
            "verifier": verifier,
            "tx_hash": tx_hash,
            "code_hash": code_hash,
            "synthetic": is_synthetic,
            "input_row": index,
            **submission,
        }
    return result


def load_evidence(inputs: dict) -> tuple[dict, dict, dict, dict, list]:
    calls, models, offchain, receipts = {}, {}, {}, {}
    synthetic_sources = []
    for regime in BATCHES:
        if regime not in inputs:
            continue
        data = inputs[regime]
        optional = {"models"} if regime == "stark" else set()
        for index, item in enumerate(input_rows(data, regime, optional)):
            context = f"{regime} row {index}"
            metrics = measured_call(item, regime, context)
            scheme, n = row_identity(item, regime, context)
            slot = (scheme, regime, n)
            if slot in calls:
                raise ValueError(f"{context} duplicate measurement slot")
            calls[slot] = {
                **metrics,
                "synthetic": synthetic(item, context),
                "input_row": index,
            }

    model_rows = inputs.get("stark", {}).get("models", [])
    if not isinstance(model_rows, list) or len(model_rows) > testnet.MAX_ROWS:
        raise ValueError("models must be a list within the input size limit")
    for index, item in enumerate(model_rows):
        context = f"model row {index}"
        model = parse_model(item, context)
        scheme = scheme_id(item["scheme"], f"{context} scheme")
        key = (scheme, model.id)
        if key in models:
            raise ValueError(f"{context} duplicate model ID for scheme")
        models[key] = (
            model,
            {
                "synthetic": synthetic(item, context),
                "input_row": index,
                "source_sha256": digest(item.get("source_sha256"), context),
            },
        )

    if "offchain" in inputs:
        offchain_doc = inputs["offchain"]
        if (
            isinstance(offchain_doc, dict)
            and offchain_doc.get("schema_version") == schema_adapter.OFFCHAIN_SCHEMA
        ):
            offchain_rows = offchain_bench_rows(offchain_doc)
        elif (
            isinstance(offchain_doc, dict)
            and offchain_doc.get("schema") == schema_adapter.DOSSIER_SCHEMA
        ):
            offchain_rows = dossier_offchain_rows(offchain_doc)
        else:
            offchain_rows = input_rows(offchain_doc, "offchain")
        for index, item in enumerate(offchain_rows):
            context = f"offchain row {index}"
            fields(
                item,
                IDENTITY | {"regime", "distinct_keys"},
                {
                    "source_sha256",
                    "environment_sha256",
                    "verifier",
                    "model_id",
                    *OFFCHAIN_FIELDS["direct"],
                    *OFFCHAIN_FIELDS["stark"],
                }
                | FLAGS,
                context,
            )
            regime = enum(item["regime"], BATCHES, f"{context} regime")
            metrics = OFFCHAIN_FIELDS[regime]
            if item.keys() & (
                set(OFFCHAIN_FIELDS["direct"] + OFFCHAIN_FIELDS["stark"]) - set(metrics)
            ):
                raise ValueError(f"{context} contains metrics from the other regime")
            scheme, n = row_identity(item, regime, context)
            slot = (scheme, regime, n)
            if slot in offchain:
                raise ValueError(f"{context} duplicate measurement slot")
            is_synthetic = synthetic(item, context)
            profile = {}
            if regime == "stark":
                if INCOMPLETE_PROVER.search(item.get("command", "")):
                    raise ValueError(
                        f"{context} requires a full prover run without checkpoints"
                    )
                if "verifier" in item:
                    profile["verifier"] = verifier_id(item["verifier"], n, context)
                if "model_id" in item:
                    profile["model_id"] = model_id(item["model_id"], context)
            elif item.keys() & {"verifier", "model_id"}:
                raise ValueError(f"{context} STARK profile applies only to prover runs")
            offchain[slot] = {
                **{
                    name: number(item.get(name), f"{context} {name}")
                    for name in metrics
                },
                "distinct_keys": distinct_keys(item, n, is_synthetic, context),
                "source_sha256": digest(item.get("source_sha256"), context),
                "environment_sha256": digest(item.get("environment_sha256"), context),
                "synthetic": is_synthetic,
                "input_row": index,
                **profile,
            }

    if "receipts" in inputs:
        receipts = parse_receipts(inputs["receipts"])
    for label, rows in (
        ("on-chain", calls.values()),
        ("offchain", offchain.values()),
        ("model", (item for _, item in models.values())),
        ("receipt", (row for entries in receipts.values() for row in entries.values())),
    ):
        synthetic_sources.extend(
            f"{label} row {row['input_row']}" for row in rows if row["synthetic"]
        )
    return calls, models, offchain, receipts, synthetic_sources


def cost_matrix(gas: int | None, n: int, prices: dict) -> dict:
    eth = prices["eth_usd"]
    result = {}
    for layer in ("l1", "l2"):
        values = []
        for gwei in prices[f"{layer}_gwei"]:
            cost = None if gas is None or eth is None else usd_cost(gas, gwei, eth, n)
            if cost is not None and not math.isfinite(cost):
                raise ValueError("USD cost exceeds finite numeric range")
            values.append({"gwei": gwei, "usd": cost})
        result[layer] = values
    return result


def compare_evidence(call: dict, receipt: dict, context: str) -> None:
    for call_key, receipt_key in (
        ("tx_gas", "gas_used"),
        ("calldata_bytes", "calldata_bytes"),
        ("zero_bytes", "zero_bytes"),
        ("rlp_bytes", "rlp_bytes"),
        ("code_hash", "code_hash"),
        ("gas_limit", "gas_limit"),
    ):
        left, right = call.get(call_key), receipt.get(receipt_key)
        if left is not None and right is not None and left != right:
            raise ValueError(f"{context} Sepolia receipt disagrees on {call_key}")
    if (
        receipt["gas_limit"] is not None
        and receipt["gas_limit"] < call["minimum_gas_limit"]
    ):
        raise ValueError(f"{context} Sepolia gas_limit below modeled minimum")


def capacity_view(
    model: CapacityModel, evidence: dict, direct: dict, prices: dict
) -> dict:
    capacity = max_txs_per_stark(model)
    thresholds = {}
    for baseline, (n, gas, standalone) in direct.items():
        thresholds[baseline] = {
            "t_star": None
            if gas is None
            else break_even_t(model, gas, n, standalone=standalone),
            "ethereum_feasible_t_star": (
                None
                if gas is None
                else break_even_t(
                    model,
                    gas,
                    n,
                    capacity["max_txs_per_stark"],
                    standalone=standalone,
                )
            ),
            "status": PENDING if gas is None else "MODELED",
        }
    projected = []
    for n in SWEEP:
        if n in model.counts():
            quote = model.quote(n)
            projected.append(
                {
                    "n": n,
                    **quote,
                    "fits_eip7825": fits_eip7825(quote["minimum_gas_limit"]),
                    "fits_128kib": quote["rlp_bytes"] <= GOSSIP_LIMIT,
                    "gas_per_signature": quote["tx_gas"] / n,
                    "bytes_per_signature": quote["calldata_bytes"] / n,
                    "usd_per_signature": cost_matrix(quote["tx_gas"], n, prices),
                }
            )
    return {
        **asdict(model),
        **evidence,
        **capacity,
        "break_even": thresholds,
        "projected_sweep": projected,
    }


def linked_capacity_model(
    call: dict, models: dict, slot: tuple
) -> tuple[CapacityModel, dict]:
    scheme, regime, n = slot
    context = f"{scheme}/{regime}/{n}"
    key = (scheme, call["model_id"])
    if key not in models:
        raise ValueError(f"{context} references an unknown capacity model")
    model, evidence = models[key]
    if call["verifier"] != model.verifier or n not in model.counts():
        raise ValueError(
            f"{context} is outside the capacity model's verifier or domain"
        )
    if any(call[key] != value for key, value in model.usage(n).items()):
        raise ValueError(f"{context} disagrees with capacity model gas or calldata")
    return model, evidence


def matched_receipt(call: dict | None, receipt: dict | None, context: str) -> bool:
    if not call or not receipt or receipt["synthetic"] != call["synthetic"]:
        return False
    receipt_verifier = receipt.get("verifier")
    call_verifier = call.get("verifier")
    if receipt_verifier and receipt_verifier != call_verifier:
        raise ValueError(f"{context} Sepolia receipt disagrees on verifier")
    if (
        call_verifier
        and not receipt_verifier
        and call["code_hash"] != receipt["code_hash"]
    ):
        return False
    compare_evidence(call, receipt, context)
    return True


def sweep_row(
    slot: tuple,
    call: dict | None,
    run: dict | None,
    receipts: dict,
    model: dict | None,
    prices: dict,
) -> dict:
    scheme, regime, n = slot
    context = f"{scheme}/{regime}/{n}"
    eth_receipt = receipts.get(testnet.SEPOLIA)
    matches = matched_receipt(call, eth_receipt, context)

    absent = []
    if not call or call["synthetic"]:
        absent.append("on-chain measurement")
    if (
        not run
        or run["synthetic"]
        or any(run[key] is None for key in OFFCHAIN_FIELDS[regime])
    ):
        absent.append("off-chain measurement or supplied soundness metadata")
    if not matches or eth_receipt["synthetic"]:
        absent.append("matching Sepolia receipt")
    if regime == "stark":
        if model is None:
            absent.append("capacity model")
        if call and run and not call["synthetic"] and not run["synthetic"]:
            for key in ("verifier", "model_id"):
                value = run.get(key)
                if (
                    value is not None
                    and call.get(key) is not None
                    and value != call[key]
                ):
                    raise ValueError(f"{context} off-chain run disagrees on {key}")
            if not run.get("verifier") or not run.get("model_id"):
                absent.append("matching off-chain STARK profile")

    size_receipt = eth_receipt if eth_receipt and not eth_receipt["synthetic"] else None
    gas = call["tx_gas"] if call else None
    size_evidence = call or size_receipt
    size = size_evidence["calldata_bytes"] if size_evidence else None
    rlp = call["rlp_bytes"] if call else None
    rlp_basis = "measurement" if rlp is not None else None
    if size_receipt and (matches or call is None):
        rlp, rlp_basis = size_receipt["rlp_bytes"], "sepolia_receipt"
    if rlp is None and size_evidence:
        rlp = rlp_tx_bytes(
            size, single_zero=(size, size_evidence["zero_bytes"]) == (1, 1)
        )
        rlp_basis = "type_2_model"

    status = PENDING if absent else "COMPLETE"
    if any(row and row["synthetic"] for row in (call, run, *receipts.values())):
        status = "SYNTHETIC"
    minimum = call["minimum_gas_limit"] if call else None
    result = {
        "n": n,
        "status": status,
        "pending": absent,
        "onchain": call,
        "offchain": run,
        "sepolia_match": matches,
        "calldata_bytes": size,
        "rlp_bytes": rlp,
        "rlp_basis": rlp_basis,
        "fits_128kib": None if rlp is None else rlp <= GOSSIP_LIMIT,
        "fits_eip7825": None if minimum is None else fits_eip7825(minimum),
        "osaka_headroom": None if gas is None else GAS_CAP - gas,
        "osaka_gas_limit_headroom": None if minimum is None else GAS_CAP - minimum,
        "gas_per_signature": None if gas is None else gas / n,
        "calldata_bytes_per_signature": None if size is None else size / n,
        "rlp_bytes_per_signature": None if rlp is None else rlp / n,
        "usd_per_tx": cost_matrix(gas, 1, prices),
        "usd_per_signature": cost_matrix(gas, n, prices),
        "receipts": [receipts[chain] for chain in sorted(receipts)],
    }
    if regime == "stark":
        result["break_even"] = model["break_even"] if model else None
    return result


def build_report(
    inputs: dict, input_digests: dict, prices: dict, require_complete: bool = False
) -> dict:
    calls, models, offchain, receipts, synthetic_sources = load_evidence(inputs)
    if require_complete and synthetic_sources:
        raise ValueError(
            f"--require-complete rejects synthetic evidence ({synthetic_sources[0]})"
        )
    missing = []
    if prices["eth_usd"] is None:
        missing.append("ETH/USD price")
    schemes = {}
    for scheme in SCHEMES:
        direct = {}
        for n in BATCHES["direct"]:
            call = calls.get((scheme, "direct", n))
            gas = call["tx_gas"] if call and not call["synthetic"] else None
            direct[f"direct_{n}sig"] = (n, gas, False)
            if n == 1:
                direct["separate_direct_1sig_txs"] = (n, gas, True)
        capacities = {
            ident: capacity_view(model, evidence, direct, prices)
            for (provider, ident), (model, evidence) in sorted(models.items())
            if provider == scheme
        }
        usable = [model for model in capacities.values() if not model["synthetic"]]
        maximum = max((model["max_txs_per_stark"] for model in usable), default=None)
        thresholds = {}
        for baseline, (_, direct_gas, _) in direct.items():
            thresholds[baseline] = {
                field: min(
                    (
                        model["break_even"][baseline][field]
                        for model in usable
                        if model["break_even"][baseline][field] is not None
                    ),
                    default=None,
                )
                for field in ("t_star", "ethereum_feasible_t_star")
            }
            thresholds[baseline]["status"] = (
                "MODELED" if usable and direct_gas is not None else PENDING
            )
            thresholds[baseline]["first_measured_crossover_n"] = None
        result = {
            "max_txs_per_stark": maximum,
            "max_signatures_per_stark": maximum,
            "capacity_models": list(capacities.values()),
            "break_even": thresholds,
        }
        for regime, counts in BATCHES.items():
            views = []
            for n in counts:
                slot = (scheme, regime, n)
                context = f"{scheme}/{regime}/{n}"
                call = calls.get(slot)
                run = offchain.get(slot)
                selected = None
                if call and call.get("model_id"):
                    model, evidence = linked_capacity_model(call, models, slot)
                    if not evidence["synthetic"]:
                        selected = capacities[model.id]
                view = sweep_row(
                    slot, call, run, receipts.get(slot, {}), selected, prices
                )
                if view["pending"]:
                    missing.append(f"{context} ({', '.join(view['pending'])})")
                if regime == "stark" and call and not call["synthetic"]:
                    for label, (direct_n, baseline_gas, standalone) in direct.items():
                        baseline = thresholds[label]
                        if (
                            baseline["first_measured_crossover_n"] is not None
                            or baseline_gas is None
                        ):
                            continue
                        base = 0 if standalone else BASE_GAS
                        if (call["tx_gas"] - base) * direct_n < n * (
                            baseline_gas - base
                        ):
                            baseline["first_measured_crossover_n"] = n
                views.append(view)
            result[regime] = views
        schemes[scheme] = result
    if require_complete and missing:
        detail = "; ".join(missing[:8])
        raise ValueError(
            f"--require-complete missing {len(missing)} required entries: {detail}"
        )
    return {
        "schema_version": 1,
        "kind": "glaux-full-6schemes-capacity",
        "complete": not missing and not synthetic_sources,
        "pending": missing,
        "synthetic_evidence": synthetic_sources,
        "input_sha256": input_digests,
        "assumptions": ASSUMPTIONS,
        "osaka_tx_gas_cap": GAS_CAP,
        "signed_rlp_ceiling_bytes": GOSSIP_LIMIT,
        "capacity_rlp_envelope": ENVELOPE,
        "prices": prices,
        "stark_sweep": SWEEP,
        "schemes": schemes,
        "additional_receipts": [
            {
                "scheme": scheme,
                "regime": regime,
                "n": n,
                "receipts": [entries[c] for c in sorted(entries)],
            }
            for (scheme, regime, n), entries in sorted(receipts.items())
            if n not in BATCHES[regime]
        ],
    }


def display(value: object, *, modeled: bool = False) -> str:
    if value is None:
        return "NONE" if modeled else PENDING
    if isinstance(value, bool):
        return "yes" if value else "no"
    if isinstance(value, float):
        return f"{value:.8g}"
    return str(value)


def table(headers: tuple, rows: list) -> list:
    return [
        "| " + " | ".join(headers) + " |",
        "| " + " | ".join("---" for _ in headers) + " |",
        *("| " + " | ".join(map(display, row)) + " |" for row in rows),
    ]


def markdown(report: dict) -> str:
    prices = report["prices"]
    (
        direct_rows,
        stark_rows,
        model_rows,
        projection_rows,
        crossover_rows,
        receipt_rows,
    ) = (
        [],
        [],
        [],
        [],
        [],
        [],
    )
    for scheme, result in report["schemes"].items():
        for regime in BATCHES:
            for row in result[regime]:
                n = row["n"]
                call, run = row["onchain"] or {}, row["offchain"] or {}
                common = (
                    scheme,
                    n,
                    row["status"],
                    call.get("exec_gas"),
                    row["calldata_bytes"],
                    call.get("tx_gas"),
                    row["osaka_headroom"],
                    row["rlp_bytes"],
                    row["rlp_basis"],
                    row["fits_128kib"],
                )
                if regime == "direct":
                    direct_rows.append(
                        (
                            *common,
                            run.get("sign_ms"),
                            run.get("verify_ms"),
                            *(
                                entry["usd"]
                                for layer in ("l1", "l2")
                                for entry in row["usd_per_tx"][layer]
                            ),
                        )
                    )
                else:
                    baseline = (row["break_even"] or {}).get("direct_1sig", {})
                    stark_rows.append(
                        (
                            *common,
                            call.get("verifier"),
                            call.get("model_id"),
                            row["gas_per_signature"],
                            row["calldata_bytes_per_signature"],
                            display(
                                baseline.get("t_star"),
                                modeled=baseline.get("status") == "MODELED",
                            ),
                            run.get("prover_wall_s"),
                            run.get("peak_rss_mb"),
                            run.get("verify_ms"),
                            run.get("johnson_bits"),
                            run.get("conjectured_bits"),
                            *(
                                entry["usd"]
                                for layer in ("l1", "l2")
                                for entry in row["usd_per_signature"][layer]
                            ),
                        )
                    )
                receipt_rows.extend(
                    (scheme, regime, n, receipt) for receipt in row["receipts"]
                )
        if not result["capacity_models"]:
            model_rows.append((scheme, *(None for _ in range(10))))
        for model in result["capacity_models"]:
            sizes = model["supported_n"] or [model["min_n"], model["max_n"]]
            domain = (
                ", ".join(map(str, sizes))
                if model["supported_n"]
                else f"{sizes[0]}–{sizes[-1]}"
            )
            model_rows.append(
                (
                    scheme,
                    model["id"],
                    model["verifier"],
                    model["payload_mode"],
                    "SYNTHETIC" if model["synthetic"] else "MODELED",
                    domain,
                    model["gas_max_n"],
                    model["rlp_max_n"],
                    model["max_txs_per_stark"],
                    ", ".join(model["binding_limits"]),
                    display(model["next_supported_n"], modeled=True),
                )
            )
            for row in model["projected_sweep"]:
                projection_rows.append(
                    (
                        scheme,
                        model["id"],
                        "SYNTHETIC" if model["synthetic"] else "MODELED",
                        row["n"],
                        row["exec_gas"],
                        row["tx_gas"],
                        row["calldata_bytes"],
                        row["rlp_bytes"],
                        row["fits_eip7825"],
                        row["fits_128kib"],
                        row["gas_per_signature"],
                        row["bytes_per_signature"],
                        *(
                            entry["usd"]
                            for layer in ("l1", "l2")
                            for entry in row["usd_per_signature"][layer]
                        ),
                    )
                )
        stark_measured = all(
            row["onchain"] is not None and not row["onchain"]["synthetic"]
            for row in result["stark"]
        )
        direct_measured = {
            "direct_1sig": result["direct"][0]["onchain"] is not None
            and not result["direct"][0]["onchain"]["synthetic"],
            "direct_2sig": result["direct"][1]["onchain"] is not None
            and not result["direct"][1]["onchain"]["synthetic"],
        }
        direct_measured["separate_direct_1sig_txs"] = direct_measured["direct_1sig"]
        for baseline, crossover in result["break_even"].items():
            modeled = crossover["status"] == "MODELED"
            measured_complete = stark_measured and direct_measured[baseline]
            crossover_rows.append(
                (
                    scheme,
                    baseline,
                    display(crossover["t_star"], modeled=modeled),
                    display(crossover["ethereum_feasible_t_star"], modeled=modeled),
                    display(
                        crossover["first_measured_crossover_n"],
                        modeled=measured_complete,
                    ),
                )
            )
    for row in report["additional_receipts"]:
        receipt_rows.extend(
            (row["scheme"], row["regime"], row["n"], receipt)
            for receipt in row["receipts"]
        )
    receipt_cells = [
        (
            scheme,
            regime,
            n,
            "SYNTHETIC" if row["synthetic"] else "RECEIPT",
            testnet.NETWORKS[row["chain_id"]][0],
            row["block_number"],
            row["gas_used"],
            row["rlp_bytes"],
            "N/A" if row["chain_id"] == testnet.SEPOLIA else row["l1_fee_wei"],
            row["success_check"],
            row["code_hash"],
            f"[{row['tx_hash']}]({testnet.NETWORKS[row['chain_id']][1]}{row['tx_hash']})",
        )
        for scheme, regime, n, row in receipt_rows
    ]
    usd_header = tuple(
        f"{layer.upper()} {gwei:g} gwei USD"
        for layer in ("l1", "l2")
        for gwei in prices[f"{layer}_gwei"]
    )
    common_header = (
        "Scheme",
        "N",
        "Evidence",
        "Exec gas",
        "Calldata B",
        "Tx gas",
        "Osaka headroom",
        "Signed RLP B",
        "RLP basis",
        "Fits 128 KiB",
    )
    lines = [
        "# Six-scheme benchmark and capacity report",
        "",
        f"Evidence status **{'COMPLETE' if report['complete'] else PENDING}**.",
        f"ETH/USD **{display(prices['eth_usd'])}**.",
        f"Limits **{GAS_CAP:,} gas** and **{GOSSIP_LIMIT:,} signed bytes**.",
        "",
        *(f"- {note}" for note in report["assumptions"]),
        "",
        f"Capacity envelope. {report['capacity_rlp_envelope']}",
        "",
        "## Direct on-chain verification",
        "",
        *table(
            (*common_header, "Native sign ms", "Native verify ms", *usd_header),
            direct_rows,
        ),
        "",
        "## Fp4 STARK sweep",
        "",
        "Gas, calldata bytes and USD per signature also represent one wallet transaction.",
        "",
        *table(
            (
                *common_header,
                "Verifier",
                "Model",
                "Gas / sig",
                "Calldata B / sig",
                "Model t* vs 1 sig",
                "Prover wall s",
                "Peak RSS MB",
                "Native verify ms",
                "Johnson bits",
                "Conjectured bits",
                *usd_header,
            ),
            stark_rows,
        ),
        "",
        "## Single-proof capacity by model",
        "",
        "A capacity of zero means every supported count exceeds at least one limit.",
        "",
        *table(
            (
                "Scheme",
                "Model",
                "Verifier",
                "Payload mode",
                "Evidence",
                "Supported counts",
                "Gas max N",
                "RLP max N",
                "Max txs and signatures",
                "Binding limits",
                "Next supported N",
            ),
            model_rows,
        ),
        "",
        "## Gas break-even",
        "",
        "NONE means there is no crossover in the supplied model domains or measured sweep for that baseline.",
        "",
        *table(
            (
                "Scheme",
                "Baseline",
                "t*",
                "Ethereum-feasible t*",
                "First measured crossover N",
            ),
            crossover_rows,
        ),
        "",
        "## Modeled sweep",
        "",
        *table(
            (
                "Scheme",
                "Model",
                "Evidence",
                "N",
                "Exec gas",
                "Tx gas",
                "Calldata B",
                "Signed RLP B",
                "Fits Osaka",
                "Fits 128 KiB",
                "Gas / sig",
                "Calldata B / sig",
                *usd_header,
            ),
            projection_rows,
        ),
        "",
        "## Supplied testnet receipts",
        "",
        *table(
            (
                "Scheme",
                "Regime",
                "N",
                "Evidence",
                "Network",
                "Block",
                "Gas used",
                "Signed RLP B",
                "L1 fee wei",
                "Success check",
                "Runtime code hash",
                "Transaction",
            ),
            receipt_cells,
        ),
        "",
        "## Input provenance",
        "",
        *table(("Input", "SHA-256"), list(report["input_sha256"].items())),
        "",
    ]
    return "\n".join(lines)


def validate_formulas() -> None:
    """Check branch selection, strict crossover and both inclusive capacity bounds."""
    model = CapacityModel(
        "formula-check",
        VERIFIERS[0],
        "root_commitment",
        1,
        16,
        100,
        0,
        0,
        0,
        0,
        100_000,
        10_000,
    )
    if eip7623(0, 5, 2)["tx_gas"] != 21_140 or eip7623(100, 5, 2)["tx_gas"] != 21_156:
        raise ValueError("EIP-7623 formula check failed")
    if not fits_eip7825(16_777_216) or fits_eip7825(16_777_217):
        raise ValueError("EIP-7825 inclusion boundary check failed")
    direct_gas = 81_800
    prices = [
        BASE_GAS + n * (direct_gas - BASE_GAS) - model.quote(n)["tx_gas"]
        for n in model.counts()
    ]
    if (
        prices != sorted(prices)
        or break_even_t(model, direct_gas) != 3
        or prices[1] != 0
    ):
        raise ValueError("break-even monotonicity or strict inequality check failed")
    gas = replace(
        model, fixed_exec_gas=0, per_tx_exec_gas=(GAS_CAP - BASE_GAS - 1600) // 2
    )
    if max_txs_per_stark(gas)["max_txs_per_stark"] != 2:
        raise ValueError("gas-bound capacity check failed")
    size = replace(
        model,
        payload_mode="linear_headers",
        fixed_proof_bytes=130_000,
        per_tx_header_bytes=480,
    )
    rlp = max_txs_per_stark(size)
    if rlp["max_txs_per_stark"] != 1 or rlp["binding_limits"] != ["signed_rlp"]:
        raise ValueError("RLP-bound capacity check failed")


def positive(value: str) -> float:
    try:
        price = float(value)
    except ValueError:
        price = 0
    if not math.isfinite(price) or price <= 0:
        raise argparse.ArgumentTypeError("price must be a positive finite number")
    return price


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter
    )
    for name in ("direct", "stark", "offchain"):
        parser.add_argument(f"--{name}-json", type=Path)
    parser.add_argument("--testnet-receipts-json", type=Path)
    parser.add_argument(
        "--json-out", type=Path, default=Path("bench_full_6schemes_capacity.json")
    )
    parser.add_argument(
        "--markdown-out", type=Path, default=Path("bench_full_6schemes_capacity.md")
    )
    parser.add_argument("--eth-usd", type=positive)
    parser.add_argument(
        "--l1-gwei", type=positive, nargs="+", default=[1.0, 10.0, 30.0]
    )
    parser.add_argument("--l2-gwei", type=positive, nargs="+", default=[0.01, 0.1])
    parser.add_argument("--require-complete", action="store_true")
    parser.add_argument(
        "--dry-run-schema-check",
        action="store_true",
        help="validate formulas and supplied inputs without writing reports",
    )
    args = parser.parse_args(argv)
    paths = {
        "direct": args.direct_json,
        "stark": args.stark_json,
        "offchain": args.offchain_json,
        "receipts": args.testnet_receipts_json,
    }
    inputs, digests = {}, {}
    try:
        for name, path in paths.items():
            if path is not None:
                inputs[name], digests[name] = read_input(path)
        prices = {
            "eth_usd": args.eth_usd,
            "l1_gwei": args.l1_gwei,
            "l2_gwei": args.l2_gwei,
        }
        report = build_report(inputs, digests, prices, args.require_complete)
        if args.dry_run_schema_check:
            validate_formulas()
            print("Schema and formula checks passed.")
            return 0
        script = Path(__file__).resolve()
        protected = [
            script,
            script.with_name("test_" + script.name),
            *(path for path in paths.values() if path),
        ]
        for output in (args.json_out, args.markdown_out):
            if is_env_path(output) or any(
                path_key(output) == path_key(path) or output.resolve() == path.resolve()
                for path in protected
            ):
                raise ValueError(
                    "output paths must be distinct from evidence, environment files and scripts"
                )
        write_reports(
            [
                (args.json_out, json.dumps(report, indent=2, allow_nan=False) + "\n"),
                (args.markdown_out, markdown(report)),
            ],
            None,
        )
    except OSError:
        print("error: unable to read evidence or write reports", file=sys.stderr)
        return 2
    except OverflowError:
        print("error: evidence exceeds finite numeric range", file=sys.stderr)
        return 2
    except (ValueError, TypeError, RecursionError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
