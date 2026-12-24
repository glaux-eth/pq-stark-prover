#!/usr/bin/env python3
"""Render the six-scheme post-quantum signature selection dossier from receipts.

Usage:
  render_pq_selection_dossier.py template --out bundle.json
  render_pq_selection_dossier.py validate bundle.json
  render_pq_selection_dossier.py render bundle.json --out dossier.md
  render_pq_selection_dossier.py render bundle.json --check dossier.md
  render_pq_selection_dossier.py render bundle.json --executive-matrix-md matrix.md
      --executive-matrix-csv matrix.csv [--strict-complete]
      [--eth-usd PRICE --l1-gwei RATE --l2-gwei RATE]

No number is estimated. Missing values render as PENDING in the executive matrix.

Executive evidence extends the v1 dossier receipts:
* Direct receipts may supply calldata_bytes, sign_ms and verify_ms (elapsed for
  the whole call's signature count). wire_bytes is the signed RLP length.
* STARK receipts need actual n and verifier (fp4-single-statement-l2 or
  merge-tree-l2) to enter the matrix. Index by actual C<n>. Supply calldata_bytes
  and minimum_gas_limit (including refund reserve) when measured. Use profile
  to tie measurements of the same proof and transaction configuration across
  counts. Use merge_tree_l2 for merge counts that share a single-statement slot.
* Prover receipts need command (argv) and n unique pubkey_digests (lowercase
  SHA-256). Supply proof_bytes (serialized prover wire) and set soundness_model
  to johnson when soundness_bits records that bound. The legacy adapter drops
  these fields. Retain them from the original evidence, or omit the prover cell.

Exit status: 0 success, 1 invalid, incomplete in strict mode or parity mismatch,
2 usage or I/O error.
The schema is described in docs/pq-selection-dossier-schema.md.
"""

from __future__ import annotations

import argparse
import contextlib
import csv
import hashlib
import io
import json
import math
import os
import re
import stat
import sys
import uuid
from dataclasses import dataclass
from decimal import Decimal
from pathlib import Path

SCHEMA = "pq-selection-dossier/1"
RELEASE = "v1.0.0"

OSAKA_TX_GAS_CAP = 16_777_216  # EIP-7825
TXPOOL_LIMIT_BYTES = 131_072
INTRINSIC_GAS = 21_000
MIN_COMPARABLE_SOUNDNESS_BITS = 96
MAX_SOUNDNESS_BITS = 512
MAX_NUMBER = 10**12
MAX_TEXT = 500
MAX_BUNDLE_BYTES = 4 * 1024 * 1024
MAX_MATRIX_BUNDLE_BYTES = 32 * 1024 * 1024

FORKS = ("prague", "osaka")
LOCAL_CHAIN_IDS = (1337, 31337)
SINGLE_L2_CAPACITIES = ("C16", "C64", "C128")
MERGE_CAPACITIES = ("C256", "C1024", "C4096", "C16384")
CAPACITIES = SINGLE_L2_CAPACITIES + MERGE_CAPACITIES
DIRECT_PATHS = ("direct_1sig", "direct_2sig")
CHAIN_PATHS = DIRECT_PATHS + ("stark_l2",)

UNMEASURED = "UNMEASURED"
NOT_APPLICABLE = "n/a"
PENDING = "PENDING"
SINGLE_L2 = "fp4-single-statement-l2"
MERGE_L2 = "merge-tree-l2"
MATRIX_COUNTS = (1, 2, 16, 64, 128, 256, 1024, 4096, 16384)
# These are actual signature counts, independent of the legacy C<n> policy tier.
SINGLE_COUNTS = range(1, 129)
MERGE_COUNTS = (16, 64, 256, 1024, 4096, 16384)
MATRIX_CAPACITIES = tuple(f"C{n}" for n in (*SINGLE_COUNTS, *MATRIX_COUNTS[5:]))
MERGE_MATRIX_CAPACITIES = tuple(f"C{n}" for n in MERGE_COUNTS)
KEY_DIGEST = re.compile(r"[0-9a-f]{64}")
REPEAT_FLAG = re.compile(r"(?<![A-Za-z0-9_-])--repeat(?![A-Za-z0-9])")
FORBIDDEN_PROVER_FLAG = re.compile(
    r"(?<![A-Za-z0-9_-])--(?:synthetic|skip[-_]l2)(?![A-Za-z0-9])"
)
CSV_FORMULA_PREFIXES = ("=", "+", "-", "@", "\t", "\r")


@dataclass(frozen=True)
class Scheme:
    key: str
    tier: str
    experimental: bool
    stateful: bool
    assumption: str
    backup_catastrophe_risk: str
    signing: str
    durability: str


# Fixed qualitative judgments. A bundle cannot override them.
SCHEMES = (
    Scheme(
        "slh-dsa-sha2-128s",
        "NIST_FINAL",
        False,
        False,
        "Hash only (SHA-256), FIPS 205",
        "LOW: no signing state",
        "Small memory footprint. Signing is slow because it needs many hash calls.",
        "Conservative hash-only assumption with a final standard. SHA-256 is costly "
        "inside hash-based proof systems, so aggregation depends on prover support.",
    ),
    Scheme(
        "leansphincs-160",
        "ETHEREUM_RESEARCH",
        False,
        False,
        "Hash only (Keccak-256)",
        "LOW: no signing state, but each key has a bounded signature budget",
        "Hash operations only, no floating point. Signing time on constrained devices "
        "needs its own measurement.",
        "Research draft, so parameters and encoding may change before any protocol "
        "adopts it.",
    ),
    Scheme(
        "falcon-512",
        "NIST_DRAFT",
        False,
        False,
        "NTRU lattices, draft FIPS 206 (FN-DSA)",
        "LOW: no signing state",
        "Hard: Gaussian sampling uses floating-point arithmetic and is sensitive to "
        "side channels.",
        "Small signatures help data-bound paths. The final standard may change the "
        "encoding and transform used by current implementations.",
    ),
    Scheme(
        "ml-dsa-65",
        "NIST_FINAL",
        False,
        False,
        "Module lattices, FIPS 204",
        "LOW: no signing state",
        "Integer arithmetic only. The large public key and signature burden displays, "
        "QR codes and transport.",
        "Final standard. Key and signature size raise data costs unless signatures "
        "are aggregated.",
    ),
    Scheme(
        "calendar-shrincs",
        "EXPERIMENTAL",
        True,
        True,
        "Hash only, stateful fast path with stateless fallback",
        "HIGH: a restored backup or cloned key can reuse a one-time leaf",
        "Fast signing needs a durable write before each signature, one writer per "
        "replica and a trustworthy clock. A restored device must quarantine its state.",
        "Experimental design with no standard. Do not rely on it as the only key of a "
        "long-lived account.",
    ),
    Scheme(
        "lean-xmss-poseidon2",
        "ETHEREUM_RESEARCH",
        False,
        True,
        "Hash only (Poseidon2), stateful XMSS with H=32",
        "HIGH: a restored backup or cloned key can reuse a one-time leaf",
        "Needs a leaf index that is durably stored and never reused. Key generation "
        "and restore need their own evaluation on mobile and hardware signers.",
        "Designed to be cheap to prove, in line with hash-based aggregation research "
        "such as leanVM. Relies on Poseidon2, which has had less study than SHA-256 "
        "or Keccak.",
    ),
)
SCHEME_KEYS = tuple(scheme.key for scheme in SCHEMES)
SIGNING_PATH_SCHEME = "calendar-shrincs"

GAS_METRICS = ("exec_gas", "tx_gas_eip7623", "wire_bytes", "runtime_bytes")
STARK_METRICS = ("exec_gas", "tx_gas_eip7623", "proof_bytes", "wire_bytes", "runtime_bytes")
PROVER_METRICS = ("prover_median_s", "peak_rss_mb")

DIRECT_CONTEXT = ("fork", "source")
STARK_CONTEXT = ("fork", "source", "soundness_bits", "signature_verification")
PROVER_CONTEXT = (
    "source",
    "soundness_bits",
    "signature_verification",
    "distinct_keys",
    "runs",
    "hardware",
)
CHAIN_METRICS = ("exec_gas", "wire_bytes")
CHAIN_CONTEXT = (
    "path",
    "capacity",
    "chain_id",
    "tx_hash",
    "fork",
    "tx_gas_eip7623",
    "rpc_receipt",
    "source",
)

MATRIX_FLAGS = ("synthetic", "repeat", "fixture_mode", "command")
EXECUTIVE_FIELDS = {
    DIRECT_CONTEXT: (*MATRIX_FLAGS, "calldata_bytes", "sign_ms", "verify_ms"),
    STARK_CONTEXT: (
        *MATRIX_FLAGS,
        "calldata_bytes",
        "minimum_gas_limit",
        "n",
        "verifier",
        "profile",
    ),
    PROVER_CONTEXT: (*MATRIX_FLAGS, "pubkey_digests", "proof_bytes", "soundness_model"),
}
INTEGER_FIELDS = frozenset(
    STARK_METRICS
    + ("distinct_keys", "runs", "chain_id", "calldata_bytes", "minimum_gas_limit", "n")
)
REAL_FIELDS = frozenset(PROVER_METRICS + ("soundness_bits", "sign_ms", "verify_ms"))
TEXT_FIELDS = frozenset(("source", "hardware", "profile"))
TX_HASH = re.compile(r"0x[0-9a-fA-F]{64}")
HEX_QUANTITY = re.compile(r"0x[0-9a-fA-F]{1,16}")


class BundleError(Exception):
    """The bundle cannot be parsed or does not pass validation."""


# ---------------------------------------------------------------- loading


def _unique_object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError(f"duplicate JSON key {key!r}")
        result[key] = value
    return result


def _reject_constant(name):
    raise ValueError(f"non-finite number {name} is not allowed")


def load_bundle(path: Path, max_bytes=MAX_BUNDLE_BYTES):
    """Parse a bundle. Raises OSError for I/O and BundleError for bad JSON."""
    with open(path, "rb") as handle:
        raw = handle.read(max_bytes + 1)
    if len(raw) > max_bytes:
        raise BundleError(f"bundle exceeds {max_bytes} bytes")
    try:
        return json.loads(
            raw.decode("utf-8"),
            object_pairs_hook=_unique_object,
            parse_constant=_reject_constant,
        )
    except (ValueError, RecursionError) as error:
        raise BundleError(f"malformed bundle: {error}") from error


# ---------------------------------------------------------------- validation


def _check_value(name, value, where, errors):
    """Check the type and range of one non-null field."""
    if name in INTEGER_FIELDS:
        if type(value) is not int or not 0 < value <= MAX_NUMBER:
            errors.append(f"{where}.{name}: must be a positive integer")
    elif name in REAL_FIELDS:
        limit = MAX_SOUNDNESS_BITS if name == "soundness_bits" else MAX_NUMBER
        # The range test also rejects NaN and infinity.
        if type(value) not in (int, float) or not 0 < value <= limit:
            errors.append(f"{where}.{name}: must be a positive number no larger than {limit}")
    elif name in TEXT_FIELDS:
        if (
            not isinstance(value, str)
            or not value.strip()
            or len(value) > MAX_TEXT
            or not value.isprintable()
        ):
            errors.append(f"{where}.{name}: must be one line of 1 to {MAX_TEXT} characters")
    elif name == "fork":
        if value not in FORKS:
            errors.append(f"{where}.fork: must be one of {', '.join(FORKS)}")
    elif name == "signature_verification" and value not in ("in_proof", "external"):
        errors.append(f"{where}.signature_verification: must be in_proof or external")
    elif name == "verifier" and value not in (SINGLE_L2, MERGE_L2):
        errors.append(f"{where}.verifier: must be {SINGLE_L2} or {MERGE_L2}")
    elif name == "soundness_model" and value != "johnson":
        errors.append(f"{where}.soundness_model: must be johnson or null")
    elif name in ("repeat", "synthetic") and type(value) is not bool:
        errors.append(f"{where}.{name}: must be a boolean")
    elif name == "fixture_mode" and value not in ("distinct_keys", "repeated_witness"):
        errors.append(
            f"{where}.fixture_mode: must be distinct_keys or repeated_witness"
        )
    elif name == "command" and (
        not isinstance(value, list)
        or not value
        or not all(isinstance(arg, str) and arg.isprintable() for arg in value)
        or not value[0].strip()
    ):
        errors.append(f"{where}.command: must be a non-empty argv of printable strings")
    elif name == "pubkey_digests" and (
        not isinstance(value, list)
        or not all(isinstance(key, str) and KEY_DIGEST.fullmatch(key) for key in value)
    ):
        errors.append(
            f"{where}.pubkey_digests: must be a list of lowercase SHA-256 digests"
        )


def _check_receipt(receipt, where, scheme_key, context, metrics, aggregated, errors):
    """Check field presence, nullability and types. Return True if well formed."""
    if not isinstance(receipt, dict):
        errors.append(f"{where}: must be an object or null")
        return False
    before = len(errors)
    required = set(context) | set(metrics)
    if scheme_key == SIGNING_PATH_SCHEME:
        required.add("signing_path")
    for name in sorted(required - set(receipt)):
        errors.append(f"{where}: missing required boundary field '{name}'")
    optional = EXECUTIVE_FIELDS.get(context, ())
    for name in sorted(set(receipt) - required - set(optional)):
        errors.append(f"{where}: unknown field '{name}'")
    for name in context:
        if name in receipt and name != "capacity":
            if receipt[name] is None:
                if name == "soundness_bits" and (
                    receipt.get("n") is not None
                    or (
                        isinstance(receipt.get("pubkey_digests"), list)
                        and len(receipt["pubkey_digests"]) > 0
                    )
                ):
                    continue
                errors.append(f"{where}.{name}: accounting boundary must not be null")
            else:
                _check_value(name, receipt[name], where, errors)
    for name in (*metrics, *optional):
        if receipt.get(name) is not None:
            _check_value(name, receipt[name], where, errors)
    if "signing_path" in required and "signing_path" in receipt:
        allowed = ("fast", "fallback", "mixed") if aggregated else ("fast", "fallback")
        if receipt["signing_path"] not in allowed:
            errors.append(f"{where}.signing_path: must be one of {', '.join(allowed)}")
    return len(errors) == before


def _check_gas(receipt, where, errors):
    exec_gas = receipt.get("exec_gas")
    tx_gas = receipt.get("tx_gas_eip7623")
    if tx_gas is None:
        return
    if tx_gas < INTRINSIC_GAS:
        errors.append(f"{where}.tx_gas_eip7623: below the {INTRINSIC_GAS} intrinsic gas")
    elif exec_gas is not None and exec_gas + INTRINSIC_GAS > tx_gas:
        errors.append(f"{where}: tx_gas_eip7623 is smaller than exec_gas plus intrinsic gas")


def _check_sizes(receipt, where, errors):
    proof_bytes = receipt.get("proof_bytes")
    wire_bytes = receipt.get("wire_bytes")
    calldata = receipt.get("calldata_bytes")
    if calldata is not None:
        if wire_bytes is not None and calldata >= wire_bytes:
            errors.append(f"{where}: signed RLP must exceed calldata_bytes")
        if proof_bytes is not None and calldata < proof_bytes:
            errors.append(f"{where}: calldata_bytes cannot be smaller than proof_bytes")
    if proof_bytes is not None and wire_bytes is not None and proof_bytes >= wire_bytes:
        errors.append(
            f"{where}: wire_bytes must exceed proof_bytes "
            "(wire_bytes is the full signed transaction, not the raw proof payload)"
        )


def _has_non_finite(value) -> bool:
    if isinstance(value, float):
        return not math.isfinite(value)
    if isinstance(value, dict):
        return any(_has_non_finite(item) for item in value.values())
    if isinstance(value, list):
        return any(_has_non_finite(item) for item in value)
    return False


def _check_cell(receipt, where, scheme_key, context, metrics, aggregated, errors):
    """Check one direct, STARK or prover cell."""
    if receipt is None:
        return False
    if not _check_receipt(receipt, where, scheme_key, context, metrics, aggregated, errors):
        return False
    measurements = (
        *metrics,
        "calldata_bytes",
        "sign_ms",
        "verify_ms",
        "minimum_gas_limit",
    )
    if context == PROVER_CONTEXT:
        measurements += ("proof_bytes",)
    if all(receipt.get(name) is None for name in measurements):
        errors.append(f"{where}: receipt has no measured value; use null for the cell")
    _check_gas(receipt, where, errors)
    _check_sizes(receipt, where, errors)
    limit = receipt.get("minimum_gas_limit")
    if limit is not None and limit < (receipt.get("tx_gas_eip7623") or INTRINSIC_GAS):
        errors.append(f"{where}: minimum_gas_limit is below charged or intrinsic gas")
    return True


def _check_capacity_map(
    section, where, scheme_key, context, metrics, errors, *, merge=False
):
    if section is None:
        return
    if not isinstance(section, dict):
        errors.append(f"{where}: must be an object keyed by capacity or null")
        return
    for capacity, receipt in sorted(section.items()):
        cell = f"{where}.{capacity}"
        # A non-sweep capacity is useful as measured evidence for the exact maximum.
        eligible = MERGE_MATRIX_CAPACITIES if merge else MATRIX_CAPACITIES
        if capacity not in eligible or (
            not merge and capacity not in ("C1", "C2", *CAPACITIES) and receipt is None
        ):
            errors.append(f"{where}: unknown capacity '{capacity}'")
            continue
        if not _check_cell(receipt, cell, scheme_key, context, metrics, True, errors):
            continue
        n = int(capacity[1:])
        if context == STARK_CONTEXT:
            verifier = receipt.get("verifier")
            actual_n = receipt.get("n")
            if (
                (actual_n is None) != (verifier is None)
                or (
                    actual_n is not None
                    and (
                        actual_n != n
                        or n
                        not in (
                            SINGLE_COUNTS if verifier == SINGLE_L2 else MERGE_COUNTS
                        )
                    )
                )
                or (merge and verifier != MERGE_L2)
            ):
                errors.append(
                    f"{cell}: n and verifier must identify this exact supported count"
                )
        keys = receipt.get("distinct_keys")
        if type(keys) is int:
            if keys > n:
                errors.append(f"{cell}.distinct_keys: exceeds capacity {capacity}")
            median_s = receipt.get("prover_median_s")
            if median_s is not None:
                try:
                    rate = keys * 3600 / median_s
                except OverflowError:
                    rate = math.inf
                if not math.isfinite(rate):
                    errors.append(
                        f"{cell}.prover_median_s: too small to compute a finite throughput"
                    )


def _check_chain_receipt(receipt, where, scheme_key, seen_hashes, errors):
    if not isinstance(receipt, dict):
        errors.append(f"{where}: must be an object")
        return
    aggregated = receipt.get("path") == "stark_l2"
    if not _check_receipt(
        receipt, where, scheme_key, CHAIN_CONTEXT, CHAIN_METRICS, aggregated, errors
    ):
        return

    path, capacity = receipt["path"], receipt["capacity"]
    if path not in CHAIN_PATHS:
        errors.append(f"{where}.path: must be one of {', '.join(CHAIN_PATHS)}")
    elif path == "stark_l2" and capacity not in CAPACITIES:
        errors.append(f"{where}.capacity: stark_l2 needs one of {', '.join(CAPACITIES)}")
    elif path in DIRECT_PATHS and capacity is not None:
        errors.append(f"{where}.capacity: must be null for {path}")

    if receipt["chain_id"] in LOCAL_CHAIN_IDS:
        errors.append(f"{where}.chain_id: local development chains are not receipts")

    tx_hash = receipt["tx_hash"]
    if not isinstance(tx_hash, str) or not TX_HASH.fullmatch(tx_hash):
        errors.append(f"{where}.tx_hash: must be 0x followed by 64 hex digits")
        return
    if len(set(tx_hash[2:].lower())) == 1:
        errors.append(f"{where}.tx_hash: placeholder hash")
    if tx_hash.lower() in seen_hashes:
        errors.append(f"{where}.tx_hash: already used by {seen_hashes[tx_hash.lower()]}")
    seen_hashes.setdefault(tx_hash.lower(), where)

    _check_gas(receipt, where, errors)
    if receipt["fork"] == "osaka" and receipt["tx_gas_eip7623"] > OSAKA_TX_GAS_CAP:
        errors.append(f"{where}: an included Osaka transaction cannot exceed the EIP-7825 cap")

    rpc = receipt["rpc_receipt"]
    if not isinstance(rpc, dict):
        errors.append(f"{where}.rpc_receipt: must be the eth_getTransactionReceipt result")
        return
    if _has_non_finite(rpc):
        errors.append(f"{where}.rpc_receipt: non-finite number is not allowed")
    rpc_hash = rpc.get("transactionHash")
    if not isinstance(rpc_hash, str) or rpc_hash.lower() != tx_hash.lower():
        errors.append(f"{where}.rpc_receipt.transactionHash: does not match tx_hash")
    gas_used = rpc.get("gasUsed")
    if (
        not isinstance(gas_used, str)
        or not HEX_QUANTITY.fullmatch(gas_used)
        or int(gas_used, 16) != receipt["tx_gas_eip7623"]
    ):
        errors.append(f"{where}.rpc_receipt.gasUsed: does not match tx_gas_eip7623")
    if rpc.get("status") != "0x1":
        errors.append(f"{where}.rpc_receipt.status: transaction did not succeed")


def validate_bundle(bundle) -> list:
    """Return every problem found. An empty list means the bundle is valid."""
    errors: list = []
    if not isinstance(bundle, dict):
        return ["bundle: must be a JSON object"]
    expected = {"schema", "release", "schemes"}
    for name in sorted(expected - set(bundle)):
        errors.append(f"bundle: missing '{name}'")
    for name in sorted(set(bundle) - expected):
        errors.append(f"bundle: unknown field '{name}'")
    if "schema" in bundle and bundle["schema"] != SCHEMA:
        errors.append(f"bundle.schema: must be {SCHEMA}")
    if "release" in bundle and bundle["release"] != RELEASE:
        errors.append(f"bundle.release: must be {RELEASE}")

    schemes = bundle.get("schemes")
    if not isinstance(schemes, dict):
        errors.append("bundle.schemes: must be an object")
        return errors
    for name in sorted(set(schemes) - set(SCHEME_KEYS)):
        errors.append(f"schemes: unknown scheme '{name}'")

    seen_hashes: dict = {}
    sections = DIRECT_PATHS + (
        "stark_l2",
        "merge_tree_l2",
        "offchain_prover_distinct_keys",
        "testnet_receipts",
    )
    for scheme in SCHEMES:
        key = scheme.key
        entry = schemes.get(key)
        if not isinstance(entry, dict):
            errors.append(f"schemes: required scheme '{key}' is missing or not an object")
            continue
        for name in sorted(set(entry) - set(sections) - {"experimental", "stateful"}):
            errors.append(f"{key}: unknown field '{name}'")
        for flag in ("experimental", "stateful"):
            wanted = getattr(scheme, flag)
            if entry.get(flag) is not wanted:
                errors.append(f"{key}.{flag}: must be {json.dumps(wanted)}")
        for path in DIRECT_PATHS:
            _check_cell(
                entry.get(path),
                f"{key}.{path}",
                key,
                DIRECT_CONTEXT,
                GAS_METRICS,
                False,
                errors,
            )
        _check_capacity_map(
            entry.get("stark_l2"), f"{key}.stark_l2", key, STARK_CONTEXT, STARK_METRICS, errors
        )
        _check_capacity_map(
            entry.get("merge_tree_l2"),
            f"{key}.merge_tree_l2",
            key,
            STARK_CONTEXT,
            STARK_METRICS,
            errors,
            merge=True,
        )
        _check_capacity_map(
            entry.get("offchain_prover_distinct_keys"),
            f"{key}.offchain_prover_distinct_keys",
            key,
            PROVER_CONTEXT,
            PROVER_METRICS,
            errors,
        )
        receipts = entry.get("testnet_receipts")
        if receipts is None:
            continue
        if not isinstance(receipts, list):
            errors.append(f"{key}.testnet_receipts: must be a list or null")
            continue
        for index, receipt in enumerate(receipts):
            where = f"{key}.testnet_receipts[{index}]"
            _check_chain_receipt(receipt, where, key, seen_hashes, errors)
    return errors


# ---------------------------------------------------------------- derived metrics


def osaka_headroom_gas(tx_gas, fork="osaka"):
    """Return (headroom, None), (None, reason) or (None, None) when unmeasured."""
    if tx_gas is None:
        return None, None
    if fork != "osaka":
        return None, f"fork is {fork}"
    return OSAKA_TX_GAS_CAP - tx_gas, None


def txpool_128kib_ok(wire_bytes):
    return None if wire_bytes is None else wire_bytes <= TXPOOL_LIMIT_BYTES


def _aggregate_blockers(receipt):
    """All reasons an aggregate receipt cannot be compared per signature."""
    reasons = []
    if receipt["signature_verification"] != "in_proof":
        reasons.append("signatures checked outside the proof")
    if receipt["soundness_bits"] is None:
        reasons.append("soundness is unmeasured")
    elif receipt["soundness_bits"] < MIN_COMPARABLE_SOUNDNESS_BITS:
        reasons.append(f"soundness below {MIN_COMPARABLE_SOUNDNESS_BITS} bits")
    return reasons


def break_even_signers_vs_1sig(direct, stark, metric="tx_gas_eip7623"):
    """Smallest t where t one-signature transactions cost more than one proof.

    Returns (t, None), (None, reason) when the receipts cannot be compared, or
    (None, None) when an input is missing.
    """
    if not direct or not stark:
        return None, None
    single, proof = direct.get(metric), stark.get(metric)
    if single is None or proof is None:
        return None, None
    reasons = []
    if direct["fork"] != stark["fork"]:
        reasons.append("fork differs")
    if direct.get("signing_path") != stark.get("signing_path"):
        reasons.append("signing path differs")
    reasons.extend(_aggregate_blockers(stark))
    if reasons:
        return None, "; ".join(reasons)
    return proof // single + 1, None


def prover_throughput_sigs_per_hour(prover):
    """Return (value, None), (None, reason) or (None, None) like break-even."""
    if not prover or prover.get("prover_median_s") is None:
        return None, None
    reasons = _aggregate_blockers(prover)
    if reasons:
        return None, "; ".join(reasons)
    return prover["distinct_keys"] * 3600 / prover["prover_median_s"], None


# ---------------------------------------------------------------- rendering


def _number(value):
    if value is None:
        return UNMEASURED
    return f"{value:,}" if type(value) is int else repr(value)


def _text(value):
    """Escape a bundle string so it cannot change the Markdown structure."""
    value = value.replace("&", "&amp;")
    for char in "<>|`*_[]\\~":
        value = value.replace(char, f"&#{ord(char)};")
    return value


def _headroom(tx_gas, fork):
    headroom, reason = osaka_headroom_gas(tx_gas, fork)
    if reason:
        return f"NOT_COMPARABLE: {reason}"
    if headroom is None:
        return UNMEASURED
    return f"{headroom:,}" if headroom >= 0 else f"**{headroom:,} (OVER CAP)**"


def _txpool(wire_bytes):
    ok = txpool_128kib_ok(wire_bytes)
    if ok is None:
        return UNMEASURED
    return "yes" if ok else "**NO**"


def _signing_path(scheme_key, receipt):
    if scheme_key != SIGNING_PATH_SCHEME:
        return NOT_APPLICABLE
    return receipt.get("signing_path", UNMEASURED)


def _label(scheme):
    badges = ""
    if scheme.experimental:
        badges += " **EXPERIMENTAL**"
    if scheme.stateful:
        badges += " **STATEFUL**"
    return f"`{scheme.key}`{badges}"


def _capacity_label(capacity):
    kind = "merge" if capacity in MERGE_CAPACITIES else "single L2"
    return f"{capacity} ({kind})"


def _table(headers, rows):
    lines = ["| " + " | ".join(headers) + " |", "|" + " --- |" * len(headers)]
    lines.extend("| " + " | ".join(row) + " |" for row in rows)
    return lines


def _flag_rows():
    return [
        [
            _label(s),
            s.tier,
            f"`experimental: {json.dumps(s.experimental)}`",
            "stateful" if s.stateful else "stateless",
            s.backup_catastrophe_risk,
            s.assumption,
        ]
        for s in SCHEMES
    ]


def _direct_rows(entries):
    rows = []
    for scheme in SCHEMES:
        for path, title in zip(DIRECT_PATHS, ("1-sig", "2-sig")):
            receipt = entries[scheme.key].get(path) or {}
            fork = receipt.get("fork")
            tx_gas, wire = receipt.get("tx_gas_eip7623"), receipt.get("wire_bytes")
            rows.append(
                [
                    _label(scheme),
                    title,
                    _signing_path(scheme.key, receipt),
                    fork or UNMEASURED,
                    _number(receipt.get("exec_gas")),
                    _number(tx_gas),
                    _number(wire),
                    _number(receipt.get("runtime_bytes")),
                    _headroom(tx_gas, fork),
                    _txpool(wire),
                ]
            )
    return rows


def _stark_rows(entries):
    rows = []
    for scheme in SCHEMES:
        direct = entries[scheme.key].get("direct_1sig")
        section = entries[scheme.key].get("stark_l2") or {}
        for capacity in CAPACITIES:
            receipt = section.get(capacity) or {}
            fork = receipt.get("fork")
            tx_gas, wire = receipt.get("tx_gas_eip7623"), receipt.get("wire_bytes")
            signers, reason = break_even_signers_vs_1sig(direct, receipt)
            if reason:
                crossover = f"NOT_COMPARABLE: {reason}"
            elif signers is None:
                crossover = UNMEASURED
            else:
                above = " (above capacity)" if signers > int(capacity[1:]) else ""
                crossover = f"{signers:,}{above}"
            rows.append(
                [
                    _label(scheme),
                    _capacity_label(capacity),
                    _signing_path(scheme.key, receipt),
                    receipt.get("signature_verification", UNMEASURED),
                    fork or UNMEASURED,
                    _number(receipt.get("exec_gas")),
                    _number(tx_gas),
                    _number(receipt.get("proof_bytes")),
                    _number(wire),
                    _number(receipt.get("runtime_bytes")),
                    _number(receipt.get("soundness_bits")),
                    _headroom(tx_gas, fork),
                    _txpool(wire),
                    crossover,
                ]
            )
    return rows


def _prover_rows(entries):
    rows = []
    for scheme in SCHEMES:
        section = entries[scheme.key].get("offchain_prover_distinct_keys") or {}
        for capacity in CAPACITIES:
            receipt = section.get(capacity) or {}
            throughput, reason = prover_throughput_sigs_per_hour(receipt)
            if reason:
                rate = f"NOT_COMPARABLE: {reason}"
            else:
                rate = UNMEASURED if throughput is None else f"{throughput:,.2f}"
            rows.append(
                [
                    _label(scheme),
                    _capacity_label(capacity),
                    _signing_path(scheme.key, receipt),
                    receipt.get("signature_verification", UNMEASURED),
                    _number(receipt.get("distinct_keys")),
                    _number(receipt.get("runs")),
                    _number(receipt.get("prover_median_s")),
                    _number(receipt.get("peak_rss_mb")),
                    _number(receipt.get("soundness_bits")),
                    rate,
                ]
            )
    return rows


def _chain_order(receipt):
    capacity = receipt["capacity"]
    return (
        CHAIN_PATHS.index(receipt["path"]),
        CAPACITIES.index(capacity) if capacity else -1,
        receipt["chain_id"],
        receipt["tx_hash"].lower(),
    )


def _chain_receipts(entry):
    return sorted(entry.get("testnet_receipts") or [], key=_chain_order)


def _chain_title(receipt):
    if receipt["path"] == "stark_l2":
        return _capacity_label(receipt["capacity"])
    return "1-sig" if receipt["path"] == "direct_1sig" else "2-sig"


def _chain_rows(entries):
    rows = []
    for scheme in SCHEMES:
        receipts = _chain_receipts(entries[scheme.key])
        if not receipts:
            missing = [UNMEASURED] * 10
            missing[1] = _signing_path(scheme.key, {})
            rows.append([_label(scheme)] + missing)
        for receipt in receipts:
            tx_gas, wire = receipt["tx_gas_eip7623"], receipt["wire_bytes"]
            rows.append(
                [
                    _label(scheme),
                    _chain_title(receipt),
                    _signing_path(scheme.key, receipt),
                    str(receipt["chain_id"]),
                    receipt["fork"],
                    f"`{receipt['tx_hash'].lower()}`",
                    _number(receipt["exec_gas"]),
                    _number(tx_gas),
                    _number(wire),
                    _headroom(tx_gas, receipt["fork"]),
                    _txpool(wire),
                ]
            )
    return rows


def _source_rows(entries):
    rows = []
    for scheme in SCHEMES:
        entry = entries[scheme.key]
        for path in DIRECT_PATHS:
            if entry.get(path):
                rows.append([_label(scheme), path, _text(entry[path]["source"]), NOT_APPLICABLE])
        for section_name in ("stark_l2", "offchain_prover_distinct_keys"):
            section = entry.get(section_name) or {}
            for capacity in CAPACITIES:
                receipt = section.get(capacity)
                if receipt:
                    rows.append(
                        [
                            _label(scheme),
                            f"{section_name}.{capacity}",
                            _text(receipt["source"]),
                            _text(receipt["hardware"]) if "hardware" in receipt else NOT_APPLICABLE,
                        ]
                    )
        for receipt in _chain_receipts(entry):
            rows.append(
                [
                    _label(scheme),
                    f"testnet_receipts {_chain_title(receipt)}",
                    _text(receipt["source"]),
                    NOT_APPLICABLE,
                ]
            )
    return rows


def bundle_digest(bundle) -> str:
    canonical = json.dumps(bundle, sort_keys=True, separators=(",", ":"), allow_nan=False)
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def render_dossier(bundle) -> str:
    """Render Markdown. The same bundle content always yields the same bytes."""
    errors = validate_bundle(bundle)
    if errors:
        raise BundleError("\n".join(errors))
    entries = bundle["schemes"]
    lines = [
        f"# Post-quantum signature selection dossier (`{RELEASE}`)",
        "",
        "> Unaudited research comparison. Do not use it to protect real funds.",
        "> This file is generated by `scripts/render_pq_selection_dossier.py`. Do not edit it by hand.",
        "",
        f"Input bundle SHA-256 (canonical JSON): `{bundle_digest(bundle)}`",
        "",
        (
            f"- `{UNMEASURED}`: no receipt supplies the value. Nothing is estimated or copied "
            "from another cell."
        ),
        "- `NOT_COMPARABLE`: receipts exist, but their accounting boundaries do not match.",
        f"- `{NOT_APPLICABLE}`: the field does not apply.",
        "",
        "## Warnings",
        "",
    ]
    for scheme in SCHEMES:
        if scheme.experimental:
            lines.append(
                f"- **EXPERIMENTAL** `{scheme.key}` (`experimental: true`): unaudited, "
                "non-standard design."
            )
        if scheme.stateful:
            lines.append(
                f"- **STATEFUL** `{scheme.key}`: restoring an old backup, cloning the key or "
                "losing a state write can reuse a one-time leaf and allow forgery."
            )

    lines += ["", "## 1. Scheme flags", ""]
    lines += _table(
        ["Scheme", "Tier", "Flag", "State", "backup_catastrophe_risk", "Assumption"],
        _flag_rows(),
    )

    lines += [
        "",
        "## 2. Signing feasibility and 2029+ durability",
        "",
        (
            "These notes are qualitative judgments, not measurements. EIP-8141, Hegotá, leanVM "
            "and state proofs are proposals or research. No gas figure in this dossier describes "
            "a future fork."
        ),
        "",
    ]
    lines += _table(
        ["Scheme", "Hardware and mobile signing", "2029+ durability"],
        [[_label(s), s.signing, s.durability] for s in SCHEMES],
    )

    lines += [
        "",
        "## 3. Direct verification",
        "",
        (
            f"`osaka_headroom_gas` is {OSAKA_TX_GAS_CAP:,} minus `tx_gas_eip7623` on Osaka "
            "receipts (`NOT_COMPARABLE` on Prague receipts). `wire_bytes` is the complete signed "
            "RLP transaction as sent to the transaction pool (envelope, ABI framing and "
            "signature payload), not bare signature bytes. `txpool_128kib_ok` checks "
            f"`wire_bytes` against {TXPOOL_LIMIT_BYTES:,}."
        ),
        "",
    ]
    lines += _table(
        [
            "Scheme",
            "Path",
            "Signing path",
            "fork",
            "exec_gas",
            "tx_gas_eip7623",
            "wire_bytes",
            "runtime_bytes",
            "osaka_headroom_gas",
            "txpool_128kib_ok",
        ],
        _direct_rows(entries),
    )

    lines += [
        "",
        "## 4. STARK-aggregated verification",
        "",
        (
            "`proof_bytes` is the bare serialized proof payload before ABI framing and transaction "
            "envelope; `wire_bytes` is the complete signed RLP transaction checked by "
            "`txpool_128kib_ok`. `break_even_signers_vs_1sig` is the smallest number of separate "
            "one-signature transactions whose total `tx_gas_eip7623` is greater than that of the "
            "proof. It needs the same fork and signing path, signatures checked in the proof and "
            f"at least {MIN_COMPARABLE_SOUNDNESS_BITS} soundness bits."
        ),
        "",
    ]
    lines += _table(
        [
            "Scheme",
            "Capacity",
            "Signing path",
            "signature_verification",
            "fork",
            "exec_gas",
            "tx_gas_eip7623",
            "proof_bytes",
            "wire_bytes",
            "runtime_bytes",
            "soundness_bits",
            "osaka_headroom_gas",
            "txpool_128kib_ok",
            "break_even_signers_vs_1sig",
        ],
        _stark_rows(entries),
    )

    lines += [
        "",
        "## 5. Off-chain prover, distinct keys",
        "",
        (
            "`prover_throughput_sigs_per_hour` is `distinct_keys` times 3,600 divided by "
            "`prover_median_s`. `peak_rss_mb` uses 1 MB = 1,000,000 bytes."
        ),
        "",
    ]
    lines += _table(
        [
            "Scheme",
            "Capacity",
            "Signing path",
            "signature_verification",
            "distinct_keys",
            "runs",
            "prover_median_s",
            "peak_rss_mb",
            "soundness_bits",
            "prover_throughput_sigs_per_hour",
        ],
        _prover_rows(entries),
    )

    lines += [
        "",
        "## 6. On-chain receipts",
        "",
        (
            "Each row agrees with the RPC receipt embedded in the bundle. That check is offline: "
            "confirm the transaction and chain with a node. `wire_bytes` is the complete signed "
            "RLP transaction. These rows never fill cells in the tables above."
        ),
        "",
    ]
    lines += _table(
        [
            "Scheme",
            "Path",
            "Signing path",
            "chain_id",
            "fork",
            "tx_hash",
            "exec_gas",
            "tx_gas_eip7623",
            "wire_bytes",
            "osaka_headroom_gas",
            "txpool_128kib_ok",
        ],
        _chain_rows(entries),
    )

    lines += ["", "## 7. Receipt sources", ""]
    sources = _source_rows(entries)
    if sources:
        lines += _table(["Scheme", "Cell", "Source", "Prover hardware"], sources)
    else:
        lines.append("No receipts supplied.")
    return "\n".join(lines) + "\n"


def template_bundle() -> dict:
    """A valid bundle with every cell empty."""
    return {
        "schema": SCHEMA,
        "release": RELEASE,
        "schemes": {
            scheme.key: {
                "experimental": scheme.experimental,
                "stateful": scheme.stateful,
                "direct_1sig": None,
                "direct_2sig": None,
                "stark_l2": {capacity: None for capacity in CAPACITIES},
                "offchain_prover_distinct_keys": {capacity: None for capacity in CAPACITIES},
                "testnet_receipts": None,
            }
            for scheme in SCHEMES
        },
    }


# ---------------------------------------------------------------- executive matrix


DIRECT_MATRIX_FIELDS = (
    ("Execution gas", "exec_gas"),
    ("EIP-7623 transaction gas", "tx_gas_eip7623"),
    ("Calldata bytes", "calldata_bytes"),
    ("Signed RLP bytes", "wire_bytes"),
    ("Signing time (ms, all signatures)", "sign_ms"),
    ("Verification time (ms, all signatures)", "verify_ms"),
    ("L1 USD per submitted transaction", "l1_usd"),
    ("L2 USD per submitted transaction", "l2_usd"),
)
STARK_MATRIX_FIELDS = DIRECT_MATRIX_FIELDS[:4] + (
    ("Minimum gas limit", "minimum_gas_limit"),
    ("Fits Osaka gas and signed RLP limits", "fits"),
    *DIRECT_MATRIX_FIELDS[-2:],
    ("Gas per represented transaction / signature", "gas_per_sig"),
    ("L1 USD per represented transaction / signature", "l1_per_sig"),
    ("L2 USD per represented transaction / signature", "l2_per_sig"),
    ("t*_gas (direct 1-sig transactions)", "gas_crossover"),
    ("t*_cd (direct 1-sig transactions)", "cd_crossover"),
    ("Signature verification scope", "signature_verification"),
    ("Reported proof soundness bits", "soundness_bits"),
    ("Capacity profile", "profile"),
)
PROVER_MATRIX_FIELDS = (
    ("CPU prove time (median wall-clock s)", "prover_median_s"),
    ("Peak RSS (MiB)", "rss_mib"),
    ("Serialized proof wire bytes", "proof_bytes"),
    ("Johnson soundness bits", "johnson_bits"),
    ("Johnson at least 128 bits", "johnson_128"),
    ("Distinct keys", "distinct_keys"),
    ("Runs", "runs"),
    ("Signature verification scope", "signature_verification"),
    ("Host", "hardware"),
    ("Signing path", "signing_path"),
    ("Source", "source"),
)
RECEIPT_MATRIX_FIELDS = (
    ("Fork", "fork"),
    ("Signing path", "signing_path"),
    ("Source", "source"),
)

# Encoding profiles in docs/pq-signature-comparison.md, section 1.
CUSTODY_PROFILES = {
    "slh-dsa-sha2-128s": (
        32,
        7856,
        "Small key QR, large signature export and slow hash-based signing",
        "Hash-based signer without floating point",
        "NIST FIPS 205 final",
        "EIP-8141 contract proof frame. Draft SLH-DSA protocol verifier (EIP-8562)",
        "SHA-256 profile has no Keccak-f acceleration",
    ),
    "leansphincs-160": (
        40,
        6772,
        "Small key QR, large signature export, shared per-key signing budget",
        "Hash-based signer without floating point",
        "EF leanSPHINCS draft",
        "leanSPHINCS is specified in the EIP-8141 Hegotá draft",
        "Keccak profile can use the proposed opcode",
    ),
    "falcon-512": (
        897,
        666,
        "Dense key QR, compact Round-3 padded signature",
        "Floating-point Gaussian sampling in the reference signer. High side-channel sensitivity",
        "NIST Round-3 padded profile. FN-DSA (FIPS 206) standardization underway",
        "EIP-8141 contract proof frame",
        "SHAKE256 can use the proposed opcode",
    ),
    "ml-dsa-65": (
        1952,
        3309,
        "Large key QR and signature export",
        "Integer rejection sampling. Hardware signers need side-channel protection",
        "NIST FIPS 204 final",
        "EIP-8141 contract proof frame for the ML-DSA-65 profile",
        "SHAKE can use the proposed opcode",
    ),
    "calendar-shrincs": (
        40,
        "2261 fast / 6834 fallback",
        "Small key QR. Fast path requires durable state and clock",
        "Hash-based signer without floating point. Restoring old state can reuse a leaf",
        "Experimental non-NIST prototype",
        "EIP-8141 contract proof frame",
        "Keccak profile can use the proposed opcode",
    ),
    "lean-xmss-poseidon2": (
        56,
        2524,
        "Small key QR. H=32 Goldilocks profile requires durable one-time state",
        "Hash-based signer without floating point. Restoring old state can reuse a key",
        "EF leanSig research. EIP-8310 draft stateful keystore",
        "leanVM aggregation research. EIP-8141 contract proof frame",
        "Poseidon2 profile needs its own acceleration",
    ),
}


def _require_distinct_evidence(receipt, where, n=None):
    command = receipt.get("command") or ()
    if (
        receipt.get("repeat")
        or receipt.get("synthetic")
        or receipt.get("fixture_mode") == "repeated_witness"
        or any(REPEAT_FLAG.search(arg) for arg in command)
    ):
        raise BundleError(
            f"{where}: executive matrix refuses synthetic or --repeat evidence"
        )
    if any(FORBIDDEN_PROVER_FLAG.search(arg) for arg in command):
        raise BundleError(
            f"{where}: executive matrix refuses --skip-l2 or --synthetic prover flags"
        )
    if n is None:
        return
    digests = receipt.get("pubkey_digests") or ()
    if len(digests) != n or len(set(digests)) != n or receipt["distinct_keys"] != n:
        raise BundleError(
            f"{where}: need {n} distinct pubkey_digests and matching key count"
        )
    if not command:
        raise BundleError(f"{where}: command is required alongside pubkey_digests")


def _matrix_receipts(entries):
    direct, stark, prover = {}, {}, {}
    for scheme in SCHEMES:
        key = scheme.key
        entry = entries[key]
        for n, path in enumerate(DIRECT_PATHS, 1):
            receipt = entry.get(path)
            if receipt:
                _require_distinct_evidence(receipt, f"{key}.{path}")
                direct[key, n] = receipt
        for section in ("stark_l2", "merge_tree_l2"):
            for capacity, receipt in (entry.get(section) or {}).items():
                if receipt is None:
                    continue
                where = f"{key}.{section}.{capacity}"
                _require_distinct_evidence(receipt, where)
                if receipt.get("n") is None:
                    continue
                slot = (key, receipt["verifier"], receipt["n"])
                if slot in stark:
                    raise BundleError(
                        f"{where}: duplicate evidence for verifier and count"
                    )
                stark[slot] = receipt
        for capacity, receipt in (
            entry.get("offchain_prover_distinct_keys") or {}
        ).items():
            if receipt:
                n = int(capacity[1:])
                _require_distinct_evidence(
                    receipt, f"{key}.offchain_prover_distinct_keys.{capacity}", n
                )
                prover[key, n] = receipt
    return direct, stark, prover


def _osaka_fits(receipt):
    if not receipt or receipt["fork"] != "osaka":
        return None
    gas = receipt.get("tx_gas_eip7623")
    limit = receipt.get("minimum_gas_limit")
    rlp_ok = txpool_128kib_ok(receipt.get("wire_bytes"))
    if (gas is not None and gas > OSAKA_TX_GAS_CAP) or rlp_ok is False:
        return False
    if limit is not None and limit > OSAKA_TX_GAS_CAP:
        return False
    return True if gas is not None and limit is not None and rlp_ok else None


def _measured_maximum(stark, scheme, verifier, counts):
    profile = None
    for n in reversed(counts):
        receipt = stark.get((scheme, verifier, n))
        if not receipt or receipt["signature_verification"] != "in_proof":
            return None
        boundary = receipt.get("profile"), receipt.get("signing_path")
        if profile is not None and (boundary[0] is None or boundary != profile):
            return None
        fits = _osaka_fits(receipt)
        if fits is None:
            return None
        if fits:
            return n
        profile = boundary
    return 0


def _priced_receipt(receipt, key, eth_usd, l1_gwei, l2_gwei):
    if not receipt:
        return {}
    result = dict(receipt)
    result["signing_path"] = _signing_path(key, receipt)
    gas = receipt.get("tx_gas_eip7623")
    for label, rate in (("l1_usd", l1_gwei), ("l2_usd", l2_gwei)):
        if gas is not None and eth_usd is not None and rate is not None:
            result[label] = (
                gas * Decimal(str(eth_usd)) * Decimal(str(rate)) / 1_000_000_000
            )
    return result


def _matrix_stark_row(receipt, direct, key, prices):
    result = _priced_receipt(receipt, key, *prices)
    fits = _osaka_fits(receipt)
    if fits is not None:
        result["fits"] = "YES" if fits else "NO"
    if receipt and receipt["signature_verification"] == "in_proof":
        for metric, normalized in (
            ("tx_gas_eip7623", "gas_per_sig"),
            ("l1_usd", "l1_per_sig"),
            ("l2_usd", "l2_per_sig"),
        ):
            if result.get(metric) is not None:
                result[normalized] = result[metric] / receipt["n"]
        result["gas_crossover"], _ = break_even_signers_vs_1sig(direct, receipt)
        result["cd_crossover"], _ = break_even_signers_vs_1sig(
            direct, receipt, "calldata_bytes"
        )
    return result


def _matrix_prover_row(receipt, key):
    if not receipt:
        return {}
    result = dict(receipt, signing_path=_signing_path(key, receipt))
    rss = receipt["peak_rss_mb"]
    if rss is not None:
        result["rss_mib"] = rss * 1_000_000 / (1024 * 1024)
    bits = receipt["soundness_bits"]
    if receipt.get("soundness_model") == "johnson" and bits is not None:
        result["johnson_bits"] = bits
        result["johnson_128"] = "YES" if bits >= 128 else "NO"
    return result


def _matrix_rows(bundle, prices):
    """Build lossless cells for both formats. Only None means evidence is pending."""
    direct, stark, prover = _matrix_receipts(bundle["schemes"])
    rows = []

    def add(section, workload, fields, values):
        for metric, name in fields:
            rows.append(
                (section, workload, metric, *(value.get(name) for value in values))
            )

    for n in (1, 2):
        values = [
            _priced_receipt(direct.get((s.key, n)), s.key, *prices) for s in SCHEMES
        ]
        add(
            "Direct on-chain (no STARK)",
            f"{n}-sig",
            DIRECT_MATRIX_FIELDS + RECEIPT_MATRIX_FIELDS,
            values,
        )

    maxima = {}
    for verifier, label, sweep, counts in (
        (SINGLE_L2, "Fp4 Single-Statement L2", MATRIX_COUNTS[:5], SINGLE_COUNTS),
        (MERGE_L2, "MergeTreeL2Verifier", MATRIX_COUNTS[5:], MERGE_COUNTS),
    ):
        for n in sweep:
            values = [
                _matrix_stark_row(
                    stark.get((s.key, verifier, n)),
                    direct.get((s.key, 1)),
                    s.key,
                    prices,
                )
                for s in SCHEMES
            ]
            add(label, f"N = {n}", STARK_MATRIX_FIELDS + RECEIPT_MATRIX_FIELDS, values)

        boundary = []
        maxima[verifier] = {}
        for scheme in SCHEMES:
            key = scheme.key
            n = _measured_maximum(stark, key, verifier, counts)
            maxima[verifier][key] = n
            receipt = stark.get((key, verifier, n), {})
            boundary.append(
                {
                    "count": n,
                    "gas": receipt.get("tx_gas_eip7623") if n != 0 else NOT_APPLICABLE,
                    "rlp": receipt.get("wire_bytes") if n != 0 else NOT_APPLICABLE,
                }
            )
        add(
            label,
            "Exact Osaka maximum",
            (
                ("Transactions / signatures in one proof transaction", "count"),
                ("EIP-7623 gas at maximum", "gas"),
                ("Signed RLP bytes at maximum", "rlp"),
            ),
            boundary,
        )

    overall = []
    for key in SCHEME_KEYS:
        single, merge = maxima[SINGLE_L2][key], maxima[MERGE_L2][key]
        if merge is not None and merge >= SINGLE_COUNTS[-1]:
            n = merge
        elif single is not None and merge is not None:
            n = max(single, merge)
        else:
            n = None
        overall.append(n)
    rows.append(
        (
            "Capacity",
            "Exact Osaka maximum",
            "Transactions / signatures in one proof transaction",
            *overall,
        )
    )

    for n in MATRIX_COUNTS:
        add(
            "Off-chain CPU prover",
            f"N = {n}",
            PROVER_MATRIX_FIELDS,
            [_matrix_prover_row(prover.get((key, n)), key) for key in SCHEME_KEYS],
        )

    custody_metrics = (
        "Custody state",
        "Public key bytes",
        "Signature bytes",
        "QR / hardware wallet",
        "Floating-point / side-channel risk",
        "NIST / EF standardization",
        "Hegotá / EIP-8141 alignment",
        "EIP-8563 alignment",
    )
    profiles = [
        (
            "STATEFUL: " + s.backup_catastrophe_risk if s.stateful else "STATELESS",
            *CUSTODY_PROFILES[s.key],
        )
        for s in SCHEMES
    ]
    for metric, values in zip(custody_metrics, zip(*profiles)):
        rows.append(("2029+ custody", "Encoding and deployment", metric, *values))
    for metric, price in zip(("ETH/USD", "L1 gwei", "L2 gwei"), prices):
        rows.append(
            ("USD pricing scenario", "Inputs", metric, *([price] * len(SCHEMES)))
        )
    return rows


MATRIX_HEADERS = ("Axis", "Workload", "Metric", *SCHEME_KEYS)


def _matrix_value(value):
    if value is None:
        return PENDING
    if isinstance(value, Decimal):
        return format(value.normalize(), "f")
    return value


def _matrix_markdown(rows, digest):
    lines = [
        f"# Post-quantum executive decision matrix (`{RELEASE}`)",
        "",
        f"Input bundle SHA-256 (canonical JSON) `{digest}`",
        "",
        (
            "- **PENDING** means there is no eligible evidence for that cell. A measured **NO** "
            "records a failed threshold."
        ),
        (
            "- Each STARK signature represents one wallet transaction. Per-signature gas and USD "
            "require in-proof signature verification. L1 and L2 costs use the supplied gas-price "
            "scenarios and exclude separate rollup data fees."
        ),
        (
            "- Exact maxima use the highest measured fit under Osaka (16,777,216 gas and 131,072 "
            "signed RLP bytes). Every greater supported count must be ruled out. Single-Statement "
            "covers actual N=1 through 128. MergeTree covers full depths 2 through 7. A maximum of "
            "zero means all supported counts were ruled out."
        ),
        (
            "- Break-even holds each measured proof fixed. Each threshold is the first number of "
            "separate direct 1-sig transactions that strictly exceeds its gas or calldata. "
            "If the threshold exceeds the proof's N, the proof does not break even at that N. "
            "Comparison requires the same fork and signing path, in-proof verification and "
            f"at least {MIN_COMPARABLE_SOUNDNESS_BITS} supplied soundness bits."
        ),
        (
            "- Johnson bits are supplied proof soundness metadata. The 128-bit flag applies "
            "to that reported bound."
        ),
        (
            "- Custody encodings follow the repository's scheme comparison. Roadmap alignment is "
            "qualitative and depends on the proposal and implementation. "
            "[Hegotá](https://ethereum.org/roadmap/hegota/) · "
            "[EIP-8141](https://eips.ethereum.org/EIPS/eip-8141) · "
            "[EIP-8563 draft](https://github.com/ethereum/EIPs/pull/12961) · "
            "[NIST PQC](https://csrc.nist.gov/projects/post-quantum-cryptography)"
        ),
        "",
    ]
    lines += _table(
        MATRIX_HEADERS,
        [[_text(str(_matrix_value(cell))) for cell in row] for row in rows],
    )
    return "\n".join(lines) + "\n"


def _csv_cell(value):
    value = _matrix_value(value)
    if isinstance(value, str):
        stripped = value.lstrip()
        leading = value[: len(value) - len(stripped)]
        if (
            stripped.startswith(CSV_FORMULA_PREFIXES)
            or "\t" in leading
            or "\r" in leading
        ):
            return "'" + value
    return value


def _matrix_csv(rows):
    output = io.StringIO(newline="")
    writer = csv.writer(output)
    writer.writerow(MATRIX_HEADERS)
    writer.writerows([_csv_cell(value) for value in row] for row in rows)
    return output.getvalue()


# ---------------------------------------------------------------- command line


def _price(value):
    try:
        number = float(value)
    except ValueError as error:
        raise argparse.ArgumentTypeError("price must be a positive number") from error
    if not 0 < number <= MAX_NUMBER:
        raise argparse.ArgumentTypeError(
            f"price must be finite, positive and at most {MAX_NUMBER}"
        )
    return number


def _parser():
    parser = argparse.ArgumentParser(
        description="Validate receipt bundles and render the PQ signature selection dossier."
    )
    commands = parser.add_subparsers(dest="command", required=True)
    validate = commands.add_parser("validate", help="check a bundle")
    validate.add_argument("bundle", type=Path)
    render = commands.add_parser("render", help="render or check the Markdown dossier")
    render.add_argument("bundle", type=Path)
    target = render.add_mutually_exclusive_group()
    target.add_argument("--out", type=Path, help="write the dossier")
    target.add_argument(
        "--check", type=Path, help="fail if this dossier is out of date"
    )
    render.add_argument(
        "--executive-matrix-md", type=Path, help="write executive matrix Markdown"
    )
    render.add_argument(
        "--executive-matrix-csv", type=Path, help="write executive matrix CSV"
    )
    render.add_argument(
        "--strict-complete",
        action="store_true",
        help="fail if any matrix cell is PENDING",
    )
    render.add_argument(
        "--eth-usd", type=_price, help="USD per ETH in the matrix scenario"
    )
    render.add_argument(
        "--l1-gwei", type=_price, help="L1 gas price for the matrix scenario"
    )
    render.add_argument(
        "--l2-gwei", type=_price, help="L2 gas price for the matrix scenario"
    )
    template = commands.add_parser("template", help="write an empty bundle")
    template.add_argument("--out", type=Path, required=True)
    return parser


def _write_atomic(path: Path, data: bytes, *, directory: int | None = None) -> None:
    """Write and rename a temporary sibling within the same open directory."""
    if directory is None:
        directory = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY)
        try:
            _write_atomic(path, data, directory=directory)
        finally:
            os.close(directory)
        return
    tmp_name = f".dossier-{uuid.uuid4().hex}.tmp"
    fd = os.open(
        tmp_name, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600, dir_fd=directory
    )
    try:
        with os.fdopen(fd, "wb") as handle:
            handle.write(data)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(tmp_name, path.name, src_dir_fd=directory, dst_dir_fd=directory)
    except BaseException:
        with contextlib.suppress(OSError):
            os.unlink(tmp_name, dir_fd=directory)
        raise


@contextlib.contextmanager
def _safe_output_directory(path):
    """Open each parent without following links and hold it through the rename."""
    path = path.absolute()
    if not path.name or any(
        p == ".." or p.casefold().startswith(".env") for p in path.parts
    ):
        raise OSError("output path cannot contain traversal or .env paths")
    flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
    fd = os.open(path.anchor, flags)
    try:
        for component in path.parent.parts[1:]:
            child = os.open(component, flags, dir_fd=fd)
            os.close(fd)
            fd = child
        yield fd
    finally:
        os.close(fd)


def _write_safe_outputs(outputs, bundle_path):
    source = bundle_path.stat()
    opened = []
    seen = set()
    with contextlib.ExitStack() as stack:
        for path, data in outputs:
            directory = stack.enter_context(_safe_output_directory(path))
            parent = os.fstat(directory)
            # Compare actual file identities for existing destinations and case-fold new names
            # as a precaution on case-insensitive worktree volumes.
            slot = (parent.st_dev, parent.st_ino, path.name.casefold())
            if slot in seen:
                raise OSError("matrix and dossier outputs must have distinct paths")
            seen.add(slot)
            try:
                target = os.stat(path.name, dir_fd=directory, follow_symlinks=False)
            except FileNotFoundError:
                pass
            else:
                if not stat.S_ISREG(target.st_mode):
                    raise OSError(
                        "output must be a regular file, without symlinks"
                    )
                if os.path.samestat(target, source):
                    raise OSError("output must not overwrite the input bundle")
            opened.append((path, data, directory))
        for path, data, directory in opened:
            _write_atomic(path, data, directory=directory)


def _render_matrix(args, bundle, prices):
    rows = _matrix_rows(bundle, prices)
    if args.strict_complete:
        missing = [
            f"{scheme} / {axis} / {workload} / {metric}"
            for axis, workload, metric, *values in rows
            for scheme, value in zip(SCHEME_KEYS, values)
            if value is None or value == PENDING
        ]
        if missing:
            raise BundleError(
                f"--strict-complete found {len(missing)} PENDING cells. First: {missing[0]}"
            )
    outputs = []
    if args.executive_matrix_md is not None:
        outputs.append(
            (args.executive_matrix_md, _matrix_markdown(rows, bundle_digest(bundle)))
        )
    if args.executive_matrix_csv is not None:
        outputs.append((args.executive_matrix_csv, _matrix_csv(rows)))
    if args.out is not None:
        outputs.append((args.out, render_dossier(bundle)))
    _write_safe_outputs(
        [(path, data.encode("utf-8")) for path, data in outputs], args.bundle
    )
    return 0


def main(argv=None) -> int:
    parser = _parser()
    args = parser.parse_args(argv)
    if args.command == "render":
        matrix = (
            args.executive_matrix_md is not None
            or args.executive_matrix_csv is not None
        )
        prices = (args.eth_usd, args.l1_gwei, args.l2_gwei)
        if matrix and args.check is not None:
            parser.error("--check cannot be combined with matrix outputs")
        if not matrix and (args.strict_complete or any(p is not None for p in prices)):
            parser.error(
                "strict completeness and pricing options require a matrix output"
            )
        if not matrix and args.out is None and args.check is None:
            parser.error("render requires an output path or --check")
    try:
        if args.command == "template":
            data = (json.dumps(template_bundle(), indent=2) + "\n").encode("utf-8")
            # Exclusive creation: never replace a bundle that may hold receipts.
            with _safe_output_directory(args.out) as directory:
                fd = os.open(
                    args.out.name,
                    os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW,
                    0o600,
                    dir_fd=directory,
                )
                try:
                    with os.fdopen(fd, "wb") as handle:
                        handle.write(data)
                        handle.flush()
                        os.fsync(handle.fileno())
                except BaseException:
                    with contextlib.suppress(OSError):
                        os.unlink(args.out.name, dir_fd=directory)
                    raise
            return 0

        bundle = load_bundle(
            args.bundle,
            MAX_MATRIX_BUNDLE_BYTES
            if args.command == "render" and matrix
            else MAX_BUNDLE_BYTES,
        )
        errors = validate_bundle(bundle)
        if errors:
            for error in errors:
                print(f"error: {error}", file=sys.stderr)
            return 1
        if args.command == "validate":
            print("valid")
            return 0

        if matrix:
            return _render_matrix(args, bundle, prices)
        rendered = render_dossier(bundle).encode("utf-8")
        if args.check is not None:
            if args.check.read_bytes() != rendered:
                print(f"error: {args.check} differs from the rendered dossier", file=sys.stderr)
                return 1
            return 0
        _write_safe_outputs([(args.out, rendered)], args.bundle)
        return 0
    except BundleError as error:
        print(f"error: {error}", file=sys.stderr)
        return 1
    except OSError as error:
        print(f"error: {error}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
