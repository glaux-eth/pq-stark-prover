#!/usr/bin/env python3
"""Render the six-scheme post-quantum signature selection dossier from receipts.

Usage:
  render_pq_selection_dossier.py template --out bundle.json
  render_pq_selection_dossier.py validate bundle.json
  render_pq_selection_dossier.py render bundle.json --out dossier.md
  render_pq_selection_dossier.py render bundle.json --check dossier.md

No number is estimated. A value with no receipt renders as UNMEASURED.
Exit status: 0 success, 1 invalid bundle or parity mismatch, 2 usage or I/O error.
The schema is described in docs/pq-selection-dossier-schema.md.
"""

from __future__ import annotations

import argparse
import contextlib
import hashlib
import json
import math
import os
import re
import sys
import tempfile
from dataclasses import dataclass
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

FORKS = ("prague", "osaka")
LOCAL_CHAIN_IDS = (1337, 31337)
SINGLE_L2_CAPACITIES = ("C16", "C64", "C128")
MERGE_CAPACITIES = ("C256", "C1024", "C4096", "C16384")
CAPACITIES = SINGLE_L2_CAPACITIES + MERGE_CAPACITIES
DIRECT_PATHS = ("direct_1sig", "direct_2sig")
CHAIN_PATHS = DIRECT_PATHS + ("stark_l2",)

UNMEASURED = "UNMEASURED"
NOT_APPLICABLE = "n/a"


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

INTEGER_FIELDS = frozenset(STARK_METRICS + ("distinct_keys", "runs", "chain_id"))
REAL_FIELDS = frozenset(PROVER_METRICS + ("soundness_bits",))
TEXT_FIELDS = frozenset(("source", "hardware"))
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


def load_bundle(path: Path):
    """Parse a bundle. Raises OSError for I/O and BundleError for bad JSON."""
    with open(path, "rb") as handle:
        raw = handle.read(MAX_BUNDLE_BYTES + 1)
    if len(raw) > MAX_BUNDLE_BYTES:
        raise BundleError(f"bundle exceeds {MAX_BUNDLE_BYTES} bytes")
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
    for name in sorted(set(receipt) - required):
        errors.append(f"{where}: unknown field '{name}'")
    for name in context:
        if name in receipt and name != "capacity":
            if receipt[name] is None:
                errors.append(f"{where}.{name}: accounting boundary must not be null")
            else:
                _check_value(name, receipt[name], where, errors)
    for name in metrics:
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
    if all(receipt[name] is None for name in metrics):
        errors.append(f"{where}: receipt has no measured value; use null for the cell")
    _check_gas(receipt, where, errors)
    _check_sizes(receipt, where, errors)
    return True


def _check_capacity_map(section, where, scheme_key, context, metrics, errors):
    if section is None:
        return
    if not isinstance(section, dict):
        errors.append(f"{where}: must be an object keyed by capacity or null")
        return
    for name in sorted(set(section) - set(CAPACITIES)):
        errors.append(f"{where}: unknown capacity '{name}'")
    for capacity in CAPACITIES:
        cell = f"{where}.{capacity}"
        receipt = section.get(capacity)
        if not _check_cell(receipt, cell, scheme_key, context, metrics, True, errors):
            continue
        keys = receipt.get("distinct_keys")
        if type(keys) is int:
            if keys > int(capacity[1:]):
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
    sections = DIRECT_PATHS + ("stark_l2", "offchain_prover_distinct_keys", "testnet_receipts")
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
    if receipt["soundness_bits"] < MIN_COMPARABLE_SOUNDNESS_BITS:
        reasons.append(f"soundness below {MIN_COMPARABLE_SOUNDNESS_BITS} bits")
    return reasons


def break_even_signers_vs_1sig(direct, stark):
    """Smallest t where t one-signature transactions cost more than one proof.

    Returns (t, None), (None, reason) when the receipts cannot be compared, or
    (None, None) when an input is missing.
    """
    if not direct or not stark:
        return None, None
    single, proof = direct.get("tx_gas_eip7623"), stark.get("tx_gas_eip7623")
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


# ---------------------------------------------------------------- command line


def _parser():
    parser = argparse.ArgumentParser(
        description="Validate receipt bundles and render the PQ signature selection dossier."
    )
    commands = parser.add_subparsers(dest="command", required=True)
    validate = commands.add_parser("validate", help="check a bundle")
    validate.add_argument("bundle", type=Path)
    render = commands.add_parser("render", help="render or check the Markdown dossier")
    render.add_argument("bundle", type=Path)
    target = render.add_mutually_exclusive_group(required=True)
    target.add_argument("--out", type=Path, help="write the dossier")
    target.add_argument("--check", type=Path, help="fail if this dossier is out of date")
    template = commands.add_parser("template", help="write an empty bundle")
    template.add_argument("--out", type=Path, required=True)
    return parser


def _write_atomic(path: Path, data: bytes) -> None:
    """Write bytes to a sibling temporary file and replace path atomically."""
    tmp_path: Path | None = None
    try:
        with tempfile.NamedTemporaryFile(
            mode="wb",
            dir=path.parent,
            prefix=f".{path.name}.",
            suffix=".tmp",
            delete=False,
        ) as handle:
            tmp_path = Path(handle.name)
            handle.write(data)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(tmp_path, path)
    except BaseException:
        if tmp_path is not None:
            with contextlib.suppress(OSError):
                tmp_path.unlink()
        raise


def main(argv=None) -> int:
    args = _parser().parse_args(argv)
    try:
        if args.command == "template":
            data = (json.dumps(template_bundle(), indent=2) + "\n").encode("utf-8")
            # Exclusive creation: never replace a bundle that may hold receipts.
            created = False
            try:
                with open(args.out, "xb") as handle:
                    created = True
                    handle.write(data)
                    handle.flush()
                    os.fsync(handle.fileno())
            except BaseException:
                if created:
                    with contextlib.suppress(OSError):
                        args.out.unlink()
                raise
            return 0

        bundle = load_bundle(args.bundle)
        errors = validate_bundle(bundle)
        if errors:
            for error in errors:
                print(f"error: {error}", file=sys.stderr)
            return 1
        if args.command == "validate":
            print("valid")
            return 0

        rendered = render_dossier(bundle).encode("utf-8")
        if args.check is not None:
            if args.check.read_bytes() != rendered:
                print(f"error: {args.check} differs from the rendered dossier", file=sys.stderr)
                return 1
            return 0
        if args.out.exists() and args.out.samefile(args.bundle):
            print("error: --out must not be the input bundle", file=sys.stderr)
            return 2
        _write_atomic(args.out, rendered)
        return 0
    except BundleError as error:
        print(f"error: {error}", file=sys.stderr)
        return 1
    except OSError as error:
        print(f"error: {error}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
