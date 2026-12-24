#!/usr/bin/env python3
"""Convert v1.0.0 evidence and off-chain bench receipts into pq-selection-dossier/1.

Inputs:
- --evidence: manifest written by v1_testnet_matrix.py (schema_version 1,
  kind "glaux-v1-testnet-evidence"), copied and annotated per row with:
    * fork         ("prague" or "osaka")
    * exec_gas     (positive integer with exec_gas + 21000 <= gasUsed, or null)
    * source       (non-empty single printable line, <= 500 chars)
    * capacity     (required on stark_n2 rows; C16..C16384)
    * proof_bytes  (required on stark_l2 rows; positive int < rlpBytes)
    * signing_path (calendar-shrincs only: fast/fallback for direct,
                    fast/fallback/mixed for stark_l2)
    * rpc_receipt  (optional raw eth_getTransactionReceipt result; when omitted,
                    a minimal receipt is built from the manifest's txHash,
                    gasUsed, status, blockNumber and to fields)
- --offchain: receipt written by scripts/bench_offchain_distinct_keys.py
  (schema_version "pq-stark-prover.offchain-bench.v1"). Peak RSS is already in
  decimal MB (10^6 bytes) and is never rescaled as MiB.

Output:
- Exact pq-selection-dossier/1 JSON accepted by
  scripts/render_pq_selection_dossier.py. On-chain rows populate only
  schemes[s].testnet_receipts (never direct_1sig, direct_2sig or stark_l2).
  Off-chain entries populate schemes[s].offchain_prover_distinct_keys[C*] only
  when slot_count matches a dossier capacity, distinct_keys_count == slot_count,
  soundness_bits is present, and the run is MEASURED.
"""

from __future__ import annotations

import json
import math
import re
import sys
from pathlib import Path

import v1_testnet_matrix as matrix

DOSSIER_SCHEMA = "pq-selection-dossier/1"
DOSSIER_RELEASE = "v1.0.0"
OFFCHAIN_SCHEMA = "pq-stark-prover.offchain-bench.v1"

OSAKA_TX_GAS_CAP = 16_777_216  # EIP-7825
MAX_SOUNDNESS_BITS = 512
MAX_NUMBER = 10**12
MAX_TEXT = 500
RAM_TOLERANCE_MB = 8
BYTES_PER_MB = 1_000_000

FORKS = ("prague", "osaka")
LOCAL_CHAIN_IDS = (1337, 31337)
SINGLE_L2_CAPACITIES = ("C16", "C64", "C128")
MERGE_CAPACITIES = ("C256", "C1024", "C4096", "C16384")
CAPACITIES = SINGLE_L2_CAPACITIES + MERGE_CAPACITIES
MERGE_TIERS = (256, 1_024, 4_096, 16_384)
FIXED_STARK_CAPACITY = {"stark_n16": "C16", "stark_n64": "C64", "stark_n128": "C128"}
DIRECT_PATHS = ("direct_1sig", "direct_2sig")
CHAIN_PATHS = DIRECT_PATHS + ("stark_l2",)

# Must match render_pq_selection_dossier.SCHEMES and bench_offchain_distinct_keys.SCHEMES.
SCHEME_META = {
    "slh-dsa-sha2-128s": (False, False),
    "leansphincs-160": (False, False),
    "falcon-512": (False, False),
    "ml-dsa-65": (False, False),
    "calendar-shrincs": (True, True),
    "lean-xmss-poseidon2": (False, True),
}
SIGNING_PATH_SCHEME = "calendar-shrincs"
DIRECT_SIGNING_PATHS = ("fast", "fallback")
AGG_SIGNING_PATHS = ("fast", "fallback", "mixed")
LEGACY_SCHEMES = {"lean-xmss-poseidon": "lean-xmss-poseidon2"}

EVIDENCE_FIELDS = matrix.ROW_FIELDS | set(matrix.L2_FIELDS) | {"proverCommand"}
RECEIPT_KEYS = {"schema_version", "recorded_utc", "host", "git_sha", "git_dirty", "schemes"}
HOST_KEYS = {"cpu_model", "logical_cores", "os", "os_release", "arch", "ram_gib"}
TIMING_KEYS = ("l0_s", "l1_s", "l2_s", "total_s")
STAT_KEYS = {"min", "median", "p95", "max", "runs"}

UTC_RE = re.compile(r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ")
GIT_SHA_RE = re.compile(r"[0-9a-f]{40}|[0-9a-f]{64}")
HEX64_RE = re.compile(r"[0-9a-f]{64}")
HEX_QUANTITY_RE = re.compile(r"0x[0-9a-fA-F]{1,16}")


def check_scheme_name(name: object, what: str) -> str:
    if isinstance(name, str) and name in LEGACY_SCHEMES:
        raise ValueError(f"{what}: legacy scheme {name} is rejected, use {LEGACY_SCHEMES[name]}")
    if type(name) is not str or name not in SCHEME_META:
        raise ValueError(f"{what}: scheme must be one of {', '.join(SCHEME_META)}")
    return name


def check_text(value: object, what: str) -> str:
    if (
        not isinstance(value, str)
        or not value.strip()
        or len(value) > MAX_TEXT
        or not value.isprintable()
    ):
        raise ValueError(f"{what} must be one printable line of 1 to {MAX_TEXT} characters")
    return value


def check_pos_int(value: object, what: str) -> int:
    if type(value) is not int or not 0 < value <= MAX_NUMBER:
        raise ValueError(f"{what} must be an integer in 1..{MAX_NUMBER}")
    return value


def check_pos_num(value: object, what: str, limit: float = MAX_NUMBER) -> int | float:
    if type(value) not in (int, float) or not math.isfinite(value) or not 0 < value <= limit:
        raise ValueError(f"{what} must be a positive number no larger than {limit}")
    return value


def has_non_finite(value: object) -> bool:
    if isinstance(value, float):
        return not math.isfinite(value)
    if isinstance(value, dict):
        return any(has_non_finite(item) for item in value.values())
    if isinstance(value, list):
        return any(has_non_finite(item) for item in value)
    return False


def path_fields(scheme: str, signing_path: object, aggregated: bool, what: str) -> dict:
    """calendar-shrincs must name its signing path. No other scheme has one."""
    if scheme == SIGNING_PATH_SCHEME:
        allowed = AGG_SIGNING_PATHS if aggregated else DIRECT_SIGNING_PATHS
        chosen = matrix.choice(signing_path, allowed, f"{what}: signing_path")
        return {"signing_path": chosen}
    if signing_path is not None:
        raise ValueError(f"{what}: signing_path is only valid for {SIGNING_PATH_SCHEME}")
    return {}


def dossier_path_and_capacity(item: dict, regime: str, signers: int, what: str) -> tuple[str, str | None]:
    if regime in DIRECT_PATHS:
        if "capacity" in item and item["capacity"] is not None:
            raise ValueError(f"{what}: capacity must be null or omitted for {regime}")
        return regime, None
    explicit = item.get("capacity")
    if regime in FIXED_STARK_CAPACITY:
        expected = FIXED_STARK_CAPACITY[regime]
        if explicit is not None and explicit != expected:
            raise ValueError(f"{what}: {regime} requires capacity {expected}, got {explicit!r}")
        return "stark_l2", expected
    if regime == "stark_merge_256plus":
        inferred = None
        for tier in MERGE_TIERS:
            if signers <= tier:
                inferred = f"C{tier}"
                break
        if inferred is None:
            raise ValueError(f"{what}: signers exceeds the largest merge capacity {MERGE_TIERS[-1]}")
        if explicit is not None:
            if explicit not in MERGE_CAPACITIES or signers > int(explicit[1:]):
                raise ValueError(f"{what}: capacity {explicit!r} does not fit {signers} merge signers")
            return "stark_l2", explicit
        return "stark_l2", inferred
    if regime == "stark_n2":
        cap = matrix.choice(explicit, CAPACITIES, f"{what}: capacity")
        if signers > int(cap[1:]):
            raise ValueError(f"{what}: capacity {cap} is below signers {signers}")
        return "stark_l2", cap
    raise ValueError(f"{what}: unsupported regime {regime!r}")


def check_rpc_receipt(item: dict, tx_hash: str, gas_used: int, block_number: int, to: str, what: str) -> dict:
    if "rpc_receipt" not in item or item["rpc_receipt"] is None:
        return {
            "transactionHash": tx_hash,
            "gasUsed": hex(gas_used),
            "status": "0x1",
            "blockNumber": hex(block_number),
            "to": to.lower(),
        }
    rpc = item["rpc_receipt"]
    if type(rpc) is not dict:
        raise ValueError(f"{what}: rpc_receipt must be an object")
    if has_non_finite(rpc):
        raise ValueError(f"{what}: rpc_receipt contains a non-finite number")
    rpc_hash = rpc.get("transactionHash")
    if not isinstance(rpc_hash, str) or rpc_hash.lower() != tx_hash:
        raise ValueError(f"{what}: rpc_receipt.transactionHash does not match txHash")
    rpc_gas = rpc.get("gasUsed")
    if (
        not isinstance(rpc_gas, str)
        or not HEX_QUANTITY_RE.fullmatch(rpc_gas)
        or int(rpc_gas, 16) != gas_used
    ):
        raise ValueError(f"{what}: rpc_receipt.gasUsed does not match gasUsed")
    if rpc.get("status") != "0x1":
        raise ValueError(f"{what}: rpc_receipt.status must be 0x1")
    return dict(rpc)


def evidence_receipt(item: object, what: str) -> tuple[str, str, dict]:
    if type(item) is not dict:
        raise ValueError(f"{what} must be an object")
    scheme = check_scheme_name(item.get("scheme"), what)
    base = {name: value for name, value in item.items() if name in EVIDENCE_FIELDS}
    matrix.validate_row(base, what)

    chain_id = check_pos_int(base["chainId"], f"{what}: chainId")
    if chain_id in LOCAL_CHAIN_IDS:
        raise ValueError(f"{what}: local development chain {chain_id} is not a testnet receipt")

    tx_hash = base["txHash"].lower()
    if len(set(tx_hash[2:])) == 1:
        raise ValueError(f"{what}: placeholder txHash is rejected")

    fork = matrix.choice(item.get("fork"), FORKS, f"{what}: fork")
    gas_used = check_pos_int(base["gasUsed"], f"{what}: gasUsed")
    if gas_used < matrix.BASE_GAS:
        raise ValueError(f"{what}: gasUsed {gas_used} is below intrinsic gas {matrix.BASE_GAS}")
    if fork == "osaka" and gas_used > OSAKA_TX_GAS_CAP:
        raise ValueError(f"{what}: included Osaka transaction exceeds EIP-7825 cap {OSAKA_TX_GAS_CAP}")

    if "exec_gas" not in item:
        raise ValueError(f"{what}: missing exec_gas (use null if unmeasured)")
    exec_gas = item["exec_gas"]
    if exec_gas is not None:
        exec_gas = check_pos_int(exec_gas, f"{what}: exec_gas")
        if exec_gas + matrix.BASE_GAS > gas_used:
            raise ValueError(f"{what}: gasUsed is smaller than exec_gas plus intrinsic gas")

    wire = check_pos_int(base["rlpBytes"], f"{what}: rlpBytes")
    if "wire_bytes" in item and (type(item["wire_bytes"]) is not int or item["wire_bytes"] != wire):
        raise ValueError(f"{what}: wire_bytes must equal rlpBytes, the signed transaction length")

    path, capacity = dossier_path_and_capacity(item, base["regime"], base["signers"], what)
    aggregated = path == "stark_l2"
    if aggregated or "proof_bytes" in item:
        proof = check_pos_int(item.get("proof_bytes"), f"{what}: proof_bytes")
        if wire <= proof:
            raise ValueError(f"{what}: wire_bytes {wire} must exceed proof_bytes {proof}")

    source = check_text(item.get("source"), f"{what}: source")
    signing = path_fields(scheme, item.get("signing_path"), aggregated, what)
    rpc = check_rpc_receipt(item, tx_hash, gas_used, base["blockNumber"], base["to"], what)

    receipt = {
        "path": path,
        "capacity": capacity,
        "chain_id": chain_id,
        "tx_hash": tx_hash,
        "fork": fork,
        "tx_gas_eip7623": gas_used,
        "exec_gas": exec_gas,
        "wire_bytes": wire,
        "rpc_receipt": rpc,
        "source": source,
        **signing,
    }
    return scheme, base["fixture_mode"], receipt


def chain_sort_key(receipt: dict) -> tuple:
    capacity = receipt["capacity"]
    return (
        CHAIN_PATHS.index(receipt["path"]),
        CAPACITIES.index(capacity) if capacity else -1,
        receipt["chain_id"],
        receipt["tx_hash"],
    )


def convert_evidence(
    evidence: object, *, drop_repeated_witness: bool = False
) -> tuple[dict[str, list[dict]], list[str]]:
    if type(evidence) is not dict:
        raise ValueError("evidence must be an object")
    version = evidence.get("schema_version")
    if type(version) is not int or version != matrix.SCHEMA_VERSION:
        raise ValueError(f"evidence schema_version must be {matrix.SCHEMA_VERSION}")
    if evidence.get("kind") != matrix.MANIFEST_KIND:
        raise ValueError(f"evidence kind must be {matrix.MANIFEST_KIND}")
    items = evidence.get("rows")
    if type(items) is not list or len(items) > matrix.MAX_ROWS:
        raise ValueError(f"evidence rows must be a list of at most {matrix.MAX_ROWS} items")

    grouped: dict[str, list[dict]] = {}
    notes: list[str] = []
    seen_hashes: set[str] = set()
    seen_slots: set[tuple] = set()
    dropped_repeated = 0

    for index, raw in enumerate(items):
        scheme, mode, receipt = evidence_receipt(raw, f"row {index}")
        if mode == "repeated_witness":
            if not drop_repeated_witness:
                raise ValueError(
                    f"row {index}: repeated_witness rows cannot enter {DOSSIER_SCHEMA}; "
                    "pass --drop-repeated-witness to omit them"
                )
            dropped_repeated += 1
            continue
        tx_hash = receipt["tx_hash"]
        if tx_hash in seen_hashes:
            raise ValueError(f"transaction {tx_hash} is used twice")
        slot = (
            scheme,
            raw["regime"],
            receipt["capacity"],
            receipt["chain_id"],
            receipt.get("signing_path"),
        )
        if slot in seen_slots:
            raise ValueError(f"duplicate measurement slot {slot}")
        seen_hashes.add(tx_hash)
        seen_slots.add(slot)
        grouped.setdefault(scheme, []).append(receipt)

    if dropped_repeated:
        notes.append(f"omitted {dropped_repeated} repeated_witness evidence row(s)")
    for scheme, items_for_scheme in grouped.items():
        items_for_scheme.sort(key=chain_sort_key)
    return grouped, notes


def check_stats(value: object, what: str, *, positive_median: bool = False) -> dict:
    if type(value) is not dict or set(value) != STAT_KEYS:
        raise ValueError(f"{what} must be a timing summary with keys {sorted(STAT_KEYS)}")
    for stat in ("min", "median", "p95", "max"):
        num = value[stat]
        if type(num) not in (int, float) or not math.isfinite(num) or num < 0:
            raise ValueError(f"{what}.{stat} must be a finite non-negative number")
    if value["min"] > value["median"] or value["median"] > value["max"]:
        raise ValueError(f"{what}: min <= median <= max violated")
    if value["p95"] < value["min"] or value["p95"] > value["max"]:
        raise ValueError(f"{what}: p95 outside [min, max]")
    runs = check_pos_int(value["runs"], f"{what}.runs")
    if positive_median:
        check_pos_num(value["median"], f"{what}.median")
    return {"median": value["median"], "runs": runs}


def format_hardware(host: dict) -> str:
    raw = (
        f"{host['cpu_model']}, {host['logical_cores']} cores, "
        f"{host['ram_gib']} GiB RAM, {host['os']}/{host['arch']}"
    )
    cleaned = " ".join("".join(ch if ch.isprintable() else " " for ch in raw).split())
    if len(cleaned) > MAX_TEXT:
        cleaned = cleaned[:MAX_TEXT].rstrip()
    return check_text(cleaned, "offchain host hardware")


def format_offchain_source(git_sha: str, git_dirty: bool, recorded_utc: str, soundness_source: object) -> str:
    dirty = " (dirty)" if git_dirty else ""
    base = f"offchain-bench {git_sha[:12]}{dirty} {recorded_utc}"
    if isinstance(soundness_source, str) and soundness_source.strip():
        note = " ".join(soundness_source.split())
        if note.isprintable():
            candidate = f"{base}; {note}"
            if len(candidate) <= MAX_TEXT:
                return candidate
    return check_text(base, "offchain source")


def validate_offchain_host(host: object) -> tuple[dict, float]:
    if type(host) is not dict or set(host) != HOST_KEYS:
        raise ValueError(f"offchain host must have exact keys {sorted(HOST_KEYS)}")
    for key in ("cpu_model", "os", "os_release", "arch"):
        if not isinstance(host[key], str) or not host[key].strip():
            raise ValueError(f"offchain host.{key} must be a non-empty string")
    check_pos_int(host["logical_cores"], "offchain host.logical_cores")
    ram_gib = check_pos_num(host["ram_gib"], "offchain host.ram_gib")
    return host, ram_gib * (1024**3) / BYTES_PER_MB + RAM_TOLERANCE_MB


def convert_offchain(
    offchain: object,
    *,
    calendar_signing_path: str | None = None,
    signature_verification: dict[str, str] | None = None,
) -> tuple[dict[str, dict[str, dict]], list[str]]:
    if type(offchain) is not dict:
        raise ValueError("offchain receipt must be an object")
    if offchain.get("schema_version") != OFFCHAIN_SCHEMA:
        raise ValueError(f"offchain schema_version must be {OFFCHAIN_SCHEMA}")
    missing = sorted(RECEIPT_KEYS - set(offchain))
    unknown = sorted(set(offchain) - RECEIPT_KEYS)
    if missing or unknown:
        raise ValueError(f"offchain receipt: missing {missing}, unknown {unknown}")

    recorded_utc = offchain["recorded_utc"]
    if not isinstance(recorded_utc, str) or not UTC_RE.fullmatch(recorded_utc):
        raise ValueError("offchain recorded_utc must be a UTC timestamp YYYY-MM-DDTHH:MM:SSZ")
    git_sha = offchain["git_sha"]
    if not isinstance(git_sha, str) or not GIT_SHA_RE.fullmatch(git_sha):
        raise ValueError("offchain git_sha must be a 40- or 64-char lowercase hex hash")
    git_dirty = offchain["git_dirty"]
    if type(git_dirty) is not bool:
        raise ValueError("offchain git_dirty must be a boolean")

    host, max_rss_mb = validate_offchain_host(offchain["host"])
    hardware = format_hardware(host)

    schemes = offchain["schemes"]
    if type(schemes) is not dict:
        raise ValueError("offchain schemes must be an object")
    for name in sorted(schemes):
        check_scheme_name(name, f"offchain scheme {name!r}")
    missing_schemes = [name for name in SCHEME_META if name not in schemes]
    if missing_schemes:
        raise ValueError(f"offchain schemes missing {missing_schemes}")

    if calendar_signing_path is not None:
        matrix.choice(calendar_signing_path, AGG_SIGNING_PATHS, "--calendar-signing-path")

    sig_ver_overrides = signature_verification or {}
    mapped: dict[str, dict[str, dict]] = {}
    notes: list[str] = []

    for name, (exp, st) in SCHEME_META.items():
        entry = schemes[name]
        what = f"offchain scheme {name}"
        if type(entry) is not dict:
            raise ValueError(f"{what} must be an object")
        if entry.get("experimental") is not exp:
            raise ValueError(f"{what}: experimental must be {json.dumps(exp)}")
        if entry.get("stateful") is not st:
            raise ValueError(f"{what}: stateful must be {json.dumps(st)}")

        status = matrix.choice(entry.get("status"), ("MEASURED", "PARTIAL", "UNMEASURED"), f"{what}: status")
        if status == "UNMEASURED":
            continue

        slots = check_pos_int(entry.get("slot_count"), f"{what}: slot_count")
        distinct = check_pos_int(entry.get("distinct_keys_count"), f"{what}: distinct_keys_count")
        if distinct != slots:
            raise ValueError(
                f"{what}: distinct_keys_count {distinct} must equal slot_count {slots}"
            )
        digests = entry.get("pubkey_digests")
        if digests is not None:
            if (
                type(digests) is not list
                or len(digests) != slots
                or not all(isinstance(d, str) and HEX64_RE.fullmatch(d) for d in digests)
            ):
                raise ValueError(f"{what}: pubkey_digests must list {slots} lowercase SHA-256 digests")
            if len(set(digests)) != slots:
                raise ValueError(f"{what}: duplicate pubkey digest indicates a repeated key")

        evidence_kind = entry.get("distinct_key_evidence")
        evidence_ok = {
            "pubkey-digests": digests is not None,
            "prover-check": digests is None,
            "single-slot": digests is None and slots == 1,
        }
        if not isinstance(evidence_kind, str) or not evidence_ok.get(evidence_kind, False):
            raise ValueError(f"{what}: inconsistent distinct_key_evidence {evidence_kind!r}")

        total = check_stats(entry.get("total_s"), f"{what}: total_s", positive_median=True)
        for key in TIMING_KEYS[:-1]:
            if entry.get(key) is not None:
                stats = check_stats(entry[key], f"{what}: {key}")
                if stats["runs"] != total["runs"]:
                    raise ValueError(f"{what}: {key}.runs differs from total_s.runs")

        rss = entry.get("peak_rss_mb")
        if rss is not None:
            rss = check_pos_num(rss, f"{what}: peak_rss_mb")
            if rss > max_rss_mb:
                raise ValueError(
                    f"{what}: peak_rss_mb {rss} exceeds host RAM ({max_rss_mb:.2f} MB)"
                )

        if entry.get("proof_bytes") is not None:
            check_pos_int(entry["proof_bytes"], f"{what}: proof_bytes")

        bits = entry.get("soundness_bits")
        if bits is not None:
            bits = check_pos_num(bits, f"{what}: soundness_bits", limit=MAX_SOUNDNESS_BITS)

        samples = entry.get("samples")
        if type(samples) is not list or len(samples) != total["runs"]:
            raise ValueError(f"{what}: samples length must equal total_s.runs")
        if rss is not None:
            sample_rss = [
                check_pos_num(s.get("peak_rss_mb"), f"{what} sample {i}: peak_rss_mb")
                for i, s in enumerate(samples, 1)
                if type(s) is dict
            ]
            if len(sample_rss) != len(samples):
                raise ValueError(f"{what}: every sample must be an object")
            if max(sample_rss) != rss:
                raise ValueError(f"{what}: peak_rss_mb {rss} does not match max sample peak_rss_mb")

        capacity = f"C{slots}"
        if capacity not in CAPACITIES:
            notes.append(
                f"skipped {name} off-chain entry: slot_count {slots} is not a dossier capacity "
                f"({CAPACITIES[0]}..{CAPACITIES[-1]})"
            )
            continue
        if bits is None:
            notes.append(f"skipped {name} off-chain entry: soundness_bits is null")
            continue
        if status != "MEASURED" and name not in sig_ver_overrides:
            notes.append(
                f"skipped {name} off-chain entry: status is {status} (need MEASURED for "
                "default signature_verification=in_proof)"
            )
            continue

        sig_ver = sig_ver_overrides.get(name, "in_proof")
        matrix.choice(sig_ver, ("in_proof", "external"), f"{what}: signature_verification")
        if not math.isfinite(distinct * 3600 / total["median"]):
            raise ValueError(f"{what}: total_s.median is too small for finite throughput")

        signing = path_fields(name, calendar_signing_path, True, what)
        source = format_offchain_source(git_sha, git_dirty, recorded_utc, entry.get("soundness_source"))
        mapped.setdefault(name, {})[capacity] = {
            "source": source,
            "soundness_bits": bits,
            "signature_verification": sig_ver,
            "distinct_keys": distinct,
            "runs": total["runs"],
            "hardware": hardware,
            "prover_median_s": total["median"],
            "peak_rss_mb": rss,
            **signing,
        }

    return mapped, notes


def empty_dossier(release: str) -> dict:
    return {
        "schema": DOSSIER_SCHEMA,
        "release": release,
        "schemes": {
            name: {
                "experimental": exp,
                "stateful": st,
                "direct_1sig": None,
                "direct_2sig": None,
                "stark_l2": {cap: None for cap in CAPACITIES},
                "offchain_prover_distinct_keys": {cap: None for cap in CAPACITIES},
                "testnet_receipts": None,
            }
            for name, (exp, st) in SCHEME_META.items()
        },
    }


def adapt_with_notes(
    evidence: object = None,
    release: str = DOSSIER_RELEASE,
    offchain: object = None,
    *,
    drop_repeated_witness: bool = False,
    calendar_signing_path: str | None = None,
    signature_verification: dict[str, str] | None = None,
) -> tuple[dict, list[str]]:
    if release != DOSSIER_RELEASE:
        raise ValueError(f"release must be {DOSSIER_RELEASE}")
    if evidence is None and offchain is None:
        raise ValueError("no measurements to convert")

    notes: list[str] = []
    receipts: dict[str, list[dict]] = {}
    prover: dict[str, dict[str, dict]] = {}
    if evidence is not None:
        receipts, ev_notes = convert_evidence(
            evidence, drop_repeated_witness=drop_repeated_witness
        )
        notes.extend(ev_notes)
    if offchain is not None:
        prover, off_notes = convert_offchain(
            offchain,
            calendar_signing_path=calendar_signing_path,
            signature_verification=signature_verification,
        )
        notes.extend(off_notes)

    if not receipts and not prover:
        detail = "; ".join(notes) if notes else "inputs contained no eligible entries"
        raise ValueError(f"no measurements to convert ({detail})")

    dossier = empty_dossier(release)
    for name, items in receipts.items():
        dossier["schemes"][name]["testnet_receipts"] = items
    for name, caps in prover.items():
        dossier["schemes"][name]["offchain_prover_distinct_keys"].update(caps)
    return dossier, notes


def adapt(
    evidence: object = None,
    release: str = DOSSIER_RELEASE,
    offchain: object = None,
    *,
    drop_repeated_witness: bool = False,
    calendar_signing_path: str | None = None,
    signature_verification: dict[str, str] | None = None,
) -> dict:
    dossier, _ = adapt_with_notes(
        evidence,
        release,
        offchain,
        drop_repeated_witness=drop_repeated_witness,
        calendar_signing_path=calendar_signing_path,
        signature_verification=signature_verification,
    )
    return dossier


def main(argv=None) -> int:
    parser = matrix.Parser(description=__doc__, allow_abbrev=False)
    parser.add_argument("--evidence", type=Path)
    parser.add_argument("--offchain", type=Path)
    parser.add_argument("--release", default=DOSSIER_RELEASE)
    parser.add_argument("--calendar-signing-path", choices=AGG_SIGNING_PATHS)
    parser.add_argument("--drop-repeated-witness", action="store_true")
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args(argv)
    if args.evidence is None and args.offchain is None:
        parser.error("provide at least one of --evidence or --offchain")
    try:
        evidence = None if args.evidence is None else matrix.read_json(args.evidence)
        offchain = None if args.offchain is None else matrix.read_json(args.offchain)
        dossier, notes = adapt_with_notes(
            evidence,
            args.release,
            offchain,
            drop_repeated_witness=args.drop_repeated_witness,
            calendar_signing_path=args.calendar_signing_path,
        )
        text = json.dumps(dossier, indent=2, sort_keys=True, allow_nan=False) + "\n"
        inputs = [p for p in (args.evidence, args.offchain) if p is not None]
        matrix.write_output(args.out, text, [*inputs, Path(__file__)])
        for note in notes:
            print(f"note: {note}", file=sys.stderr)
    except (KeyError, TypeError, OverflowError) as exc:
        parser.error(f"malformed input ({type(exc).__name__}: {exc})")
    except (OSError, ValueError) as exc:
        parser.error(str(exc))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
