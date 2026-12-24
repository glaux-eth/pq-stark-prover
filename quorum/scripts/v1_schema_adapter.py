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

import importlib.util
import io
import json
import math
import re
import sys
from pathlib import Path, PurePosixPath

import v1_testnet_matrix as matrix

DOSSIER_SCHEMA = "pq-selection-dossier/1"
DOSSIER_RELEASE = "v1.0.0"
MAX_DOSSIER_BYTES = 4 * 1024 * 1024
OFFCHAIN_SCHEMA = "pq-stark-prover.offchain-bench.v1"

OSAKA_TX_GAS_CAP = 16_777_216  # EIP-7825
MAX_SOUNDNESS_BITS = 512
MAX_NUMBER = 10**12
MAX_TEXT = 500
RAM_TOLERANCE_MB = 8
BYTES_PER_MB = 1_000_000
MAX_BENCH_RUNS = 100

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

OPTIONAL_EVIDENCE_FIELDS = set(matrix.L2_FIELDS) | {"proverCommand"}
EVIDENCE_FIELDS = matrix.ROW_FIELDS | OPTIONAL_EVIDENCE_FIELDS
ANNOTATION_FIELDS = {
    "fork", "exec_gas", "source", "capacity", "proof_bytes", "wire_bytes", "signing_path", "rpc_receipt",
}
RECEIPT_KEYS = {"schema_version", "recorded_utc", "host", "git_sha", "git_dirty", "schemes"}
HOST_KEYS = {"cpu_model", "logical_cores", "os", "os_release", "arch", "ram_gib"}
TIMING_KEYS = ("l0_s", "l1_s", "l2_s", "total_s")
BENCH_METRICS = {
    "command", "command_source", "slot_count", "distinct_keys_count", "distinct_key_evidence",
    "pubkey_digests", *TIMING_KEYS, "peak_rss_mb", "proof_bytes", "l0_proof_bytes",
    "soundness_bits", "soundness_source",
}
BENCH_ENTRY_KEYS = BENCH_METRICS | {"status", "reason", "standard", "stateful", "experimental", "missing", "samples"}
BENCH_SAMPLE_KEYS = {
    *TIMING_KEYS, "peak_rss_mb", "proof_bytes", "l0_proof_bytes", "load_avg_1m", "exit_code",
    "stdout_sha256", "stderr_sha256", "artifact", "evidence_dir",
}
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
    if matrix.PRIVATE_TEXT_RE.search(value):
        raise ValueError(f"{what} contains a local path or internal identifier")
    return value


def check_pos_int(value: object, what: str) -> int:
    if type(value) is not int or not 0 < value <= MAX_NUMBER:
        raise ValueError(f"{what} must be an integer in 1..{MAX_NUMBER}")
    return value


def check_pos_num(value: object, what: str, limit: float = MAX_NUMBER) -> int | float:
    if type(value) not in (int, float) or not 0 < value <= limit:
        raise ValueError(f"{what} must be a positive number no larger than {limit}")
    return value


def check_rpc_metadata(rpc: dict, what: str) -> None:
    def check(value: object) -> None:
        if isinstance(value, dict):
            for key, member in value.items():
                check(key)
                check(member)
        elif isinstance(value, list):
            for member in value:
                check(member)
        elif isinstance(value, float) and not math.isfinite(value):
            raise ValueError(f"{what}: rpc_receipt contains a non-finite number")
        elif isinstance(value, str) and matrix.PRIVATE_TEXT_RE.search(value):
            raise ValueError(f"{what}: rpc_receipt contains a local path or internal identifier")

    check(rpc)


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
    check_rpc_metadata(rpc, what)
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
    if "blockNumber" in rpc:
        rpc_block = rpc["blockNumber"]
        if (
            not isinstance(rpc_block, str)
            or not HEX_QUANTITY_RE.fullmatch(rpc_block)
            or int(rpc_block, 16) != block_number
        ):
            raise ValueError(f"{what}: rpc_receipt.blockNumber does not match blockNumber")
    if "to" in rpc and (not isinstance(rpc["to"], str) or rpc["to"].lower() != to.lower()):
        raise ValueError(f"{what}: rpc_receipt.to does not match to")
    return dict(rpc)


def evidence_receipt(item: dict, base: dict, scheme: str, tx_hash: str, what: str) -> dict:
    chain_id = check_pos_int(base["chainId"], f"{what}: chainId")
    if chain_id in LOCAL_CHAIN_IDS:
        raise ValueError(f"{what}: local development chain {chain_id} is not a testnet receipt")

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
    if scheme != SIGNING_PATH_SCHEME and "signing_path" in item:
        raise ValueError(f"{what}: signing_path is only valid for {SIGNING_PATH_SCHEME}")
    signing = path_fields(scheme, item.get("signing_path"), aggregated, what)
    rpc = check_rpc_receipt(item, tx_hash, gas_used, base["blockNumber"], base["to"], what)

    return {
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
    matrix.check_fields(evidence, {"schema_version", "kind", "rows"}, set(), "evidence")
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
    seen_transactions: set[tuple[int, str]] = set()
    seen_hashes: set[str] = set()
    seen_slots: set[tuple] = set()
    dropped_repeated = 0

    for index, raw in enumerate(items):
        what = f"row {index}"
        matrix.check_fields(raw, matrix.ROW_FIELDS, OPTIONAL_EVIDENCE_FIELDS | ANNOTATION_FIELDS, what)
        scheme = check_scheme_name(raw["scheme"], what)
        base = {name: value for name, value in raw.items() if name in EVIDENCE_FIELDS}
        matrix.validate_row(base, what)
        tx_hash = base["txHash"].lower()
        tx = (base["chainId"], tx_hash)
        if tx in seen_transactions:
            raise ValueError(f"{what}: transaction {tx_hash} is used twice on chain {tx[0]}")
        seen_transactions.add(tx)
        if base["fixture_mode"] == "repeated_witness":
            if not drop_repeated_witness:
                raise ValueError(
                    f"{what}: repeated_witness rows cannot enter {DOSSIER_SCHEMA}; "
                    "pass --drop-repeated-witness to omit them"
                )
            dropped_repeated += 1
            continue
        if tx_hash in seen_hashes:
            raise ValueError(f"{what}: transaction {tx_hash} is used twice")
        receipt = evidence_receipt(raw, base, scheme, tx_hash, what)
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
    for items_for_scheme in grouped.values():
        items_for_scheme.sort(key=chain_sort_key)
    return grouped, notes


def check_time(value: object, what: str) -> int | float:
    if type(value) is int and 0 <= value < 1 << 63:
        return value
    if type(value) is float and 0 <= value < math.inf:
        return value
    raise ValueError(f"{what} must be a finite non-negative number")


def check_stats(value: object, samples: list, what: str) -> None:
    if all(sample is None for sample in samples):
        if value is not None:
            raise ValueError(f"{what} does not match the samples")
        return
    if any(sample is None for sample in samples):
        raise ValueError(f"{what} is present in only some samples")
    if type(value) is not dict or set(value) != STAT_KEYS:
        raise ValueError(f"{what} must be a timing summary with keys {sorted(STAT_KEYS)}")
    for stat in ("min", "median", "p95", "max"):
        check_time(value[stat], f"{what}.{stat}")
    check_pos_int(value["runs"], f"{what}.runs")

    ordered = sorted(samples)
    count = len(ordered)
    median = ordered[count // 2]
    if count % 2 == 0:
        lower = ordered[count // 2 - 1]
        average = (lower + median) / 2
        median = lower / 2 + median / 2 if math.isinf(average) else average
    # Earlier receipts rounded only the median to six decimal places.
    if (
        value["min"] != ordered[0]
        or value["median"] not in (median, round(median, 6))
        or value["p95"] != ordered[(95 * count + 99) // 100 - 1]
        or value["max"] != ordered[-1]
        or value["runs"] != count
    ):
        raise ValueError(f"{what} does not match the samples")


COMMAND_SOURCES = ("builtin", "override")
SKIP_L2_FLAG_RE = re.compile(r"(?<![A-Za-z0-9_-])--skip[-_]l2(?![A-Za-z0-9])")
SYNTHETIC_FLAG_RE = re.compile(r"(?<![A-Za-z0-9_-])--synthetic(?![A-Za-z0-9])")


def _builtin_bench_schemes() -> dict:
    """Return bench_offchain_distinct_keys.SCHEMES without mutating sys.path."""
    mod = sys.modules.get("bench_offchain_distinct_keys")
    if mod is None:
        script = (
            Path(__file__).resolve().parents[2] / "scripts" / "bench_offchain_distinct_keys.py"
        )
        spec = importlib.util.spec_from_file_location("bench_offchain_distinct_keys", script)
        if spec is None or spec.loader is None:
            raise RuntimeError(f"cannot load {script}")
        mod = importlib.util.module_from_spec(spec)
        sys.modules["bench_offchain_distinct_keys"] = mod
        spec.loader.exec_module(mod)
    return mod.SCHEMES


def check_bench_command(
    scheme: str, entry: dict, slots: int, digests: object, what: str
) -> None:
    """Reject a measured entry whose recorded command cannot back a distinct-key claim.

    The dossier and capacity rows keep the key count but not the command, so the
    command is checked here, before that context is dropped:
    - no --repeat, --repeat-witness or --repeat_witness flag;
    - a builtin entry must match the command and slot count in
      scripts/bench_offchain_distinct_keys.py, preventing an override from
      bypassing pubkey_digests by relabelling itself as builtin;
    - an override (external) prover covering more than one slot must list one
      digest per key, because its own count is not evidence.
    The caller has already checked that the digests, when present, are distinct
    and that there is one per slot.
    """
    command = entry.get("command")
    if (
        type(command) is not list
        or not command
        or not all(isinstance(arg, str) for arg in command)
    ):
        raise ValueError(f"{what}: command must be a non-empty list of strings")
    if not all(arg.isprintable() for arg in command) or not command[0].strip():
        raise ValueError(f"{what}: command must contain printable strings with a non-blank program")
    if any(matrix.REPEAT_FLAG_RE.search(arg) for arg in command):
        raise ValueError(f"{what}: command passes a --repeat flag, not a distinct-key run")
    if any(SKIP_L2_FLAG_RE.search(arg) for arg in command):
        raise ValueError(f"{what}: command passes a --skip-l2 flag, not a complete L2 run")
    if any(SYNTHETIC_FLAG_RE.search(arg) for arg in command):
        raise ValueError(f"{what}: command passes a --synthetic flag, not a real run")
    source = entry.get("command_source")
    if type(source) is not str or source not in COMMAND_SOURCES:
        raise ValueError(f"{what}: command_source must be one of {', '.join(COMMAND_SOURCES)}")
    if source == "builtin":
        spec = _builtin_bench_schemes().get(scheme)
        if spec is None or not spec.command:
            raise ValueError(f"{what}: scheme has no builtin prover command in the registry")
        if command != list(spec.command):
            raise ValueError(f"{what}: builtin command differs from the registry")
        if slots != spec.slots:
            raise ValueError(
                f"{what}: builtin slot_count {slots} differs from registry ({spec.slots})"
            )
        allowed = ("single-slot",) if spec.slots == 1 else ("pubkey-digests", "prover-check")
        if entry.get("distinct_key_evidence") not in allowed:
            raise ValueError(f"{what}: builtin distinct_key_evidence differs from the registry")
    else:
        if entry.get("distinct_key_evidence") == "single-slot":
            raise ValueError(f"{what}: an override must report its key count")
        if slots > 1 and digests is None:
            raise ValueError(f"{what}: a multi-slot override must list pubkey_digests")


def check_bench_measurement(
    entry: dict, max_rss_mb: float, seen_evidence_dirs: set[str], what: str
) -> None:
    samples = entry["samples"]
    if type(samples) is not list or not 1 <= len(samples) <= MAX_BENCH_RUNS:
        raise ValueError(f"{what}: expected 1 to {MAX_BENCH_RUNS} samples")
    for index, sample in enumerate(samples, 1):
        where = f"{what} sample {index}"
        matrix.check_fields(sample, BENCH_SAMPLE_KEYS, set(), where)
        if type(sample["exit_code"]) is not int or sample["exit_code"] != 0:
            raise ValueError(f"{where}: exit_code must be 0")
        location = sample["evidence_dir"]
        if not isinstance(location, str) or not location.strip() or "\0" in location:
            raise ValueError(f"{where}: evidence_dir must be a relative path")
        path = PurePosixPath(location)
        if not path.parts or path.is_absolute() or ".." in path.parts or location != path.as_posix():
            raise ValueError(f"{where}: evidence_dir must be a canonical path beside the receipt")
        if location in seen_evidence_dirs:
            raise ValueError(f"{where}: samples share an evidence_dir")
        seen_evidence_dirs.add(location)
        if not check_time(sample["total_s"], f"{where}: total_s"):
            raise ValueError(f"{where}: total_s must be positive")
        for key in TIMING_KEYS[:-1]:
            if sample[key] is not None:
                check_time(sample[key], f"{where}: {key}")
        check_pos_num(sample["peak_rss_mb"], f"{where}: peak_rss_mb")
        if sample["proof_bytes"] is not None:
            check_pos_int(sample["proof_bytes"], f"{where}: proof_bytes")
        if sample["artifact"] is not None:
            matrix.check_fields(sample["artifact"], {"sha256", "files"}, set(), f"{where}: artifact")
            files = sample["artifact"]["files"]
            if type(files) is not list or not files:
                raise ValueError(f"{where}: artifact must list at least one file")

    for key in TIMING_KEYS:
        check_stats(entry[key], [sample[key] for sample in samples], f"{what}: {key}")
    if entry["l0_s"] is None:
        raise ValueError(f"{what}: missing L0 timing")

    rss = check_pos_num(entry["peak_rss_mb"], f"{what}: peak_rss_mb")
    if rss > max_rss_mb:
        raise ValueError(f"{what}: peak_rss_mb {rss} exceeds host RAM ({max_rss_mb:.2f} MB)")
    if rss != max(sample["peak_rss_mb"] for sample in samples):
        raise ValueError(f"{what}: peak_rss_mb {rss} does not match max sample peak_rss_mb")

    proofs = [sample["proof_bytes"] for sample in samples if sample["proof_bytes"] is not None]
    proof = entry["proof_bytes"]
    if proof is not None:
        check_pos_int(proof, f"{what}: proof_bytes")
    if (proofs and len(proofs) != len(samples)) or proof != max(proofs, default=None):
        raise ValueError(f"{what}: proof_bytes does not match the samples")

    artifacts = sum(sample["artifact"] is not None for sample in samples)
    if artifacts not in (0, len(samples)):
        raise ValueError(f"{what}: artifact is present in only some samples")
    required = (*TIMING_KEYS, "peak_rss_mb", "proof_bytes", "soundness_bits")
    missing = [key for key in required if entry[key] is None]
    if not artifacts:
        missing.append("artifact")
    expected_status = "PARTIAL" if missing else "MEASURED"
    if entry["status"] != expected_status:
        raise ValueError(f"{what}: status must be {expected_status} for the recorded measurements")
    if entry["missing"] != missing:
        raise ValueError(f"{what}: missing does not match the recorded measurements")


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
                return check_text(candidate, "offchain source")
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
    executive: bool = False,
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
    capacities = ("C1", "C2", *CAPACITIES) if executive else CAPACITIES
    mapped: dict[str, dict[str, dict]] = {}
    notes: list[str] = []
    seen_evidence_dirs: set[str] = set()

    for name, (exp, st) in SCHEME_META.items():
        entry = schemes[name]
        what = f"offchain scheme {name}"
        matrix.check_fields(entry, BENCH_ENTRY_KEYS, set(), what)
        if entry.get("experimental") is not exp:
            raise ValueError(f"{what}: experimental must be {json.dumps(exp)}")
        if entry.get("stateful") is not st:
            raise ValueError(f"{what}: stateful must be {json.dumps(st)}")

        status = matrix.choice(entry.get("status"), ("MEASURED", "PARTIAL", "UNMEASURED"), f"{what}: status")
        if status == "UNMEASURED":
            if entry["samples"] != [] or any(entry[key] is not None for key in BENCH_METRICS):
                raise ValueError(f"{what}: UNMEASURED entry contains measurements")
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
        check_bench_command(name, entry, slots, digests, what)

        bits = entry["soundness_bits"]
        if bits is not None:
            bits = check_pos_num(bits, f"{what}: soundness_bits", limit=MAX_SOUNDNESS_BITS)
            source = entry["soundness_source"]
            if not isinstance(source, str) or not source.strip():
                raise ValueError(f"{what}: soundness_bits needs a soundness_source")
        check_bench_measurement(entry, max_rss_mb, seen_evidence_dirs, what)

        capacity = f"C{slots}"
        if capacity not in capacities:
            notes.append(
                f"skipped {name} off-chain entry: slot_count {slots} is not a dossier capacity "
                f"({capacities[0]}..{capacities[-1]})"
            )
            continue
        if executive and digests is None:
            notes.append(f"skipped {name} off-chain entry: no pubkey_digests")
            continue
        if not executive and bits is None:
            notes.append(f"skipped {name} off-chain entry: soundness_bits is null")
            continue
        if status != "MEASURED":
            notes.append(f"skipped {name} off-chain entry: status is {status}, need MEASURED")
            continue

        sig_ver = sig_ver_overrides.get(name, "in_proof")
        matrix.choice(sig_ver, ("in_proof", "external"), f"{what}: signature_verification")
        total = entry["total_s"]
        median = check_pos_num(total["median"], f"{what}: total_s.median")
        if not math.isfinite(distinct * 3600 / median):
            raise ValueError(f"{what}: total_s.median is too small for finite throughput")

        signing_path = calendar_signing_path if name == SIGNING_PATH_SCHEME else None
        signing = path_fields(name, signing_path, True, what)
        source = format_offchain_source(git_sha, git_dirty, recorded_utc, entry.get("soundness_source"))
        mapped.setdefault(name, {})[capacity] = {
            "source": source,
            "soundness_bits": bits,
            "signature_verification": sig_ver,
            "distinct_keys": distinct,
            "runs": total["runs"],
            "hardware": hardware,
            "prover_median_s": median,
            "peak_rss_mb": entry["peak_rss_mb"],
            **signing,
        }
        if executive:
            mapped[name][capacity].update(
                command=entry["command"], pubkey_digests=digests, proof_bytes=entry["proof_bytes"],
            )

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


def dossier_json(dossier: dict) -> str:
    # The renderer limits the file on disk. The encoder's default ASCII escaping
    # makes the character count equal to the UTF-8 byte count.
    encoder = json.JSONEncoder(indent=2, sort_keys=True, allow_nan=False)
    with io.StringIO() as output:
        for chunk in encoder.iterencode(dossier):
            if output.tell() + len(chunk) >= MAX_DOSSIER_BYTES:
                raise ValueError(f"dossier exceeds renderer limit of {MAX_DOSSIER_BYTES} bytes")
            output.write(chunk)
        output.write("\n")
        return output.getvalue()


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
        if args.evidence is not None and evidence is None:
            raise ValueError("evidence must be an object")
        if args.offchain is not None and offchain is None:
            raise ValueError("offchain receipt must be an object")
        dossier, notes = adapt_with_notes(
            evidence,
            args.release,
            offchain,
            drop_repeated_witness=args.drop_repeated_witness,
            calendar_signing_path=args.calendar_signing_path,
        )
        text = dossier_json(dossier)
        inputs = [p for p in (args.evidence, args.offchain) if p is not None]
        matrix.write_output(args.out, text, [*inputs, Path(__file__)])
        for note in notes:
            print(f"note: {note}", file=sys.stderr)
    except (KeyError, TypeError, OverflowError, RecursionError) as exc:
        parser.error(f"malformed input ({type(exc).__name__}: {exc})")
    except OSError as exc:
        parser.error(exc.strerror or "file operation failed")
    except ValueError as exc:
        parser.error(str(exc))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
