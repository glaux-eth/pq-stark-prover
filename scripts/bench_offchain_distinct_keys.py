#!/usr/bin/env python3
"""Record off-chain prover benchmarks with one distinct key per slot.

Use --plan to print the commands, --dry-run to check them and emit an empty
receipt, --run to measure one scheme, and --validate to check a receipt.

A scheme without a prover in this repository can be measured by appending
"-- COMMAND ARGS". That command must print one line of the form
"OFFCHAIN_BENCH {json}". See docs/offchain-prover-benchmark-methodology.md.
"""

from __future__ import annotations

import argparse
import fcntl
import hashlib
import json
import math
import os
import platform
import re
import shlex
import stat
import subprocess
import sys
import tempfile
import time
from collections.abc import Callable
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path, PurePosixPath

SCHEMA_VERSION = "pq-stark-prover.offchain-bench.v1"
ROOT = Path(__file__).resolve().parent.parent
SCRIPT = "scripts/bench_offchain_distinct_keys.py"
DEFAULT_OUT = "target/offchain-bench/receipt.json"
LOCK_PATH = Path("/tmp") / f"pq-stark-prover-offchain-bench-{os.getuid()}.lock"
PROTOCOL_PREFIX = "OFFCHAIN_BENCH "
ARTIFACT_ENV = "OFFCHAIN_BENCH_ARTIFACT_DIR"
ARTIFACT_ARG = "{artifacts}"

MB = 1_000_000
HASH_BLOCK_BYTES = 1024 * 1024
MAX_RUNS = 100
# Provers print rounded times, so allow a small excess over the wall clock.
LAYER_TOLERANCE_S = 0.01
# ram_gib is rounded to two decimals, so allow for that when comparing decimal MB RSS.
RAM_TOLERANCE_MB = 8

LAYERS = ("l0_s", "l1_s", "l2_s")
TIMINGS = (*LAYERS, "total_s")
# A scheme is MEASURED only if every one of these was recorded.
REQUIRED = (*TIMINGS, "peak_rss_mb", "proof_bytes", "soundness_bits", "artifact")
METRICS = (
    "command",
    "command_source",
    "slot_count",
    "distinct_keys_count",
    "distinct_key_evidence",
    "pubkey_digests",
    *TIMINGS,
    "peak_rss_mb",
    "proof_bytes",
    "l0_proof_bytes",
    "soundness_bits",
    "soundness_source",
)
ENTRY_KEYS = {
    "status",
    "reason",
    "standard",
    "stateful",
    "experimental",
    *METRICS,
    "missing",
    "samples",
}
SAMPLE_KEYS = {
    *TIMINGS,
    "peak_rss_mb",
    "proof_bytes",
    "l0_proof_bytes",
    "load_avg_1m",
    "exit_code",
    "stdout_sha256",
    "stderr_sha256",
    "artifact",
    "evidence_dir",
}
RECEIPT_KEYS = {"schema_version", "recorded_utc", "host", "git_sha", "git_dirty", "schemes"}
HOST_KEYS = {"cpu_model", "logical_cores", "os", "os_release", "arch", "ram_gib"}
PROTOCOL_KEYS = {
    "slot_count",
    "distinct_keys_count",
    *LAYERS,
    "proof_bytes",
    "l0_proof_bytes",
    "soundness_bits",
}

HEX64 = re.compile(r"[0-9a-f]{64}")
FILE_NAME = re.compile(r"[A-Za-z0-9_-][A-Za-z0-9._-]*")
# --repeat, --repeat=N, --repeat-witness and --repeat_witness, bare, quoted, or shell-delimited.
# Same pattern as quorum/scripts/v1_testnet_matrix.py REPEAT_FLAG_RE.
REPEAT_FLAG = re.compile(r"(?<![A-Za-z0-9_-])--repeat(?![A-Za-z0-9])")

# Pattern, bytes per reported unit and flag for each supported /usr/bin/time.
TIME_FORMATS = {
    "Darwin": (
        re.compile(r"^[ \t]*(\S+)[ \t]+maximum resident set size[ \t]*\r?$", re.MULTILINE),
        1,
        "-l",
    ),
    "Linux": (
        re.compile(r"^[ \t]*Maximum resident set size \(kbytes\):[ \t]*(\S+)[ \t]*\r?$", re.MULTILINE),
        1024,
        "-v",
    ),
}


class BenchError(Exception):
    """A measurement or receipt that must not be accepted."""


def require(condition: bool, message: str) -> None:
    if not condition:
        raise BenchError(message)


def is_int(value, low: int) -> bool:
    return type(value) is int and low <= value < 1 << 63


def is_number(value) -> bool:
    """Accept finite JSON numbers. Booleans are not numbers here."""
    return is_int(value, -(1 << 63)) or (type(value) is float and math.isfinite(value))


def is_text(value) -> bool:
    return isinstance(value, str) and bool(value.strip())


def is_digest(value) -> bool:
    return isinstance(value, str) and HEX64.fullmatch(value) is not None


def strict_json(text: str):
    """Parse JSON, rejecting repeated fields and non-finite constants."""

    def pairs(items):
        result = dict(items)
        require(len(result) == len(items), "repeated JSON field")
        return result

    def constant(name):
        raise BenchError(f"non-finite JSON number {name}")

    def finite_float(token):
        value = float(token)
        require(math.isfinite(value), "non-finite JSON number")
        return value

    try:
        value = json.loads(
            text, object_pairs_hook=pairs, parse_constant=constant, parse_float=finite_float
        )
        # Reject unpaired Unicode surrogates, including those from JSON escapes.
        json.dumps(value, ensure_ascii=False).encode("utf-8")
        return value
    except (ValueError, RecursionError) as exc:
        raise BenchError("invalid JSON") from exc


def exact_keys(value, keys: set, where: str) -> None:
    require(isinstance(value, dict), f"{where}: expected an object")
    missing = sorted(keys - value.keys())
    unknown = sorted(value.keys() - keys)
    require(not missing, f"{where}: missing field {', '.join(missing)}")
    require(not unknown, f"{where}: unknown field {', '.join(unknown)}")


# Measurement helpers


def summarize(values: list) -> dict:
    """Summarize samples. p95 uses the nearest-rank rule, without interpolation."""
    require(bool(values), "no samples")
    ordered = sorted(values)
    n = len(ordered)
    middle = n // 2
    median = ordered[middle]
    if n % 2 == 0:
        lower, upper = ordered[middle - 1], median
        median = (lower + upper) / 2
        if math.isinf(median):
            median = lower / 2 + upper / 2
    rank = (95 * n + 99) // 100
    return {
        "min": ordered[0],
        "median": median,
        "p95": ordered[rank - 1],
        "max": ordered[-1],
        "runs": n,
    }


def time_command(system: str) -> list:
    require(system in TIME_FORMATS, f"unsupported operating system {system}")
    return ["/usr/bin/time", TIME_FORMATS[system][2]]


def parse_peak_rss_mb(text: str, system: str) -> float:
    """Convert the resident-set line of /usr/bin/time to decimal MB (1,000,000 bytes).

    macOS reports bytes and GNU time reports KiB. The timing report follows the
    command's own stderr, so the last matching line is the genuine one.
    """
    require(system in TIME_FORMATS, f"unsupported operating system {system}")
    pattern, unit, _ = TIME_FORMATS[system]
    matches = pattern.findall(text)
    require(bool(matches), "no maximum resident set size in the /usr/bin/time output")
    raw = matches[-1]
    require(len(raw) <= 19 and raw.isascii() and raw.isdecimal(), "invalid resident set size")
    size = int(raw)
    require(size < 1 << 63, "invalid resident set size")
    require(size > 0, "/usr/bin/time reported a zero resident set size")
    mb = size * unit / MB
    return round(mb, 6) or mb


def check_distinct_keys(slot_count, distinct_keys_count, digests=None) -> None:
    """Fail unless every slot has its own key."""
    require(is_int(slot_count, 1), "slot_count must be a positive integer")
    require(is_int(distinct_keys_count, 1), "distinct_keys_count must be a positive integer")
    require(
        distinct_keys_count == slot_count,
        f"distinct_keys_count {distinct_keys_count} does not equal slot_count {slot_count}",
    )
    if digests is None:
        return
    require(
        isinstance(digests, list) and all(is_digest(d) for d in digests),
        "pubkey_digests must be a list of lowercase SHA-256 hex digests",
    )
    require(
        len(digests) == slot_count,
        f"{len(digests)} public-key digests for {slot_count} slots",
    )
    require(len(set(digests)) == slot_count, "duplicate public-key digest: a key was repeated")


def check_no_repeat_flag(command: list, where: str) -> None:
    """A prover run with a repeat flag fills its slots from one witness, not distinct keys."""
    require(
        not any(REPEAT_FLAG.search(arg) for arg in command),
        f"{where}: the command passes a --repeat flag, so it cannot be a distinct-key benchmark",
    )


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for block in iter(lambda: stream.read(HASH_BLOCK_BYTES), b""):
            digest.update(block)
    return digest.hexdigest()


def manifest_sha256(files: list) -> str:
    """Hash the listing that sha256sum prints for the files in name order."""
    listing = "".join(f"{item['sha256']}  {item['name']}\n" for item in files)
    return hashlib.sha256(listing.encode()).hexdigest()


def hash_artifacts(directory: Path) -> dict | None:
    require(not directory.is_symlink(), "symlink in artifacts")
    require(directory.is_dir(), "artifacts is not a directory")
    files = []
    for path in sorted(directory.iterdir(), key=lambda p: p.name):
        require(FILE_NAME.fullmatch(path.name) is not None, "unsupported artifact file name")
        require(path.is_file() and not path.is_symlink(), f"{path.name}: not a regular file")
        size = path.stat().st_size
        require(size > 0, f"{path.name}: empty artifact")
        files.append({"name": path.name, "bytes": size, "sha256": sha256_file(path)})
    return {"sha256": manifest_sha256(files), "files": files} if files else None


def read_log(path: Path, where: str) -> bytes:
    require(not path.is_symlink() and path.is_file(), f"{where}: invalid {path.name}")
    return path.read_bytes()


# Prover output parsers


@dataclass(frozen=True)
class Report:
    """What a prover said about one run."""

    slot_count: int
    distinct_keys_count: int
    evidence: str
    l0_s: float | None
    l1_s: float | None = None
    l2_s: float | None = None
    # Bare serialized proof payload bytes (not the full signed RLP tx wire_bytes).
    proof_bytes: int | None = None
    l0_proof_bytes: int | None = None
    soundness_bits: float | None = None
    soundness_source: str | None = None
    pubkey_digests: list | None = None


QUORUM_SLOTS = 16
QUORUM_BITS = 101.578338
QUORUM_FILES_LEGACY = {
    "manifest.bin",
    *(f"l0-{slot}.bin" for slot in range(QUORUM_SLOTS)),
    *(f"l1a-{group}.bin" for group in range(QUORUM_SLOTS // 4)),
}
QUORUM_FILES = QUORUM_FILES_LEGACY | {"l1b-proof.bin", "l2-proof.bin"}
HEX64_0X = re.compile(r"0x[0-9a-f]{64}")


def _check_quorum_artifacts(reported, disk_files: dict, wire_bytes: int) -> None:
    """Cross-check quorum-prover's reported artifact manifest against hashed disk files."""
    exact_keys(reported, {"manifest", "l0", "l1a", "l1b", "l2"}, "quorum-prover artifacts")
    l0 = reported["l0"]
    l1a = reported["l1a"]
    require(isinstance(l0, list) and len(l0) == QUORUM_SLOTS, "quorum-prover artifacts.l0 count mismatch")
    require(
        isinstance(l1a, list) and len(l1a) == QUORUM_SLOTS // 4,
        "quorum-prover artifacts.l1a count mismatch",
    )
    require(reported["l2"] is not None, "quorum-prover artifacts.l2 must be present")
    entries = [reported["manifest"], *l0, *l1a, reported["l1b"], reported["l2"]]
    seen = {}
    for entry in entries:
        exact_keys(entry, {"file", "sha256", "bytes"}, "quorum-prover artifact")
        name = entry["file"]
        require(isinstance(name, str) and name not in seen, "duplicate or invalid quorum-prover artifact")
        require(
            isinstance(entry["sha256"], str) and HEX64_0X.fullmatch(entry["sha256"]) is not None,
            f"quorum-prover artifact {name} has invalid sha256",
        )
        require(is_int(entry["bytes"], 1), f"quorum-prover artifact {name} has invalid bytes")
        seen[name] = (entry["bytes"], entry["sha256"][2:])
    require(seen == disk_files, "quorum-prover artifacts disagree with proof files on disk")
    require(
        seen["l2-proof.bin"][0] == wire_bytes,
        "quorum-prover l2-proof.bin size disagrees with wire_bytes",
    )


def parse_quorum(stdout: str, stderr: str, artifact: dict | None) -> Report:
    """Read `quorum-prover bench --json` for a full capacity-16 quorum."""
    lines = [line for line in stdout.split("\n") if line.strip()]
    require(len(lines) == 1, "expected one JSON line from quorum-prover")
    data = strict_json(lines[0])
    require(isinstance(data, dict), "expected a JSON object from quorum-prover")
    expected = {
        "capacity": QUORUM_SLOTS,
        "approvals": QUORUM_SLOTS,
        "distinct_keys": QUORUM_SLOTS,
        "padding_slots": 0,
        # Fewer fresh proofs would mean that a checkpoint was reused.
        "l0_real_proved": QUORUM_SLOTS,
        "l0_padding_proved": 0,
        "skip_l2": False,
    }
    for key, value in expected.items():
        found = data.get(key)
        require(
            type(found) is type(value) and found == value,
            f"quorum-prover {key} is {found!r}, expected {value!r}",
        )

    def seconds(*keys):
        for key in keys:
            require(
                is_number(data.get(key)) and data[key] >= 0,
                f"quorum-prover {key} is not a nonnegative number",
            )
        return round(sum(data[key] for key in keys) / 1000, 6)

    # quorum-prover bench --json labels the bare encoded proof payload "wire_bytes";
    # normalize it to proof_bytes so it never collides with full RLP tx wire_bytes.
    require(is_int(data.get("wire_bytes"), 1), "quorum-prover wire_bytes must be a positive integer")
    disk_files = (
        {item["name"]: (item["bytes"], item["sha256"]) for item in artifact["files"]}
        if artifact
        else {}
    )
    if "artifacts" in data:
        require(disk_files.keys() == QUORUM_FILES, "unexpected set of quorum proof files")
        _check_quorum_artifacts(data["artifacts"], disk_files, data["wire_bytes"])
    else:
        require(
            disk_files.keys() in (QUORUM_FILES, QUORUM_FILES_LEGACY),
            "unexpected set of quorum proof files",
        )

    digests = None
    evidence = "prover-check"
    if "pubkey_digests" in data:
        raw_digests = data["pubkey_digests"]
        require(
            isinstance(raw_digests, list)
            and all(isinstance(d, str) and HEX64_0X.fullmatch(d) is not None for d in raw_digests),
            "quorum-prover pubkey_digests must be a list of 0x-prefixed lowercase SHA-256 digests",
        )
        digests = [d[2:] for d in raw_digests]
        check_distinct_keys(data["capacity"], data["distinct_keys"], digests)
        evidence = "pubkey-digests"

    return Report(
        slot_count=data["capacity"],
        distinct_keys_count=data["distinct_keys"],
        evidence=evidence,
        l0_s=seconds("l0_real_prove_ms"),
        l1_s=seconds("l1a_prove_total_ms", "l1b_prove_ms"),
        l2_s=seconds("l2_wrap_prove_ms"),
        proof_bytes=data.get("wire_bytes"),
        l0_proof_bytes=max(size for name, (size, _) in disk_files.items() if name.startswith("l0-")),
        soundness_bits=QUORUM_BITS,
        soundness_source="quorum/README.md, C16 composed classical Johnson estimate",
        pubkey_digests=digests,
    )


UNIT_SECONDS = {"ns": 1e-9, "µs": 1e-6, "ms": 1e-3, "s": 1.0}
NUMBER = r"(?P<value>\d+(?:\.\d+)?)"
DURATION = NUMBER + r"(?P<unit>ns|µs|ms|s)"


def l0_test_parser(pattern: str) -> Callable:
    """Build a parser for a Rust test that proves one signature at L0."""
    compiled = re.compile(pattern)

    def parse(stdout: str, stderr: str, artifact: dict | None) -> Report:
        matches = list(compiled.finditer(stdout + "\n" + stderr))
        require(len(matches) == 1, f"expected one L0 measurement, found {len(matches)}")
        found = matches[0]
        return Report(
            slot_count=1,
            distinct_keys_count=1,
            evidence="single-slot",
            l0_s=round(float(found["value"]) * UNIT_SECONDS[found["unit"]], 6),
            l0_proof_bytes=int(found["bytes"]),
        )

    return parse


parse_lean = l0_test_parser(
    r"prove_recursive=" + DURATION + r" bridge_verify=\S+ l0_proof_bytes=(?P<bytes>\d+)"
)
parse_falcon = l0_test_parser(
    r"prove_(?P<unit>ms)=" + NUMBER + r" verify_ms=\S+ bytes=(?P<bytes>\d+)"
)
parse_ml_dsa = l0_test_parser(
    r" prove=" + DURATION + r" verifier_setup=\S+ verify=\S+ bytes=(?P<bytes>\d+)"
)

# Match the fields printed by the measured Rust tests, including their decimal precision.
UNPADDED_UINT = r"(?:0|[1-9][0-9]*)"
FIXED_MILLIS = rf"{UNPADDED_UINT}\.[0-9]{{3}}"
RUST_SUMMARY_END = r"(?=[ \t]*(?:\r?\n|\Z))"

parse_calendar_shrincs = l0_test_parser(
    rf"(?<!\S)path=fast rows={UNPADDED_UINT} slots={UNPADDED_UINT} "
    rf"permutations={UNPADDED_UINT} main={UNPADDED_UINT} fixed={UNPADDED_UINT} aux=0 "
    rf"shifted={UNPADDED_UINT} constraints={UNPADDED_UINT} degree={UNPADDED_UINT} "
    rf"setup_ms={FIXED_MILLIS} prove_(?P<unit>ms)=(?P<value>{FIXED_MILLIS}) "
    rf"verify_ms={FIXED_MILLIS} bytes=(?P<bytes>[1-9][0-9]*){RUST_SUMMARY_END}"
)
parse_lean_xmss = l0_test_parser(
    rf"(?<!\S)rows={UNPADDED_UINT} main={UNPADDED_UINT} fixed={UNPADDED_UINT} aux=0 "
    rf"next={UNPADDED_UINT} constraints={UNPADDED_UINT} degree={UNPADDED_UINT} "
    rf"setup_ms={FIXED_MILLIS} prove_(?P<unit>ms)=(?P<value>{FIXED_MILLIS}) "
    rf"verify_ms={FIXED_MILLIS} bytes=(?P<bytes>[1-9][0-9]*) "
    rf"johnson_bits={UNPADDED_UINT}\.[0-9]{{2}}{RUST_SUMMARY_END}"
)


def parse_protocol(stdout: str, stderr: str, artifact: dict | None) -> Report:
    """Read the line printed by a prover supplied on the command line."""
    lines = [line for line in stdout.split("\n") if line.startswith(PROTOCOL_PREFIX)]
    require(len(lines) == 1, f"expected one {PROTOCOL_PREFIX.strip()} line, found {len(lines)}")
    data = strict_json(lines[0][len(PROTOCOL_PREFIX) :])
    require(isinstance(data, dict), "prover output must be a JSON object")
    exact_keys(data, PROTOCOL_KEYS | ({"pubkey_digests"} & data.keys()), "prover output")
    digests = data.get("pubkey_digests")
    if "pubkey_digests" in data:
        require(isinstance(digests, list), "pubkey_digests must be a list when present")
    check_distinct_keys(data["slot_count"], data["distinct_keys_count"], digests)
    # An external prover's own count is not evidence. With more than one slot it
    # must list one digest per key, so that a repeated key is visible.
    require(
        digests is not None or data["slot_count"] == 1,
        "prover output must list pubkey_digests when slot_count is above 1",
    )
    for key in LAYERS:
        value = data[key]
        require(
            value is None or (is_number(value) and value >= 0),
            f"prover output {key} must be a nonnegative number or null",
        )
    require(data["l0_s"] is not None, "prover output must include an L0 timing")
    for key in ("proof_bytes", "l0_proof_bytes"):
        value = data[key]
        require(value is None or is_int(value, 1), f"{key} must be a positive integer or null")
    bits = data["soundness_bits"]
    require(bits is None or (is_number(bits) and bits > 0), "soundness_bits must be positive or null")
    return Report(
        slot_count=data["slot_count"],
        distinct_keys_count=data["distinct_keys_count"],
        evidence="prover-check" if digests is None else "pubkey-digests",
        **{key: None if data[key] is None else round(data[key], 6) for key in LAYERS},
        proof_bytes=data["proof_bytes"],
        l0_proof_bytes=data["l0_proof_bytes"],
        soundness_bits=bits,
        soundness_source=None if bits is None else "reported by the prover",
        pubkey_digests=digests,
    )


# Scheme registry


@dataclass(frozen=True)
class Scheme:
    standard: str
    stateful: bool
    experimental: bool
    # Text that must exist in the repository for the entry to be current.
    anchors: tuple = ()
    build: tuple = ()
    command: tuple = ()
    parser: Callable | None = None
    slots: int = 0
    coverage: str = ""
    # Why the repository cannot measure this scheme.
    blocker: str = ""


def cargo_test(manifest: str, package: str, target: tuple, name: str) -> dict:
    base = ("cargo", "test", "--release", "--locked", "--offline")
    base += ("--manifest-path", manifest, "-p", package, *target)
    return {
        "build": (*base, "--no-run"),
        "command": (*base, name, "--", "--exact", "--nocapture"),
        "slots": 1,
        "coverage": "L0 only, one proof under one key",
    }


SCHEMES = {
    "slh-dsa-sha2-128s": Scheme(
        standard="NIST FIPS 205",
        stateful=False,
        experimental=False,
        anchors=(
            ("quorum/crates/quorum-prover/src/bench.rs", '"--distinct-keys"'),
            ("quorum/crates/quorum-prover/src/bench.rs", "l0_real_prove_ms"),
            ("quorum/README.md", str(QUORUM_BITS)),
        ),
        build=(
            *("cargo", "build", "--release", "--locked", "--offline"),
            *("--manifest-path", "quorum/Cargo.toml", "-p", "quorum-prover"),
            *("--target-dir", "quorum/target"),
        ),
        command=(
            *("quorum/target/release/quorum-prover", "bench"),
            *("--capacity", str(QUORUM_SLOTS), "--distinct-keys", str(QUORUM_SLOTS)),
            *("--json", "--checkpoint-dir", ARTIFACT_ARG),
        ),
        parser=parse_quorum,
        slots=QUORUM_SLOTS,
        coverage="L0, L1 and L2 for a full quorum without padding",
    ),
    "leansphincs-160": Scheme(
        standard="non-NIST leanSPHINCS draft",
        stateful=False,
        experimental=False,
        anchors=(
            ("lean-sphincs/README.md", "**Experimental / pre-freeze.**"),
            (
                "lean-sphincs/crates/lean-sphincs-quorum/tests/quorum_bridge.rs",
                "fn live_ef_vector_end_to_end_l0_stark_quorum_binding()",
            ),
        ),
        parser=parse_lean,
        **cargo_test(
            "lean-sphincs/Cargo.toml",
            "lean-sphincs-quorum",
            ("--test", "quorum_bridge"),
            "live_ef_vector_end_to_end_l0_stark_quorum_binding",
        ),
    ),
    "falcon-512": Scheme(
        standard="Falcon Round 3 padded, draft FIPS 206",
        stateful=False,
        experimental=False,
        anchors=(("crates/falcon-512-air/src/tests.rs", "fn measured_round3_proof()"),),
        parser=parse_falcon,
        **cargo_test("Cargo.toml", "falcon-512-air", ("--lib",), "tests::measured_round3_proof"),
    ),
    "ml-dsa-65": Scheme(
        standard="NIST FIPS 204",
        stateful=False,
        experimental=False,
        anchors=(("crates/ml-dsa-65-air/src/tests.rs", "fn measured_proof()"),),
        parser=parse_ml_dsa,
        **cargo_test("Cargo.toml", "ml-dsa-65-air", ("--lib",), "tests::measured_proof"),
    ),
    "calendar-shrincs": Scheme(
        standard="non-NIST prototype, stateful with a stateless fallback",
        stateful=True,
        experimental=True,
        anchors=(
            ("crates/calendar-shrincs-air/src/tests.rs", "fn measured_fast_proof()"),
            ("crates/calendar-shrincs-air/src/tests.rs", 'measured::<Fast>("fast");'),
        ),
        parser=parse_calendar_shrincs,
        **{
            **cargo_test(
                "Cargo.toml",
                "calendar-shrincs-air",
                ("--lib",),
                "tests::measured_fast_proof",
            ),
            "coverage": "L0 only, fast path (0x01), one proof under one key",
        },
    ),
    "lean-xmss-poseidon2": Scheme(
        standard="non-NIST stateful XMSS draft with Poseidon2",
        stateful=True,
        experimental=False,
        anchors=(("crates/lean-xmss-air/src/tests.rs", "fn measured_proof()"),),
        parser=parse_lean_xmss,
        **cargo_test("Cargo.toml", "lean-xmss-air", ("--lib",), "tests::measured_proof"),
    ),
}


def check_specs() -> None:
    """Check that every registered command still matches the source tree."""
    for name, scheme in SCHEMES.items():
        for relative, text in scheme.anchors:
            path = ROOT / relative
            require(path.is_file(), f"{name}: {relative} does not exist")
            require(text in path.read_text(encoding="utf-8"), f"{name}: {relative} lacks {text!r}")
        for argv in (scheme.build, scheme.command):
            if "--manifest-path" in argv:
                manifest = argv[argv.index("--manifest-path") + 1]
                require((ROOT / manifest).is_file(), f"{name}: {manifest} does not exist")
        require(bool(scheme.command) != bool(scheme.blocker), f"{name}: inconsistent registry entry")


# Receipts


def command_output(argv: list) -> str:
    result = subprocess.run(
        argv, cwd=ROOT, stdin=subprocess.DEVNULL, capture_output=True, text=True, check=False
    )
    require(result.returncode == 0, f"{argv[0]} failed: {result.stderr.strip()[:200]}")
    return result.stdout.strip()


def detect_host(system: str) -> dict:
    if system == "Darwin":
        cpu = command_output(["/usr/sbin/sysctl", "-n", "machdep.cpu.brand_string"])
        ram = int(command_output(["/usr/sbin/sysctl", "-n", "hw.memsize"]))
    elif system == "Linux":
        info = Path("/proc/cpuinfo").read_text(encoding="utf-8", errors="replace")
        found = re.search(r"^model name\s*:\s*(.+)$", info, re.MULTILINE)
        cpu = found[1].strip() if found else platform.processor()
        ram = os.sysconf("SC_PHYS_PAGES") * os.sysconf("SC_PAGE_SIZE")
    else:
        raise BenchError(f"unsupported operating system {system}")
    return {
        "cpu_model": cpu or "unknown",
        "logical_cores": os.cpu_count() or 1,
        "os": system,
        "os_release": platform.release(),
        "arch": platform.machine(),
        "ram_gib": round(ram / 1024**3, 2),
    }


def git_state() -> tuple:
    """Return the commit, dirty flag and fingerprint of tracked changes."""
    sha = command_output(["git", "rev-parse", "HEAD"])
    changes = command_output(["git", "status", "--porcelain", "--untracked-files=no"])
    diff = subprocess.run(
        ["git", "diff", "--binary", "--no-ext-diff", "--no-textconv", "HEAD", "--"],
        cwd=ROOT, stdin=subprocess.DEVNULL, capture_output=True, check=False,
    )
    require(diff.returncode == 0, "git diff failed")
    return sha, bool(changes), hashlib.sha256(diff.stdout).hexdigest()


def utc_now(fmt: str = "%Y-%m-%dT%H:%M:%SZ") -> str:
    return time.strftime(fmt, time.gmtime())


def empty_entry(name: str) -> dict:
    scheme = SCHEMES[name]
    return {
        "status": "UNMEASURED",
        "reason": scheme.blocker or "No measurement has been recorded.",
        "standard": scheme.standard,
        "stateful": scheme.stateful,
        "experimental": scheme.experimental,
        **{key: None for key in METRICS},
        "missing": list(REQUIRED),
        "samples": [],
    }


def new_receipt(host: dict, git: tuple) -> dict:
    return {
        "schema_version": SCHEMA_VERSION,
        "recorded_utc": utc_now(),
        "host": host,
        "git_sha": git[0],
        "git_dirty": git[1],
        "schemes": {name: empty_entry(name) for name in SCHEMES},
    }


def column(samples: list, key: str, where: str) -> list | None:
    """Collect one field over all runs. It must be present in all or none."""
    values = [sample[key] for sample in samples]
    absent = sum(value is None for value in values)
    require(absent in (0, len(values)), f"{where}: {key} is present in only some runs")
    return None if absent else values


def aggregate(samples: list, soundness_bits, where: str) -> dict:
    """Derive every summary field, the missing list and the status from the samples."""
    result = {}
    for key in TIMINGS:
        values = column(samples, key, where)
        result[key] = None if values is None else summarize(values)
    for key in ("peak_rss_mb", "proof_bytes", "l0_proof_bytes"):
        values = column(samples, key, where)
        result[key] = None if values is None else max(values)
    present = {
        **result,
        "soundness_bits": soundness_bits,
        "artifact": column(samples, "artifact", where),
    }
    result["missing"] = [key for key in REQUIRED if present[key] is None]
    result["status"] = "PARTIAL" if result["missing"] else "MEASURED"
    return result


def report_metadata(report: Report) -> dict:
    return {
        "slot_count": report.slot_count,
        "distinct_keys_count": report.distinct_keys_count,
        "distinct_key_evidence": report.evidence,
        "pubkey_digests": report.pubkey_digests,
        "soundness_bits": report.soundness_bits,
        "soundness_source": report.soundness_source,
    }


def build_entry(name: str, command: list, source: str, reports: list, samples: list) -> dict:
    metadata = report_metadata(reports[0])
    require(
        all(report_metadata(report) == metadata for report in reports),
        f"{name}: runs disagree on slots, keys or soundness",
    )
    entry = empty_entry(name)
    entry.update(
        reason=None,
        command=command,
        command_source=source,
        **metadata,
        samples=samples,
    )
    entry.update(aggregate(samples, metadata["soundness_bits"], name))
    return entry


# Validation


def validate_host(host) -> None:
    exact_keys(host, HOST_KEYS, "host")
    for key in ("cpu_model", "os", "os_release", "arch"):
        require(is_text(host[key]), f"host: {key} must be nonempty text")
    require(host["os"] in TIME_FORMATS, "host: unsupported os")
    require(is_int(host["logical_cores"], 1), "host: logical_cores must be a positive integer")
    require(is_number(host["ram_gib"]) and host["ram_gib"] > 0, "host: ram_gib must be positive")


def validate_artifact(artifact, where: str) -> None:
    exact_keys(artifact, {"sha256", "files"}, where)
    files = artifact["files"]
    require(isinstance(files, list) and bool(files), f"{where}: no files")
    for item in files:
        exact_keys(item, {"name", "bytes", "sha256"}, where)
        name = item["name"]
        require(isinstance(name, str) and FILE_NAME.fullmatch(name) is not None, f"{where}: bad name")
        require(is_int(item["bytes"], 1), f"{where}: {name} has no positive size")
        require(is_digest(item["sha256"]), f"{where}: {name} has no SHA-256 digest")
    names = [item["name"] for item in files]
    require(names == sorted(set(names)), f"{where}: names must be sorted and unique")
    require(artifact["sha256"] == manifest_sha256(files), f"{where}: SHA-256 does not match files")


def validate_sample(sample, host: dict, where: str) -> None:
    exact_keys(sample, SAMPLE_KEYS, where)
    for key in TIMINGS:
        value = sample[key]
        if value is None and key in LAYERS:
            continue
        require(is_number(value) and value >= 0, f"{where}: {key} must be a nonnegative number")
    require(sample["total_s"] > 0, f"{where}: total_s must be positive")
    layers = sum(sample[key] or 0 for key in LAYERS)
    require(
        layers <= sample["total_s"] + LAYER_TOLERANCE_S,
        f"{where}: layer times exceed the wall clock",
    )
    rss = sample["peak_rss_mb"]
    require(is_number(rss) and rss > 0, f"{where}: peak_rss_mb must be a positive number")
    # Catches a byte count that was scaled as KiB, which is 1,024 times too large.
    require(
        rss <= host["ram_gib"] * (1024**3) / MB + RAM_TOLERANCE_MB,
        f"{where}: peak_rss_mb exceeds physical memory",
    )
    for key in ("proof_bytes", "l0_proof_bytes"):
        require(
            sample[key] is None or is_int(sample[key], 1),
            f"{where}: {key} must be a positive integer or null",
        )
    load = sample["load_avg_1m"]
    require(is_number(load) and load >= 0, f"{where}: load_avg_1m must be a nonnegative number")
    require(is_int(sample["exit_code"], 0) and sample["exit_code"] == 0, f"{where}: nonzero exit")
    for key in ("stdout_sha256", "stderr_sha256"):
        require(is_digest(sample[key]), f"{where}: {key} must be a SHA-256 digest")
    if sample["artifact"] is not None:
        validate_artifact(sample["artifact"], f"{where}: artifact")
    location = sample["evidence_dir"]
    require(is_text(location), f"{where}: evidence_dir must be nonempty text")
    path = PurePosixPath(location)
    require(
        bool(path.parts) and not path.is_absolute() and ".." not in path.parts
        and "\0" not in location and location == path.as_posix(),
        f"{where}: evidence_dir must stay beside the receipt",
    )


def validate_entry(name: str, entry, host: dict) -> None:
    require(name in SCHEMES, f"unknown scheme {name}")
    scheme = SCHEMES[name]
    exact_keys(entry, ENTRY_KEYS, name)
    for flag in ("stateful", "experimental"):
        require(
            entry[flag] is getattr(scheme, flag),
            f"{name}: {flag} must be {str(getattr(scheme, flag)).lower()}",
        )
    require(entry["standard"] == scheme.standard, f"{name}: standard must be {scheme.standard!r}")
    status = entry["status"]
    require(status in ("MEASURED", "PARTIAL", "UNMEASURED"), f"{name}: unknown status")

    if status == "UNMEASURED":
        require(is_text(entry["reason"]), f"{name}: an unmeasured scheme needs a reason")
        for key in METRICS:
            require(entry[key] is None, f"{name}: {key} must be null when unmeasured")
        require(entry["samples"] == [], f"{name}: unmeasured scheme has samples")
        require(entry["missing"] == list(REQUIRED), f"{name}: missing must list every metric")
        return

    require(entry["reason"] is None, f"{name}: a measured scheme has no reason field")
    slots, digests = entry["slot_count"], entry["pubkey_digests"]
    try:
        check_distinct_keys(slots, entry["distinct_keys_count"], digests)
    except BenchError as exc:
        raise BenchError(f"{name}: {exc}") from exc
    evidence_ok = {
        "pubkey-digests": digests is not None,
        "prover-check": digests is None,
        "single-slot": digests is None and slots == 1,
    }
    evidence = entry["distinct_key_evidence"]
    require(
        isinstance(evidence, str) and evidence_ok.get(evidence, False),
        f"{name}: inconsistent distinct_key_evidence",
    )

    command = entry["command"]
    require(
        isinstance(command, list) and bool(command) and all(isinstance(a, str) for a in command),
        f"{name}: command must be a list of strings",
    )
    require(entry["command_source"] in ("builtin", "override"), f"{name}: unknown command_source")
    check_no_repeat_flag(command, name)
    if entry["command_source"] == "builtin":
        require(command == list(scheme.command), f"{name}: command differs from the registry")
        require(slots == scheme.slots, f"{name}: slot_count differs from the registry")
        allowed = ("single-slot",) if scheme.slots == 1 else ("pubkey-digests", "prover-check")
        require(evidence in allowed, f"{name}: distinct_key_evidence differs from the registry")
    else:
        require(evidence != "single-slot", f"{name}: an override must report its key count")
        require(
            slots == 1 or evidence == "pubkey-digests",
            f"{name}: a multi-slot override must list pubkey_digests",
        )

    bits = entry["soundness_bits"]
    if bits is None:
        require(entry["soundness_source"] is None, f"{name}: soundness_source without bits")
    else:
        require(is_number(bits) and bits > 0, f"{name}: soundness_bits must be positive")
        require(is_text(entry["soundness_source"]), f"{name}: soundness_bits needs a source")

    samples = entry["samples"]
    require(
        isinstance(samples, list) and 1 <= len(samples) <= MAX_RUNS,
        f"{name}: expected 1 to {MAX_RUNS} samples",
    )
    for index, sample in enumerate(samples, 1):
        validate_sample(sample, host, f"{name} run {index}")
    locations = [sample["evidence_dir"] for sample in samples]
    require(len(set(locations)) == len(locations), f"{name}: runs share an evidence_dir")

    for key, value in aggregate(samples, bits, name).items():
        actual = entry[key]
        if key in TIMINGS and isinstance(actual, dict):
            for statistic in ("min", "median", "p95", "max"):
                require(is_number(actual.get(statistic)), f"{name}: {key}.{statistic} must be a number")
            require(is_int(actual.get("runs"), 1), f"{name}: {key}.runs must be an integer")
            if value is not None and actual["median"] == round(value["median"], 6):
                # Earlier v1 receipts rounded the computed median to six decimal places.
                value = {**value, "median": actual["median"]}
        if key in ("peak_rss_mb", "proof_bytes", "l0_proof_bytes") and actual is not None:
            valid = is_number(actual) if key == "peak_rss_mb" else is_int(actual, 1)
            require(valid, f"{name}: invalid {key} summary")
        require(actual == value, f"{name}: {key} does not match the samples")
    require(entry["l0_s"] is not None, f"{name}: no L0 timing")


def validate_receipt(data) -> None:
    exact_keys(data, RECEIPT_KEYS, "receipt")
    require(data["schema_version"] == SCHEMA_VERSION, "receipt: unsupported schema_version")
    require(
        isinstance(data["recorded_utc"], str)
        and re.fullmatch(r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ", data["recorded_utc"]) is not None,
        "receipt: recorded_utc must be a UTC timestamp",
    )
    require(
        isinstance(data["git_sha"], str)
        and re.fullmatch(r"[0-9a-f]{40}|[0-9a-f]{64}", data["git_sha"]) is not None,
        "receipt: git_sha must be a full commit hash",
    )
    require(type(data["git_dirty"]) is bool, "receipt: git_dirty must be a boolean")
    validate_host(data["host"])
    schemes = data["schemes"]
    require(isinstance(schemes, dict), "schemes: expected an object")
    unknown = sorted(schemes.keys() - SCHEMES.keys())
    require(not unknown, f"unknown scheme {', '.join(unknown)}")
    missing = [name for name in SCHEMES if name not in schemes]
    require(not missing, f"schemes: missing {', '.join(missing)}")
    for name, entry in schemes.items():
        validate_entry(name, entry, data["host"])
    locations = [sample["evidence_dir"] for entry in schemes.values() for sample in entry["samples"]]
    require(len(set(locations)) == len(locations), "receipt: runs share an evidence_dir")


def verify_evidence(data: dict, base: Path) -> tuple:
    """Rehash files and cross-check the measurements they report."""
    checked = absent = 0
    base = base.resolve()
    for name, entry in data["schemes"].items():
        for index, sample in enumerate(entry["samples"], 1):
            where = f"{name} run {index}"
            directory = base
            for part in PurePosixPath(sample["evidence_dir"]).parts:
                directory /= part
                require(not directory.is_symlink(), f"{where}: symlink in evidence_dir")
            if not directory.exists():
                absent += 1
                continue
            require(directory.is_dir(), f"{where}: evidence_dir is not a directory")
            logs = {}
            for stream in ("stdout", "stderr"):
                path = directory / f"{stream}.txt"
                content = read_log(path, where)
                require(
                    hashlib.sha256(content).hexdigest() == sample[f"{stream}_sha256"],
                    f"{where}: {stream}.txt does not match the receipt",
                )
                logs[stream] = content.decode("utf-8", errors="surrogateescape")
            artifacts = directory / "artifacts"
            found = hash_artifacts(artifacts) if artifacts.is_symlink() or artifacts.exists() else None
            require(found == sample["artifact"], f"{where}: proof files do not match the receipt")
            parser = parse_protocol if entry["command_source"] == "override" else SCHEMES[name].parser
            report = parser(logs["stdout"], logs["stderr"], found)
            for key, value in report_metadata(report).items():
                require(entry[key] == value, f"{where}: {key} differs from the prover output")
            for key in (*LAYERS, "proof_bytes", "l0_proof_bytes"):
                require(sample[key] == getattr(report, key), f"{where}: {key} differs from prover output")
            rss = parse_peak_rss_mb(logs["stderr"], data["host"]["os"])
            require(sample["peak_rss_mb"] == rss, f"{where}: peak_rss_mb differs from the time report")
            checked += 1
    return checked, absent


def read_receipt(path: Path) -> dict:
    try:
        data = strict_json(path.read_text(encoding="utf-8"))
    except UnicodeDecodeError as exc:
        raise BenchError("receipt is not UTF-8") from exc
    validate_receipt(data)
    return data


def write_receipt(path: Path, data: dict) -> None:
    """Validate first, then replace the file in one step."""
    validate_receipt(data)
    path.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.NamedTemporaryFile(
        mode="w", encoding="utf-8", dir=path.parent, prefix=".receipt-", delete=False
    ) as stream:
        temporary = Path(stream.name)
        try:
            json.dump(data, stream, indent=2, allow_nan=False)
            stream.write("\n")
            stream.close()
            os.replace(temporary, path)
        except BaseException:
            temporary.unlink(missing_ok=True)
            raise


# Commands


@contextmanager
def exclusive_lock():
    """Allow one benchmark at a time for this user on this host."""
    fd = os.open(LOCK_PATH, os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW | os.O_NONBLOCK, 0o600)
    with os.fdopen(fd, "rb") as stream:
        info = os.fstat(fd)
        require(
            stat.S_ISREG(info.st_mode) and info.st_uid == os.getuid() and info.st_nlink == 1
            and not (info.st_mode & 0o077),
            "benchmark lock must be a private regular file owned by the current user",
        )
        try:
            fcntl.flock(stream, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError as exc:
            raise BenchError("another off-chain benchmark is running") from exc
        yield


def run_once(argv: list, parser: Callable, run_dir: Path, base: Path, system: str) -> tuple:
    """Execute the prover once. Return its report and the recorded sample."""
    artifacts = run_dir / "artifacts"
    artifacts.mkdir(parents=True)
    paths = {stream: run_dir / f"{stream}.txt" for stream in ("stdout", "stderr")}
    command = time_command(system) + [arg.replace(ARTIFACT_ARG, str(artifacts)) for arg in argv]
    env = {
        **os.environ,
        "LC_ALL": "C",
        "CARGO_TERM_COLOR": "never",
        ARTIFACT_ENV: str(artifacts),
    }
    load = os.getloadavg()[0]
    if load > (os.cpu_count() or 1) / 4:
        print(f"warning: load average is {load:.2f}, so timings may be inflated", file=sys.stderr)
    with paths["stdout"].open("wb") as stdout, paths["stderr"].open("wb") as stderr:
        start = time.perf_counter()
        code = subprocess.run(
            command,
            cwd=ROOT,
            env=env,
            stdin=subprocess.DEVNULL,
            stdout=stdout,
            stderr=stderr,
            check=False,
        ).returncode
        total = time.perf_counter() - start
    require(code == 0, f"prover exited with status {code}, see {paths['stderr']}")
    logs = {stream: read_log(path, run_dir.name) for stream, path in paths.items()}
    out, err = (logs[stream].decode("utf-8", errors="surrogateescape") for stream in ("stdout", "stderr"))
    require(
        re.search(r"^\s*Compiling ", err, re.MULTILINE) is None,
        "cargo compiled code inside the measured command, so the run is invalid",
    )
    rss = parse_peak_rss_mb(err, system)
    artifact = hash_artifacts(artifacts)
    report = parser(out, err, artifact)
    check_distinct_keys(report.slot_count, report.distinct_keys_count, report.pubkey_digests)
    sample = {
        **{key: getattr(report, key) for key in LAYERS},
        "total_s": round(total, 6),
        "peak_rss_mb": rss,
        "proof_bytes": report.proof_bytes,
        "l0_proof_bytes": report.l0_proof_bytes,
        "load_avg_1m": round(load, 2),
        "exit_code": code,
        "stdout_sha256": hashlib.sha256(logs["stdout"]).hexdigest(),
        "stderr_sha256": hashlib.sha256(logs["stderr"]).hexdigest(),
        "artifact": artifact,
        "evidence_dir": run_dir.relative_to(base).as_posix(),
    }
    return report, sample


def portable_argv(argv: list) -> list:
    """Remove local directory names from a command before recording it."""
    home = str(Path.home())
    result = []
    for arg in argv:
        arg = arg.replace(str(ROOT), "{repo}")
        result.append(arg.replace(home, "~") if len(home) > 1 else arg)
    return result


def run_scheme(name: str, runs: int, out: Path, override: list, replace: bool, build: bool) -> None:
    scheme = SCHEMES[name]
    require(
        bool(override or scheme.command),
        f"{name} cannot be measured. {scheme.blocker} "
        "To measure an external prover, append -- COMMAND ARGS.",
    )
    argv = override or list(scheme.command)
    # Refused before anything runs, so no evidence directory is created for it.
    check_no_repeat_flag(argv, name)
    parser = parse_protocol if override else scheme.parser
    source = "override" if override else "builtin"
    command = portable_argv(argv)

    system = platform.system()
    out = out.absolute()
    with exclusive_lock():
        host, git = detect_host(system), git_state()
        if out.exists():
            receipt = read_receipt(out)
            require(
                receipt["host"] == host and (receipt["git_sha"], receipt["git_dirty"]) == git[:2],
                "the existing receipt is from another host or commit, so choose a new --out",
            )
            require(
                replace or receipt["schemes"][name]["status"] == "UNMEASURED",
                f"{name} is already recorded, so pass --replace to overwrite it",
            )
        else:
            receipt = new_receipt(host, git)

        if build and not override:
            print(f"building: {shlex.join(scheme.build)}", file=sys.stderr)
            code = subprocess.run(
                scheme.build, cwd=ROOT, stdin=subprocess.DEVNULL, stdout=sys.stderr, check=False
            ).returncode
            require(code == 0, f"build exited with status {code}")

        # Every invocation gets new directories, so no proof can be resumed.
        stamp = utc_now("%Y%m%dT%H%M%SZ")
        parent = out.with_name(out.name + ".evidence")
        parent.mkdir(parents=True, exist_ok=True)
        evidence = Path(tempfile.mkdtemp(prefix=f"{name}-{stamp}-", dir=parent))
        reports, samples = [], []
        for index in range(1, runs + 1):
            print(f"{name}: run {index} of {runs}", file=sys.stderr)
            report, sample = run_once(argv, parser, evidence / f"run-{index}", out.parent, system)
            reports.append(report)
            samples.append(sample)
            # Stop at the first bad run instead of after the last one.
            entry = build_entry(name, command, source, reports, samples)
            validate_entry(name, entry, host)
        require(git_state() == git, "the commit or tracked files changed during the benchmark")
        receipt["schemes"][name] = entry
        receipt["recorded_utc"] = utc_now()
        write_receipt(out, receipt)
    print(f"{name}: {entry['status']}, {runs} run(s), {out}")
    if entry["missing"]:
        print(f"not recorded: {', '.join(entry['missing'])}")


def print_plan(system: str) -> None:
    timer = time_command(system)
    print("# Off-chain prover benchmark plan")
    print("# Run one block at a time on an idle host. Nothing has been executed.")
    for name, scheme in SCHEMES.items():
        flags = [flag for flag in ("stateful", "experimental") if getattr(scheme, flag)]
        print(f"\n# {name} ({', '.join([scheme.standard, *flags])})")
        record = ["python3", "-B", SCRIPT, "--run", "--scheme", name, "--runs", "3"]
        record += ["--out", DEFAULT_OUT]
        if scheme.blocker:
            print(f"# NOT RUNNABLE: {scheme.blocker}")
            print(f"# With an external prover: {shlex.join(record)} -- COMMAND ARGS")
            continue
        print(f"# {scheme.coverage}. Slots: {scheme.slots}. Distinct keys: {scheme.slots}.")
        print(f"# Measured command: {shlex.join([*timer, *scheme.command])}")
        print(shlex.join(scheme.build))
        print(shlex.join(record))


def run_count(text: str) -> int:
    if text.isascii() and text.isdecimal() and len(text) <= 3 and 1 <= int(text) <= MAX_RUNS:
        return int(text)
    raise argparse.ArgumentTypeError(f"expected an integer from 1 to {MAX_RUNS}")


def main(argv=None) -> int:
    argv = list(sys.argv[1:] if argv is None else argv)
    override = []
    separator = "--" in argv
    if separator:
        split = argv.index("--")
        argv, override = argv[:split], argv[split + 1 :]

    parser = argparse.ArgumentParser(
        description=__doc__,
        allow_abbrev=False,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--plan", action="store_true", help="print the commands and exit")
    mode.add_argument("--dry-run", action="store_true", help="check commands, emit empty receipt")
    mode.add_argument("--run", action="store_true", help="measure one scheme")
    mode.add_argument("--validate", type=Path, metavar="JSON", help="check a receipt")
    parser.add_argument("--scheme", choices=list(SCHEMES), help="scheme for --run")
    parser.add_argument("--runs", type=run_count, default=3, help="measured runs (default: 3)")
    parser.add_argument("--out", type=Path, metavar="JSON", help="receipt to create or extend")
    parser.add_argument("--replace", action="store_true", help="overwrite a recorded scheme")
    parser.add_argument("--skip-build", action="store_true", help="use the existing build")
    args = parser.parse_args(argv)
    if separator and not override:
        parser.error("expected a command after --")
    if args.run and (args.scheme is None or args.out is None):
        parser.error("--run requires --scheme and --out")
    if not args.run and (args.scheme or args.replace or args.skip_build or override):
        parser.error("--scheme, --replace, --skip-build and -- COMMAND require --run")
    if args.out is not None and not (args.run or args.dry_run):
        parser.error("--out requires --run or --dry-run")

    try:
        if args.plan:
            print_plan(platform.system())
        elif args.dry_run:
            check_specs()
            receipt = new_receipt(detect_host(platform.system()), git_state())
            validate_receipt(receipt)
            if args.out is None:
                print(json.dumps(receipt, indent=2, allow_nan=False))
            else:
                with exclusive_lock():
                    require(not args.out.exists(), f"{args.out} already exists")
                    write_receipt(args.out, receipt)
        elif args.run:
            run_scheme(
                args.scheme, args.runs, args.out, override, args.replace, not args.skip_build
            )
        else:
            receipt = read_receipt(args.validate)
            checked, absent = verify_evidence(receipt, args.validate.absolute().parent)
            for name, entry in receipt["schemes"].items():
                print(f"{name}: {entry['status']}")
            print(f"valid receipt, {checked} run(s) rehashed, {absent} without local evidence")
    except (BenchError, OSError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
