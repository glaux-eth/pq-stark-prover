#!/usr/bin/env python3
"""Verify an offline benchmark report and its provenance."""

import argparse
import re
import sys
from pathlib import Path

if __package__:
    from . import bench_ethereum_pq as bench
    from . import verify_benchmark_manifest as pins
else:
    import bench_ethereum_pq as bench
    import verify_benchmark_manifest as pins

OUTPUTS = {
    "environment.json", "inputs.json", "measurements.jsonl", "results.json",
    "results.csv", "report.md",
}
PRONOUN = re.compile(rb"\b(?:we|our|us)\b", re.IGNORECASE)
EXPERIMENTAL = re.compile(rb"\br30\b|experimental/unfrozen-external", re.IGNORECASE)
# These literals are independent of the generator, so a replay defect cannot certify itself.
REGIMES = {
    ("A", "mainnet-tx"): {"one-key"},
    ("A", "testnet-tx"): {"distinct-keys"},
    ("A", "local-evm-fixture"): {"one-key", "distinct-keys"},
    ("A", "historical-prover-replay"): {"one-key", "distinct-keys"},
    ("B", "mainnet-tx"): {"single-key"},
    ("B", "upstream-readme-evm-run"): {"single-key"},
    ("C", "protocol-model"): {"not-applicable"},
}
# Row ID: column, measurement class, key regime, transaction gas, calldata bytes or bound.
ANCHORS = {
    "one-key-128": ("A", "mainnet-tx", "one-key", 4_899_342, 105_842),
    "one-key-128-local": ("A", "local-evm-fixture", "one-key", 4_940_029, 107_428),
    "quorum-ethereum-sepolia-1": ("A", "testnet-tx", "distinct-keys", 478_104, 7_236),
    "quorum-ethereum-sepolia-2": ("A", "testnet-tx", "distinct-keys", 928_664, 14_276),
    "quorum-base-sepolia-1": ("A", "testnet-tx", "distinct-keys", 305_580, 7_236),
    "quorum-base-sepolia-2": ("A", "testnet-tx", "distinct-keys", 584_870, 14_276),
    "quorum-op-sepolia-1": ("A", "testnet-tx", "distinct-keys", 305_580, 7_236),
    "quorum-op-sepolia-2": ("A", "testnet-tx", "distinct-keys", 584_870, 14_276),
    "quorum-safe-9of12-local": ("A", "local-evm-fixture", "distinct-keys", 5_349_394, 103_492),
    "mldsa65-mainnet": ("B", "mainnet-tx", "single-key", 572_936, 3_981),
    "slhdsa128s-mainnet": ("B", "mainnet-tx", "single-key", 665_583, 7_888),
}


def verify_checksums(output):
    actual = {entry.name for entry in output.iterdir() if entry.is_file() and not entry.is_symlink()}
    pins.require(actual == OUTPUTS | {bench.CHECKSUMS}
                 and len(list(output.iterdir())) == len(actual), "Unexpected or missing output files")
    ledger = pins.read_file(output / bench.CHECKSUMS, bench.CHECKSUMS)
    pins.reject_local_path(ledger, bench.CHECKSUMS)
    expected = {}
    for line in ledger.decode("ascii").splitlines():
        digest, sep, name = line.partition("  ")
        pins.require(sep and pins.SHA256.fullmatch(digest) and name in OUTPUTS and name not in expected,
                     "Invalid checksum ledger entry")
        expected[name] = digest
    pins.require(expected.keys() == OUTPUTS, "Incomplete checksum ledger")
    files = {}
    for name in sorted(OUTPUTS):
        data = pins.read_file(output / name, name)
        pins.require(pins.sha256(data) == expected[name], f"Checksum mismatch for {name}")
        pins.reject_local_path(data, name)
        files[name] = data
    return files


def check_environment(environment):
    pins.require(set(environment) == {"os", "arch", "python"}, "Invalid environment fields")
    pins.require(re.fullmatch(r"[a-z0-9_]+", environment["os"])
                 and re.fullmatch(r"[A-Za-z0-9_-]+", environment["arch"])
                 and re.fullmatch(r"\d+\.\d+\.\d+(?:(?:a|b|rc)\d+)?(?:\+)?", environment["python"]),
                 "Invalid environment values")


def check_rows(results, expected):
    by_id = {entry["id"]: entry for entry in expected["rows"]}
    seen = set()
    for entry in results["rows"]:
        id_ = entry["id"]
        pins.require(id_ in by_id and id_ not in seen, "Unknown or duplicate benchmark row")
        baseline = by_id[id_]
        seen.add(id_)
        pins.require(entry.get("key_regime") == baseline["key_regime"],
                     "Key regime disagrees with the source evidence")
        pins.require(entry.get("measurement_class") == baseline["measurement_class"],
                     "Measurement class disagrees with the source evidence")
        pins.require(entry.get("column") == baseline["column"], "Row moved across evidence columns")
        if baseline["calldata"] is not None:
            floor = entry.get("calldata")
            pins.require(isinstance(floor, dict) and all(type(floor.get(key)) is int
                         for key in ("floor_40_gas", "floor_64_gas")), "Dual calldata floors are required")
    pins.require(bench.json_text(results) == bench.json_text(expected),
                 "Results differ from the offline replay or contain unsupported comparisons")


def check_invariants(rows, suite):
    """Check rows against figures and formulas fixed outside the generator."""
    by_id = {entry["id"]: entry for entry in rows}
    for id_, entry in by_id.items():
        pins.require(entry["key_regime"] in REGIMES.get((entry["column"], entry["measurement_class"]), ()),
                     f"Key regime is invalid for the evidence class of {id_}")
        cost = entry["calldata"]
        if cost is not None:
            size, zeros = cost["bytes"], cost["zero_bytes"] or 0
            pins.require(0 <= zeros <= size
                         and cost["floor_40_gas"] == 21_000 + 40 * size - 30 * zeros
                         and cost["floor_64_gas"] == 15_000 + 64 * size,
                         f"Calldata floor formula disagrees for {id_}")
    for id_, anchor in ANCHORS.items():
        if anchor[0] not in bench.SUITES[suite]:
            continue
        pins.require(id_ in by_id, f"Anchored evidence row {id_} is missing")
        entry = by_id[id_]
        metrics = entry["metrics"]
        pins.require(anchor == (
            entry["column"], entry["measurement_class"], entry["key_regime"],
            metrics.get("tx_gas", metrics.get("estimated_tx_gas")), entry["calldata"]["bytes"],
        ), f"Anchored evidence disagrees for {id_}")


def check(input_path):
    pins.require(input_path.name == "results.json", "Pass a benchmark results.json file")
    files = verify_checksums(input_path.parent)
    for label, data in (
        ("report.md", files["report.md"]),
        ("benchmark README", pins.read_file(pins.ROOT / pins.DATA / "README.md", "benchmark README")),
    ):
        pins.reject_local_path(data, label)
        pins.require(not PRONOUN.search(data), f"Forbidden pronoun in {label}")

    results = pins.decode_json(files["results.json"], "results.json")
    inputs = pins.decode_json(files["inputs.json"], "inputs.json")
    environment = pins.decode_json(files["environment.json"], "environment.json")
    check_environment(environment)
    suite, opt_in = inputs["suite"], inputs["include_experimental"]
    pins.require(suite in bench.SUITES and opt_in in (None, "r30"), "Invalid suite or opt-in value")
    if opt_in is None:
        pins.require("experimental" not in results and not any(
            EXPERIMENTAL.search(content) for content in files.values()
        ), "Experimental output requires explicit r30 opt-in")
    pins.require(all(entry.get("id") != "r30" for entry in results["rows"]),
                 "Experimental candidate is outside its quarantined section")
    prover = inputs["prover"]
    if suite == "prover":
        capability_fields = {"dry_run", "prebuilt_pqsp_available", "cargo_available"}
        pins.require(set(prover) == capability_fields | {"measurement_class"}
                     and all(type(prover[field]) is bool for field in capability_fields)
                     and prover["measurement_class"] == "historical-prover-replay",
                     "Invalid prover capability record")
    else:
        pins.require(prover is None, "Unexpected prover capability record")

    manifest, artifacts = pins.verify_manifest()
    expected = bench.build_results(artifacts, suite, opt_in)
    check_rows(results, expected)
    check_invariants(results["rows"], suite)
    for name, content in bench.output_files(
        expected, bench.input_record(manifest, suite, opt_in, prover), environment
    ).items():
        pins.require(files[name] == content.encode(), f"Output disagrees with offline replay for {name}")
    return len(results["rows"])


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--input", type=Path, required=True)
    parser.add_argument("--strict", action="store_true", required=True)
    args = parser.parse_args(argv)
    try:
        count = check(args.input)
    except pins.BenchmarkError as error:
        print(f"Report error. {error}", file=sys.stderr)
        return 1
    except (OSError, KeyError, IndexError, TypeError, ValueError, AttributeError):
        print("Report error. Malformed benchmark output", file=sys.stderr)
        return 1
    print(f"Verified strict offline report, {count} rows and {len(OUTPUTS)} file checksums.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
