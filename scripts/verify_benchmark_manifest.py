#!/usr/bin/env python3
"""Verify the frozen offline benchmark inputs."""

import argparse
import hashlib
import json
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
DATA = "benchmarks/ethereum-pq"
MANIFEST = f"{DATA}/manifest.json"
SOURCES = f"{DATA}/upstream/sources.json"
PROFILES = f"{DATA}/models/eip8288-profiles.json"
FLOORS = f"{DATA}/models/eip7623.json"
SCHEMA = f"{DATA}/schema/result-v1.schema.json"
EVIDENCE = "docs/evidence-v3.md"
FIXTURE = "vectors/slh/n128.bin"
QUORUM = "quorum/reports/v1-testnet/README.md"
RECEIPTS = "quorum/reports/v1-testnet/receipts-direct-4chains.json"
SAFE = "quorum/examples/safe-9of12/README.md"
PROVER_METHOD = "docs/offchain-prover-benchmark-methodology.md"
REQUIRED = {
    SOURCES, PROFILES, FLOORS, SCHEMA, EVIDENCE, FIXTURE, QUORUM, RECEIPTS, SAFE,
    PROVER_METHOD, "README.md",
}
LOCAL_PATH = re.compile(rb"/(?:Users|home)/", re.IGNORECASE)
SHA256 = re.compile(r"[0-9a-f]{64}")
COMMIT = re.compile(r"(?:[0-9a-f]{40}|[0-9a-f]{64})")


class BenchmarkError(ValueError):
    """An error with a message suitable for offline CLI output."""


def require(condition, message):
    if not condition:
        raise BenchmarkError(message)


def sha256(data):
    return hashlib.sha256(data).hexdigest()


def reject_local_path(data, label):
    require(not LOCAL_PATH.search(data), f"Local path leak in {label}")


def read_file(path, label):
    try:
        return path.read_bytes()
    except OSError:
        raise BenchmarkError(f"Cannot read {label}") from None


def decode_json(data, label):
    try:
        return json.loads(data)
    except (ValueError, UnicodeError):
        raise BenchmarkError(f"Invalid JSON in {label}") from None


def verify_upstream(source_data, artifacts):
    sources = source_data["sources"]
    snapshots = source_data["reference_snapshots"]
    require(set(sources) >= {"evm-pq-verifiers", "leanvm", "eip8288-pr13057"},
            "Required upstream sources are missing")
    require(not sources.keys() & snapshots.keys(), "Duplicate upstream source ID")
    for source in [*sources.values(), *snapshots.values()]:
        require(re.fullmatch(r"https://github\.com/[\w.-]+/[\w.-]+", source["repository"]),
                "Invalid upstream repository URL")
        require(isinstance(source.get("license"), str) and source["license"].strip(),
                "Missing upstream license")
    for source in sources.values():
        require(source.get("pin_type") == "commit" and COMMIT.fullmatch(source.get("revision", "")),
                "Unpinned upstream commit")
    for snapshot in snapshots.values():
        require(snapshot.get("snapshot") == PROFILES
                and snapshot.get("reference", "").startswith(snapshot["repository"] + "/"),
                "Unpinned upstream reference snapshot")
    profiles = decode_json(artifacts[PROFILES], PROFILES)["profiles"]
    require(all(profile["source"] in sources.keys() | snapshots.keys() for profile in profiles),
            "Protocol profile references an unknown source")


def verify_manifest(root=ROOT, manifest_path=None):
    manifest_path = manifest_path or root / MANIFEST
    require(manifest_path.name == "manifest.json" and not manifest_path.is_symlink(),
            "Expected a local manifest.json file")
    data = read_file(manifest_path, "benchmark manifest")
    reject_local_path(data, "benchmark manifest")
    manifest = decode_json(data, "benchmark manifest")
    require(manifest["schema"] == "ethereum-pq-bench-manifest/v1", "Invalid manifest schema")
    artifacts = {}
    for entry in manifest["local_artifacts"]:
        name = entry["path"]
        require(name in REQUIRED and (root / name).resolve() == root.resolve() / name,
                "Unexpected repository artifact path")
        require(name not in artifacts, "Duplicate artifact entry")
        payload = read_file(root / name, name)
        reject_local_path(payload, name)
        require(SHA256.fullmatch(entry["sha256"]) and sha256(payload) == entry["sha256"],
                f"SHA-256 mismatch for {name}")
        require(type(entry["bytes"]) is int and len(payload) == entry["bytes"],
                f"Byte size mismatch for {name}")
        artifacts[name] = payload
    require(REQUIRED <= artifacts.keys(), "Required local artifacts are missing from the manifest")
    require(manifest["upstream_sources"] == SOURCES, "Invalid upstream sources path")
    verify_upstream(decode_json(artifacts[SOURCES], SOURCES), artifacts)
    return manifest, artifacts


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--offline", action="store_true", required=True)
    parser.add_argument("--manifest", type=Path, help="Override the local manifest for validation")
    args = parser.parse_args(argv)
    try:
        _, artifacts = verify_manifest(manifest_path=args.manifest)
    except BenchmarkError as error:
        print(f"Manifest error. {error}", file=sys.stderr)
        return 1
    except (KeyError, OSError, TypeError, AttributeError):
        print("Manifest error. Invalid artifact or source metadata", file=sys.stderr)
        return 1
    print(f"Verified {len(artifacts)} local artifact digests and upstream provenance pins offline.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
