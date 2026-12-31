#!/usr/bin/env python3
"""Verify the bundled EIP snapshots against their upstream lockfile."""

import argparse
import gzip
import hashlib
import json
import re
from datetime import datetime
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1] / "vectors" / "eip8288"
SNAPSHOTS = {
    "eip-8288-master.md": ("ethereum/EIPs", "EIPS/eip-8288.md", None),
    "eip-8141-master.md": ("ethereum/EIPs", "EIPS/eip-8141.md", None),
    "pr-13057.diff": ("ethereum/EIPs", "EIPS/eip-8288.md", 13057),
    "pr-12667.diff": ("ethereum/EIPs", "EIPS/eip-8288.md", 12667),
    "pr-12323.diff": ("ethereum/EIPs", "EIPS/eip-8288.md", 12323),
}
REPOSITORIES = {"ethereum/evm-pq-verifiers", "leanEthereum/leanVM"}


def require(condition, message):
    if not condition:
        raise ValueError(message)


def valid_sha(value):
    return isinstance(value, str) and re.fullmatch(r"[0-9a-f]{40}", value) is not None


def check_timestamp(value):
    require(isinstance(value, str) and re.fullmatch(
        r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z", value
    ), "expected a UTC upstream timestamp")
    datetime.fromisoformat(value)


def read_snapshot(root, name):
    gz_path = root / "upstream" / f"{name}.gz"
    if gz_path.exists():
        return gzip.decompress(gz_path.read_bytes())
    return (root / "upstream" / name).read_bytes()


def check(root=ROOT):
    lock = json.loads((root / "upstream-lock.json").read_text(encoding="utf-8"))
    require(lock["schema"] == 1, "unsupported upstream lock schema")
    snapshots = lock["snapshots"]
    require(set(snapshots) == set(SNAPSHOTS), "unexpected snapshot inventory")
    bundled = {
        path.name[:-3] if path.name.endswith(".gz") else path.name
        for path in (root / "upstream").iterdir()
    }
    require(bundled == set(SNAPSHOTS),
            "unexpected bundled files")
    for name, (repository, spec_path, pr) in SNAPSHOTS.items():
        entry = snapshots[name]
        sha = entry["commit"]
        require(valid_sha(sha), f"{name}: invalid commit SHA")
        require(entry["repository"] == repository and entry["spec_path"] == spec_path,
                f"{name}: unexpected provenance")
        require(entry["pull_request"] == pr and entry["license"] == "CC0-1.0",
                f"{name}: unexpected PR or license")
        check_timestamp(entry["upstream_timestamp"])
        if pr is None:
            url = f"https://raw.githubusercontent.com/{repository}/{sha}/{spec_path}"
            require(entry["ref"] == "master", f"{name}: unexpected branch")
        else:
            base = entry["base_commit"]
            require(valid_sha(base) and base != sha, f"{name}: invalid base commit")
            url = f"https://github.com/{repository}/pull/{pr}.diff"
            require(entry["comparison_url"] == f"https://github.com/{repository}/compare/{base}...{sha}",
                    f"{name}: incorrect comparison URL")
        require(entry["url"] == url, f"{name}: incorrect source URL")
        raw = read_snapshot(root, name)
        require(len(raw) == entry["bytes"], f"{name}: byte count mismatch")
        require(hashlib.sha256(raw).hexdigest() == entry["sha256"], f"{name}: SHA-256 mismatch")
        if pr is not None:
            require(raw.startswith(b"diff --git a/EIPS/eip-8288.md b/EIPS/eip-8288.md\n"),
                    f"{name}: expected an EIP-8288 diff")
    master = snapshots["eip-8288-master.md"]
    eip8141 = snapshots["eip-8141-master.md"]
    require((master["commit"], master["upstream_timestamp"]) ==
            (eip8141["commit"], eip8141["upstream_timestamp"]), "EIPs master revision mismatch")

    repositories = lock["repository_pins"]
    require(set(repositories) == REPOSITORIES, "unexpected repository pin inventory")
    for repo, entry in repositories.items():
        # Preserve the 64-hex evm-pq-verifiers revision reported by the supplied metadata.
        revision_width = 64 if repo == "ethereum/evm-pq-verifiers" else 40
        require(entry["ref"] == "main" and re.fullmatch(
            rf"[0-9a-f]{{{revision_width}}}", entry["commit"]
        ), f"{repo}: invalid pin")
        require(entry["url"] == f"https://github.com/{repo}/commit/{entry['commit']}",
                f"{repo}: incorrect revision URL")
        check_timestamp(entry["upstream_timestamp"])
    bindings = lock["leanvm_bindings"]
    require(bindings == {
        "tag": "bindings-v0.27.1",
        "commit": "5ebc83c62aed819877eefaab43a8cb0d7f06f6cc",
        "protocol_version": 18,
        "url": "https://github.com/leanEthereum/leanVM/tree/bindings-v0.27.1",
    }, "unexpected Lean bindings pin")
    diff = read_snapshot(root, "pr-13057.diff").decode("utf-8")
    require(bindings["tag"] in diff and bindings["commit"] in diff,
            "Lean bindings pin missing from PR #13057")
    require(f"\n+| `LEANVM_AGGREGATION_VERSION` | `{bindings['protocol_version']}` |\n" in diff,
            "leanVM protocol version differs from PR #13057")
    return len(snapshots), len(repositories)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--offline", action="store_true", required=True)
    parser.parse_args()
    try:
        snapshots, repositories = check()
    except (OSError, ValueError, KeyError, TypeError) as exc:
        parser.exit(1, f"upstream lock: {exc}\n")
    print(f"Verified {snapshots} snapshot byte counts and SHA-256 digests and the Lean bindings "
          f"pin. Checked only the format of {repositories} repository pins (offline).")


if __name__ == "__main__":
    main()
