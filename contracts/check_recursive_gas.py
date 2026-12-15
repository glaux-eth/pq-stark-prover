"""Measure the recursive submission under both profiles and enforce the release limits."""
import os
from pathlib import Path
import re
import subprocess


def measure(osaka):
    args = ["forge", "test", "--offline", "--isolate", "--color", "never",
            "--match-contract", "^(RecursiveVerifierVectors|E2EAggregatorEntryPointV2)$",
            "--match-test", "^test128", "-vv"]
    env = dict(os.environ, FOUNDRY_CONFIG="foundry.toml")
    if osaka:
        env["FOUNDRY_CONFIG"] = "foundry.osaka.toml"
        args.extend(["--out", "out-osaka", "--cache-path", "cache/osaka"])
    log = subprocess.check_output(args, cwd=Path(__file__).parent, env=env, text=True)

    def number(field):
        value, = re.findall(r"^\s*" + re.escape(field) + r": (\d+)$", log, re.M)
        return int(value)

    total = max(number("standard"), number("floor"))
    per_signature = (total + 127) // 128
    if number("gas/sig ceiling") != per_signature:
        raise ValueError("inconsistent submission cost")
    return number("verifyProof"), total, per_signature, number("RLP bytes")


if __name__ == "__main__":
    failed = False
    for fork in ("prague", "osaka"):
        values = measure(fork == "osaka")
        for field, measured, limit in zip(
            ("verifyProof", "submitBatch", "gas/sig", "RLP"),
            values, (3500000, 5000000, 39000, 131072), strict=True
        ):
            failed |= measured > limit
            status = "FAIL" if measured > limit else "PASS"
            print(f"{fork} {field} {measured} limit {limit} {status}")
    raise SystemExit(int(failed))
