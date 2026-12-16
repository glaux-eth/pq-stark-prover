"""Measure the recursive submission under both profiles and enforce the release limits."""
import os
from pathlib import Path
import re
import subprocess


SUITES = {
    "v2": "RecursiveVerifierVectors|E2EAggregatorEntryPointV2",
    "slh": "SlhRecursiveVerifierVectors|E2EAggregatorEntryPointSlh",
}


def measure(osaka, scheme, n):
    test = "testPaddedTwoKeys" if n == 5 else f"test{n}"
    args = ["forge", "test", "--offline", "--isolate", "--color", "never",
            "--match-contract", f"^({SUITES[scheme]})$",
            "--match-test", fr"^{test}\(\)$", "-vv"]
    env = dict(os.environ, FOUNDRY_CONFIG="foundry.toml")
    if osaka:
        env["FOUNDRY_CONFIG"] = "foundry.osaka.toml"
        args.extend(["--out", "out-osaka", "--cache-path", "cache/osaka"])
    log = subprocess.check_output(args, cwd=Path(__file__).parent, env=env, text=True)

    def number(field):
        value, = re.findall(r"^\s*" + re.escape(field) + r": (\d+)$", log, re.M)
        return int(value)

    total = max(number("standard"), number("floor"))
    per_signature = (total + n - 1) // n
    if number("gas/sig ceiling") != per_signature:
        raise ValueError("inconsistent submission cost")
    return number("verifyProof"), total, per_signature, number("RLP bytes")


if __name__ == "__main__":
    failed = False
    batches = [("v2", 128), ("slh", 5), ("slh", 16)]
    for n in (64, 128):
        if (Path(__file__).parent.parent / f"vectors/slh/n{n}.bin").exists():
            batches.append(("slh", n))
        else:
            print(f"slh N={n} skipped (vector absent)")
    for scheme, n in batches:
        for fork in ("prague", "osaka"):
            values = measure(fork == "osaka", scheme, n)
            for field, measured, limit in zip(
                ("verifyProof", "submitBatch", "gas/sig", "RLP"),
                values, (3500000, 5000000, 39000, 131072), strict=True
            ):
                if n != 128 and field == "gas/sig":
                    continue
                failed |= measured > limit
                status = "FAIL" if measured > limit else "PASS"
                print(f"{scheme} N={n} {fork} {field} {measured} limit {limit} {status}")
    raise SystemExit(int(failed))
