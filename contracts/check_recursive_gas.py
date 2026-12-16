"""Measure the recursive submission under both profiles and enforce the release limits."""
import os
from pathlib import Path
import re
import subprocess


SUITES = {
    "v2": "RecursiveVerifierVectors|E2EAggregatorEntryPointV2",
    "slh": "SlhRecursiveVerifierVectors|E2EAggregatorEntryPointSlh",
}
VECTORS = Path(__file__).resolve().parent.parent / "vectors" / "slh"
SLH_TESTS = {
    "n5": "testPaddedTwoKeys",
    "n16": "test16",
    "n16-distinct": "test16Distinct",
    "n64": "test64",
    "n128": "test128",
    "entrypoint": "testEntryPoint",
}


def proof_sizes(data):
    ops = int.from_bytes(data[192:224], "big")
    bridge_bytes = 352
    signatures = 0
    for _ in range(ops):
        keys = data[bridge_bytes + 32]
        signatures += keys
        bridge_bytes += 33 + 32 * keys
    return signatures, bridge_bytes, len(data) - bridge_bytes


def measure(osaka, scheme, test, n):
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
    rlp = number("RLP bytes")
    if scheme == "slh":
        entrypoint = number("handleAggregatedOps") if test == "testEntryPoint" else "-"
        print(f"calldata={number('calldata bytes')} RLP={rlp} verifyProof={number('verifyProof')} "
              f"submit_execution={number('submitBatch execution')} standard={number('standard')} "
              f"floor={number('floor')} effective={total} gas/sig={per_signature} "
              f"handleAggregatedOps={entrypoint}")
    return number("verifyProof"), total, per_signature, rlp


if __name__ == "__main__":
    vectors = {name: VECTORS / f"{name}.bin" for name in SLH_TESTS}
    missing = [str(path) for path in vectors.values() if not path.is_file()]
    if missing:
        raise SystemExit("Missing required SLH vectors: " + ", ".join(missing))

    failed = False
    batches = [("v2", "n128", "test128", 128)]
    for name, path in vectors.items():
        signatures, bridge_bytes, wire_bytes = proof_sizes(path.read_bytes())
        print(f"slh {name}.bin signatures={signatures} bridge={bridge_bytes} "
              f"wire={wire_bytes} total={bridge_bytes + wire_bytes}")
        batches.append(("slh", name, SLH_TESTS[name], signatures))
    for scheme, name, test, n in batches:
        for fork in ("prague", "osaka"):
            if scheme == "slh":
                print(f"{scheme} {name}.bin {fork}")
            values = measure(fork == "osaka", scheme, test, n)
            for field, measured, limit in zip(
                ("verifyProof", "submitBatch", "gas/sig", "RLP"),
                values, (3500000, 5000000, 39000, 131072), strict=True
            ):
                if n != 128 and field == "gas/sig":
                    continue
                failed |= measured > limit
                status = "FAIL" if measured > limit else "PASS"
                print(f"{scheme} {name}.bin {fork} {field} {measured} limit {limit} {status}")
    raise SystemExit(int(failed))
