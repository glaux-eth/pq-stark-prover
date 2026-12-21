#!/usr/bin/env python3
"""Generate offline council shadow profiles. With no options, print Markdown."""

import json
import struct
import sys
from pathlib import Path

import bench_quorum_comparison as bench

SCRIPT = Path(__file__).resolve()
DOCUMENT = SCRIPT.parents[1] / "docs" / "security-council-profiles.md"

# Illustrative count policies (name, threshold, roster size, capacity).
COUNCILS = (
    ("Arbitrum Security Council", 9, 12, 16),
    ("Optimism Superchain Security Council", 10, 13, 16),
    ("Base Security Council", 8, 11, 16),
    ("Safe / Zodiac Large Council", 16, 21, 64),
    ("Large Committee Stress", 20, 32, 64),
    ("Large Committee Stress", 100, 100, 128),
)

EXECUTE = bench.Regime("Quorum execute", bench.EXECUTE_BYTES, bench.EXECUTE_GAS, per_signer=False)
DRAFT = "https://github.com/ethereum/EIPs/pull/12945/files"
RAW = {
    "slh": bench.RAW["slh"],
    "lean1": bench.RAW["lean1"],
    "eip8562": bench.Regime("SLH-DSA-SHAKE-256s", 29_792, 215_700),
}
LABELS = {
    "quorum_execute": EXECUTE.label,
    "slh": "SLH-DSA-SHA2-128s",
    "lean1": "leanSPHINCS 0x02",
    "eip8562": "EIP-8562 SLH-DSA-SHAKE-256s",
}
MODEL = (
    "All transaction figures are modeled from the measured C=16 fixture with two "
    "active approvals and the raw signature inputs."
)


def policy_word(mode: int, capacity: int, threshold: int, epoch: int) -> str:
    """Encode the 32-byte version-one policy from PROFILE.md, Statement and policy."""
    if any(type(x) is not int for x in (mode, capacity, threshold, epoch)):
        raise ValueError("policy fields must be integers")
    if mode not in (0, 1) or capacity not in (16, 64, 128):
        raise ValueError("unsupported mode or capacity")
    if not 1 <= threshold < 1 << 32 or (mode == 0 and threshold > capacity):
        raise ValueError("invalid threshold for policy mode and capacity")
    if not 1 <= epoch < 1 << 64:
        raise ValueError("epoch must be a nonzero uint64")
    return (
        "0x" + struct.pack(">BBBB4xIQ12x", 1, mode, 7, capacity, threshold, epoch).hex()
    )


def profile(name: str, t: int, n: int, capacity: int) -> dict:
    policy = {"mode": 0, "capacity": capacity, "threshold": t, "epoch": 1}
    word = policy_word(**policy)
    if type(n) is not int or not t <= n <= 128:
        raise ValueError(
            "roster must contain at least the threshold and at most 128 members"
        )

    transactions = {
        "quorum_execute": bench.transaction(
            EXECUTE.calldata_bytes, EXECUTE.execution_gas
        )
    }
    for key, regime in RAW.items():
        gas = None if regime.execution_gas is None else t * regime.execution_gas
        transactions[key] = bench.transaction(t * regime.calldata_bytes, gas)
    return {
        "name": name,
        "t": t,
        "n": n,
        "policy": policy,
        "policy_word": word,
        "modeled_transactions": transactions,
    }


def build_report() -> dict:
    return {
        "schema_version": 1,
        "assumptions": {
            "model": MODEL,
            "all_nonzero": True,
            "refund_gas": 0,
            "base_gas": bench.BASE_GAS,
            "gossip_limit_bytes": bench.GOSSIP_LIMIT,
            "eip7825_gas_cap": bench.GAS_CAP,
            "envelope": bench.ENVELOPE,
            "raw_signatures_only": True,
            "wire_bytes": bench.WIRE_BYTES,
            "lean_sphincs": bench.LEAN_SPHINCS,
            "eip8562_draft": DRAFT,
        },
        "raw_per_signature": {
            key: {
                "label": LABELS[key],
                "bytes": regime.calldata_bytes,
                "execution_gas": regime.execution_gas,
            }
            for key, regime in RAW.items()
        },
        "profiles": [profile(*council) for council in COUNCILS],
    }


def markdown(report: dict) -> str:
    assumptions = report["assumptions"]
    policies = []
    comparisons = []
    for row in report["profiles"]:
        threshold = f"{row['t']}-of-{row['n']}"
        policies.append(
            f"| {row['name']} | {threshold} | {row['policy']['capacity']} "
            f"| `{row['policy_word']}` |"
        )
        for key, label in LABELS.items():
            tx = row["modeled_transactions"][key]
            comparisons.append(
                f"| {threshold} | {label} | {tx['calldata_bytes']:,} "
                f"| {tx['rlp_tx_bytes']:,} | {bench.display(tx['fits_128kib'])} "
                f"| {tx['eip7623_floor_gas']:,} | {bench.display(tx['total_gas'])} "
                f"| {bench.display(tx['fits_eip7825'])} |"
            )
    inputs = []
    for key in RAW:
        unit = report["raw_per_signature"][key]
        inputs.append(
            f"| {unit['label']} | {unit['bytes']:,} | {bench.display(unit['execution_gas'])} |"
        )

    policy_table = "\n".join(policies)
    input_table = "\n".join(inputs)
    comparison_table = "\n".join(comparisons)
    return f"""# L2 Security Council and Safe/Zodiac shadow profiles

**Unaudited research prototype. Do not use it to authorize real funds.**

Council names illustrate threshold scenarios. They imply no deployment,
endorsement or verification of current rosters.

## Policy words

Each [version-one policy](../PROFILE.md#statement-and-policy) counts unit-weight
approvals (mode 0) at epoch 1. Capacity limits counted approvals. The roster
can hold up to 128 members.

| Profile | Threshold | Capacity | Policy word (32 bytes, big-endian) |
| --- | --- | ---: | --- |
{policy_table}

## Modeled transactions

**{assumptions["model"]}**

The v0.5.0 blinded [controller measurement](../README.md#measured-evm-gas-and-transaction-size)
supplies {bench.WIRE_BYTES:,} B on the wire, {EXECUTE.calldata_bytes:,} B of ABI calldata and {EXECUTE.execution_gas:,} execution gas,
including verification and the target call. The estimates hold these values fixed.
Proof length, capacity and target execution can change actual costs.

Raw calls carry exactly the threshold number of signatures. They exclude keys,
ABI overhead and application logic. The [benchmark](../scripts/bench_quorum_comparison.py)
supplies the SHA2 and leanSPHINCS inputs. The [leanSPHINCS draft, EIPs#12932]({bench.LEAN_SPHINCS["draft"]})
uses `SCHEME_ID = 0x02`, a 40 B public key, a 40 B signing hash and a 6,772 B
signature. Only the signature contributes to raw calldata. The [EIP-8562 draft]({assumptions["eip8562_draft"]})
supplies the SHAKE signature size and proposed verifier price. The comparison
omits proof framing and uses the same Type 2 envelope for every row.

| Raw scheme | Bytes per signature | Execution gas per signature |
| --- | ---: | ---: |
{input_table}

With all calldata bytes priced as nonzero and no refund, total gas is
`{assumptions["base_gas"]:,} + max(16 × bytes + execution gas, 40 × bytes)`.
The second term enforces the EIP-7623 floor. EIP-7825 passes at or below
{assumptions["eip7825_gas_cap"]:,} gas. The 128 KiB gossip check allows up to
{assumptions["gossip_limit_bytes"]:,} B including the signed RLP envelope.
Passing both checks alone does not establish transaction validity or relay.

{assumptions["envelope"]}

| Threshold | Model | Calldata (B) | Signed tx (B) | Fits 128 KiB | EIP-7623 floor | Total gas | Fits EIP-7825 |
| --- | --- | ---: | ---: | --- | ---: | ---: | --- |
{comparison_table}

## Reproduce

Run from the repository root with Python 3.10 or later using only the standard library.

```sh
python3 -B quorum/scripts/gen_council_fixtures.py --check
python3 -B quorum/scripts/gen_council_fixtures.py --output-json security-council-profiles.json
python3 -B quorum/scripts/gen_council_fixtures.py --output-md quorum/docs/security-council-profiles.md
```
"""


def main(argv=None) -> int:
    parser = bench.Parser(description=__doc__, allow_abbrev=False)
    parser.add_argument("--output-json", type=Path, metavar="PATH", help="write JSON")
    parser.add_argument("--output-md", type=Path, metavar="PATH", help="write Markdown")
    parser.add_argument(
        "--check",
        action="store_true",
        help="compare the committed Markdown and any requested outputs byte-for-byte without writing",
    )
    args = parser.parse_args(argv)
    report = build_report()
    md = markdown(report)
    outputs = []
    if args.output_json:
        outputs.append(
            (args.output_json, json.dumps(report, indent=2, sort_keys=True) + "\n")
        )
    if args.output_md:
        outputs.append((args.output_md, md))
    try:
        if args.check:
            for path, content in [(DOCUMENT, md), *outputs]:
                if path.read_bytes() != content.encode("utf-8"):
                    print(f"{path} differs from generator output", file=sys.stderr)
                    return 1
        elif outputs:
            test = SCRIPT.with_name("test_" + SCRIPT.name)
            if any(bench.path_key(path) == bench.path_key(test) for path, _ in outputs):
                raise ValueError("cannot overwrite the generator tests")
            bench.write_reports(outputs, SCRIPT)
        else:
            print(md, end="")
    except (OSError, ValueError) as exc:
        parser.error(str(exc))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
