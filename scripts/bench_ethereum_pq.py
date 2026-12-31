#!/usr/bin/env python3
"""Replay the Ethereum PQ benchmark from pinned inputs."""

import argparse
import csv
import io
import json
import os
import platform
import re
import shutil
import sys
import tempfile
from pathlib import Path

if __package__:
    from . import verify_benchmark_manifest as pins
else:
    import verify_benchmark_manifest as pins

SUITES = {
    "replay": "ABC",
    "prover": "A",
    "raw-evm": "B",
    "eip8288": "C",
    "full": "ABC",
}
TITLES = {
    "A": "pq-stark-prover and quorum evidence",
    "B": "Raw EVM PQ verifiers",
    "C": "EIP-8288 / leanVM protocol models",
}
RESULT_SCHEMA = "ethereum-pq-bench-result/v1"
CHECKSUMS = "checksums.sha256"
DEFAULT_OUTPUT = Path("target/ethereum-pq-bench/latest")
EXPERIMENTAL = {
    "id": "r30",
    "candidate": "R30 PORS",
    "status": "experimental/unfrozen-external",
    "measurement_class": "external-experimental",
    "key_regime": "not-applicable",
    "l0_slots": 653,
    "lut_bytes": 0,
    "frontier_bytes": 0,
    "evm_runtime_bytes": 8840,
    "calldata_2k_mean_bytes": 2812.82,
    "calldata_2k_max_bytes": 2932,
    "source": "External unfrozen candidate; figures are not vendored in this repository",
    "notes": "R30 PORS is separate from the leanSPHINCS-160 signer in crates/balanced-fors.",
}


def json_text(data):
    return json.dumps(data, sort_keys=True, indent=2, allow_nan=False) + "\n"


def row(id_, column, scheme, measurement_class, key_regime, sources, notes, *,
        calldata=None, **metrics):
    return {
        "id": id_,
        "column": column,
        "scheme": scheme,
        "measurement_class": measurement_class,
        "key_regime": key_regime,
        "sources": sources,
        "notes": notes,
        "calldata": calldata,
        "metrics": metrics,
    }


def calldata_cost(models, size, zero_bytes, basis, execution=None):
    """Price calldata or a labeled upper bound under both floor schedules."""
    priced_zeros = 0 if zero_bytes is None else zero_bytes
    prices = {
        "bytes": size,
        "zero_bytes": zero_bytes,
        "basis": basis,
    }
    for label, model_name in ((40, "eip7623"), (64, "post_osaka_sepolia")):
        model = models[model_name]
        base = model["base_gas"]
        floor = base + (model["zero_byte_gas"] * priced_zeros
                        + model["nonzero_byte_gas"] * (size - priced_zeros))
        prices[f"floor_{label}_gas"] = floor
        if execution is not None:
            standard = models["standard"]
            total = (base + execution + standard["zero_byte_gas"] * priced_zeros
                     + standard["nonzero_byte_gas"] * (size - priced_zeros))
            prices[f"modeled_tx_{label}_gas"] = max(total, floor)
    return prices


def table_cells(document, prefix, count):
    for line in document.splitlines():
        if line.startswith(f"| {prefix}"):
            cells = [cell.strip() for cell in line.strip("|").split("|")]
            if len(cells) == count:
                return cells
    raise pins.BenchmarkError(f"Evidence table entry missing for {prefix}")


def number(text):
    match = re.search(r"\d[\d,]*", text)
    pins.require(match is not None, "Evidence value missing")
    return int(match[0].replace(",", ""))


def slh_rows(artifacts, models):
    evidence = artifacts[pins.EVIDENCE].decode()
    readme = artifacts["README.md"].decode()
    mainnet = table_cells(evidence, "Ethereum Mainnet (", 5)
    block, verify, total, per_sig, rlp = map(number, mainnet)
    count = number(table_cells(evidence, "128 signatures", 5)[0])
    tx = re.search(r"Submission transaction: `(0x[0-9a-f]{64})`", evidence)
    versions = re.search(r"with `(v\d+\.\d+\.\d+)` .*frozen `(v\d+\.\d+\.\d+)`", evidence)
    chain = re.search(r"`chainId = (\d+)`", evidence)
    pins.require(all((tx, versions, chain)) and "under one key" in evidence
                 and "under one key" in readme and f"`{block}`" in readme
                 and all(f"{value:,}" in readme for value in (verify, total, per_sig))
                 and per_sig == (total + count - 1) // count, "Mainnet evidence disagrees")
    scheme = "Pure SLH-DSA-SHA2-128s"
    yield row(
        "one-key-128", "A", scheme, "mainnet-tx", "one-key", [pins.EVIDENCE, "README.md"],
        "128 synthetic operation digests under one key. Mainnet ABI bytes are unavailable in "
        "the pinned evidence. The two floor figures bound the calldata using the signed RLP size.",
        calldata=calldata_cost(models, rlp, None, "signed-rlp-upper-bound"),
        chain_id=int(chain[1]), block=block, tx_hash=tx[1], signatures=count,
        deployed_version=versions[1], frozen_version=versions[2], signed_rlp_bytes=rlp,
        verification_gas=verify, tx_gas=total, verification_gas_per_signature=(verify + count - 1) // count,
        tx_gas_per_signature=per_sig,
    )
    size_cells = table_cells(evidence.split("## Isolated gas", 1)[0], "`n128.bin`", 8)
    gas_cells = table_cells(evidence.split("## Isolated gas", 1)[1], "`n128.bin`", 8)
    local_count, _, _, fixture_bytes, calldata_bytes, local_rlp = map(number, size_cells[1:7])
    local_verify, execution, _, floor, local_tx, local_per_sig = map(number, gas_cells[1:7])
    base = models["eip7623"]["base_gas"]
    token_cost = models["eip7623"]["zero_byte_gas"]
    tokens = (floor - base) // token_cost
    zero_bytes, remainder = divmod(4 * calldata_bytes - tokens, 3)
    cost = calldata_cost(models, calldata_bytes, zero_bytes, "derived-from-recorded-floor", execution)
    pins.require(fixture_bytes == len(artifacts[pins.FIXTURE]) and not remainder
                 and cost["floor_40_gas"] == floor and cost["modeled_tx_40_gas"] == local_tx,
                 "Local SLH batch evidence disagrees")
    yield row(
        "one-key-128-local", "A", scheme, "local-evm-fixture", "one-key",
        [pins.EVIDENCE, pins.FIXTURE], "Historical Prague and Osaka fixture with one key.",
        calldata=cost, signatures=local_count, fixture_bytes=fixture_bytes,
        fixture_sha256=pins.sha256(artifacts[pins.FIXTURE]), signed_rlp_bytes=local_rlp,
        verification_gas=local_verify, execution_gas=execution, tx_gas=local_tx,
        verification_gas_per_signature=(local_verify + local_count - 1) // local_count,
        tx_gas_per_signature=local_per_sig,
    )


def quorum_rows(artifacts, models):
    receipts = pins.decode_json(artifacts[pins.RECEIPTS], pins.RECEIPTS)["receipts"]
    counts = {"direct_1sig": 1, "direct_2sig": 2}
    for regime, count in counts.items():
        identical = set()
        for chain, label in ((11155111, "Ethereum"), (84532, "Base"), (11155420, "OP")):
            matching = [r for r in receipts if r["scheme"] == "leansphincs-160"
                        and r["regime"] == regime and r["chainId"] == chain]
            pins.require(len(matching) == 1, "Missing or duplicate quorum receipt")
            receipt = matching[0]
            calldata = bytes.fromhex(receipt["calldata_hex"].removeprefix("0x"))
            identical.add(calldata)
            zero_bytes = calldata.count(0)
            cost = calldata_cost(models, len(calldata), zero_bytes, "recorded-byte-mix")
            floor = "floor_64_gas" if chain == 11155111 else "floor_40_gas"
            pins.require(receipt["distinctKeys"] is True and receipt["fixture_mode"] == "distinct_keys"
                         and receipt["signers"] == count and receipt["status"] == 1
                         and receipt["calldataBytes"] == len(calldata)
                         and receipt["zeroBytes"] == zero_bytes
                         and receipt["eip7623FloorGas"] == cost["floor_40_gas"]
                         and receipt["gasUsed"] == cost[floor], "Quorum receipt disagrees with evidence")
            yield row(
                f"quorum-{label.lower()}-sepolia-{count}", "A", "leanSPHINCS-160", "testnet-tx", "distinct-keys",
                [pins.QUORUM, pins.RECEIPTS], f"{label} Sepolia direct quorum fixture.",
                calldata=cost, chain_id=chain, block=receipt["blockNumber"], tx_hash=receipt["txHash"],
                contract=receipt["to"], signatures=count, tx_gas=receipt["gasUsed"],
            )
        pins.require(len(identical) == 1, "Quorum repricing receipts must use identical calldata")
    safe = artifacts[pins.SAFE].decode()
    size, zeros = map(number, table_cells(safe, "`execTransaction` calldata", 2)[1].split("("))
    execution = number(table_cells(safe, "Safe `execTransaction` execution", 2)[1])
    total = number(table_cells(safe, "**Total transaction**", 2)[1])
    cost = calldata_cost(models, size, zeros, "recorded-byte-mix", execution)
    pins.require(cost["modeled_tx_40_gas"] == total and "nine-approval proof" in safe,
                 "Local Safe fixture evidence disagrees")
    yield row(
        "quorum-safe-9of12-local", "A", "SLH-DSA-SHA2-128s", "local-evm-fixture", "distinct-keys",
        [pins.SAFE, "README.md"], "Nine approvals through the Safe 1.5.0 proxy. The transaction "
        "gas estimate adds intrinsic and calldata charges to measured Foundry execution.",
        calldata=cost, signatures=9, execution_gas=execution, estimated_tx_gas=total,
    )


def prover_rows(artifacts):
    repeat = table_cells(artifacts[pins.EVIDENCE].decode(), "Total `--repeat`", 4)
    repeat_time = float(re.search(r"\d+\.\d+", repeat[3])[0])
    xmss = table_cells(artifacts["README.md"].decode(), "`leanXMSS` (`H = 32`, `C16`)", 8)
    xmss_time = float(re.search(r"\d+\.\d+", xmss[4])[0])
    yield row(
        "prover-repeat-128", "A", "SLH-DSA-SHA2-128s", "historical-prover-replay", "one-key",
        [pins.EVIDENCE, pins.PROVER_METHOD], "Historical wall time. One L0 and one L1a were reused.",
        slots=128, distinct_keys=1, wall_seconds=repeat_time,
    )
    yield row(
        "prover-leanxmss-c16", "A", "leanXMSS", "historical-prover-replay", "distinct-keys",
        ["README.md"], "Historical solo C16 proof completed through L2.",
        slots=16, distinct_keys=number(xmss[2]), wall_seconds=xmss_time,
    )


def raw_rows(source_data, models):
    raw = source_data["raw_evm"]
    verify_tx = raw["verification_transactions"]
    register_tx = raw["registration_transactions"]
    pins.require(verify_tx[0]["registration_gas"] == sum(x["tx_gas"] for x in register_tx),
                 "MLDSA65 registration total disagrees with its receipts")
    for tx in verify_tx + register_tx:
        metrics = {k: v for k, v in tx.items() if k not in {"id", "scheme", "zero_bytes", "calldata_bytes"}}
        zeros = tx["zero_bytes"]
        notes = "One signature per transaction."
        if "registration_gas" not in tx:
            notes = "One-time key registration, one of two transactions per key."
        elif tx["registration_gas"]:
            notes += f" Two one-time registration transactions cost {tx['registration_gas']:,} gas combined."
            standard = models["standard"]
            metrics["execution_gas"] = (
                tx["tx_gas"] - models["eip7623"]["base_gas"]
                - standard["nonzero_byte_gas"] * (tx["calldata_bytes"] - zeros)
                - standard["zero_byte_gas"] * zeros
            )
            notes += " Execution gas is derived by subtracting base gas and standard calldata gas from the receipt total."
        else:
            notes += " Registration costs zero gas."
        yield row(
            tx["id"], "B", tx["scheme"], "mainnet-tx", "single-key",
            ["evm-pq-verifiers:deployments/mainnet.json"], notes, chain_id=raw["chain_id"],
            deployment_date=raw["deployment_date"],
            calldata=calldata_cost(models, tx["calldata_bytes"], zeros,
                                   "all-nonzero-upper-bound" if zeros is None else "recorded-byte-mix"),
            **metrics,
        )
    for run in raw["evm_run"]:
        notes = "Upstream evm run execution gas. No transaction envelope."
        if run.get("mainnet_deployed") is False:
            notes += " Draft FIPS 206, with no Mainnet deployment in this snapshot."
        yield row(
            run["id"], "B", run["scheme"], "upstream-readme-evm-run", "single-key",
            ["evm-pq-verifiers:README.md"], notes,
            **{k: v for k, v in run.items() if k not in {"id", "scheme"}},
        )


def protocol_rows(artifacts, models):
    for profile in pins.decode_json(artifacts[pins.PROFILES], pins.PROFILES)["profiles"]:
        cost = None
        if "dependency_bytes" in profile:
            cost = calldata_cost(models, profile["dependency_bytes"],
                                 profile["mandatory_zero_bytes_per_dependency"], "protocol-payload-model")
        elif "MAX_PROOF_SIZE" in profile:
            cost = calldata_cost(models, profile["MAX_PROOF_SIZE"], None, "protocol-payload-model")
        yield row(
            profile["id"], "C", "leanVM" if profile["source"] == "leanvm" else "EIP-8288",
            "protocol-model", "not-applicable", [profile["source"]], profile["notes"], calldata=cost,
            **{k: v for k, v in profile.items() if k not in {"id", "source", "notes"}},
        )


def build_results(artifacts, suite, experimental):
    models = pins.decode_json(artifacts[pins.FLOORS], pins.FLOORS)
    columns = SUITES[suite]
    rows = []
    if "A" in columns:
        rows.extend(slh_rows(artifacts, models))
        rows.extend(quorum_rows(artifacts, models))
        if suite in ("prover", "full"):
            rows.extend(prover_rows(artifacts))
    if "B" in columns:
        rows.extend(raw_rows(pins.decode_json(artifacts[pins.SOURCES], pins.SOURCES), models))
    if "C" in columns:
        rows.extend(protocol_rows(artifacts, models))
    results = {"schema": RESULT_SCHEMA, "offline": True, "suite": suite, "rows": rows}
    if experimental:
        results["experimental"] = [EXPERIMENTAL]
    return results


def input_record(manifest, suite, experimental, prover):
    return {
        "manifest": manifest,
        "suite": suite,
        "offline": True,
        "include_experimental": experimental,
        "prover": prover,
    }


def prover_capabilities(dry_run):
    binary = pins.ROOT / "target/release/pqsp"
    return {
        "dry_run": dry_run,
        "prebuilt_pqsp_available": binary.is_file() and os.access(binary, os.X_OK),
        "cargo_available": shutil.which("cargo") is not None,
        "measurement_class": "historical-prover-replay",
    }


def csv_text(rows):
    columns = ["id", "column", "scheme", "measurement_class", "key_regime"]
    costs = ["bytes", "zero_bytes", "basis", "floor_40_gas", "floor_64_gas",
             "modeled_tx_40_gas", "modeled_tx_64_gas"]
    metrics = sorted({key for entry in rows for key in entry["metrics"]})
    stream = io.StringIO(newline="")
    writer = csv.DictWriter(stream, columns + [f"calldata_{key}" for key in costs]
                            + metrics + ["sources", "notes"], lineterminator="\n")
    writer.writeheader()
    for entry in rows:
        writer.writerow({
            **{key: entry[key] for key in columns},
            **{f"calldata_{key}": val for key, val in (entry["calldata"] or {}).items()},
            **entry["metrics"],
            "sources": " | ".join(entry["sources"]),
            "notes": entry["notes"],
        })
    return stream.getvalue()


def report_text(results, inputs):
    def display(value, upper_bound=False):
        if value is None:
            return "—"
        return f"{'≤' if upper_bound else ''}{value:,}"

    def execution(entry):
        metrics = entry["metrics"]
        if "execution_gas_min" in metrics:
            low, high = (metrics[k] for k in ("execution_gas_min", "execution_gas_max"))
            return display(low) if low == high else f"{display(low)}–{display(high)}"
        return display(metrics.get("verification_gas", metrics.get("execution_gas")))

    lines = [
        "# Ethereum PQ benchmark", "",
        f"Offline **{results['suite']}** suite. The evidence class and key regime apply to each row.",
        "", "| Column A | Column B | Column C |", "| --- | --- | --- |",
        ("| Mainnet batch, testnet quorum and local fixture evidence | Raw EVM PQ verifiers "
         "| EIP-8288 and leanVM draft models |"),
        "", ("The floor columns include transaction base gas. EIP-7623 uses 10 gas per zero byte "
             "and 40 per nonzero byte. The Sepolia model uses 64 for either byte value and a 15,000 gas base."),
        ("The ≤ sign marks an upper bound. An em dash marks an unavailable or inapplicable figure. "
         "Draft payload floors are pricing scenarios."),
        "One-key batches reuse a key across operations. Distinct-key cohorts report separate signer evidence.",
    ]
    for column in SUITES[results["suite"]]:
        lines += ["", f"## Column {column} · {TITLES[column]}"]
        entries = [entry for entry in results["rows"] if entry["column"] == column]
        for regime in dict.fromkeys(entry["key_regime"] for entry in entries):
            lines += [
                "", f"### `{regime}`", "",
                ("| Evidence | Measurement class | Verify / exec gas | Tx gas | Verify gas/sig | "
                 "Tx gas/sig | Calldata B | 40 gas/B floor | 64 gas/B floor |"),
                "| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |",
            ]
            selected = [entry for entry in entries if entry["key_regime"] == regime]
            for entry in selected:
                costs = entry["calldata"] or {}
                metrics = entry["metrics"]
                size_bound = costs.get("basis") == "signed-rlp-upper-bound"
                floor_bound = size_bound or costs.get("basis") in ("all-nonzero-upper-bound", "protocol-payload-model")
                cells = [
                    f"`{entry['id']}`", f"`{entry['measurement_class']}`", execution(entry),
                    display(metrics.get("tx_gas", metrics.get("estimated_tx_gas"))),
                    display(metrics.get("verification_gas_per_signature")),
                    display(metrics.get("tx_gas_per_signature")),
                    display(costs.get("bytes"), size_bound),
                    display(costs.get("floor_40_gas"), floor_bound),
                    display(costs.get("floor_64_gas"), size_bound),
                ]
                lines.append("| " + " | ".join(cells) + " |")
            lines.append("")
            for entry in selected:
                cost = entry["calldata"]
                basis = f" Floor basis `{cost['basis']}`." if cost else ""
                sources = ", ".join(f"`{source}`" for source in entry["sources"])
                metrics = entry["metrics"]
                timing = f" Wall time {metrics['wall_seconds']} s." if "wall_seconds" in metrics else ""
                lines.append(f"- `{entry['id']}`. {entry['notes']}{basis}{timing} {sources}")
    if inputs["prover"]:
        lines += [
            "", "## Prover availability", "",
            ("The prover suite replays historical measurements. Local availability checks recorded "
             "in `inputs.json` require neither a Cargo invocation nor a build."),
        ]
    if "experimental" in results:
        candidate = results["experimental"][0]
        lines += [
            "", "## Experimental", "",
            f"**{candidate['candidate']}** · `{candidate['status']}`. {candidate['notes']}",
            (f"L0 {candidate['l0_slots']} slots, LUT {candidate['lut_bytes']} B, "
             f"Frontier {candidate['frontier_bytes']} B, EVM runtime {candidate['evm_runtime_bytes']:,} B."),
            (f"2K mean {candidate['calldata_2k_mean_bytes']:,.2f} B, "
             f"maximum {candidate['calldata_2k_max_bytes']:,} B. {candidate['source']}."),
        ]
    return "\n".join(lines) + "\n"


def output_files(results, inputs, environment):
    return {
        "environment.json": json_text(environment),
        "inputs.json": json_text(inputs),
        "measurements.jsonl": "".join(json.dumps(entry, sort_keys=True) + "\n" for entry in results["rows"]),
        "results.json": json_text(results),
        "results.csv": csv_text(results["rows"]),
        "report.md": report_text(results, inputs),
    }


def publish(output, files):
    output.mkdir(parents=True, exist_ok=True)
    lock = output / ".benchmark-write"
    try:
        lock.mkdir()
    except FileExistsError:
        raise pins.BenchmarkError("The output directory already has an active benchmark write") from None
    try:
        pins.require({p.name for p in output.iterdir()} <= {*files, CHECKSUMS, lock.name},
                     "Use a dedicated benchmark output directory")
        with tempfile.TemporaryDirectory(dir=lock) as temporary:
            stage = Path(temporary)
            checksums = []
            for name, content in sorted(files.items()):
                payload = content.encode()
                pins.reject_local_path(payload, name)
                (stage / name).write_bytes(payload)
                checksums.append(f"{pins.sha256(payload)}  {name}\n")
            (stage / CHECKSUMS).write_bytes("".join(checksums).encode())
            for name in [*files, CHECKSUMS]:
                (stage / name).replace(output / name)
    finally:
        lock.rmdir()


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--offline", action="store_true", required=True)
    parser.add_argument("--suite", choices=SUITES, required=True)
    parser.add_argument("--output-dir", type=Path, default=DEFAULT_OUTPUT)
    parser.add_argument("--include-experimental", choices=["r30"])
    parser.add_argument("--dry-run-prover", action="store_true")
    args = parser.parse_args(argv)
    if args.dry_run_prover and args.suite != "prover":
        parser.error("--dry-run-prover requires --suite prover")
    try:
        manifest, artifacts = pins.verify_manifest()
        prover = prover_capabilities(args.dry_run_prover) if args.suite == "prover" else None
        inputs = input_record(manifest, args.suite, args.include_experimental, prover)
        results = build_results(artifacts, args.suite, args.include_experimental)
        environment = {"os": sys.platform, "arch": platform.machine(), "python": platform.python_version()}
        publish(args.output_dir, output_files(results, inputs, environment))
    except pins.BenchmarkError as error:
        print(f"Benchmark error. {error}", file=sys.stderr)
        return 1
    except (OSError, KeyError, IndexError, TypeError, ValueError, AttributeError):
        print("Benchmark error. Invalid evidence or unwritable output directory", file=sys.stderr)
        return 1
    print(f"Replayed suite {args.suite} offline. Wrote {len(results['rows'])} benchmark rows.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
