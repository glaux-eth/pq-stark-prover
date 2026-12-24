"""Cross-tool schema interoperability regression tests for the v0.9.0 / v1.0.0 tooling."""

from __future__ import annotations

import hashlib
import io
import json
import shutil
import subprocess
import sys
import tempfile
import unittest
from contextlib import chdir, redirect_stderr, redirect_stdout
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[2]
SCRIPTS_DIR = ROOT / "scripts"
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

import bench_full_6schemes_capacity as capacity_bench
import bench_offchain_distinct_keys as offchain_bench
import check_v090_scheme_matrix as scheme_matrix
import deploy_v1_testnet_verifiers as deploy_planner
import render_pq_selection_dossier as dossier_renderer
import run_v1_full_benchmark_suite as full_suite
import run_v1_testnet_campaign as campaign_runner
import v1_schema_adapter as schema_adapter
import v1_testnet_matrix as testnet_matrix
import verify_v1_testnet_receipts as receipt_verifier

from scripts.test_verify_v1_publication_bundle import (
    deployments,
    gate,
    make_fixture,
    write,
)

CANONICAL_SCHEMES = (
    "slh-dsa-sha2-128s",
    "leansphincs-160",
    "falcon-512",
    "ml-dsa-65",
    "calendar-shrincs",
    "lean-xmss-poseidon2",
)
SEPOLIA = 11_155_111
BASE = 84_532
ARBITRUM = 421_614
CODE_HASH = "0x" + "ab" * 32
TARGET = "0x" + "cd" * 20
PRICES = {"eth_usd": 2500.0, "l1_gwei": [1.0, 10.0], "l2_gwei": [0.01, 0.1]}


def _sha256_hex(label: str) -> str:
    return hashlib.sha256(label.encode("utf-8")).hexdigest()


def _quorum_v1_receipt() -> dict:
    """Build a valid offchain-bench.v1 receipt from quorum-prover bench --json output."""
    files = []
    for name in sorted(offchain_bench.QUORUM_FILES):
        size = 103_993 if name == "l2-proof.bin" else 64
        files.append({"name": name, "bytes": size, "sha256": _sha256_hex(name)})
    artifact = {"sha256": offchain_bench.manifest_sha256(files), "files": files}
    by_name = {item["name"]: item for item in files}

    def entry(name: str) -> dict:
        item = by_name[name]
        return {"file": name, "sha256": "0x" + item["sha256"], "bytes": item["bytes"]}

    digests = [_sha256_hex(f"pk-{i}") for i in range(16)]
    quorum_stdout = json.dumps(
        {
            "capacity": 16,
            "approvals": 16,
            "roster_size": 16,
            "skip_l2": False,
            "l0_real_prove_ms": 1_600_000.0,
            "l0_real_proved": 16,
            "l0_padding_proved": 0,
            "l1a_prove_total_ms": 240_000.0,
            "l1b_prove_ms": 30_000.0,
            "l2_wrap_prove_ms": 45_000.0,
            "wire_bytes": 103_993,
            "distinct_keys": 16,
            "padding_slots": 0,
            "pubkey_digests": [f"0x{d}" for d in digests],
            "artifacts": {
                "manifest": entry("manifest.bin"),
                "l0": [entry(f"l0-{i}.bin") for i in range(16)],
                "l1a": [entry(f"l1a-{i}.bin") for i in range(4)],
                "l1b": entry("l1b-proof.bin"),
                "l2": entry("l2-proof.bin"),
            },
        }
    )
    report = offchain_bench.parse_quorum(quorum_stdout + "\n", "", artifact)
    host = {
        "cpu_model": "Apple M3 Max",
        "logical_cores": 14,
        "os": "Darwin",
        "os_release": "24.0.0",
        "arch": "arm64",
        "ram_gib": 36.0,
    }
    samples = [
        {
            "l0_s": report.l0_s,
            "l1_s": report.l1_s,
            "l2_s": report.l2_s,
            "total_s": 1920.0 + i,
            "peak_rss_mb": 2368.22528,
            "proof_bytes": report.proof_bytes,
            "l0_proof_bytes": report.l0_proof_bytes,
            "load_avg_1m": 0.5,
            "exit_code": 0,
            "stdout_sha256": _sha256_hex(f"stdout-{i}"),
            "stderr_sha256": _sha256_hex(f"stderr-{i}"),
            "artifact": artifact,
            "evidence_dir": f"receipt.json.evidence/slh/run-{i}",
        }
        for i in range(1, 4)
    ]
    slh_entry = offchain_bench.build_entry(
        "slh-dsa-sha2-128s",
        list(offchain_bench.SCHEMES["slh-dsa-sha2-128s"].command),
        "builtin",
        [report] * 3,
        samples,
    )
    receipt = offchain_bench.new_receipt(host, ("a" * 40, False, "b" * 64))
    receipt["schemes"]["slh-dsa-sha2-128s"] = slh_entry
    offchain_bench.validate_receipt(receipt)
    return receipt


class ToolingInteropTests(unittest.TestCase):
    def test_all_tools_agree_on_six_canonical_scheme_ids(self):
        self.assertEqual(tuple(s.slug for s in scheme_matrix.SCHEMES), CANONICAL_SCHEMES)
        self.assertEqual(tuple(deploy_planner.SCHEMES), CANONICAL_SCHEMES)
        self.assertEqual(tuple(offchain_bench.SCHEMES), CANONICAL_SCHEMES)
        self.assertEqual(tuple(testnet_matrix.SCHEMES), CANONICAL_SCHEMES)
        self.assertEqual(tuple(schema_adapter.SCHEME_META), CANONICAL_SCHEMES)
        self.assertEqual(tuple(capacity_bench.SCHEMES), CANONICAL_SCHEMES)
        self.assertEqual(tuple(dossier_renderer.SCHEME_KEYS), CANONICAL_SCHEMES)

    def test_offchain_to_adapter_to_capacity_and_dossier_round_trip(self):
        receipt = _quorum_v1_receipt()

        # 1) offchain_bench -> v1_schema_adapter -> render_pq_selection_dossier
        dossier = schema_adapter.adapt(offchain=receipt)
        self.assertEqual(dossier_renderer.validate_bundle(dossier), [])
        rendered = dossier_renderer.render_dossier(dossier)
        self.assertIn("2368.22528", rendered)
        self.assertIn("101.578338", rendered)
        self.assertIn("`slh-dsa-sha2-128s`", rendered)

        # 2) offchain_bench -> bench_full_6schemes_capacity (--offchain-json)
        report_from_bench = capacity_bench.build_report({"offchain": receipt}, {}, PRICES)
        slh_c16 = next(
            row
            for row in report_from_bench["schemes"]["slh-dsa-sha2-128s"]["stark"]
            if row["n"] == 16
        )
        self.assertEqual(slh_c16["offchain"]["distinct_keys"], 16)
        self.assertEqual(slh_c16["offchain"]["prover_wall_s"], 1922.0)
        self.assertEqual(slh_c16["offchain"]["peak_rss_mb"], 2368.22528)
        self.assertEqual(slh_c16["offchain"]["johnson_bits"], 101.578338)

        # 3) v1_schema_adapter dossier -> bench_full_6schemes_capacity (--offchain-json)
        report_from_dossier = capacity_bench.build_report({"offchain": dossier}, {}, PRICES)
        slh_c16_dossier = next(
            row
            for row in report_from_dossier["schemes"]["slh-dsa-sha2-128s"]["stark"]
            if row["n"] == 16
        )
        self.assertEqual(slh_c16_dossier["offchain"]["distinct_keys"], 16)
        self.assertEqual(slh_c16_dossier["offchain"]["prover_wall_s"], 1922.0)
        self.assertEqual(slh_c16_dossier["offchain"]["peak_rss_mb"], 2368.22528)
        self.assertEqual(slh_c16_dossier["offchain"]["johnson_bits"], 101.578338)

    def test_verify_v1_testnet_receipts_feeds_bench_full_6schemes_capacity(self):
        calldata_bytes = bytes.fromhex("deadbeef" + "00" * 30 + "11" * 66)
        calldata_hex = "0x" + calldata_bytes.hex()
        metrics = testnet_matrix.calldata_metrics(calldata_bytes)
        direct_exec = 60_000
        direct_tx_gas = capacity_bench.eip7623(
            direct_exec, metrics["calldataBytes"], metrics["zeroBytes"]
        )["tx_gas"]

        raw_bundle = {
            "schema_version": 1,
            "kind": receipt_verifier.BUNDLE_KIND,
            "receipts": [
                {
                    "scheme_id": "slh-dsa-sha2-128s",
                    "regime": "direct_1sig",
                    "chain_id": SEPOLIA,
                    "tx_hash": f"0x{1:064x}",
                    "block_number": 101,
                    "status": 1,
                    "gas_used": direct_tx_gas,
                    "to": TARGET,
                    "calldata_hex": calldata_hex,
                    "rlp_bytes": metrics["calldataBytes"] + 117,
                    "codeHash": CODE_HASH,
                    "successCheck": "returns_true",
                    "fixture_mode": "distinct_keys",
                    "distinct_keys": True,
                },
                {
                    "scheme_id": "lean-xmss-poseidon2",
                    "regime": "stark_n16",
                    "chain_id": BASE,
                    "tx_hash": f"0x{2:064x}",
                    "block_number": 202,
                    "status": 1,
                    "gas_used": 4_000_000,
                    "to": TARGET,
                    "calldata_hex": calldata_hex,
                    "rlp_bytes": metrics["calldataBytes"] + 117,
                    "codeHash": CODE_HASH,
                    "successCheck": "returns_true",
                    "l1_fee_wei": 12345,
                    "fixture_mode": "distinct_keys",
                    "distinct_keys": True,
                },
                {
                    "scheme_id": "falcon-512",
                    "regime": "stark_merge_256plus",
                    "signers": 300,
                    "chain_id": ARBITRUM,
                    "tx_hash": f"0x{3:064x}",
                    "block_number": 303,
                    "status": 1,
                    "gas_used": 5_000_000,
                    "to": TARGET,
                    "calldata_hex": calldata_hex,
                    "rlp_bytes": metrics["calldataBytes"] + 117,
                    "codeHash": CODE_HASH,
                    "successCheck": "returns_true",
                    "fixture_mode": "repeated_witness",
                    "distinct_keys": False,
                },
            ],
        }
        summary = receipt_verifier.verify(raw_bundle, strict=True)
        self.assertEqual(len(summary["verified_receipts"]), 3)

        direct_input = {
            "schema_version": 1,
            "rows": [
                {
                    "scheme": "slh-dsa-sha2-128s",
                    "n": 1,
                    "exec_gas": direct_exec,
                    "calldata_bytes": metrics["calldataBytes"],
                    "zero_bytes": metrics["zeroBytes"],
                    "code_hash": CODE_HASH,
                }
            ],
        }
        with tempfile.TemporaryDirectory(dir=ROOT / "quorum") as tmp:
            root = Path(tmp)
            summary_path = root / "summary.json"
            direct_path = root / "direct.json"
            offchain_path = root / "offchain.json"
            out_json = root / "report.json"
            out_md = root / "report.md"
            summary_path.write_text(json.dumps(summary), encoding="utf-8")
            direct_path.write_text(json.dumps(direct_input), encoding="utf-8")
            offchain_path.write_text(json.dumps(_quorum_v1_receipt()), encoding="utf-8")

            stdout, stderr = io.StringIO(), io.StringIO()
            with redirect_stdout(stdout), redirect_stderr(stderr):
                rc = capacity_bench.main(
                    [
                        "--direct-json",
                        str(direct_path),
                        "--offchain-json",
                        str(offchain_path),
                        "--testnet-receipts-json",
                        str(summary_path),
                        "--eth-usd",
                        "2500",
                        "--json-out",
                        str(out_json),
                        "--markdown-out",
                        str(out_md),
                    ]
                )
            self.assertEqual(rc, 0, stderr.getvalue())
            report = json.loads(out_json.read_text(encoding="utf-8"))

        slh_direct = report["schemes"]["slh-dsa-sha2-128s"]["direct"][0]
        self.assertTrue(slh_direct["sepolia_match"])
        self.assertEqual(slh_direct["receipts"][0]["tx_hash"], f"0x{1:064x}")

        xmss_c16 = next(
            row
            for row in report["schemes"]["lean-xmss-poseidon2"]["stark"]
            if row["n"] == 16
        )
        self.assertEqual(xmss_c16["receipts"][0]["l1_fee_wei"], 12345)

        self.assertEqual(len(report["additional_receipts"]), 1)
        extra = report["additional_receipts"][0]
        self.assertEqual((extra["scheme"], extra["regime"], extra["n"]), ("falcon-512", "stark", 300))
        self.assertTrue(extra["receipts"][0]["synthetic"])

    def _offchain_tools(self, receipt):
        """The three tools that read an off-chain bench receipt."""
        return (
            (
                "bench_offchain_distinct_keys",
                offchain_bench.BenchError,
                lambda: offchain_bench.validate_receipt(receipt),
            ),
            ("v1_schema_adapter", ValueError, lambda: schema_adapter.adapt(offchain=receipt)),
            (
                "bench_full_6schemes_capacity",
                ValueError,
                lambda: capacity_bench.build_report({"offchain": receipt}, {}, PRICES),
            ),
        )

    def test_override_distinct_key_rules_hold_in_every_tool(self):
        slh = "slh-dsa-sha2-128s"
        external = {"command": ["external-prover", "--slots", "16"], "command_source": "override"}
        counted = {"pubkey_digests": None, "distinct_key_evidence": "prover-check"}

        # An override that lists sixteen distinct digests is accepted by every tool.
        listed = _quorum_v1_receipt()
        listed["schemes"][slh].update(external)
        for tool, _, run in self._offchain_tools(listed):
            with self.subTest(tool=tool, case="override with digests"):
                run()

        # The registry prover checks its own keys, so its count alone still passes.
        builtin = _quorum_v1_receipt()
        builtin["schemes"][slh].update(counted)
        for tool, _, run in self._offchain_tools(builtin):
            with self.subTest(tool=tool, case="builtin count"):
                run()

        # The same count from an external command is not evidence of distinct keys.
        override = _quorum_v1_receipt()
        override["schemes"][slh].update(external, **counted)
        for tool, error, run in self._offchain_tools(override):
            with (
                self.subTest(tool=tool, case="override count"),
                self.assertRaisesRegex(error, "a multi-slot override must list pubkey_digests"),
            ):
                run()

        # Relabelling an external command as builtin cannot bypass pubkey_digests.
        spoofed_builtin = _quorum_v1_receipt()
        spoofed_builtin["schemes"][slh].update(
            command=["external-prover", "--slots", "16"],
            command_source="builtin",
            **counted,
        )
        for tool, error, run in self._offchain_tools(spoofed_builtin):
            with (
                self.subTest(tool=tool, case="spoofed builtin"),
                self.assertRaisesRegex(error, "command differs from the registry"),
            ):
                run()

    def test_repeat_flags_are_rejected_in_every_tool(self):
        slh = "slh-dsa-sha2-128s"
        for flags in (
            ["--repeat"],
            ["--repeat=16"],
            ["--repeat", "16"],
            ["--repeat-witness"],
            ["--repeat_witness", "16"],
            ["--repeat|tee"],
            ["--repeat;"],
            ["--repeat)"],
        ):
            receipt = _quorum_v1_receipt()
            receipt["schemes"][slh].update(
                command=["external-prover", "--slots", "16", *flags], command_source="override"
            )
            for tool, error, run in self._offchain_tools(receipt):
                with (
                    self.subTest(tool=tool, flags=flags),
                    self.assertRaisesRegex(error, "--repeat flag"),
                ):
                    run()
        # The on-chain manifest check uses the same pattern for proverCommand strings.
        for command in (
            "prove --repeat",
            "prove --repeat-witness",
            "prove --repeat_witness 16",
            "prove --repeat|tee out",
            "prove --repeat;true",
            "(prove --repeat)",
            "(--repeat)",
            "true;--repeat",
            "true|--repeat",
            "true&&--repeat",
        ):
            with self.subTest(command=command), self.assertRaisesRegex(ValueError, "--repeat"):
                testnet_matrix.check_distinct("distinct_keys", True, command, "row")
            with (
                self.subTest(suite_command=command),
                self.assertRaisesRegex(
                    full_suite.CampaignError, "synthetic evidence requires --allow-synthetic"
                ),
            ):
                full_suite.inspect_evidence({"proverCommand": command}, allow_synthetic=False)
        for incomplete_cmd in (
            "quorum-prover bench --skip-l2|tee out.json",
            "quorum-prover bench --skip-l2;true",
            "(quorum-prover bench --checkpoint-dir=/tmp/cp)",
            "(--skip-l2)",
        ):
            self.assertIsNotNone(
                capacity_bench.INCOMPLETE_PROVER.search(incomplete_cmd), incomplete_cmd
            )
        self.assertEqual(
            offchain_bench.REPEAT_FLAG.pattern, testnet_matrix.REPEAT_FLAG_RE.pattern
        )
        self.assertEqual(
            offchain_bench.REPEAT_FLAG.pattern, capacity_bench.REPEAT.pattern
        )

    def test_canonical_deploy_manifest_round_trips_across_campaign_and_receipt_verifier(self):
        eip55_addr = "0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed"
        role = "slh-dsa-sha2-128s.direct-verifier"
        solidity_name = "GlauxSlhVerifier"
        canon_manifest = {
            "schema_version": 1,
            "chain_id": SEPOLIA,
            "network": "Ethereum Sepolia",
            "block_number": 7_500_000,
            "contracts": [
                {
                    "role": role,
                    "address": eip55_addr,
                    "codehash": CODE_HASH,
                    "depends_on": [],
                    "runtime_size_bytes": 2_058,
                }
            ],
        }
        self.assertEqual(deploy_planner.validate_manifest(canon_manifest), SEPOLIA)

        # 1) verify_v1_testnet_receipts resolves both canonical role and Solidity contract_name.
        dep_map = receipt_verifier.load_deployments(canon_manifest)
        for identifier in (role, solidity_name):
            bundle = {
                "schema_version": 1,
                "kind": receipt_verifier.BUNDLE_KIND,
                "receipts": [
                    {
                        "scheme_id": "slh-dsa-sha2-128s",
                        "regime": "direct_1sig",
                        "chain_id": SEPOLIA,
                        "tx_hash": f"0x{11:064x}",
                        "block_number": 111,
                        "status": 1,
                        "gas_used": 1_000_000,
                        "to": eip55_addr,
                        "contract_name": identifier,
                        "codeHash": CODE_HASH,
                        "calldata_hex": "0xdeadbeef" + "11" * 96,
                        "fixture_mode": "distinct_keys",
                        "distinct_keys": True,
                        "success_check": "returns_true",
                    }
                ],
            }
            report = receipt_verifier.verify(bundle, dep_map, strict=True)
            self.assertEqual(report["receipt_count"], 1)

            bad_hash_bundle = json.loads(json.dumps(bundle))
            bad_hash_bundle["receipts"][0]["codeHash"] = "0x" + "ee" * 32
            with self.assertRaisesRegex(ValueError, "codeHash.*does not match"):
                receipt_verifier.verify(bad_hash_bundle, dep_map, strict=True)

        # 2) run_v1_testnet_campaign load_manifest and check-receipts --manifest accept both
        #    identifiers, allow optional `network`, and enforce codeHash pinning.
        loaded = {}
        campaign_runner.load_manifest(canon_manifest, loaded)
        self.assertIn((SEPOLIA, role), loaded)
        self.assertIn((SEPOLIA, solidity_name), loaded)

        with tempfile.TemporaryDirectory(dir=ROOT / "quorum") as tmp:
            root = Path(tmp)
            manifest_path = root / "manifest.json"
            bundle_path = root / "bundle.json"
            bad_bundle_path = root / "bad_bundle.json"
            manifest_path.write_text(json.dumps(canon_manifest), encoding="utf-8")
            bundle_path.write_text(json.dumps(bundle), encoding="utf-8")
            bad_bundle_path.write_text(json.dumps(bad_hash_bundle), encoding="utf-8")

            out_ok, err_ok = io.StringIO(), io.StringIO()
            with redirect_stdout(out_ok), redirect_stderr(err_ok):
                rc_ok = campaign_runner.main(
                    ["check-receipts", "--input", str(bundle_path), "--manifest", str(manifest_path)]
                )
            self.assertEqual(rc_ok, 0, err_ok.getvalue())

            out_bad, err_bad = io.StringIO(), io.StringIO()
            with redirect_stdout(out_bad), redirect_stderr(err_bad):
                rc_bad = campaign_runner.main(
                    [
                        "check-receipts",
                        "--input",
                        str(bad_bundle_path),
                        "--manifest",
                        str(manifest_path),
                    ]
                )
            self.assertEqual(rc_bad, 2)
            self.assertIn("codeHash", err_bad.getvalue())

    def test_four_chain_preflight_to_publication_round_trip(self):
        chains = (SEPOLIA, BASE, receipt_verifier.OP_SEPOLIA, ARBITRUM)
        direct = ("--scope", "direct-only")
        builder = ("--allow-over-128kib-builder",)
        with tempfile.TemporaryDirectory(dir=ROOT) as temp, chdir(temp):
            root = Path(temp)
            make_fixture(root, preflight=True)
            measurements = root / "campaign"
            manifests, pins, hashes = [], [], {}
            for chain in chains:
                document = deployments(chain, optional_roles=("fp4-compact128", "fp3-quorum"))
                manifest = f"deploy-{chain}.json"
                pin = f"pin-{chain}.json"
                hashes[str(chain)], _ = write(root / manifest, document)
                write(root / pin, document)
                self.assertEqual(deploy_planner.main(["verify-manifest", "--manifest", manifest]), 0)
                manifests.extend(("--manifest", manifest))
                pins.extend(("--local-build-manifest", pin))

            def read(path):
                return json.loads((root / path).read_bytes())

            def run_stage(campaign, step):
                # Only the measurement producers are substituted. Each consumer
                # runs the CLI command emitted by the benchmark suite.
                name = step["name"]
                if name in ("forge-direct", "forge-stark"):
                    data = read(measurements / f"{name.removeprefix('forge-')}.json")
                    probes = ([{"row": row} for row in data["rows"]]
                              + [{"model": model} for model in data.get("models", [])])
                    return "".join(f"V1_BENCHMARK {json.dumps(row)}\n" for row in probes).encode()
                if name == "native-sign-verify":
                    rows = [row for row in read(measurements / "offchain.json")["rows"]
                            if row["regime"] == "direct"]
                    return full_suite.json_text({"schema_version": 1, "rows": rows}).encode()
                if name == "offchain-distinct-keys":
                    for n in full_suite.SWEEP:
                        filename = f"prover_n{n}.json"
                        shutil.copyfile(measurements / filename, campaign.out / filename)
                        directory = filename + ".evidence"
                        shutil.copytree(measurements / directory, campaign.out / directory)
                    return b""
                scripts = {path: str(ROOT / path) for path in full_suite.SCRIPTS.values()}
                command = [sys.executable, *(scripts.get(arg, arg) for arg in step["command"][1:])]
                result = subprocess.run(command, cwd=root, capture_output=True, check=False)
                self.assertEqual(result.returncode, 0, result.stderr.decode())
                return result.stdout

            for mode, flags, regimes in (
                ("direct", direct, testnet_matrix.DIRECT),
                ("builder", builder, (*testnet_matrix.DIRECT, "stark_n16", "stark_merge_256plus")),
            ):
                with self.subTest(mode=mode):
                    source, output = f"{mode}-receipts.json", f"{mode}-benchmark"
                    selection = ("--regimes", ",".join(regimes))
                    with patch.object(campaign_runner, "ROOT", root):
                        self.assertEqual(campaign_runner.main([
                            "execute", "--dry-run", "--fixtures", "fixtures",
                            "--out", source, "--journal", f"{mode}.jsonl",
                            *manifests, *selection, *flags,
                        ]), 0)
                    raw = read(source)
                    expected = {(chain, scheme, regime) for chain in chains
                                for scheme in CANONICAL_SCHEMES for regime in regimes}
                    self.assertEqual({(r["chainId"], r["scheme"], r["regime"])
                                      for r in raw["receipts"]}, expected)
                    self.assertEqual(len(raw["receipts"]), len(expected))

                    checked = f"{mode}-verification.json"
                    verify_args = ["--input", source, "--strict", "--out", checked, *manifests]
                    self.assertEqual(receipt_verifier.main([*verify_args, *flags]), 0)
                    report = read(checked)
                    self.assertEqual(report["receipt_count"], len(expected))
                    self.assertTrue(report["manifest_checked"])
                    with (
                        patch.object(full_suite.Campaign, "prereqs", return_value={"ok": True, "missing": []}),
                        patch.object(full_suite.Campaign, "run_step", run_stage),
                    ):
                        self.assertEqual(full_suite.main([
                            "--live-testnet", "--receipts", source, "--out-dir", output,
                            "--allow-synthetic", *manifests, *flags,
                        ], root=root), 0)
                    self.assertEqual(read(f"{output}/receipt_verification.json"), report)
                    header = read(f"{output}/campaign_manifest.json")
                    self.assertEqual(header["input_sha256"], {
                        "receipts": hashlib.sha256((root / source).read_bytes()).hexdigest(),
                        "manifests": hashes,
                    })
                    self.assertTrue(header["synthetic"])

                    verdict = f"{mode}-verdict.json"
                    self.assertEqual(gate.main([
                        "--mode", "local-preview", "--campaign-dir", output, "--receipts", source,
                        "--out-json", verdict, "--out-md", f"{mode}-verdict.md",
                        *manifests, *pins, *flags,
                    ]), 0, read(verdict))
                    result = read(verdict)
                    self.assertEqual(result["input_sha256"]["manifests"], hashes)
                    self.assertFalse(result["publication_ready"])
                    self.assertEqual(result["checks"]["evidence_mode"]["status"], "WARN")
                    for scheme in CANONICAL_SCHEMES:
                        views = result["schemes"][scheme]["measurements"]
                        for label in ("direct_1sig", "direct_2sig", "stark_l2", "merge_tree_max"):
                            active = label.startswith("direct") or mode == "builder"
                            self.assertEqual({row["chain_id"] for row in views[label]["receipt_parity"]},
                                             set(chains) if active else set())
                    marked = result["oversized_receipts"] if mode == "builder" else result[receipt_verifier.EXCLUSIONS]
                    self.assertEqual({(r["chain_id"], r["scheme"], r["regime"]) for r in marked},
                                     {(chain, "falcon-512", "stark_n16") for chain in chains})
                    for row in marked:
                        self.assertIs(row["over_128kib_mempool_cap"], True)
                        self.assertEqual(row["submission_channel"], receipt_verifier.BUILDER_CHANNEL)
                    if mode == "builder":
                        capacity = read(f"{output}/capacity.json")
                        c16 = next(row for row in capacity["schemes"]["falcon-512"]["stark"] if row["n"] == 16)
                        self.assertEqual({row["chain_id"] for row in c16["receipts"]}, set(chains))
                        self.assertTrue(all(row["submission_channel"] == receipt_verifier.BUILDER_CHANNEL
                                            for row in c16["receipts"]))
                        oversized = next(row for row in report["verified_receipts"]
                                         if row.get("over_128kib_mempool_cap"))
                        for field in receipt_verifier.SUBMISSION_FIELDS:
                            del oversized[field]
                        with self.assertRaisesRegex(ValueError, "invalid oversized receipt classification"):
                            capacity_bench.parse_receipts(report)

    def test_verify_summary_without_capacity_required_fields_fails_closed(self):
        minimal = {
            "schema_version": 1,
            "kind": receipt_verifier.BUNDLE_KIND,
            "receipts": [
                {
                    "scheme_id": "slh-dsa-sha2-128s",
                    "regime": "direct_1sig",
                    "chain_id": SEPOLIA,
                    "tx_hash": f"0x{9:064x}",
                    "block_number": 109,
                    "status": 1,
                    "gas_used": 1_000_000,
                    "to": TARGET,
                    "calldata_hex": "0xdeadbeef" + "11" * 96,
                    "fixture_mode": "distinct_keys",
                    "distinct_keys": True,
                    "success_check": "returns_true",
                }
            ],
        }
        summary = receipt_verifier.verify(minimal, strict=True)
        with self.assertRaisesRegex(ValueError, "missing code_hash"):
            capacity_bench.build_report({"receipts": summary}, {}, PRICES)


if __name__ == "__main__":
    unittest.main()
