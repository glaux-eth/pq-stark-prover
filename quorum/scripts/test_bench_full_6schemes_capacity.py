"""Exercise the matrix with deterministic, test-only evidence fixtures."""

from __future__ import annotations

import hashlib
import io
import json
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from dataclasses import asdict, replace
from pathlib import Path

import bench_full_6schemes_capacity as bench

SLH = "slh-dsa-sha2-128s"
XMSS = "lean-xmss-poseidon2"
SCHEMES = (
    SLH,
    "leansphincs-160",
    "falcon-512",
    "ml-dsa-65",
    "calendar-shrincs",
    XMSS,
)
SWEEP = (1, 2, 16, 64, 128, 256, 1024, 4096, 16384)
PRICES = {"eth_usd": 2500.0, "l1_gwei": [1.0, 10.0, 30.0], "l2_gwei": [0.01, 0.1]}
CODE_HASH = "0x" + "ab" * 32
ROOT = bench.CapacityModel(
    "root",
    "fp4-single-statement-l2",
    "root_commitment",
    1,
    128,
    100,
    0,
    0,
    0,
    0,
    100_000,
    10_000,
)
LINEAR = replace(
    ROOT,
    id="headers",
    verifier="merge-tree-l2",
    payload_mode="linear_headers",
    min_n=256,
    max_n=16384,
    fixed_calldata_overhead_bytes=20,
    fixed_zero_bytes=5,
    per_tx_header_bytes=4,
    per_tx_zero_bytes=1,
    fixed_exec_gas=200_000,
    per_tx_exec_gas=8,
    supported_n=(256, 1024, 4096, 16384),
)


def document(*rows, **extra):
    return {"schema_version": 1, "rows": list(rows), **extra}


def direct_call(scheme=SLH, n=1, **overrides):
    return {
        "scheme": scheme,
        "n": n,
        "exec_gas": 60_000 * n,
        "calldata_bytes": 100 * n,
        "zero_bytes": 5 * n,
        "code_hash": CODE_HASH,
        **overrides,
    }


def receipt(call, regime, serial=1, **overrides):
    size = call["calldata_bytes"]
    zeros = call["zero_bytes"]
    return {
        "scheme": call["scheme"],
        "regime": regime,
        "n": call["n"],
        "chain_id": 11_155_111,
        "tx_hash": f"0x{serial:064x}",
        "block_number": 100 + serial,
        "status": 1,
        "success_check": "returns_true",
        "code_hash": CODE_HASH,
        "gas_used": 21_000
        + max(
            call["exec_gas"] + 4 * (4 * size - 3 * zeros), 10 * (4 * size - 3 * zeros)
        ),
        "calldata_bytes": size,
        "zero_bytes": zeros,
        "rlp_bytes": size + 117,
        "distinct_keys": call["n"],
        **overrides,
    }


def model_row(scheme, model, **overrides):
    fields = asdict(model)
    if fields["supported_n"]:
        fields["supported_n"] = list(fields["supported_n"])
    else:
        del fields["supported_n"]
    return {"scheme": scheme, **fields, **overrides}


def full_inputs():
    """Create coherent test records for every slot without reading live data."""
    direct, stark, models, offchain, receipts = [], [], [], [], []
    for index, scheme in enumerate(SCHEMES):
        root = replace(ROOT, fixed_exec_gas=ROOT.fixed_exec_gas + index)
        models.extend(model_row(scheme, model) for model in (root, LINEAR))
        for n in (1, 2):
            call = direct_call(scheme, n, exec_gas=(60_000 + index) * n)
            direct.append(call)
            offchain.append(
                {
                    "scheme": scheme,
                    "regime": "direct",
                    "n": n,
                    "distinct_keys": n,
                    "sign_ms": 3.14 * n,
                    "verify_ms": 0.1 * n,
                }
            )
            receipts.append(receipt(call, "direct", len(receipts) + 1))
        for n in SWEEP:
            model = LINEAR if n >= 256 else root
            call = {
                "scheme": scheme,
                "n": n,
                **model.usage(n),
                "model_id": model.id,
                "verifier": model.verifier,
                "code_hash": CODE_HASH,
            }
            stark.append(call)
            offchain.append(
                {
                    "scheme": scheme,
                    "regime": "stark",
                    "n": n,
                    "distinct_keys": n,
                    "verifier": model.verifier,
                    "model_id": model.id,
                    "prover_wall_s": n / 8,
                    "peak_rss_mb": 80 + n / 16,
                    "verify_ms": 1.25,
                    "johnson_bits": 130.0,
                    "conjectured_bits": 160.0,
                    "environment_sha256": "1" * 64,
                }
            )
            receipts.append(
                receipt(call, "stark", len(receipts) + 1, verifier=model.verifier)
            )
    return {
        "direct": document(*direct),
        "stark": document(*stark, models=models),
        "offchain": document(*offchain),
        "receipts": document(*receipts),
    }


class FormulaTests(unittest.TestCase):
    def test_eip7623_mixed_calldata_floor(self):
        quote = bench.eip7623(30, 10, 4)
        self.assertEqual(
            quote,
            {
                "calldata_tokens": 28,
                "standard_calldata_gas": 112,
                "eip7623_floor_gas": 21_280,
                "tx_gas": 21_280,
            },
        )

    def test_eip7623_execution_branch_and_tie(self):
        self.assertEqual(bench.eip7623(1000, 10, 4)["tx_gas"], 22_112)
        self.assertEqual(bench.eip7623(168, 10, 4)["tx_gas"], 21_280)

    def test_eip7825_inclusive_cap_and_refund_reservation(self):
        cap = 16_777_216
        self.assertTrue(bench.fits_eip7825(cap - 1))
        self.assertTrue(bench.fits_eip7825(cap))
        self.assertFalse(bench.fits_eip7825(cap + 1))
        item = direct_call(calldata_bytes=1, zero_bytes=0, exec_gas=cap - 21_016)
        call = bench.measured_call(item, "direct", "test call")
        self.assertEqual(call["tx_gas"], cap)
        for changed in ({"refund_gas": 1}, {"gas_limit": cap + 1}):
            with (
                self.subTest(changed=changed),
                self.assertRaisesRegex(ValueError, "gas_limit above"),
            ):
                bench.measured_call({**item, **changed}, "direct", "test call")

    def test_usd_cost_total_and_per_signature_on_both_layers(self):
        self.assertAlmostEqual(bench.usd_cost(100_000, 30, 2500), 7.5)
        self.assertAlmostEqual(bench.usd_cost(100_000, 0.01, 2500, 16), 0.00015625)
        cost = bench.cost_matrix(100_000, 4, PRICES)
        self.assertEqual([x["gwei"] for x in cost["l1"]], [1, 10, 30])
        self.assertEqual([x["gwei"] for x in cost["l2"]], [0.01, 0.1])
        for layer, expected in (
            ("l1", [0.0625, 0.625, 1.875]),
            ("l2", [0.000625, 0.00625]),
        ):
            for item, amount in zip(cost[layer], expected, strict=True):
                self.assertAlmostEqual(item["usd"], amount)

    def test_price_missing_keeps_cost_null(self):
        costs = bench.cost_matrix(100_000, 1, {**PRICES, "eth_usd": None})
        self.assertTrue(
            all(x["usd"] is None for layer in costs.values() for x in layer)
        )

    def test_break_even_strict_equality_and_amortized_two_sig(self):
        self.assertEqual(bench.break_even_t(ROOT, 81_800), 3)
        self.assertEqual(bench.break_even_t(ROOT, 142_600, 2), 3)
        self.assertEqual(bench.break_even_t(ROOT, 142_601, 2), 2)
        self.assertEqual(bench.break_even_t(ROOT, 81_800, standalone=True), 2)
        self.assertIsNone(bench.break_even_t(ROOT, 81_800, max_n=2))

    def test_break_even_handles_floor_and_supported_counts(self):
        model = replace(
            ROOT, fixed_exec_gas=0, per_tx_exec_gas=0, supported_n=(1, 4, 16)
        )
        self.assertEqual(bench.break_even_t(model, 22_000), 16)
        self.assertIsNone(bench.break_even_t(model, 22_000, max_n=10))
        self.assertIsNone(bench.break_even_t(model, 21_000))

    def test_break_even_matches_exhaustive_search(self):
        model = replace(LINEAR, min_n=1, max_n=90, supported_n=(), per_tx_exec_gas=3000)
        for profile in (ROOT, LINEAR, model, replace(model, per_tx_header_bytes=100)):
            for gas in (21_000, 22_000, 25_001, 71_001, 142_600):
                for signers in (1, 2):
                    with self.subTest(profile=profile.id, gas=gas, signers=signers):
                        expected = next(
                            (
                                n
                                for n in profile.counts()
                                if (profile.quote(n)["tx_gas"] - 21_000) * signers
                                < n * (gas - 21_000)
                            ),
                            None,
                        )
                        self.assertEqual(
                            bench.break_even_t(profile, gas, signers), expected
                        )

    def test_capacity_exact_gas_bound(self):
        model = replace(
            ROOT, fixed_exec_gas=16_777_216 - 21_000 - 1600 - 400, per_tx_exec_gas=100
        )
        capacity = bench.max_txs_per_stark(model)
        self.assertEqual(capacity["max_txs_per_stark"], 4)
        self.assertEqual(capacity["rlp_max_n"], 128)
        self.assertEqual(capacity["at_capacity"]["minimum_gas_limit"], 16_777_216)
        self.assertEqual(
            capacity["at_next_supported_n"]["minimum_gas_limit"], 16_777_316
        )
        self.assertEqual(capacity["binding_limits"], ["osaka_gas"])

    def test_capacity_exact_rlp_bound_and_prefix_transition(self):
        model = replace(
            ROOT,
            payload_mode="linear_headers",
            fixed_proof_bytes=130_952,
            per_tx_header_bytes=1,
            fixed_exec_gas=0,
            per_tx_exec_gas=0,
        )
        capacity = bench.max_txs_per_stark(model)
        self.assertEqual(capacity["max_signatures_per_stark"], 4)
        self.assertEqual(capacity["at_capacity"]["rlp_bytes"], 131_072)
        self.assertEqual(capacity["at_next_supported_n"]["rlp_bytes"], 131_073)
        self.assertEqual(capacity["gas_max_n"], 128)
        self.assertEqual(capacity["binding_limits"], ["signed_rlp"])
        other = replace(model, fixed_proof_bytes=65_534)
        self.assertEqual(other.quote(2)["rlp_bytes"] - other.quote(1)["rlp_bytes"], 2)

    def test_capacity_root_over_limit_has_zero_capacity(self):
        capacity = bench.max_txs_per_stark(replace(ROOT, fixed_proof_bytes=130_957))
        self.assertEqual(capacity["max_txs_per_stark"], 0)
        self.assertIsNone(capacity["at_capacity"])
        self.assertEqual(capacity["next_supported_n"], 1)

    def test_capacity_refunds_and_discrete_domain(self):
        model = replace(
            ROOT,
            fixed_exec_gas=16_777_216 - 21_000 - 1600 - 20_000,
            per_tx_exec_gas=0,
            per_tx_refund_gas=1000,
            supported_n=(1, 4, 16, 64),
        )
        capacity = bench.max_txs_per_stark(model)
        self.assertEqual(capacity["max_txs_per_stark"], 16)
        self.assertEqual(capacity["next_supported_n"], 64)
        self.assertLess(capacity["at_next_supported_n"]["tx_gas"], 16_777_216)
        self.assertGreater(
            capacity["at_next_supported_n"]["minimum_gas_limit"], 16_777_216
        )

    def test_capacity_supported_domain_binds_constant_size(self):
        model = replace(ROOT, per_tx_exec_gas=0, supported_n=(1, 4, 16, 64))
        quotes = [model.quote(n) for n in model.counts()]
        self.assertEqual(quotes, [quotes[0]] * 4)
        capacity = bench.max_txs_per_stark(model)
        self.assertEqual(capacity["max_txs_per_stark"], 64)
        self.assertEqual(capacity["binding_limits"], ["supported_counts"])
        self.assertIsNone(capacity["next_supported_n"])

    def test_builtin_formula_check(self):
        bench.validate_formulas()


class ReportTests(unittest.TestCase):
    def test_empty_matrix_has_every_slot_and_no_assumed_measurements(self):
        result = bench.build_report({}, {}, PRICES)
        self.assertEqual(tuple(result["schemes"]), SCHEMES)
        self.assertFalse(result["complete"])
        self.assertEqual(len(result["pending"]), 66)
        for scheme in result["schemes"].values():
            self.assertEqual([row["n"] for row in scheme["direct"]], [1, 2])
            self.assertEqual([row["n"] for row in scheme["stark"]], list(SWEEP))
            self.assertIsNone(scheme["max_txs_per_stark"])
            for row in scheme["direct"] + scheme["stark"]:
                self.assertEqual(row["status"], "PENDING")
                self.assertIsNone(row["onchain"])
                self.assertIsNone(row["offchain"])
                self.assertIsNone(row["calldata_bytes"])
        self.assertIn(
            "| lean-xmss-poseidon2 | 16384 | PENDING |", bench.markdown(result)
        )

    def test_partial_model_projection_does_not_fill_live_slots(self):
        result = bench.build_report(
            {
                "stark": document(models=[model_row(SLH, ROOT)]),
                "direct": document(direct_call()),
            },
            {},
            PRICES,
        )
        scheme = result["schemes"][SLH]
        self.assertIsNone(scheme["stark"][0]["onchain"])
        self.assertEqual(scheme["max_txs_per_stark"], 128)
        self.assertEqual(scheme["break_even"]["direct_1sig"]["t_star"], 2)
        model = scheme["capacity_models"][0]
        self.assertEqual(model["projected_sweep"][0]["tx_gas"], 132_600)
        self.assertIn("| slh-dsa-sha2-128s | root | MODELED |", bench.markdown(result))

    def test_complete_report_retains_apples_to_apples_metrics(self):
        inputs = full_inputs()
        report = bench.build_report(inputs, {}, PRICES, require_complete=True)
        self.assertTrue(report["complete"])
        text = bench.markdown(report)
        self.assertFalse("PENDING" in text)
        self.assertIn("Johnson bits", text)
        self.assertIn("L2 0.01 gwei USD", text)
        for scheme in SCHEMES:
            self.assertIn(f"| {scheme} | 16384 | COMPLETE |", text)
            row = report["schemes"][scheme]["stark"][-1]
            self.assertEqual(row["rlp_basis"], "sepolia_receipt")
            self.assertEqual(row["gas_per_signature"], row["onchain"]["tx_gas"] / 16384)
            self.assertEqual(
                row["calldata_bytes_per_signature"], row["calldata_bytes"] / 16384
            )
            self.assertEqual(row["offchain"]["distinct_keys"], 16384)
            self.assertEqual(row["offchain"]["prover_wall_s"], 2048)
            self.assertEqual(report["schemes"][scheme]["max_txs_per_stark"], 16384)
        self.assertIn("merge-tree-l2 | linear_headers | MODELED", text)
        self.assertIn("fp4-single-statement-l2 | root_commitment | MODELED", text)

    def test_legacy_manifest_alias_mapping_and_receipt_only_metrics(self):
        xmss_manifest_id = (
            XMSS if XMSS in bench.testnet.SCHEMES else "lean-xmss-poseidon"
        )
        source = {
            "scheme": xmss_manifest_id,
            "regime": "direct_1sig",
            "chainId": 11_155_111,
            "txHash": "0x" + "ef" * 32,
            "blockNumber": 1,
            "status": 1,
            "gasUsed": 100_000,
            "to": "0x" + "12" * 20,
            "codeHash": CODE_HASH,
            "codeBytes": 200,
            "selector": "0x12345678",
            "successCheck": "returns_true",
            "txType": 2,
            "calldataBytes": 100,
            "zeroBytes": 5,
            "nonzeroBytes": 95,
            "calldataTokens": 385,
            "eip7623FloorGas": 24_850,
            "rlpBytes": 220,
            "exceeds128KiB": False,
            "fixture_mode": "distinct_keys",
            "distinctKeys": True,
            "signers": 1,
        }
        inputs = {"receipts": document(source, kind="glaux-v1-testnet-evidence")}
        report = bench.build_report(inputs, {}, PRICES)
        row = report["schemes"][XMSS]["direct"][0]
        self.assertEqual(row["receipts"][0]["gas_used"], 100_000)
        self.assertEqual(row["calldata_bytes"], 100)
        self.assertEqual(row["rlp_bytes"], 220)
        self.assertIsNone(row["onchain"])
        self.assertNotIn("lean-xmss-poseidon |", bench.markdown(report))
        # A manifest row cannot claim reverts_on_failure for a selector that is not an
        # allowlisted reverting entry point, or for a known view verifier.
        for changes in (
            {"successCheck": "reverts_on_failure"},
            {"selector": bench.testnet.L2_PROOF_SELECTOR, "successCheck": "reverts_on_failure"},
            {"selector": bench.testnet.MERGE_PROOF_SELECTOR, "successCheck": "reverts_on_failure"},
        ):
            with self.subTest(changes=changes):
                bad = {"receipts": document({**source, **changes}, kind="glaux-v1-testnet-evidence")}
                with self.assertRaisesRegex(ValueError, "invalid v1 testnet manifest"):
                    bench.build_report(bad, {}, PRICES)

    def test_lean_sphincs_alias_normalizes_and_deduplicates(self):
        call = direct_call("lean-sphincs-160", 1)
        report = bench.build_report({"direct": document(call)}, {}, PRICES)
        self.assertEqual(
            report["schemes"]["leansphincs-160"]["direct"][0]["onchain"]["exec_gas"],
            60_000,
        )
        with self.assertRaisesRegex(ValueError, "duplicate measurement slot"):
            bench.build_report(
                {"direct": document(call, direct_call("leansphincs-160", 1))},
                {},
                PRICES,
            )

    def test_rollup_receipt_retains_fee_and_network_specific_gas(self):
        call = direct_call()
        base_l2 = receipt(
            call, "direct", serial=1, chain_id=84532, gas_used=85_000, l1_fee_wei=120_000_000
        )
        # Arbitrum omits EIP-7623 (24,850 floor) while enforcing standard intrinsic (22,540).
        arb_l2 = receipt(call, "direct", serial=2, chain_id=421614, gas_used=23_000)
        result = bench.build_report(
            {"direct": document(call), "receipts": document(base_l2, arb_l2)},
            {},
            PRICES,
        )
        row = result["schemes"][SLH]["direct"][0]
        by_chain = {entry["chain_id"]: entry for entry in row["receipts"]}
        self.assertEqual(by_chain[84532]["l1_fee_wei"], 120_000_000)
        self.assertEqual(by_chain[421614]["gas_used"], 23_000)
        self.assertFalse(row["sepolia_match"])
        self.assertEqual(row["status"], "PENDING")

    def test_complete_report_without_measured_crossover_renders_none_not_pending(self):
        inputs = full_inputs()
        # Make direct marginal gas (10 gas/sig) below both ROOT (10,000) and LINEAR (130).
        for row in inputs["direct"]["rows"]:
            if row["scheme"] == SLH:
                row["exec_gas"] = 0
                row["calldata_bytes"] = row["n"]
                row["zero_bytes"] = row["n"]
        for row in inputs["receipts"]["rows"]:
            if row["scheme"] == SLH and row["regime"] == "direct":
                n = row["n"]
                row["calldata_bytes"] = n
                row["zero_bytes"] = n
                row["gas_used"] = 21_000 + 10 * n
                row["rlp_bytes"] = n + 117
        report = bench.build_report(inputs, {}, PRICES, require_complete=True)
        self.assertTrue(report["complete"])
        self.assertIsNone(
            report["schemes"][SLH]["break_even"]["direct_1sig"][
                "first_measured_crossover_n"
            ]
        )
        text = bench.markdown(report)
        self.assertNotIn("PENDING", text)
        self.assertIn("| slh-dsa-sha2-128s | direct_1sig | NONE | NONE | NONE |", text)

    def test_synthetic_l2_receipt_marks_row_synthetic(self):
        inputs = full_inputs()
        call = inputs["direct"]["rows"][0]
        inputs["receipts"]["rows"].append(
            receipt(
                call,
                "direct",
                serial=999,
                chain_id=84532,
                gas_used=85_000,
                synthetic=True,
            )
        )
        report = bench.build_report(inputs, {}, PRICES)
        self.assertFalse(report["complete"])
        self.assertEqual(report["schemes"][SLH]["direct"][0]["status"], "SYNTHETIC")

    def test_oversize_receipt_is_visible_and_flagged(self):
        call = direct_call(calldata_bytes=131_001, zero_bytes=0)
        source = receipt(call, "direct")
        result = bench.build_report(
            {"direct": document(call), "receipts": document(source)}, {}, PRICES
        )
        row = result["schemes"][SLH]["direct"][0]
        self.assertFalse(row["fits_128kib"])
        self.assertTrue(row["fits_eip7825"])

    def test_synthetic_rows_are_visible_but_excluded_from_comparison(self):
        inputs = full_inputs()
        direct = inputs["direct"]["rows"][0]
        direct.update(synthetic=True, command='test-fixture "--repeat"')
        result = bench.build_report(inputs, {}, PRICES)
        self.assertFalse(result["complete"])
        self.assertEqual(result["schemes"][SLH]["direct"][0]["status"], "SYNTHETIC")
        self.assertIsNone(result["schemes"][SLH]["break_even"]["direct_1sig"]["t_star"])
        self.assertNotIn("test-fixture", json.dumps(result))
        self.assertNotIn("test-fixture", bench.markdown(result))

    def test_duplicate_slots_and_receipt_hashes_rejected(self):
        row = direct_call()
        with self.assertRaisesRegex(ValueError, "duplicate measurement slot"):
            bench.build_report({"direct": document(row, row)}, {}, PRICES)
        with self.assertRaisesRegex(ValueError, "duplicate receipt"):
            bench.build_report(
                {"receipts": document(receipt(row, "direct"), receipt(row, "direct"))},
                {},
                PRICES,
            )

    def test_model_disagreement_and_invalid_zero_mix_rejected(self):
        inputs = full_inputs()
        row = inputs["stark"]["rows"][0]
        row["exec_gas"] += 1
        with self.assertRaisesRegex(ValueError, "disagrees with capacity model"):
            bench.build_report(inputs, {}, PRICES)
        inputs = full_inputs()
        inputs["stark"]["models"][1]["per_tx_zero_bytes"] = 5
        with self.assertRaisesRegex(ValueError, "header zero count"):
            bench.build_report(inputs, {}, PRICES)

    def test_capacity_declarations_follow_verifier_domains(self):
        merged = model_row(SLH, LINEAR, min_n=16)
        del merged["supported_n"]
        report = bench.build_report({"stark": document(models=[merged])}, {}, PRICES)
        model = report["schemes"][SLH]["capacity_models"][0]
        self.assertEqual(model["supported_n"], (16, 64, 256, 1024, 4096, 16384))
        invalid = model_row(SLH, LINEAR, min_n=128, supported_n=[128, 256])
        with self.assertRaisesRegex(ValueError, "requires full merge-tree counts"):
            bench.build_report({"stark": document(models=[invalid])}, {}, PRICES)
        with self.assertRaisesRegex(
            ValueError, "exceeds the Single-Statement proof capacity"
        ):
            bench.build_report(
                {"stark": document(models=[model_row(SLH, ROOT, max_n=129)])},
                {},
                PRICES,
            )

    def test_receipt_mismatch_rejected(self):
        row = direct_call()
        source = receipt(row, "direct")
        source["gas_used"] += 1
        with self.assertRaisesRegex(ValueError, "Sepolia receipt disagrees on tx_gas"):
            bench.build_report(
                {"direct": document(row), "receipts": document(source)}, {}, PRICES
            )


class CliTests(unittest.TestCase):
    def run_cli(self, inputs, *extra):
        with tempfile.TemporaryDirectory(dir=Path.cwd()) as temp:
            path = Path(temp)
            out_json, out_md = path / "matrix.json", path / "matrix.md"
            args = [
                "--json-out",
                str(out_json),
                "--markdown-out",
                str(out_md),
                "--eth-usd",
                "2500",
            ]
            input_data = {}
            for name, data in inputs.items():
                flag = "testnet-receipts" if name == "receipts" else name
                file = path / f"{name}.json"
                content = data if isinstance(data, str) else json.dumps(data)
                file.write_text(content, encoding="utf-8")
                input_data[name] = hashlib.sha256(content.encode()).hexdigest()
                args.extend((f"--{flag}-json", str(file)))
            stdout, stderr = io.StringIO(), io.StringIO()
            with redirect_stdout(stdout), redirect_stderr(stderr):
                code = bench.main([*args, *extra])
            json_report = (
                json.loads(out_json.read_text(encoding="utf-8"))
                if out_json.exists()
                else None
            )
            md_report = out_md.read_text(encoding="utf-8") if out_md.exists() else None
        if json_report is not None:
            self.assertEqual(json_report["input_sha256"], input_data)
        return code, stdout.getvalue(), stderr.getvalue(), json_report, md_report

    def assert_rejected(self, inputs, pattern, *extra):
        code, _, error, report, markdown = self.run_cli(inputs, *extra)
        self.assertEqual(code, 2, error)
        self.assertRegex(error, pattern)
        self.assertIsNone(report)
        self.assertIsNone(markdown)

    def test_cli_writes_both_formats_for_complete_and_pending_matrix(self):
        for inputs, extra in (({}, ()), (full_inputs(), ("--require-complete",))):
            with self.subTest(complete=bool(inputs)):
                code, _, error, report, text = self.run_cli(
                    inputs, *extra, "--l1-gwei", "2", "12"
                )
                self.assertEqual(code, 0, error)
                self.assertEqual(report["complete"], bool(inputs))
                self.assertEqual(report["prices"]["l1_gwei"], [2, 12])
                self.assertEqual(tuple(report["schemes"]), SCHEMES)
                self.assertIn("L1 12 gwei USD", text)
                self.assertEqual("PENDING" in text, not inputs)

    def test_dry_run_checks_inputs_and_does_not_write_reports(self):
        code, stdout, error, report, text = self.run_cli(
            full_inputs(),
            "--dry-run-schema-check",
            "--require-complete",
        )
        self.assertEqual(code, 0, error)
        self.assertIn("Schema and formula checks passed", stdout)
        self.assertIsNone(report)
        self.assertIsNone(text)
        self.assert_rejected(
            {"direct": document(direct_call(tx_gas=21_001))},
            "EIP-7623 floor",
            "--dry-run-schema-check",
        )

    def test_require_complete_rejects_missing_scheme(self):
        inputs = full_inputs()
        for source in inputs.values():
            source["rows"] = [row for row in source["rows"] if row["scheme"] != XMSS]
        self.assert_rejected(
            inputs,
            "missing 11 required entries.*lean-xmss-poseidon2",
            "--require-complete",
        )

    def test_require_complete_rejects_missing_metric_or_receipt(self):
        inputs = full_inputs()
        inputs["offchain"]["rows"][2]["prover_wall_s"] = None
        inputs["receipts"]["rows"].pop(2)
        self.assert_rejected(
            inputs,
            "off-chain measurement.*matching Sepolia receipt",
            "--require-complete",
        )

    def test_require_complete_rejects_unbound_stark_receipt(self):
        inputs = full_inputs()
        del inputs["receipts"]["rows"][2]["verifier"]
        del inputs["stark"]["rows"][0]["code_hash"]
        self.assert_rejected(inputs, "matching Sepolia receipt", "--require-complete")

    def test_require_complete_rejects_unbound_offchain_profile(self):
        inputs = full_inputs()
        del inputs["offchain"]["rows"][2]["model_id"]
        self.assert_rejected(
            inputs, "matching off-chain STARK profile", "--require-complete"
        )

    def test_rejects_mismatched_offchain_profile(self):
        inputs = full_inputs()
        inputs["offchain"]["rows"][4]["verifier"] = "merge-tree-l2"
        self.assert_rejected(inputs, "off-chain run disagrees on verifier")

    def test_rejects_incomplete_prover_commands(self):
        for flag in ("--skip-l2", "--checkpoint-dir=checkpoint"):
            with self.subTest(flag=flag):
                inputs = full_inputs()
                inputs["offchain"]["rows"][2]["command"] = f"fixture {flag}"
                self.assert_rejected(inputs, "full prover run without checkpoints")

    def test_rejects_receipt_without_success_check_attestation(self):
        row = receipt(direct_call(), "direct")
        del row["success_check"]
        self.assert_rejected({"receipts": document(row)}, "missing success_check")

    def test_require_complete_rejects_synthetic_and_repeat_fixtures(self):
        for change in (
            {"synthetic": True},
            {"synthetic": True, "command": "fixture --repeat=2"},
            {"fixture_mode": "repeated_witness", "repeat": True, "distinct_keys": 1},
        ):
            with self.subTest(change=change):
                inputs = full_inputs()
                inputs["offchain"]["rows"][3].update(change)
                self.assert_rejected(
                    inputs, "rejects synthetic evidence", "--require-complete"
                )

    def test_repeat_without_explicit_synthetic_tag_rejected(self):
        for command in (
            "fixture --repeat",
            'fixture "--repeat"',
            "fixture --repeat-witness",
            "fixture --repeat_witness",
            "fixture --repeat|tee out",
            "fixture --repeat;true",
            "(fixture --repeat)",
        ):
            with self.subTest(command=command):
                inputs = full_inputs()
                inputs["offchain"]["rows"][3]["command"] = command
                self.assert_rejected(
                    inputs, "--repeat requires synthetic evidence", "--require-complete"
                )
        inputs = full_inputs()
        inputs["offchain"]["rows"][3].update(
            fixture_mode="repeated_witness", synthetic=False, distinct_keys=1
        )
        self.assert_rejected(inputs, "repeated_witness cannot set synthetic false")

    def test_normalized_inputs_reject_unknown_and_legacy_scheme_ids(self):
        for invalid in (
            "unknown",
            "lean-xmss",
            "lean-xmss-poseidon",
        ):
            with self.subTest(invalid=invalid):
                self.assert_rejected(
                    {"direct": document(direct_call(invalid))}, "unknown value"
                )

    def test_rejects_below_floor_above_cap_and_wrong_in_range_gas(self):
        for field, pattern in (
            (24_849, "below EIP-7623 floor"),
            (16_777_217, "above EIP-7825 cap"),
            (24_850, "disagrees with EIP-7623 formula"),
        ):
            with self.subTest(gas=field):
                self.assert_rejected(
                    {"direct": document(direct_call(tx_gas=field))}, pattern
                )

    def test_rejects_receipt_below_floor_and_above_cap(self):
        for chain_id in (11_155_111, 84_532, 11_155_420):
            for gas, pattern in (
                (24_849, "below EIP-7623 floor"),
                (16_777_217, "above EIP-7825 cap"),
            ):
                with self.subTest(chain_id=chain_id, gas=gas):
                    self.assert_rejected(
                        {
                            "receipts": document(
                                receipt(
                                    direct_call(),
                                    "direct",
                                    chain_id=chain_id,
                                    gas_used=gas,
                                )
                            )
                        },
                        pattern,
                    )
            with self.subTest(chain_id=chain_id, gas_limit=16_777_217):
                self.assert_rejected(
                    {
                        "receipts": document(
                            receipt(
                                direct_call(),
                                "direct",
                                chain_id=chain_id,
                                gas_limit=16_777_217,
                            )
                        )
                    },
                    "gas_limit above EIP-7825 cap",
                )
        # Arbitrum Sepolia enforces standard intrinsic floor (22,540 for 100 B / 5 zero B).
        self.assert_rejected(
            {
                "receipts": document(
                    receipt(direct_call(), "direct", chain_id=421_614, gas_used=22_539)
                )
            },
            "below standard intrinsic gas floor",
        )

    def test_rejects_nonfinite_duplicate_and_type_confused_json(self):
        for raw, pattern in (
            ('{"schema_version":1,"rows":[],"rows":[]}', "invalid evidence JSON"),
            ('{"schema_version":1,"rows":[NaN]}', "invalid evidence JSON"),
            ('{"schema_version":1,"rows":[Infinity]}', "invalid evidence JSON"),
            ('{"schema_version":1,"rows":[-Infinity]}', "invalid evidence JSON"),
            ('{"schema_version":1,"rows":[1e400]}', "invalid evidence JSON"),
            ('{"schema_version":1,"rows":[-1e400]}', "invalid evidence JSON"),
            ('{"schema_version":true,"rows":[]}', "schema_version must be 1"),
        ):
            with self.subTest(raw=raw):
                self.assert_rejected({"direct": raw}, pattern)
        self.assert_rejected(
            {"direct": document(direct_call(exec_gas=True))},
            "exec_gas must be an integer",
        )
        with self.assertRaisesRegex(ValueError, "direct_signers must be positive"):
            bench.break_even_t(ROOT, 81_800, 0)


if __name__ == "__main__":
    unittest.main()
