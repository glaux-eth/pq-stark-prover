"""Offline v1 benchmark schema and fee-model regression tests."""

from __future__ import annotations

import csv
import hashlib
import io
import json
import subprocess
import sys
import tempfile
import unittest
from decimal import Decimal
from pathlib import Path
from types import SimpleNamespace

SCRIPTS = Path(__file__).resolve().parents[1]
ROOT = SCRIPTS.parents[1]
sys.path.insert(0, str(SCRIPTS))

import bench_scheme_capacity as capacity
import model_l1_l2_fee_scenarios as fees
import run_v1_full_benchmark_suite as campaign

SLH = campaign.SCHEMES[0]
L1 = "ethereum_0.5_gwei"
PRICES = {"eth_usd": 3000, "l1_gwei": [3], "l2_gwei": [0.02]}


def documents():
    direct, stark, models = [], [], []
    for scheme in campaign.SCHEMES:
        for n in campaign.DIRECT:
            direct.append({
                "scheme": scheme, "n": n, "exec_gas": 30_000 + 25_000 * n,
                "calldata_bytes": 100 * n, "zero_bytes": 5 * n,
                "rlp_bytes": 107 + 100 * n,
            })
        for verifier, model_id, lower, upper in (
            (capacity.SINGLE_L2, "single", 1, 128),
            (capacity.MERGE_L2, "merge", 16, 16_384),
        ):
            models.append({
                "id": model_id, "scheme": scheme, "verifier": verifier,
                "payload_mode": "linear_headers", "min_n": lower, "max_n": upper,
                "fixed_proof_bytes": 2500, "fixed_calldata_overhead_bytes": 100,
                "fixed_zero_bytes": 20, "per_tx_header_bytes": 10, "per_tx_zero_bytes": 1,
                "fixed_exec_gas": 200_000, "per_tx_exec_gas": 4200,
                "fixed_refund_gas": 10, "per_tx_refund_gas": 2,
            })
            measured = (1, 2, 16, 64, 128) if model_id == "single" else (256, 1024)
            for n in measured:
                stark.append({
                    "scheme": scheme, "n": n, "verifier": verifier, "model_id": model_id,
                    "exec_gas": 200_000 + 4200 * n, "calldata_bytes": 2600 + 10 * n,
                    "zero_bytes": 20 + n, "refund_gas": 10 + n * 2,
                })
    return {"schema_version": 1, "rows": direct}, {"schema_version": 1, "rows": stark, "models": models}


def scenario(name):
    return next(row for row in fees.scenarios(fees.rollup_parameters({}), 3_000_000_000)
                if row["scenario"] == name)


def call(n=1, **gas):
    return fees.Call(n, "MEASURED", fees.gas_metrics(**{
        "exec_gas": 1, "calldata_bytes": 10, "zero_bytes": 3, **gas,
    }))


class GasTests(unittest.TestCase):
    def test_tokens_for_mixed_bytes(self):
        gas = fees.gas_metrics(0, 7, 3)
        self.assertEqual(gas["calldata_tokens"], 19)
        self.assertEqual(gas["standard_calldata_gas"], 76)
        self.assertEqual(gas["eip7623_floor_gas"], 21_190)

    def test_floor_for_all_zero_bytes(self):
        self.assertEqual(fees.gas_metrics(0, 100, 100)["tx_gas"], 22_000)

    def test_floor_for_all_nonzero_bytes(self):
        self.assertEqual(fees.gas_metrics(0, 100, 0)["tx_gas"], 25_000)

    def test_standard_branch_above_floor(self):
        self.assertEqual(fees.gas_metrics(241, 10, 0)["tx_gas"], 21_401)

    def test_at_branch_intersection(self):
        self.assertEqual(fees.gas_metrics(240, 10, 0)["tx_gas"], 21_400)

    def test_osaka_cap_inclusive(self):
        gas = fees.gas_metrics(16_777_216 - 21_016, 1, 0)
        self.assertEqual((gas["tx_gas"], gas["osaka_status"], gas["osaka_headroom"]),
                         (16_777_216, "FITS", 0))

    def test_osaka_one_over_cap(self):
        gas = fees.gas_metrics(16_777_217 - 21_016, 1, 0)
        self.assertEqual((gas["tx_gas"], gas["osaka_status"], gas["osaka_headroom"]),
                         (16_777_217, "EXCEEDS_OSAKA_CAP", -1))

    def test_refund_can_push_required_limit_over_cap(self):
        gas = fees.gas_metrics(16_777_216 - 21_016, 1, 0, refund_gas=1)
        self.assertEqual(gas["tx_gas"], 16_777_216)
        self.assertEqual(gas["minimum_gas_limit"], 16_777_217)
        self.assertEqual(gas["osaka_status"], "EXCEEDS_OSAKA_CAP")

    def test_reported_gas_limit_can_exceed_cap_with_small_charge(self):
        gas = fees.gas_metrics(10, 1, 0, gas_limit=16_777_217)
        self.assertEqual(gas["tx_gas"], 21_040)
        self.assertEqual(gas["osaka_status"], "EXCEEDS_OSAKA_CAP")

    def test_limit_has_to_cover_floor(self):
        with self.assertRaisesRegex(ValueError, "gas_limit"):
            fees.gas_metrics(0, 100, 100, gas_limit=21_999)

    def test_signed_size_limit_inclusive(self):
        self.assertTrue(fees.gas_metrics(0, 1, 1, rlp_bytes=131_072)["fits_128kib"])
        self.assertFalse(fees.gas_metrics(0, 1, 1, rlp_bytes=131_073)["fits_128kib"])


class FeeTests(unittest.TestCase):
    def test_l1_presets_exact_wei(self):
        presets = fees.scenarios(fees.rollup_parameters({}), 3_000_000_000)
        self.assertEqual([x["gas_price_wei"] for x in presets if x["chain"] == "ethereum"],
                         [500_000_000, 3_000_000_000, 15_000_000_000, 50_000_000_000])

    def test_blob_presets_on_each_chain(self):
        presets = fees.scenarios(fees.rollup_parameters({}), 3_000_000_000)
        for chain in ("base", "optimism", "arbitrum"):
            self.assertEqual([x["blob_base_fee_wei"] for x in presets if x["chain"] == chain],
                             [1, 1_000_000_000, 10_000_000_000])

    def test_l1_charges_floor_times_effective_price(self):
        quote = fees.quote_fee(call(), scenario(L1))
        self.assertEqual(quote["charged_execution_gas"], 21_310)
        self.assertEqual(quote["wei_per_tx"], 10_655_000_000_000)
        self.assertIsNone(quote["l1_data_fee_wei"])

    def test_fjord_floor_with_one_wei_blob_fee(self):
        self.assertEqual(fees.fjord_data_fee(1, 3_000_000_000, 1, 2000, 1_000_000), 9_600_000_100)

    def test_fjord_linear_regression_and_rounding(self):
        self.assertEqual(fees.fjord_data_fee(200, 17, 1, 23, 100_000), 13)

    def test_op_chain_uses_signed_size_and_floor(self):
        tx = call(rlp_bytes=200)
        for chain in ("base", "optimism"):
            preset = scenario(f"{chain}_blob_1_gwei")
            quote = fees.quote_fee(tx, preset)
            self.assertEqual(quote["estimated_compressed_bytes"], 200)
            self.assertEqual(quote["execution_fee_wei"], 21_310 * preset["gas_price_wei"])
            self.assertEqual(quote["l1_data_fee_wei"], 136_686_982_400)

    def test_jovian_operator_component(self):
        preset = scenario("base_blob_1_wei") | {"operator_fee_scalar": 2, "operator_fee_constant_wei": 19}
        quote = fees.quote_fee(call(), preset)
        self.assertEqual(quote["operator_fee_wei"], 21_310 * 200 + 19)
        self.assertEqual(quote["wei_per_tx"],
                         quote["execution_fee_wei"] + quote["operator_fee_wei"] + quote["l1_data_fee_wei"])

    def test_arbitrum_projects_parent_price_from_shared_blob(self):
        preset = scenario("arbitrum_blob_1_gwei")
        self.assertEqual(preset["parent_price_per_byte_wei"], 1_617_266_667)

    def test_arbitrum_rounds_poster_gas_and_uses_standard_branch(self):
        preset = scenario("arbitrum_blob_1_gwei") | {"compression_bps": 8000, "gas_price_wei": 30_000_000}
        quote = fees.quote_fee(call(rlp_bytes=201), preset)
        self.assertEqual(quote["estimated_compressed_bytes"], 161)
        self.assertEqual(quote["nitro_poster_gas"], 8679)
        self.assertEqual(quote["l1_data_fee_wei"], 260_370_000_000)
        self.assertEqual(quote["charged_execution_gas"], 21_125)
        self.assertEqual(quote["wei_per_tx"], (21_125 + 8679) * 30_000_000)

    def test_all_data_fees_increase_with_blob_price(self):
        tx = call(rlp_bytes=201)
        for chain in ("base", "optimism", "arbitrum"):
            low, middle, high = (fees.quote_fee(tx, scenario(f"{chain}_blob_{suffix}"))["l1_data_fee_wei"]
                                 for suffix in ("1_wei", "1_gwei", "10_gwei"))
            self.assertLess(low, middle)
            self.assertLess(middle, high)

    def test_eth_usd_conversion_preserves_wei_and_amortizes(self):
        self.assertEqual(fees.money(27, 4, Decimal("2000.50")), {
            "eth_per_tx": "0.000000000000000027", "usd_per_tx": "0.00000000000005401350",
            "eth_per_signature": "0.00000000000000000675",
            "usd_per_signature": "0.000000000000013503375",
        })


class BreakEvenTests(unittest.TestCase):
    def test_strictly_cheaper_excludes_equal(self):
        candidates = [(call(16), 161), (call(64), 640), (call(256), 2559)]
        self.assertEqual(fees.break_even(candidates, call(1), 10), 256)

    def test_two_sig_uses_even_counts_and_its_own_fee(self):
        candidates = [(call(1), 1), (call(2), 5), (call(3), 1), (call(4), 9)]
        self.assertEqual(fees.break_even(candidates, call(2), 5), 4)

    def test_wei_comparison_beyond_float_precision(self):
        wei = 10**20
        self.assertEqual(fees.break_even([(call(2), 2 * wei - 1)], call(), wei), 2)

    def test_no_crossover(self):
        self.assertIsNone(fees.break_even([(call(16), 161)], call(1), 10))

    def test_excludes_over_cap_proof(self):
        candidates = [(call(16, gas_limit=16_777_217), 1), (call(64), 80)]
        self.assertEqual(fees.break_even(candidates, call(), 10), 64)

    def test_over_cap_baseline_has_no_executable_crossover(self):
        self.assertIsNone(fees.break_even([(call(16), 1)], call(gas_limit=16_777_217), 100))

    def test_mergetree_max_uses_declared_counts(self):
        report = fees.build_report(fees.build_matrix(*documents()), [scenario(L1)], Decimal(3000), {})
        self.assertTrue(all(row["max_feasible_osaka"] == 1024 and row["next_supported_merge_n"] == 4096
                            for row in report["merge_tree_capacity"]))
        row = next(row for row in report["quotes"] if row["scheme"] == SLH and row["n"] == 4096)
        self.assertEqual(row["osaka_status"], "EXCEEDS_OSAKA_CAP")
        self.assertFalse(row["is_max_feasible_osaka"])

    def test_n_star_checks_counts_between_display_points(self):
        report = fees.build_report(fees.build_matrix(*documents()), [scenario(L1)], Decimal(3000), {})
        rows = [row for row in report["break_even"] if row["scheme"] == SLH]
        self.assertEqual([row["n_star"] for row in rows], [4, 6])
        self.assertEqual([row["merge_tree_n_star"] for row in rows], [16, 16])


class ValidationTests(unittest.TestCase):
    def setUp(self):
        self.direct, self.stark = documents()

    def matrix(self):
        return fees.build_matrix(self.direct, self.stark)

    def test_requires_all_five_direct_comparisons(self):
        self.direct["rows"].pop()
        with self.assertRaisesRegex(ValueError, "requires measured"):
            self.matrix()

    def test_missing_gas_field(self):
        del self.stark["rows"][0]["zero_bytes"]
        with self.assertRaisesRegex(ValueError, "missing zero_bytes"):
            self.matrix()

    def test_bad_gas_values(self):
        for value in (None, float("nan"), -1, True, 2.5, "PENDING", "100"):
            with self.subTest(value=value), self.assertRaisesRegex(ValueError, "exec_gas"):
                self.direct["rows"][0]["exec_gas"] = value
                self.matrix()

    def test_rejects_impossible_calldata_composition(self):
        self.direct["rows"][0]["zero_bytes"] = 101
        with self.assertRaisesRegex(ValueError, "zero_bytes exceeds"):
            self.matrix()

    def test_rejects_placeholder_optional_field(self):
        self.direct["rows"][0]["gas_limit"] = None
        with self.assertRaisesRegex(ValueError, "gas_limit"):
            self.matrix()

    def test_accepts_producer_nullable_optional_provenance(self):
        self.direct["rows"][0].update(rlp_bytes=None, source_sha256=None, code_hash=None)
        self.stark["models"][0]["source_sha256"] = None
        direct, _ = self.matrix()[SLH]
        self.assertEqual(direct[0].gas["rlp_basis"], "TYPE_2_MODEL")

    def test_rejects_disagreement_with_submitted_gas(self):
        self.direct["rows"][0]["tx_gas"] = 100_000
        with self.assertRaisesRegex(ValueError, "disagrees with EIP-7623"):
            self.matrix()

    def test_rejects_row_model_conflict(self):
        self.stark["rows"][0]["calldata_bytes"] += 1
        with self.assertRaisesRegex(ValueError, "disagrees with capacity model"):
            self.matrix()

    def test_rejects_placeholder_model_id(self):
        self.stark["rows"][0]["model_id"] = "pending"
        with self.assertRaisesRegex(ValueError, "placeholder"):
            self.matrix()

    def test_rejects_duplicate_rows(self):
        self.direct["rows"].append(self.direct["rows"][0])
        with self.assertRaisesRegex(ValueError, "duplicate measurement"):
            self.matrix()

    def test_rejects_malformed_model_values(self):
        model = self.stark["models"][0]
        for value in (-1, float("nan"), "UNMEASURED", True):
            with self.subTest(value=value), self.assertRaisesRegex(ValueError, "fixed_exec_gas"):
                model["fixed_exec_gas"] = value
                self.matrix()

    def test_rejects_unsupported_mergetree_counts(self):
        self.stark["models"][1]["supported_n"] = [16, 32, 256, 1024]
        with self.assertRaisesRegex(ValueError, "full merge-tree counts"):
            self.matrix()

    def test_missing_4_and_8_fails_closed(self):
        self.stark["models"][0]["supported_n"] = [1, 2, 16, 64, 128]
        with self.assertRaisesRegex(ValueError, "needs STARK measurements or supported models"):
            self.matrix()

    def test_missing_merge_model_fails_closed(self):
        del self.stark["models"][1]
        self.stark["rows"] = [row for row in self.stark["rows"]
                              if row["scheme"] != SLH or row["verifier"] != capacity.MERGE_L2]
        with self.assertRaisesRegex(ValueError, "requires a MergeTree"):
            self.matrix()

    def test_rejects_synthetic_marker(self):
        self.stark["rows"][0]["synthetic"] = True
        with self.assertRaisesRegex(ValueError, "synthetic evidence"):
            self.matrix()

    def test_rejects_repeated_model_and_synthetic_command(self):
        for flags in (
            {"fixture_mode": "repeated_witness"},
            {"command": "probe --synthetic"},
            {"command": "probe --synthetic-witness"},
            {"command": "probe --synthetic_mode"},
            {"command": "probe --repeat"},
            {"command": "probe --skip-l2"},
            {"command": "probe --skip-l2=1"},
            {"command": "probe --checkpoint-dir /tmp/cp"},
        ):
            self.direct, self.stark = documents()
            self.stark["models"][0].update(flags)
            with self.subTest(target="model", flags=flags), self.assertRaises(ValueError):
                self.matrix()
            self.direct, self.stark = documents()
            self.stark["rows"][0].update(flags)
            with self.subTest(target="row", flags=flags), self.assertRaises(ValueError):
                self.matrix()

    def test_invalid_rollup_overrides(self):
        for invalid in (
            {"base": {"gas_price_wei": 0}},
            {"base": {"gas_price_wei": True}},
            {"base": {"blob_fee_scalar": -1}},
            {"optimism": {"compression_bps": "tbd"}},
            {"optimism": {"operator_fee_scalar": True}},
            {"arbitrum": {"compression_bps": False}},
            {"arbitrum": {"used_payload_bytes_per_blob": 131_073}},
            {"arbitrum": {"blob_fee_scalar": 10}},
            {"unknown": {}},
        ):
            with self.subTest(invalid=invalid), self.assertRaises(ValueError):
                fees.rollup_parameters(invalid)

    def test_csv_formula_injection_neutralized_and_negative_ints_preserved(self):
        report = fees.build_report(self.matrix(), [scenario(L1)], Decimal(3000), {})
        payloads = (
            "=1+1",
            "+cmd|' /C calc'!A0",
            "-1+1",
            "@SUM(1+1)",
            "\t=1+1",
            "\r=1+1",
            "\tplain",
            "\rplain",
            "   =1+1",
            " \t +1+1",
            " \n-1+1",
            "\u00a0@SUM(A1)",
        )
        for index, payload in enumerate(payloads):
            report["quotes"][index]["model_id"] = payload
        rows = list(csv.DictReader(io.StringIO(fees.render_csv(report), newline="")))
        quote_rows = [row for row in rows if row["record_type"] == "quote"]
        for index, payload in enumerate(payloads):
            with self.subTest(payload=payload):
                self.assertEqual(quote_rows[index]["model_id"], "'" + payload)
        over_cap = next(row for row in quote_rows if row["osaka_status"] == "EXCEEDS_OSAKA_CAP")
        self.assertLess(int(over_cap["osaka_headroom"]), 0)
        self.assertTrue(over_cap["osaka_headroom"].startswith("-"))

    def test_csv_quotes_carriage_returns_and_keeps_lf_records(self):
        report = fees.build_report(self.matrix(), [scenario(L1)], Decimal(3000), {})
        clean = fees.render_csv(report)
        self.assertNotIn("\r", clean)
        self.assertTrue(clean.endswith("\n"))
        expected_records = 2 + sum(len(report[key]) for key in ("quotes", "break_even", "merge_tree_capacity"))
        self.assertEqual(len(clean.splitlines()), expected_records)

        payloads = ("\r=1+1", "plain\r=1+1", "plain\r\n@SUM(A1)", "plain\n+1+1")
        for index, payload in enumerate(payloads):
            report["quotes"][index]["model_id"] = payload
        text = fees.render_csv(report)
        for payload in payloads:
            with self.subTest(payload=payload):
                self.assertIn(',"' + fees.csv_safe_value(payload) + '",', text)
        rows = list(csv.reader(io.StringIO(text, newline="")))
        self.assertEqual(len(rows), expected_records)
        self.assertEqual({len(row) for row in rows}, {len(rows[0])})
        self.assertFalse(any(row[0][:1] in fees.CSV_FORMULA_CHARS for row in rows))
        self.assertEqual(
            [row[rows[0].index("model_id")] for row in rows[2:2 + len(payloads)]],
            [fees.csv_safe_value(payload) for payload in payloads],
        )

    def test_summary_rejects_float_cap_synthetic_status_and_model_command(self):
        base = capacity.build_report({"direct": self.direct, "stark": self.stark}, {}, PRICES)
        tampered = json.loads(json.dumps(base))
        tampered["osaka_tx_gas_cap"] = float(fees.GAS_CAP)
        with self.assertRaises(ValueError):
            fees.capacity_inputs(tampered)

        tampered = json.loads(json.dumps(base))
        tampered["schemes"][SLH]["direct"][0]["status"] = "SYNTHETIC"
        with self.assertRaises(ValueError):
            fees.capacity_inputs(tampered)

        tampered = json.loads(json.dumps(base))
        tampered["schemes"][SLH]["capacity_models"][0]["command"] = "probe --skip-l2"
        direct, stark = fees.capacity_inputs(tampered)
        with self.assertRaises(ValueError):
            fees.build_matrix(direct, stark)

    def test_price_input_rejects_ambiguous_values(self):
        for invalid in ("NaN", "inf", "0", "-1", "unknown", "0.0000000001", "1e9"):
            with self.subTest(invalid=invalid), self.assertRaises(fees.argparse.ArgumentTypeError):
                fees.decimal_arg(invalid)


class CliTests(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory(dir=ROOT)
        self.addCleanup(folder.cleanup)
        self.path = Path(folder.name)
        self.direct_doc, self.stark_doc = documents()
        self.direct, self.stark = (self.path / f"{regime}.json" for regime in ("direct", "stark"))
        self.md, self.csv, self.json = (self.path / f"report.{suffix}" for suffix in ("md", "csv", "json"))
        runner = campaign.Campaign(SimpleNamespace(
            live_testnet=False, receipts=None, manifest=None, offline_only=True,
            out_dir=self.path, probe_dir=self.path, repeat=False, synthetic=False, allow_synthetic=False,
        ), ROOT)
        # Use the real runner's probe writer without invoking its measurement subprocesses.
        for mode, doc in (("direct", self.direct_doc), ("stark", self.stark_doc)):
            records = ([{"row": row} for row in doc["rows"]] +
                       [{"model": model} for model in doc.get("models", [])])
            runner.collect_probe(mode, "".join(f"V1_BENCHMARK {json.dumps(item)}\n" for item in records).encode())

    def invoke(self, *args, sources=None, outputs=None):
        if sources is None:
            sources = ["--direct-json", self.direct, "--stark-json", self.stark]
        if outputs is None:
            outputs = ["--out-md", self.md, "--out-csv", self.csv, "--out-json", self.json]
        return subprocess.run(
            [sys.executable, str(SCRIPTS / "model_l1_l2_fee_scenarios.py"), *sources, *outputs, *args],
            cwd=ROOT, capture_output=True, text=True, check=False,
        )

    def summary(self):
        report = capacity.build_report({
            "direct": self.direct_doc, "stark": self.stark_doc,
        }, {}, PRICES)
        path = self.path / "summary.json"
        path.write_text(json.dumps(report), encoding="utf-8")
        return path

    def load_report(self):
        return json.loads(self.json.read_text(encoding="utf-8"))

    def test_round_trip_all_outputs(self):
        run = self.invoke("--eth-usd", "2750.25")
        self.assertEqual(run.returncode, 0, run.stderr)
        report = self.load_report()
        self.assertEqual(report["eth_usd"], "2750.25")
        self.assertEqual(report["input_sha256"]["direct_json"], hashlib.sha256(self.direct.read_bytes()).hexdigest())
        self.assertEqual(len(report["break_even"]), 13 * len(campaign.SCHEMES) * 2)
        for scheme in campaign.SCHEMES:
            for preset in report["scenarios"]:
                rows = [row for row in report["quotes"] if row["scheme"] == scheme
                        and row["scenario"] == preset["scenario"]]
                self.assertEqual([row["n"] for row in rows if row["regime"] == "direct"], [1, 2])
                self.assertEqual({row["n"] for row in rows if row["regime"] == "stark"},
                                 {1, 2, 4, 8, 16, 1024, 4096})
                self.assertEqual([row["n"] for row in rows if row["is_max_feasible_osaka"]], [1024])
                self.assertTrue(all(Decimal(row["eth_per_signature"]) > 0 for row in rows))
        with self.csv.open(newline="", encoding="utf-8") as handle:
            rows = list(csv.DictReader(handle))
        self.assertEqual(len(rows), len(report["quotes"]) + len(report["break_even"]) + 13 + len(campaign.SCHEMES))
        self.assertEqual(rows[0]["eth_usd"], "2750.25")
        self.assertEqual(rows[13]["wei_per_tx"], str(report["quotes"][0]["wei_per_tx"]))
        markdown = self.md.read_text(encoding="utf-8")
        for text in ("EIP-7623", "Fjord", "EIP-4844", "Arbitrum One", "Base", "Optimism",
                     "MergeTree N=1024", "Single-Statement N=4", "USD / signature"):
            self.assertIn(text, markdown)

    def test_capacity_report_matches_raw_campaign_outputs(self):
        run = self.invoke()
        self.assertEqual(run.returncode, 0, run.stderr)
        raw = self.load_report()
        run = self.invoke(sources=["--summary-json", self.summary()])
        self.assertEqual(run.returncode, 0, run.stderr)
        summary = self.load_report()
        for key in ("quotes", "break_even", "merge_tree_capacity", "scenarios"):
            self.assertEqual(summary[key], raw[key])

    def test_deterministic_rerun(self):
        run = self.invoke()
        self.assertEqual(run.returncode, 0, run.stderr)
        previous = [path.read_bytes() for path in (self.md, self.csv, self.json)]
        run = self.invoke()
        self.assertEqual(run.returncode, 0, run.stderr)
        self.assertEqual([path.read_bytes() for path in (self.md, self.csv, self.json)], previous)

    def test_rollup_overrides_and_wei_precision(self):
        params = self.path / "parameters.json"
        params.write_text('{"base":{"gas_price_wei":30000000}}', encoding="utf-8")
        run = self.invoke("--rollup-parameters", params, "--l2-l1-base-fee-gwei", "0.000000001")
        self.assertEqual(run.returncode, 0, run.stderr)
        base = next(row for row in self.load_report()["scenarios"] if row["chain"] == "base")
        self.assertEqual((base["gas_price_wei"], base["l1_base_fee_wei"]), (30_000_000, 1))

    def test_rejects_nan_infinity_duplicate_keys_and_invalid_json(self):
        for raw in ('{"schema_version":1,"rows":[NaN]}', '{"schema_version":1,"rows":[1e999]}',
                    '{"schema_version":1,"rows":[],"rows":[]}', "{"):
            self.direct.write_text(raw, encoding="utf-8")
            with self.subTest(raw=raw):
                run = self.invoke()
                self.assertEqual(run.returncode, 1, run.stderr)
                self.assertIn("invalid evidence JSON", run.stderr)
                self.assertFalse(any(path.exists() for path in (self.md, self.csv, self.json)))

    def test_bad_input_preserves_existing_reports(self):
        self.md.write_text("existing", encoding="utf-8")
        self.stark_doc["models"][0]["fixed_proof_bytes"] = "UNMEASURED"
        self.stark.write_text(json.dumps(self.stark_doc), encoding="utf-8")
        run = self.invoke()
        self.assertEqual(run.returncode, 1, run.stderr)
        self.assertEqual(self.md.read_text(encoding="utf-8"), "existing")
        self.assertFalse(self.json.exists())

    def test_summary_rejects_tampered_calldata_floor(self):
        path = self.summary()
        payload = json.loads(path.read_text(encoding="utf-8"))
        payload["schemes"][SLH]["direct"][0]["onchain"]["eip7623_floor_gas"] += 1
        path.write_text(json.dumps(payload), encoding="utf-8")
        run = self.invoke(sources=["--summary-json", path])
        self.assertEqual(run.returncode, 1, run.stderr)
        self.assertIn("inconsistent derived gas fields", run.stderr)

    def test_source_file_cannot_be_output(self):
        before = self.direct.read_bytes()
        run = self.invoke(outputs=["--out-md", self.direct, "--out-csv", self.csv, "--out-json", self.json])
        self.assertEqual(run.returncode, 1)
        self.assertEqual(self.direct.read_bytes(), before)
        self.assertFalse(self.csv.exists())

    def test_refuses_environment_paths_before_reading(self):
        run = self.invoke(sources=["--direct-json", self.path / ".ENV.example", "--stark-json", self.stark])
        self.assertEqual(run.returncode, 1)
        self.assertIn("environment paths", run.stderr)

    def test_refuses_environment_output_paths(self):
        run = self.invoke(outputs=["--out-md", self.path / ".env.local", "--out-csv", self.csv, "--out-json", self.json])
        self.assertEqual(run.returncode, 1)
        self.assertIn("environment paths", run.stderr)
        self.assertFalse((self.path / ".env.local").exists())

    def test_rejects_output_path_traversal(self):
        sub = self.path / "sub"
        sub.mkdir()
        for bad in (self.path / ".." / "escape.md", sub / ".." / "escape.md"):
            with self.subTest(bad=bad):
                run = self.invoke(outputs=["--out-md", bad, "--out-csv", self.csv, "--out-json", self.json])
                self.assertEqual(run.returncode, 1)
                self.assertIn("traversal", run.stderr)
                self.assertFalse(self.csv.exists())

    def test_rejects_symlink_output_symlink_parent_and_symlink_input(self):
        target = self.path / "target.md"
        target.write_text("keep", encoding="utf-8")
        link_file = self.path / "link.md"
        link_file.symlink_to(target)
        run = self.invoke(outputs=["--out-md", link_file, "--out-csv", self.csv, "--out-json", self.json])
        self.assertEqual(run.returncode, 1)
        self.assertEqual(target.read_text(encoding="utf-8"), "keep")

        real_dir = self.path / "real_dir"
        real_dir.mkdir()
        link_dir = self.path / "link_dir"
        link_dir.symlink_to(real_dir, target_is_directory=True)
        run = self.invoke(outputs=["--out-md", link_dir / "report.md", "--out-csv", self.csv, "--out-json", self.json])
        self.assertEqual(run.returncode, 1)
        self.assertFalse((real_dir / "report.md").exists())

        link_in = self.path / "direct_link.json"
        link_in.symlink_to(self.direct)
        before = self.direct.read_bytes()
        run = self.invoke(
            sources=["--direct-json", link_in, "--stark-json", self.stark],
            outputs=["--out-md", self.direct, "--out-csv", self.csv, "--out-json", self.json],
        )
        self.assertEqual(run.returncode, 1)
        self.assertEqual(self.direct.read_bytes(), before)

    def test_rejects_hardlinked_output_targeting_input(self):
        alias = self.path / "direct_hardlink.md"
        alias.hardlink_to(self.direct)
        before = self.direct.read_bytes()
        run = self.invoke(outputs=["--out-md", alias, "--out-csv", self.csv, "--out-json", self.json])
        self.assertEqual(run.returncode, 1)
        self.assertEqual(self.direct.read_bytes(), before)

    def test_raw_pair_must_be_complete(self):
        run = self.invoke(sources=["--direct-json", self.direct])
        self.assertEqual(run.returncode, 2)
        self.assertIn("must be supplied together", run.stderr)


if __name__ == "__main__":
    unittest.main()
