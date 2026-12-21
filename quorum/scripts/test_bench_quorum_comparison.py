"""Offline tests for the quorum comparison and its command line."""

import io
import json
import os
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest.mock import patch

import bench_quorum_comparison as bench


class TransactionTests(unittest.TestCase):
    def test_slh_size_and_gas_fail_at_different_thresholds(self):
        self.assertEqual(16 * 7856, 125_696)
        self.assertLessEqual(125_696, 131_072)
        self.assertEqual(17 * 7856, 133_552)
        self.assertGreater(133_552, 131_072)
        for t, size, gas in (
            (16, 125_812, 15_741_272),
            (17, 133_668, 16_723_789),
            (18, 141_524, 17_706_306),
            (20, 157_236, 19_671_340),
        ):
            with self.subTest(t=t):
                tx = bench.transaction(t * 7856, t * 856_821)
                self.assertEqual(tx["rlp_tx_bytes"], size)
                self.assertEqual(tx["total_gas"], gas)
                self.assertIs(tx["fits_128kib"], t <= 16)
                self.assertIs(tx["fits_eip7825"], t <= 17)

    def test_rlp_prefix_transitions_and_repository_envelope(self):
        # The enclosing list changes width before the data field does.
        for length, overhead in (
            (1, 111),
            (55, 111),
            (56, 112),
            (146, 112),
            (147, 113),
            (255, 113),
            (256, 114),
            (65_425, 114),
            (65_426, 115),
            (65_535, 115),
            (65_536, 116),
        ):
            with self.subTest(length=length):
                self.assertEqual(bench.rlp_tx_bytes(length), length + overhead)
        self.assertEqual(bench.transaction(1, 1, zero_bytes=1)["rlp_tx_bytes"], 111)
        # Signed Type 2 fixture from docs/evidence-v3.md.
        self.assertEqual(bench.rlp_tx_bytes(107_428), 107_544)

    def test_gossip_limit_includes_overhead_and_accepts_equality(self):
        exact = bench.transaction(130_956, 1)
        self.assertEqual(exact["rlp_tx_bytes"], 131_072)
        self.assertIs(exact["fits_128kib"], True)
        self.assertIs(bench.transaction(130_957, 1)["fits_128kib"], False)

    def test_calldata_mix_and_floor(self):
        for zeros in (0, 3, 10):
            with self.subTest(zeros=zeros):
                standard = 4 * zeros + 16 * (10 - zeros)
                floor = 21_000 + 10 * zeros + 40 * (10 - zeros)
                tx = bench.transaction(10, 1, zero_bytes=zeros)
                self.assertEqual(tx["standard_calldata_gas"], standard)
                self.assertEqual(tx["eip7623_floor_gas"], floor)
                self.assertEqual(tx["total_gas"], floor)
                busy = bench.transaction(10, 1000, zero_bytes=zeros)
                self.assertEqual(busy["total_gas"], 22_000 + standard)

    def test_gas_cap_includes_base_and_standard_calldata(self):
        available = 16_777_216 - 21_000 - 16 * 104_388
        for offset in (-1, 0, 1):
            tx = bench.transaction(104_388, available + offset)
            self.assertEqual(tx["total_gas"], 16_777_216 + offset)
            self.assertIs(tx["fits_eip7825"], offset <= 0)

    def test_floor_alone_can_exceed_gas_cap(self):
        self.assertIs(bench.transaction(418_905, 1)["fits_eip7825"], True)
        self.assertIs(bench.transaction(418_906, 1)["fits_eip7825"], False)
        pending = bench.transaction(418_906, None)
        self.assertIsNone(pending["total_gas"])
        self.assertIs(pending["fits_eip7825"], False)

    def test_reject_invalid_mix_and_booleans(self):
        for size, gas, zeros in (
            (0, 1, 0),
            (True, 1, 0),
            (1, False, 0),
            (1, 0, 0),
            (1, 1, True),
            (1, 1, -1),
            (1, 1, 2),
        ):
            with self.assertRaises(ValueError):
                bench.transaction(size, gas, zero_bytes=zeros)


class BreakEvenTests(unittest.TestCase):
    def test_pending_slh_gas_preserves_size_thresholds(self):
        slh = bench.Regime("raw", 7856, None)
        proof = bench.Regime("proof", 103_993, 1, False)
        result = bench.break_even(slh, {"proof": proof})
        self.assertEqual(result["proof"], {"calldata_t": 14, "total_gas_t": None})
        self.assertEqual(result["slh_first_over_128kib"], 17)
        self.assertIsNone(result["slh_first_over_eip7825"])
        self.assertIsNone(result["slh_first_over_either"])

    def test_ties_do_not_count_as_savings(self):
        # Both cost branches tie exactly at t=4 for these synthetic inputs.
        for gas in (1, 500):
            slh = bench.Regime("raw", 10, gas)
            proof = bench.Regime("proof", 40, 4 * gas, False)
            result = bench.break_even(slh, {"proof": proof})
            self.assertEqual(result["proof"], {"calldata_t": 5, "total_gas_t": 5})

    def test_overrides_change_which_limit_binds(self):
        result = bench.break_even(bench.Regime("raw", 1, 16_777_216), {})
        self.assertEqual(result["slh_first_over_128kib"], 130_957)
        self.assertEqual(result["slh_first_over_eip7825"], 1)
        self.assertEqual(result["slh_first_over_either"], 1)
        result = bench.break_even(bench.Regime("raw", 1, 1), {})
        self.assertEqual(result["slh_first_over_eip7825"], 418_906)


class CommandTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)
        self.json = self.root / "report.json"
        self.md = self.root / "report.md"
        self.profiles = self.root / "profiles.json"

    def invoke(self, *args):
        out = io.StringIO()
        with redirect_stdout(out):
            self.assertEqual(bench.main(list(map(str, args))), 0)
        return out.getvalue()

    def reject(self, *args):
        err = io.StringIO()
        with redirect_stderr(err), self.assertRaises(SystemExit) as caught:
            bench.main(list(map(str, args)))
        self.assertEqual(caught.exception.code, 2)
        self.assertIn("error:", err.getvalue())
        self.assertLess(len(err.getvalue()), 512)
        self.assertNotIn("Traceback", err.getvalue())

    def report(self, *args):
        self.assertEqual(self.invoke("--json-out", self.json, *args), "")
        return json.loads(self.json.read_bytes())

    def test_schema_defaults_and_all_pairs(self):
        report = self.report()
        self.assertEqual(
            set(report), {"schema_version", "assumptions", "regimes", "break_even", "rows"}
        )
        self.assertEqual(report["schema_version"], 1)
        self.assertEqual(report["assumptions"]["gossip_limit_bytes"], 131_072)
        self.assertEqual(report["assumptions"]["eip7825_gas_cap"], 16_777_216)
        self.assertEqual(report["assumptions"]["quorum_profile"], "blinded")
        lean = report["assumptions"]["lean_sphincs"]
        self.assertEqual(lean["scheme_id"], "0x02")
        self.assertEqual((lean["public_key_bytes"], lean["signing_hash_bytes"]), (40, 40))
        profiles = [(3, 5), (8, 11), (9, 12), (10, 13), (16, 21), (20, 32), (64, 128), (100, 100)]
        raw = {"slh": (7856, 856_821), "lean1": (6772, 91_330)}
        quorum = {"quorum_verify": 103_993, "quorum_execute": 104_388}
        self.assertEqual(
            [(r["t"], r["n"], r["regime"]) for r in report["rows"]],
            [(t, n, key) for t, n in profiles for key in (*raw, *quorum)],
        )
        for row in report["rows"]:
            self.assertEqual(
                set(row),
                {
                    "t",
                    "n",
                    "regime",
                    "calldata_bytes",
                    "rlp_overhead_bytes",
                    "rlp_tx_bytes",
                    "fits_128kib",
                    "standard_calldata_gas",
                    "eip7623_floor_gas",
                    "execution_gas",
                    "total_gas",
                    "fits_eip7825",
                },
            )
            name, t = row["regime"], row["t"]
            if name in raw:
                size, gas = raw[name]
                self.assertEqual(row["calldata_bytes"], t * size)
                self.assertEqual(row["execution_gas"], t * gas)
                if name != "slh":
                    self.assertEqual(row["total_gas"], 21_000 + 40 * t * size)
            else:
                self.assertEqual(row["calldata_bytes"], quorum[name])
                self.assertEqual(row["eip7623_floor_gas"], 21_000 + 40 * quorum[name])
                self.assertTrue(row["fits_128kib"])
                gas, total = (3_110_749, 4_795_637) if name == "quorum_verify" else (3_224_648, 4_915_856)
                self.assertEqual(row["execution_gas"], gas)
                self.assertEqual(row["total_gas"], total)
                self.assertTrue(row["fits_eip7825"])
        self.assertEqual(
            report["break_even"],
            {
                "slh_first_over_128kib": 17,
                "slh_first_over_eip7825": 18,
                "slh_first_over_either": 17,
                "quorum_verify": {"calldata_t": 14, "total_gas_t": 5},
                "quorum_execute": {"calldata_t": 14, "total_gas_t": 5},
            },
        )

    def test_blinded_controller_crossover(self):
        raw = bench.RAW["slh"]
        quorum = bench.transaction(bench.EXECUTE_BYTES, bench.EXECUTE_GAS)
        for t in (4, 5, 13, 14):
            with self.subTest(t=t):
                tx = bench.transaction(t * raw.calldata_bytes, t * raw.execution_gas)
                self.assertEqual(quorum["total_gas"] < tx["total_gas"], t >= 5)
                self.assertEqual(quorum["calldata_bytes"] < tx["calldata_bytes"], t >= 14)

    def test_measured_gas_inputs_are_independent(self):
        report = self.report("--quorum-verify-gas", 1, "--quorum-execute-gas", 5_000_000)
        verify, execute = report["rows"][-2:]
        self.assertEqual(verify["total_gas"], 4_180_720)
        self.assertEqual(execute["total_gas"], 6_691_208)
        self.assertIs(execute["fits_eip7825"], True)
        self.assertEqual(report["break_even"]["quorum_verify"]["total_gas_t"], 5)
        self.assertEqual(report["break_even"]["quorum_execute"]["total_gas_t"], 7)
        for option, unchanged in (
            ("--quorum-verify-gas", "quorum_execute"),
            ("--quorum-execute-gas", "quorum_verify"),
        ):
            partial = self.report(option, 123)
            self.assertEqual(partial["regimes"][unchanged], self.report()["regimes"][unchanged])

    def test_profiles_and_all_size_and_raw_gas_overrides(self):
        self.profiles.write_text('[{"t": 2, "n": 7}, {"t": 1, "n": 1}]', encoding="utf-8")
        report = self.report(
            "--profiles-json",
            self.profiles,
            "--slh-sig-bytes",
            10,
            "--slh-gas",
            11,
            "--lean1-sig-bytes",
            30,
            "--lean1-gas",
            31,
            "--quorum-proof-bytes",
            40,
            "--quorum-calldata-bytes",
            50,
        )
        self.assertEqual(len(report["rows"]), 8)
        self.assertEqual(
            [(row["calldata_bytes"], row["execution_gas"]) for row in report["rows"][:4]],
            [(20, 22), (60, 62), (40, 3_110_749), (50, 3_224_648)],
        )
        self.assertEqual(report["break_even"]["quorum_execute"]["calldata_t"], 6)
        self.assertIn("2-of-7", bench.markdown(report))

    def test_byte_stable_reports_and_markdown(self):
        self.report("--md-out", self.md)
        first = self.json.read_bytes(), self.md.read_bytes()
        self.report("--md-out", self.md)
        self.assertEqual(first, (self.json.read_bytes(), self.md.read_bytes()))
        md = first[1].decode()
        self.assertEqual(md, self.invoke())
        self.assertEqual(md, bench.markdown(json.loads(first[0])))
        self.assertEqual(md.count("### "), 8)
        for phrase in (
            "draft, non-NIST",
            "SCHEME_ID = 0x02",
            "EIPs#12932",
            "40 B public key and 40 B signing hash",
            "4,915,856",
            "16 gas per nonzero byte",
            "40 per nonzero byte",
            "EIP-7623",
            "EIP-7825",
            "128 KiB",
            "controller.execute | 14 | 5",
            "100-of-100",
            "125,696",
        ):
            self.assertIn(phrase, md)
        self.assertNotIn("None", md)
        complete = self.invoke("--quorum-execute-gas", 1, "--quorum-verify-gas", 1)
        self.assertNotIn("pending", complete)

    def test_large_valid_input_preserves_integer_precision(self):
        self.profiles.write_bytes(b'[{"t":2147483647,"n":2147483647}]')
        report = self.report("--profiles-json", self.profiles, "--slh-gas", 2_147_483_647)
        row = report["rows"][0]
        self.assertEqual(row["execution_gas"], 4_611_686_014_132_420_609)
        self.assertEqual(row["total_gas"], 21_000 + 2_147_483_647 * (2_147_483_647 + 16 * 7856))
        self.assertIs(type(row["total_gas"]), int)

    def test_bad_numeric_options_and_bounded_errors(self):
        invalid = ("0", "-1", "+1", "True", "false", "NaN", "1.2", "1e9", "2147483648", "9" * 5000)
        for option in (
            "--quorum-verify-gas",
            "--quorum-execute-gas",
            "--quorum-proof-bytes",
            "--quorum-calldata-bytes",
            "--slh-gas",
            "--lean1-sig-bytes",
            "--lean1-gas",
        ):
            for value in invalid:
                with self.subTest(option=option, value=value[:16]):
                    self.reject(option, value)
        self.reject("--quorum-gas")
        self.reject("--" + "a" * 4096)
        self.reject("--quorum-calldata-bytes", 10, "--quorum-proof-bytes", 11)

    def test_malformed_profiles(self):
        for data in (
            "{",
            "[]",
            "{}",
            "[null]",
            '[{"t":1}]',
            '[{"t":3,"n":2}]',
            '[{"t":0,"n":1}]',
            '[{"t":1,"n":true}]',
            '[{"t":true,"n":1}]',
            '[{"t":1.0,"n":2}]',
            '[{"t": NaN, "n": 5}]',
            '[{"t":1,"n":2147483648}]',
            '[{"t":false,"t":1,"n":1}]',
            '[{"t":1,"n":2},{"t":1,"n":2}]',
            "[" * 2000,
            " " * 65_537,
        ):
            self.profiles.write_text(data, encoding="utf-8")
            self.reject("--profiles-json", self.profiles, "--json-out", self.json)
            self.assertFalse(self.json.exists())

    def test_collisions_rejected_before_publication(self):
        self.reject("--json-out", self.json, "--md-out", self.json)
        self.reject("--json-out", self.json, "--md-out", self.root / "REPORT.JSON")
        self.assertFalse(self.json.exists())
        original = b'[{"t":1,"n":2}]'
        self.profiles.write_bytes(original)
        self.reject("--profiles-json", self.profiles, "--md-out", self.profiles)
        self.assertEqual(self.profiles.read_bytes(), original)
        self.json.write_bytes(b"old")
        os.link(self.json, self.md)
        self.reject("--json-out", self.json, "--md-out", self.md)
        self.assertEqual(self.json.read_bytes(), b"old")

    def test_symlinked_parent_accepts_regular_output_but_rejects_symlink_leaf(self):
        alias = self.root / "alias"
        alias.symlink_to(self.root, target_is_directory=True)
        self.invoke("--json-out", alias / self.json.name)
        original = self.json.read_bytes()
        self.assertEqual(json.loads(original)["schema_version"], 1)
        self.md.symlink_to(self.json)
        self.reject("--md-out", alias / self.md.name)
        self.assertTrue(self.md.is_symlink())
        self.assertEqual(self.json.read_bytes(), original)

    def test_symlinked_parent_cannot_hide_collisions(self):
        alias = self.root / "alias"
        alias.symlink_to(self.root, target_is_directory=True)
        self.reject("--json-out", self.root / "café", "--md-out", alias / "CAFE\u0301")
        self.assertFalse((self.root / "café").exists())
        original = b'[{"t":1,"n":2}]'
        self.profiles.write_bytes(original)
        self.reject("--profiles-json", self.profiles, "--json-out", alias / self.profiles.name)
        self.assertEqual(self.profiles.read_bytes(), original)

    def test_symlinks_and_invalid_destinations(self):
        self.json.write_bytes(b"old")
        self.md.symlink_to(self.json)
        self.reject("--json-out", self.json, "--md-out", self.md)
        self.assertEqual(self.json.read_bytes(), b"old")
        self.assertTrue(self.md.is_symlink())
        dangling = self.root / "dangling"
        dangling.symlink_to(self.root / "missing")
        self.reject("--json-out", dangling)
        self.reject("--md-out", self.root)
        self.reject("--md-out", self.root / "missing" / "report.md")

    def test_replace_failure_preserves_file_and_cleans_up(self):
        self.json.write_bytes(b"old")
        with patch.object(bench.os, "replace", side_effect=OSError("write failed")) as replace:
            self.reject("--json-out", self.json, "--md-out", self.md)
        source, target = replace.call_args.args
        self.assertEqual(source.parent, self.root.resolve())
        self.assertEqual(target, self.json.resolve())
        self.assertNotEqual(source, target)
        self.assertEqual(list(self.root.iterdir()), [self.json])
        self.assertEqual(self.json.read_bytes(), b"old")


if __name__ == "__main__":
    unittest.main()
