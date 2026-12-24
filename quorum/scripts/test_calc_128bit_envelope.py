"""Tests for calc_128bit_envelope.py. Run with pytest or python3 -m unittest."""

from __future__ import annotations

import contextlib
import io
import json
import sys
import unittest
from pathlib import Path
from typing import ClassVar

sys.path.insert(0, str(Path(__file__).resolve().parent))

import calc_128bit_envelope as env

BY_NAME = {c.name: c for c in env.CANDIDATES}


def evaluated(name: str) -> dict:
    return env.evaluate(BY_NAME[name])


class Fp3Baseline(unittest.TestCase):
    """v0.5.1 pins from quorum/crates/quorum-air/tests/security_budget.rs:32-40."""

    def test_union_matches_rust_budget(self):
        for capacity, expected in ((16, 101.578338), (64, 101.386772), (128, 101.165310)):
            bits = env.union_bits(env.V051, capacity)["union_bits"]
            self.assertAlmostEqual(bits, expected, delta=5e-6, msg=f"C{capacity}")
        # The ~101.4-bit headline is the C = 64 union, and C = 16 (9-of-12) is 101.58.
        self.assertEqual(round(env.union_bits(env.V051, 64)["union_bits"], 1), 101.4)

    def test_layers_match_rust_budget(self):
        l0, l1a, _, l2 = env.union_bits(env.V051, 16)["layers"]
        self.assertAlmostEqual(l0, 111.569186, delta=5e-6)
        self.assertAlmostEqual(l1a, 108.562954, delta=5e-6)
        self.assertAlmostEqual(l2, 102.413398, delta=5e-6)
        for capacity, expected in ((16, 102.928932), (64, 102.928659), (128, 102.927786)):
            self.assertAlmostEqual(env.union_bits(env.V051, capacity)["layers"][2], expected, delta=5e-6)

    def test_rates_and_degrees_match_security_budget_test(self):
        # security_budget.rs:16-22: (n, r, B) per layer.
        self.assertEqual((env.V051.l0.r, env.V051.l0.final_len), (2_048, 129))
        self.assertEqual((env.V051.l1a.r, env.V051.l1a.final_len), (1_024, 65))
        self.assertEqual((env.V051.l2.r, env.V051.l2.final_len), (512, 65))
        for capacity in env.CAPACITIES:
            m = capacity // 4
            layer = env.V051.l1b(capacity)
            self.assertEqual((layer.rows, layer.r, layer.final_len), (8_192 * m, 128 * m, 65))
        self.assertEqual(env.SLH_AIR.ood_len, 401)
        self.assertEqual(env.FOLD_AIR.ood_len, 300)  # PROFILE.md:62
        self.assertEqual(env.L1B_AIR.ood_len, 297)  # l1b.rs:32
        self.assertEqual(env.WRAP_AIR.ood_len, 123)  # wrap.rs:282

    def test_wire_layout_reproduces_readme_and_profile(self):
        shape = env.WireShape(3, env.V051.l2)
        self.assertEqual(shape.prefix_bytes, 561)
        self.assertEqual(shape.context_bytes, 9_032)  # PROFILE.md:128
        self.assertEqual(shape.header_bytes, 4_760)  # wire.rs:43
        self.assertEqual(env.wire_bytes(shape, "naive"), env.README_NO_SHARING_BOUND)
        self.assertEqual(env.wire_bytes(shape, "tight"), 106_489)
        expected = env.wire_bytes(shape, "expected")
        for measured in (env.MEASURED_SAFE_9OF12_WIRE, env.MEASURED_CONTROLLER_WIRE):
            self.assertLessEqual(measured, env.wire_bytes(shape, "tight"))
            self.assertLess(abs(expected - measured) / measured, 0.02)

    def test_calldata_and_rlp_reproduce_measurements(self):
        self.assertEqual(
            env.safe_exec_calldata(env.MEASURED_SAFE_9OF12_WIRE), env.MEASURED_SAFE_9OF12_CALLDATA
        )
        self.assertEqual(
            env.controller_execute_calldata(env.MEASURED_CONTROLLER_WIRE),
            env.MEASURED_CONTROLLER_CALLDATA,
        )
        self.assertEqual(env.rlp_tx_bytes(env.MEASURED_CONTROLLER_CALLDATA), env.MEASURED_CONTROLLER_RLP)

    def test_baseline_meets_size_but_not_bits(self):
        result = evaluated("fp3-v0.5.1")
        self.assertLessEqual(result["max_rlp_bytes"], env.TX_LIMIT)
        for capacity in env.CAPACITIES:
            self.assertTrue(result["capacities"][capacity]["schedule"]["fits"])
            self.assertFalse(result["capacities"][capacity]["meets"])

    def test_merkle_hashing_counts(self):
        h = env.merkle_hashing(env.WireShape(3, env.V051.l2))
        self.assertEqual((h["leaf_hashes"], h["node_hashes"]), (85, 1_464))
        self.assertEqual((h["keccak256_opcode_gas"], h["keccak_f_permutations"]), (174_024, 3_370))


class Fp4Baseline(unittest.TestCase):
    def test_frozen_core_spec_table(self):
        # docs/fp4-profile-spec.md:226-258, f = 3q distinct FRI leaves.
        for q, s, wire, tx in env.FP4_SPEC_TABLE:
            self.assertEqual(env.fp4_spec_wire(q, 3 * q, s), wire)
            self.assertEqual(env.fp4_spec_tx(wire), tx)
        self.assertEqual(env.fp4_spec_tx(98_320), 107_544)
        baseline = env.fp4_spec_tx(env.fp4_spec_wire(24, 72, 1_811))
        self.assertEqual(baseline, 150_552)
        self.assertEqual(baseline - env.TX_LIMIT, 19_480)

    def test_quorum_fp4_projection_overshoots_at_128_bits(self):
        shape = env.WireShape(4, BY_NAME["fp4-spec-l2"].profile.l2)
        self.assertEqual(shape.context_bytes, 11_928)
        self.assertEqual(shape.header_bytes, 6_264)
        self.assertEqual(env.wire_bytes(shape, "tight"), 152_001)
        result = evaluated("fp4-spec-l2")
        self.assertEqual(result["wire"]["fixed_width"]["safe_rlp"], 152_664)
        self.assertGreater(result["max_rlp_bytes"], env.TX_LIMIT)
        self.assertGreaterEqual(result["capacities"][16]["union_bits"], 128.0)
        # Widening the field alone at v0.5.1 positions adds exactly 8,888 B.
        field_only = env.wire_bytes(env.WireShape(4, env.V051.l2), "tight")
        self.assertEqual(field_only - 106_489, 8_888)
        self.assertLess(evaluated("fp4-field-only")["capacities"][128]["union_bits"], 128.0)


class Candidates(unittest.TestCase):
    PINS: ClassVar[dict[str, tuple[int, int, int, int]]] = {
        # name: (tight, widened tight, fixed Safe RLP, max RLP)
        "A-48B-B4096": (127_617, 129_137, 128_280, 129_816),
        "B-40B-B1024": (127_089, 128_801, 127_768, 129_464),
        "C-32B-B512": (117_633, 119_441, 118_296, 120_120),
        "D-32B-rows65536": (123_361, 125_169, 124_024, 125_848),
    }

    def test_pinned_sizes(self):
        for name, (tight, widened, safe_rlp, max_rlp) in self.PINS.items():
            result = evaluated(name)
            self.assertEqual(result["wire"]["fixed_width"]["tight"], tight, name)
            self.assertEqual(result["wire"]["widened"]["tight"], widened, name)
            self.assertEqual(result["wire"]["fixed_width"]["safe_rlp"], safe_rlp, name)
            self.assertEqual(result["max_rlp_bytes"], max_rlp, name)
            self.assertLessEqual(max_rlp, env.TX_LIMIT, name)

    def test_at_least_one_candidate_meets_128_bits_under_128_kib(self):
        winners = [
            (r["name"], capacity)
            for r in (env.evaluate(c) for c in env.CANDIDATES)
            for capacity in env.CAPACITIES
            if r["capacities"][capacity]["union_bits"] >= 128.0
            and r["max_rlp_bytes"] <= env.TX_LIMIT
            and r["capacities"][capacity]["meets"]
        ]
        self.assertTrue(winners)
        self.assertIn(("C-32B-B512", 16), winners)
        for capacity in env.CAPACITIES:
            self.assertIn(("D-32B-rows65536", capacity), winners)

    def test_c16_candidates_and_schedule_limits(self):
        for name in ("A-48B-B4096", "B-40B-B1024", "C-32B-B512"):
            caps = evaluated(name)["capacities"]
            self.assertTrue(caps[16]["meets"], name)
            self.assertGreaterEqual(caps[16]["union_bits"], 128.0, name)
            # 256-slot windows cannot hold an L1b blowup of 256 at C = 64 or 128.
            self.assertFalse(caps[64]["schedule"]["fits"], name)
            self.assertFalse(caps[128]["schedule"]["fits"], name)

    def test_l2_window_slots(self):
        # wrap.rs:300-302 pins 206, 235 and 243.
        self.assertEqual([env.l2_window_slots(c) for c in env.CAPACITIES], [206, 235, 243])
        self.assertEqual([env.l2_window_slots(c, 4, 64) for c in env.CAPACITIES], [212, 241, 250])
        self.assertEqual([env.l2_window_slots(c, 4, 128) for c in env.CAPACITIES], [219, 249, 258])
        self.assertEqual([env.l2_window_slots(c, 4, 256) for c in env.CAPACITIES], [226, 257, 266])

    def test_recursion_rows_fit_after_relocating_quorum_ports(self):
        rows = env.recursion_rows()
        self.assertEqual(rows["l1a_with_quorum_rows"], 15_897)
        self.assertEqual(rows["l1b_with_quorum_rows"], 7_918)
        self.assertLessEqual(rows["l1a_with_quorum_rows"], rows["l1a_limit"])
        self.assertLessEqual(rows["l1b_with_quorum_rows"], rows["l1b_limit"])
        self.assertEqual(env.child_rows_per_query(env.OPENINGS_L0), 226)
        self.assertEqual(env.child_rows_per_query(env.OPENINGS_L1A), 214)

    def test_gas_model(self):
        c = env.evaluate(BY_NAME["C-32B-B512"], keccak_f_gas=7)
        h = c["merkle_hashing"]
        self.assertEqual((h["leaf_hashes"], h["node_hashes"]), (115, 1_926))
        self.assertEqual((h["keccak256_opcode_gas"], h["keccak_f_permutations"]), (104_316, 2_317))
        self.assertEqual(h["eip8563_gas"], 7 * 2_317)
        self.assertEqual(c["calldata_gas"]["standard"], 16 * 118_180)
        self.assertEqual(c["fri_fold8_fp4_gas"], 14_452 * 23 * 3)
        self.assertIsNone(evaluated("fp3-v0.5.1")["fri_fold8_fp4_gas"])
        self.assertEqual(env.keccak_call(135), (60, 1))
        self.assertEqual(env.keccak_call(136), (60, 2))

    def test_grid_finds_fitting_settings(self):
        for capacity in (16, 128):
            found = env.grid(capacity)
            self.assertTrue(found, capacity)
            for r in found:
                self.assertGreaterEqual(r["bits"], 128.0)
                self.assertLessEqual(r["max_rlp_bytes"], env.TX_LIMIT)


class Compression(unittest.TestCase):
    def test_merkle_caps_never_shrink_a_deduplicated_multiproof(self):
        for q in (17, 21, 23, 24):
            for depth in range(12, 29):
                for cap in range(1, 11):
                    self.assertGreaterEqual(env.merkle_cap_delta_bytes(q, depth, cap, 48), 0)
                    occ = env.expected_occupancy(q, depth, 1 << depth, 1)
                    self.assertGreaterEqual(env.merkle_cap_delta_bytes(q, depth, cap, 48, occ), -1e-9)
        self.assertEqual(env.merkle_cap_delta_bytes(17, 24, 5, 48), 768)

    def test_higher_arity_trees_send_more_siblings(self):
        self.assertEqual(env.arity_sibling_factor(2), 1.0)
        self.assertEqual(env.arity_sibling_factor(4), 1.5)
        self.assertAlmostEqual(env.arity_sibling_factor(8), 7 / 3)

    def test_layer_validation_mirrors_degree_new(self):
        with self.assertRaises(ValueError):
            env.Layer(32_768, 512, 17, 29, (8, 8, 8, 8)).validate()  # r = n / 8
        with self.assertRaises(ValueError):
            env.Layer(32_768, 512, 17, 33, (8, 8, 8)).validate()  # above the K384 cap
        env.Layer(32_768, 512, 17, 29, (8, 8, 8, 4)).validate()
        self.assertEqual(env.Layer(32_768, 512, 17, 29, (8, 8, 8, 4)).final_len, 17)


class Cli(unittest.TestCase):
    def test_markdown_and_json(self):
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            self.assertEqual(env.main([]), 0)
        self.assertIn("C-32B-B512", out.getvalue())
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            self.assertEqual(env.main(["--json", "--keccak-f-gas", "40"]), 0)
        data = json.loads(out.getvalue())
        self.assertEqual(data["fp4_spec_baseline_tx"], 150_552)
        self.assertEqual(len(data["candidates"]), len(env.CANDIDATES))


if __name__ == "__main__":
    unittest.main()
