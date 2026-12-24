"""Rational bounds and envelopes for the three proposed mixed-radix schedules."""

import itertools
import math
import subprocess
import unittest
from fractions import Fraction
from pathlib import Path

from calc_128bit_envelope import rlp_tx_bytes
from test_compact128 import layer, union

# Digest bytes, blowup, queries, grinding, expected union bits at C64 and C128.
SCHEDULES = (
    (40, 2048, 19, 28, (129.164766045832, 129.164766045738)),
    (32, 1024, 22, 22, (128.138150158497, 128.138150158451)),
    (48, 4096, 17, 32, (131.015843303278, 131.015843302939)),
)
ENVELOPES = {
    # Siblings, execute wire, direct ABI, adapter ABI, signed, solver, Safe.
    40: ((412, 412, 355, 298, 260), 123033, 123172, 123204, 123320, 123322, 123704),
    32: ((450, 450, 384, 318, 274), 118369, 118532, 118564, 118680, 118682, 119032),
    48: ((389, 389, 338, 287, 253), 129865, 130020, 130052, 130168, 130170, 130520),
}


def errors(groups, blowup, queries, grinding):
    old = layer(32768, 1024, 22, (16, 16), 123, 119, 24)
    outer = layer(32768, blowup, queries, (8, 8, 4), 123, 119, grinding)
    return outer, union(groups, 24) - old + outer


def ceil32(size):
    return (size + 31) // 32 * 32


def siblings(depth, q):
    nodes = [min(q, 1 << (depth - h)) for h in range(depth + 1)]
    return sum(2 * parent - child for child, parent in itertools.pairwise(nodes))


class Compact128V2(unittest.TestCase):
    def test_rational_threshold_and_grinding(self):
        for width, b, q, g, expected in SCHEDULES:
            for groups, bits in zip((16, 32), expected):
                with self.subTest(width=width, capacity=groups * 4):
                    outer, total = errors(groups, b, q, g)
                    # All inner terms have positive weights of at least one.
                    self.assertLess(outer, total)
                    self.assertLessEqual(total.numerator << 128, total.denominator)
                    self.assertAlmostEqual(-math.log2(total), bits, places=10)
                    for error in errors(groups, b, q, 0):
                        self.assertGreater(error, Fraction(1, 1 << 128))

    def test_envelopes(self):
        for width, b, q, _, _ in SCHEDULES:
            with self.subTest(width=width):
                d = (32768 * b).bit_length() - 1
                counts = tuple(siblings(d - s, q) for s in (0, 0, 3, 6, 8))
                header = 5 * width + 32 * (119 + 129) + 8
                rows = 680 + 288 + 256 + 256 + 128
                wire = 14857 + header + q * rows + sum(counts) * width
                direct = 132 + ceil32(wire)
                adapter = 164 + ceil32(wire)
                signed = rlp_tx_bytes(adapter)
                solver = adapter + 118
                safe = 536 + ceil32(wire + 113)
                self.assertEqual(
                    (counts, wire, direct, adapter, signed, solver, safe), ENVELOPES[width]
                )
                self.assertEqual(signed, adapter + 116)
                self.assertLessEqual(max(signed, solver, safe), 131072)

    def test_rust_k320(self):
        output = subprocess.check_output(
            [
                "cargo", "run", "--release", "--manifest-path", "quorum/Cargo.toml",
                "-p", "quorum-prover", "--locked", "--offline", "--quiet", "--",
                "security", "--all-capacities", "--fp4-compact128-v2",
            ],
            cwd=Path(__file__).resolve().parents[2],
            text=True,
        )
        rows = [line.split() for line in output.splitlines()[2:]]
        self.assertEqual([row[0] for row in rows], ["64", "128"])
        for row in rows:
            expected = errors(int(row[0]) // 4, 2048, 19, 28)
            self.assertEqual(row[-2:], [f"{-math.log2(e):.6f}" for e in expected])
            self.assertTrue(all(float(bits) >= 128 for bits in row[1:]))
