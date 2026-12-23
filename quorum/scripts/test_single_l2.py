"""Rational check of all three union bounds including the new recursion bus."""
import math
import unittest
from fractions import Fraction

from test_compact128 import FIELD, layer, union


def single_error(groups, grinding):
    inner = union(groups, 24) - layer(32768, 1024, 22, (16, 16), 123, 119, 24)
    return (inner + layer(16384, 1024, 21, (16, 16), 253, 307, grinding)
            + Fraction(60 * 16384 + 18, FIELD))


class SingleStatementL2(unittest.TestCase):
    def test_exact_threshold(self):
        for groups, bits in [(4, 129.19671293274226), (16, 129.19671293267012), (32, 129.19671293257394)]:
            with self.subTest(capacity=4 * groups):
                error = single_error(groups, 28)
                self.assertLess(error.numerator << 129, error.denominator)
                self.assertGreater(single_error(groups, 0), Fraction(1, 2**128))
                self.assertAlmostEqual(-math.log2(error), bits, places=11)
