"""Rational check of the C16 union bound including the new recursion bus."""
import math
import unittest
from fractions import Fraction

from test_compact128 import FIELD, layer, union


def single_error(grinding):
    inner = union(4, 24) - layer(32768, 1024, 22, (16, 16), 123, 119, 24)
    return (inner + layer(16384, 1024, 21, (16, 16), 253, 307, grinding)
            + Fraction(60 * 16384 + 18, FIELD))


class SingleStatementL2(unittest.TestCase):
    def test_exact_threshold(self):
        error = single_error(28)
        self.assertLess(error.numerator << 129, error.denominator)
        self.assertGreater(single_error(0), Fraction(1, 2**128))
        self.assertAlmostEqual(-math.log2(error), 129.19671293274226, places=10)
