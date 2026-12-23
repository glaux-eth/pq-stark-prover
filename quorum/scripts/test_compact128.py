"""Independent rational upper bounds for the blinded Fp4Compact128 error budget."""

import math
import unittest
from fractions import Fraction as Q


P = 2**64 - 2**32 + 1
FIELD = P**4


def layer(n, blowup, queries, folds, constraints, openings, grinding):
    """Bound each square root from both sides with 192 fractional bits."""
    product = math.prod(folds)
    k = n + ((2 * queries + 22 + product - 1) // product) * product
    size = n * blowup
    rate = Q(k, size)
    unit = 1 << 192
    lower = Q(math.isqrt(int(rate * unit**2)), unit)
    upper = lower + Q(1, unit)
    batch = max(constraints, openings)
    candidates = 4 / (rate - Q(8, size))
    gap = Q(9, 2)**7 * size**2 / (rate * lower * FIELD)
    query = (Q(9, 8) * upper)**queries / (1 << grinding)
    composition = Q(constraints - 1, FIELD)
    proximity = (batch + 1) * gap / 3
    deep = batch * candidates / FIELD + (9 * k + 2) * candidates**2 / (FIELD - P**3 - 2 * size - k)
    masking = gap / 3 + candidates**2 / (FIELD - 1)
    fri = gap / 6 + 9 * (size + 1) * sum(folds) / (lower * FIELD)
    return query + composition + proximity + deep + masking + fri


def union(groups, outer_grinding):
    slots = 4 * groups
    folds = {4: (8, 8, 8), 16: (8, 8, 8, 4), 32: (8, 8, 8, 8)}
    lookup = slots * (276 * 262144 + 60 * 32768 + 36) + groups * (60 * 16384 + 18)
    return (
        slots * layer(262144, 16, 80, (8, 8, 8, 4), 282, 401, 24)
        + groups * layer(131072, 64, 51, (8, 8, 8, 2), 314, 310, 24)
        + layer(groups * 16384, 64, 49, folds[groups], 296, 307, 24)
        + layer(32768, 1024, 22, (16, 16), 123, 119, outer_grinding)
        + Q(lookup, FIELD)
    )


class Compact128(unittest.TestCase):
    def test_exact_threshold(self):
        for groups, bits in [(4, 130.138150158286), (16, 130.138150158147), (32, 130.138150157962)]:
            with self.subTest(capacity=4 * groups):
                error = union(groups, 24)
                # The pass criterion uses only integer arithmetic.
                self.assertLess(error.numerator << 130, error.denominator)
                self.assertAlmostEqual(-math.log2(error), bits, places=10)
                self.assertGreater(union(groups, 0), Q(1, 2**128))
