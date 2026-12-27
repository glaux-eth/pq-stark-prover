#!/usr/bin/env python3
"""Prove the Coset4Norm Yul model equivalent to canonical Horner (z3-solver).

Polynomial congruence is checked using quotient witnesses. This keeps the
solver from bit-blasting a cascade of large unsigned division circuits.
All solver goals are quantifier-free bit vectors.
"""

from dataclasses import dataclass

import z3

P = 0xFFFFFFFF00000001
I = 1 << 48
MASK = (1 << 64) - 1
CERT_BITS = 768
SIMPLIFY = {"som": True, "mul2concat": False}


def prove(name: str, bad: z3.BoolRef, *assumptions: z3.BoolRef) -> None:
    """Reject any counterexample, including a solver timeout."""
    solver = z3.SolverFor("QF_BV")
    solver.set(timeout=20_000)
    solver.add(*assumptions, z3.simplify(bad, **SIMPLIFY))
    result = solver.check()
    print(f"{name}: {result}", flush=True)
    if result != z3.unsat:
        detail = (
            solver.reason_unknown() if result == z3.unknown else str(solver.model())
        )
        raise SystemExit(f"{name}: {detail}")


def check_dispatch() -> None:
    """Compare dispatch and revert data to scalar ABI validation."""
    packed, x, size, value = z3.BitVecs("packed x size value", 256)
    selector = z3.BitVec("selector", 32)
    limbs = [z3.Extract(i + 63, i, packed) for i in (192, 128, 64, 0)]
    scalar = z3.And(*(z3.ULT(limb, P) for limb in limbs))
    lanes = MASK | (MASK << 128)
    bias = (1 << 32) - 1
    bias |= bias << 128
    carry = (1 << 64) | (1 << 192)
    swar = (
        ((packed & lanes) + bias) | ((z3.LShR(packed, 64) & lanes) + bias)
    ) & carry == 0
    prove("SWAR canonicality", swar != scalar)

    # Encode return and empty revert as distinct outcomes. The nonpayable
    # dispatch guard takes precedence over length and canonicality errors.
    ok, empty, trailing, noncanonical = (
        z3.BitVecVal(n, 32) for n in (1, 0, 0xCA0AD260, 0x81AB7440)
    )
    dispatched = z3.And(value == 0, selector == 0x69B04EC7)
    actual = z3.If(
        z3.Or(z3.Not(dispatched), z3.ULT(size, 68)),
        empty,
        z3.If(
            z3.UGT(size, 68),
            trailing,
            z3.If(z3.And(swar, z3.ULT(x, P)), ok, noncanonical),
        ),
    )
    expected = z3.If(
        z3.Not(dispatched),
        empty,
        z3.If(
            size == 68,
            z3.If(z3.And(scalar, z3.ULT(x, P)), ok, noncanonical),
            z3.If(z3.ULT(size, 68), empty, trailing),
        ),
    )
    prove("ABI acceptance and revert data", actual != expected)


@dataclass(frozen=True)
class Word:
    """Unsigned interval, EVM bit-vector term, and exact polynomial after division cuts."""

    evm: z3.BitVecRef
    polynomial: z3.BitVecRef
    low: int
    high: int
    polynomial_bound: int


class Arithmetic:
    """Build the same arithmetic for the EVM and quotient-witness models."""

    def __init__(self) -> None:
        self.atoms: dict[str, int] = {}
        self.overflows: list[z3.BoolRef] = []

    def atom(self, name: str, high: int) -> z3.BitVecRef:
        self.atoms[name] = high
        return z3.BitVec(name, CERT_BITS)

    def input(self, name: str) -> Word:
        value = self.atom(name, P - 1)
        return Word(z3.Extract(255, 0, value), value, 0, P - 1, P - 1)

    @staticmethod
    def constant(value: int) -> Word:
        return Word(
            z3.BitVecVal(value, 256),
            z3.BitVecVal(value, CERT_BITS),
            value,
            value,
            value,
        )

    def combine(self, left: Word, right: Word, op: str, width: int = 256) -> Word:
        # Interval propagation is monotone for unsigned products. Bounds
        # are tracked on the exact arithmetic, independently of EVM wrap.
        lhs, rhs = (
            z3.ZeroExt(width - term.evm.size(), term.evm) for term in (left, right)
        )
        if op == "+":
            evm = lhs + rhs
            polynomial = left.polynomial + right.polynomial
            low, high = left.low + right.low, left.high + right.high
        elif op == "-":
            evm = lhs - rhs
            polynomial = left.polynomial - right.polynomial
            low, high = left.low - right.high, left.high - right.low
        else:
            assert op == "*" and min(left.low, right.low) >= 0
            evm = lhs * rhs
            polynomial = left.polynomial * right.polynomial
            low, high = left.low * right.low, left.high * right.high
        # Bound the sum of absolute monomials before Z3 collects terms.
        # This also bounds every coefficient, so normalization is exact
        # over the integers despite taking place in the bit-vector ring.
        polynomial_bound = (
            left.polynomial_bound * right.polynomial_bound
            if op == "*"
            else left.polynomial_bound + right.polynomial_bound
        )
        assert -(1 << (CERT_BITS - 1)) < low <= high < 1 << (CERT_BITS - 1)
        widened = z3.BitVec(f"intermediate_{len(self.overflows)}", CERT_BITS)
        self.overflows.append(
            z3.And(
                widened >= low,
                widened <= high,
                z3.Or(widened < 0, widened >= 1 << width),
            )
        )
        return Word(evm, polynomial, low, high, polynomial_bound)

    def remainder(self, term: Word) -> Word:
        # Euclidean division gives term = P*q + r, 0 <= r < P. Replace
        # r by term - P*q in the congruence proof. The quotient is an
        # arbitrary bounded witness, so the proof covers the actual UDiv.
        q_bound = term.high // P
        q = self.atom(f"quotient_{len(self.atoms)}", q_bound)
        raw = z3.URem(term.evm, P)
        evm = z3.Extract(255, 0, raw) if raw.size() > 256 else raw
        return Word(
            evm,
            term.polynomial - P * q,
            0,
            min(term.high, P - 1),
            term.polynomial_bound + P * q_bound,
        )

    def mulmod(self, left: Word, right: Word) -> Word:
        return self.remainder(self.combine(left, right, "*", 512))

    def addmod(self, left: Word, right: Word) -> Word:
        return self.remainder(self.combine(left, right, "+", 257))


def kernel(model: Arithmetic, coeffs: tuple[Word, ...], x: Word) -> tuple[Word, ...]:
    """Build the kernel straight-line operations, including EVM opcode widths."""
    a, b, c, d = coeffs
    op = model.combine
    s = model.mulmod(x, x)
    a0 = op(a, op(s, s, "*"), "+")
    a2 = op(c, s, "*")
    b1 = op(b, x, "*")
    b3 = op(d, op(s, x, "*"), "*")
    ep = model.remainder(op(a0, a2, "+"))
    em = model.remainder(op(op(model.constant(P << 64), a0, "+"), a2, "-"))
    odd_difference = op(op(model.constant(P << 128), b1, "+"), b3, "-")
    om = model.remainder(op(odd_difference, model.constant(I), "*"))
    odd = model.remainder(op(b1, b3, "+"))
    p = model.constant(P)
    return (
        model.addmod(ep, odd),
        model.addmod(em, om),
        model.addmod(ep, op(p, odd, "-")),
        model.addmod(em, op(p, om, "-")),
    )


def horner(model: Arithmetic, coeffs: tuple[Word, ...], x: Word) -> Word:
    """Evaluate the monic quartic at a canonical point."""
    value = model.constant(1)
    for coefficient in reversed(coeffs):
        value = model.addmod(model.mulmod(value, x), coefficient)
    return value


def flatten(term: z3.BitVecRef, kind: int) -> list[z3.BitVecRef]:
    """Flatten associative nodes in Z3's sum-of-monomials form."""
    if term.decl().kind() == kind:
        return [part for child in term.children() for part in flatten(child, kind)]
    return [term]


def quotient_certificate(
    model: Arithmetic, diff: z3.BitVecRef
) -> tuple[z3.BitVecRef, int]:
    """Extract the quotient polynomial and bound the exact expanded identity."""
    expr = z3.simplify(diff, **SIMPLIFY)
    terms = flatten(expr, z3.Z3_OP_BADD)
    quotient = z3.BitVecVal(0, CERT_BITS)
    bound = 0
    for term in terms:
        factors = flatten(term, z3.Z3_OP_BMUL)
        coef, monomial, factor_bound = 1, z3.BitVecVal(1, CERT_BITS), 1
        for factor in factors:
            if z3.is_bv_value(factor):
                coef *= factor.as_signed_long()
            else:
                monomial *= factor
                factor_bound *= model.atoms[str(factor)]
        k, rem = divmod(coef, P)
        if rem:
            raise SystemExit(f"nondivisible coefficient: {term}")
        quotient += k * monomial
        bound += abs(coef) * factor_bound
    if bound >= 1 << (CERT_BITS - 1):
        raise SystemExit("polynomial certificate could wrap")
    return quotient, bound // P


def check_packing() -> None:
    """Lift canonical limb equality to the exact EVM return word."""
    limbs = z3.BitVecs("n0 n1 n2 n3", 64)
    extended = [z3.ZeroExt(192, limb) for limb in limbs]
    packed = (
        (extended[0] << 192) | (extended[1] << 128) | (extended[2] << 64) | extended[3]
    )
    bad = [z3.UGE(z3.Extract(i + 63, i, packed), P) for i in (192, 128, 64, 0)]
    prove(
        "packed output and all limb bounds",
        z3.Or(packed != z3.Concat(*limbs), *bad),
        *(z3.ULT(limb, P) for limb in limbs),
    )


def main() -> None:
    """Run all proof obligations."""
    check_dispatch()
    model = Arithmetic()
    coeffs = tuple(model.input(name) for name in "abcd")
    x = model.input("x")
    outputs = kernel(model, coeffs, x)
    for name, factor, actual in zip(
        ("x", "ix", "-x", "-ix"), (1, I, P - 1, P - I), outputs, strict=True
    ):
        expected = horner(model, coeffs, model.mulmod(model.constant(factor), x))
        if actual.polynomial_bound + expected.polynomial_bound >= 1 << (CERT_BITS - 1):
            raise SystemExit("unexpanded polynomial could wrap")
        diff = actual.polynomial - expected.polynomial
        quotient, bound = quotient_certificate(model, diff)
        # Both outputs are canonical residues. Their exact difference
        # is a multiple of P; the only such value in [1-P, P-1] is zero.
        prove(f"Horner congruence at {name}", diff != P * quotient)
        if bound >= 1 << (CERT_BITS - 64 - 1):
            raise SystemExit("quotient bound exceeds signed uniqueness range")
    prove("widened overflow and underflow", z3.Or(*model.overflows))

    # A monotone partition: for positive q, P*q >= P. For negative q
    # apply the positive case to -q. Here k is the nonnegative excess
    # above P obtained from (q - 1)*P, and the bound excludes wrap.
    k = z3.BitVec("excess_over_prime", CERT_BITS)
    a, b = z3.BitVecs("actual_limb expected_limb", 64)
    a_wide, b_wide = z3.ZeroExt(CERT_BITS - 64, a), z3.ZeroExt(CERT_BITS - 64, b)
    distance = z3.If(z3.UGE(a, b), a_wide - b_wide, b_wide - a_wide)
    prove(
        "canonical residue equality",
        a != b,
        z3.ULT(a, P),
        z3.ULT(b, P),
        z3.Or(distance == 0, distance == k + P),
        z3.ULE(k, (1 << (CERT_BITS - 1)) - P),
    )
    check_packing()


if __name__ == "__main__":
    main()
