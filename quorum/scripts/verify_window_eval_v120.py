#!/usr/bin/env python3
"""Check the unrolled v1.2.0 WindowEval kernels against the v1.1.0 schedule.

The default run needs only the standard library. It reads the committed
Solidity and checks every scratch address, reduction point and branch
nesting. With --smt it also proves the three branch rewrites using z3.
Neither mode replaces the raw output hashes in QuorumFp4Verifier.t.sol.
"""

import argparse
import re
from pathlib import Path

SOURCE = Path(__file__).resolve().parents[1] / "contracts/src/QuorumFp4WindowEval.sol"
P = 0xFFFFFFFF00000001
SCRATCH, STRIDE = 4096, 96
# Opening depths, by capacity, in tree order.
DEPTHS = {
    4: (22, 20, 22, 22, 19, 16, 13),
    16: (24, 20, 24, 24, 21, 18, 15, 13),
    32: (25, 20, 25, 25, 22, 19, 16, 13),
}
NORM = re.escape("add(a, mulmod(x, add(b, mul(x, add(c, mul(x, add(d, x))))), prime))")


def check(name: str, actual: object, expected: object) -> None:
    """Fail with both values rather than relying on assert, which -O removes."""
    if actual != expected:
        raise SystemExit(f"{name}:\n  actual   {actual}\n  expected {expected}")
    print(f"{name}: ok")


def closing(text: str, start: int) -> int:
    """Return the index of the brace closing the one at start."""
    level = 0
    for i in range(start, len(text)):
        level += {"{": 1, "}": -1}.get(text[i], 0)
        if level == 0:
            return i
    raise SystemExit("unbalanced braces")


def body(source: str, name: str) -> str:
    """Return one contract function, including its nested Yul functions."""
    start = source.index("{", source.index(f"function {name}("))
    return source[start : closing(source, start) + 1]


def gated(text: str, row: str) -> list[tuple[int, ...]]:
    """List the thresholds enclosing each row, from outermost to innermost."""
    stack: list[int | None] = []
    rows = []
    for token in re.finditer(rf"if gt\(n, (\d+)\) \{{|\{{|\}}|{row}", text):
        if token[0] == "}":
            stack.pop()
        elif token[0].endswith("{"):
            stack.append(int(token[1]) if token[1] else None)
        else:
            rows.append(tuple(t for t in stack if t is not None))
    return rows


def check_gates(name: str, gates: list[tuple[int, ...]], counts: set[int]) -> None:
    """Each count must execute exactly its first n rows."""
    actual = {n: [j for j, g in enumerate(gates) if all(n > t for t in g)] for n in counts}
    check(name, actual, {n: list(range(n)) for n in counts})


def extract_one(text: str, pattern: str, name: str) -> int:
    """Extract exactly one integer constant from Solidity source, failing closed."""
    matches = re.findall(pattern, text)
    if len(matches) != 1:
        raise SystemExit(f"extract {name}: expected 1 match, got {len(matches)} ({matches})")
    return int(matches[0])


def extract_constants(source: str) -> dict[str, int]:
    """Read checked layout and schedule constants directly from WindowEval source."""
    interp = body(source, "interpolate")
    interp_parity_mask = extract_one(
        interp, r"if and\(sub\(i, base\), (\d+)\) \{", "interpolate parity mask"
    )
    spans = re.findall(r"i := sub\(i, (\d+)\)\s*mcopy\(i, 4096, (\d+)\)", interp)
    if len(spans) != 2:
        raise SystemExit(
            f"extract interpolate spans: expected 2 matches, got {len(spans)} ({spans})"
        )
    for idx, (sub_n, copy_n) in enumerate(spans):
        if sub_n != copy_n:
            raise SystemExit(
                f"extract interpolate span {idx}: sub {sub_n} != mcopy {copy_n}"
            )
    peel_span, loop_span = int(spans[0][0]), int(spans[1][0])
    tree1_skip = extract_one(
        body(source, "combine"),
        r"if eq\(k, 16\) \{ t := add\(t, sub\((\d+), gap\)\) \}",
        "combine tree 1 skip",
    )
    window_base = extract_one(
        body(source, "evaluate"),
        r"mstore\(64, (\d+)\)",
        "window base",
    )
    return {
        "interp_parity_mask": interp_parity_mask,
        "peel_span": peel_span,
        "loop_span": loop_span,
        "tree1_skip": tree1_skip,
        "window_base": window_base,
    }


def check_interpolate(source: str, consts: dict[str, int] | None = None) -> None:
    """Check descending rows and the raw/reduced alternation."""
    consts = extract_constants(source) if consts is None else consts
    check("interpolate peel span", consts["peel_span"], STRIDE * 8)
    check("interpolate loop span", consts["loop_span"], STRIDE * 16)
    pattern = (
        r"mstore\((\d+), mul\(p, x\)\)\s*mstore\((\d+), x\)\s*"
        rf"(?:let (?P<n>n\d+) := {NORM}\s*mstore\((?P<raw>\d+), (?P=n)\)\s*p := mul\(p, (?P=n)\)"
        rf"|mstore\((?P<red>\d+), {NORM}\)\s*p := mulmod\(p, mload\((?P<load>\d+)\), prime\))"
        r"\s*x := mulmod\(x, omega, prime\)"
    )
    actual = []
    for m in re.finditer(pattern, body(source, "interpolate")):
        if m["red"] != m["load"]:
            raise SystemExit(f"norm reload differs: {m['red']} {m['load']}")
        actual.append((int(m[1]), int(m["raw"] or m["red"]), int(m[2]), bool(m["raw"])))
    expected = [
        (at, at + 32, at + 64, k % 2 == 1)
        for size in (8, 16)
        for k in reversed(range(size))
        for at in (SCRATCH + STRIDE * k,)
    ]
    check("interpolate rows", actual, expected)
    # p < P is reduced on entry to a raw row and the norm is below 2P.
    check("interpolate raw bound", (P - 1) * (2 * P - 1) * (P - 1) < 1 << 256, True)


def check_path(source: str) -> None:
    """Check path rows, bucket selectors, reductions and nesting."""
    text = body(source, "path")
    pattern = (
        r"let p := byte\((\d+), bits\)\s*let v := mulmod\(acc, mload\((\d+)\), prime\)\s*"
        r"acc := (mul|mulmod)\(acc, mload\((\d+)\)(?:, prime)?\)\s*let x := mload\((\d+)\)"
    )
    actual = [(int(a), int(b), c, int(d), int(e)) for a, b, c, d, e in re.findall(pattern, text)]
    expected = [
        (31 - j, at, "mulmod" if j % 3 == 2 else "mul", at + 32, at + 64)
        for j in range(25)
        for at in (SCRATCH + STRIDE * j,)
    ]
    check("path rows", actual, expected)
    check_gates("path depths", gated(text, r"byte\("), {n for d in DEPTHS.values() for n in d})
    check("path raw bound", (P - 1) * (2 * P - 1) ** 2 < 1 << 256, True)


def check_collect(source: str) -> None:
    """Check payload rows, sample words and a reduction at every endpoint."""
    text = body(source, "collect")
    pattern = (
        r"let v := mulmod\(product, mload\((\d+)\), prime\)\s*"
        r"product := (mul|mulmod)\(product, mload\((\d+)\)(?:, prime)?\)\s*"
        r"let x := mload\((\d+)\)\s*let u := mulmod\(v, x, prime\)\s*"
        r"mstore\((\d+), add\(v, shl\(128, u\)\)\)\s*let z := mulmod\(u, x, prime\)\s*"
        r"mstore\((\d+), add\(z, shl\(128, mulmod\(z, x, prime\)\)\)\)"
    )
    reduced = {2, 4, 5, 8, 9, *range(11, 33, 3)}
    actual = [
        (int(a), b, int(c), int(d), int(e), int(f))
        for a, b, c, d, e, f in re.findall(pattern, text)
    ]
    expected = [
        (at, "mulmod" if j in reduced else "mul", at + 32, at + 64, to, to + 32)
        for j in range(33)
        for at, to in ((SCRATCH + STRIDE * j, 9216 + 64 * j),)
    ]
    check("collect rows", actual, expected)
    check_gates("collect counts", gated(text, r"let v := "), {5, 6, 10, 33})
    check("collect endpoints", {n - 1 for n in (5, 6, 10, 33)} <= reduced, True)


def check_combine(source: str, consts: dict[str, int] | None = None) -> None:
    """Check all twenty dot products and the skipped path rows."""
    consts = extract_constants(source) if consts is None else consts
    tree1_skip = consts["tree1_skip"]
    text = body(source, "combine")
    blocks = re.split(r"let a0 := ", text)[1:]
    check("combine blocks", len(blocks), 4)
    for i, block in enumerate(blocks):
        pair, scalars = i % 2, 22656 + 160 * (i // 2)
        loads = re.findall(r"mload\((?:add\((?:rows|p), (\d+)\)|(?:rows|p))\)", block)
        check(f"combine {i} samples", [int(x or 0) for x in loads], [3520 * d + 32 * pair for d in range(7)])
        products = [(int(a), int(b)) for a, b in re.findall(r"mul\(a(\d), mload\((\d+)\)\)", block)]
        check(
            f"combine {i} products",
            products,
            [(d, scalars + 320 * d + 32 * s) for s in range(5) for d in range(7)],
        )
        target = r"(?:add\(matrices, (\d+)\)|matrices)"
        words = re.findall(rf"mstore\({target}, add\(mload\({target}\)", block)
        offsets = [64 * s + 32 * pair for s in range(5)]
        check(f"combine {i} matrix", [(int(a or 0), int(b or 0)) for a, b in words], [(x, x) for x in offsets])

    runs = int(re.search(r"shr\(k, (0x[0-9a-f]+)\)", text)[1], 16)
    gaps = [int(x) for x in re.search(r"w\.m == 4 \? (\d+) : w\.m == 16 \? (\d+) : (\d+);", text).groups()]
    for (m, depths), gap in zip(DEPTHS.items(), gaps, strict=True):
        old, slot = [], 1
        for i in range(54):
            slot += depths[0] + 1 if i in (33, 48) else 21 if i == 43 else 0
            old.append(slot)
            slot += 1
        new, at = [], 64
        for k in range(4):
            for _ in range((runs >> (16 * k) & 0xFFFF) // 64):
                new.append(at // 64)
                at += 64
            at += tree1_skip if k == 1 else gap
        check(f"combine totals m={m}", new, old)


def check_fold(source: str) -> None:
    """Check the literal beta addresses."""
    pattern = (
        r"mstore\((\d+), or\(shl\(128, mulmod\(mload\((\d+)\), scale, P\)\), "
        r"mulmod\(mload\((\d+)\), scale, P\)\)\)"
    )
    actual = [tuple(map(int, m)) for m in re.findall(pattern, body(source, "fold"))]
    expected = [
        (24896 + 32 * j + 256 * h, at, at + 32)
        for j in range(1, 8)
        for h in range(2)
        for at in (9216 + 128 * j + 64 * h,)
    ]
    check("fold inputs", actual, expected)


def check_layout(source: str, consts: dict[str, int] | None = None) -> None:
    """sendWindow must not overwrite a source before copying it."""
    consts = extract_constants(source) if consts is None else consts
    window_base = consts["window_base"]
    fold_end = max(int(addr) for addr in re.findall(r"mstore\((\d+),", body(source, "fold"))) + 32
    check("window base clears fold scratch", window_base >= fold_end, True)
    start = source.index("struct Window {")
    fields = re.findall(r"uint256(?:\[(\d+)\])? (\w+);", source[start : closing(source, source.index("{", start))])
    at = window_base + 32 * len(fields)
    where = {}
    for size, name in fields:
        if size:
            where[name] = at
            at += 32 * int(size)
    check("live sums follow their copies", where["sums"] >= 4096 + 64 + 19616, True)
    late = ("basis", "totals", "matrices", "points", "finalRows")
    check("late sources follow the return buffer", min(where[x] for x in late) >= 4096 + 50240, True)
    print(f"window memory: {at // 32} words")


def smt(source: str, consts: dict[str, int] | None = None) -> None:
    """Prove the branch rewrites for arbitrary 256-bit values."""
    import z3

    consts = extract_constants(source) if consts is None else consts

    def prove(name: str, bad: "z3.BoolRef", *assumptions: "z3.BoolRef") -> None:
        solver = z3.SolverFor("QF_BV")
        solver.set(timeout=20_000)
        solver.add(*assumptions, bad)
        check(f"smt {name}", str(solver.check()), "unsat")

    blocks, n = z3.BitVecs("blocks n", 256)
    span = consts["peel_span"] * blocks
    parity_mask = consts["interp_parity_mask"]
    prove("interpolate parity", ((span & parity_mask) != 0) != ((blocks & 1) == 1), z3.ULE(blocks, 32))
    for name, row in (("path", r"byte\("), ("collect", r"let v := ")):
        gates = set(gated(body(source, name), row)) - {()}
        # v1.1.0 tested only the last threshold in front of each row.
        bad = [z3.And(*(z3.UGT(n, t) for t in g)) != z3.UGT(n, g[-1]) for g in gates]
        prove(f"{name} nesting", z3.Or(*bad))


def main() -> None:
    """Run the static checks and, on request, the SMT goals."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--smt", action="store_true", help="also prove the branch rewrites with z3")
    args = parser.parse_args()
    # Strip block comments too, so commented-out code cannot satisfy a check.
    source = re.sub(r"/\*.*?\*/|//[^\n]*", "", SOURCE.read_text(), flags=re.DOTALL)
    consts = extract_constants(source)
    check_interpolate(source, consts)
    check_path(source)
    check_collect(source)
    check_combine(source, consts)
    check_fold(source)
    check_layout(source, consts)
    if args.smt:
        smt(source, consts)


if __name__ == "__main__":
    main()
