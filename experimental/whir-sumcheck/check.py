"""Cross-check both Foundry artifacts and the Rust sweep with the standard library."""
import csv
import hashlib
import json
import math
from fractions import Fraction
from itertools import product
from pathlib import Path

HERE = Path(__file__).parent
P = 2**64 - 2**32 + 1


def runtime(folder, fork):
    path = HERE / folder / "WhirSumcheckVerifier.sol" / "WhirSumcheckVerifier.json"
    contract = json.loads(path.read_text())
    metadata = contract["metadata"]
    assert metadata["compiler"]["version"].startswith("0.8.30+")
    settings = metadata["settings"]
    assert settings["evmVersion"] == fork
    assert settings["optimizer"] == {"enabled": True, "runs": 10000}
    assert settings["metadata"]["bytecodeHash"] == "none"
    assert not settings.get("viaIR", False)
    return bytes.fromhex(contract["deployedBytecode"]["object"].removeprefix("0x"))


def exact_error(m, b, target):
    """Use rational arithmetic, the actual field sizes and the unrounded MCA bound."""
    previous = 0
    error = Fraction()
    layer = 0
    while m > 1:
        k = min(4, m - 1)
        dim = 1 << (m - k)
        n = dim << b
        d = dim - 1
        a = math.isqrt(n * dim - 1) + 1
        size = n * (a - d) // (a * a - n * d)
        t = max(3, dim) + Fraction(1, 2)
        exceptional = 8 * n**2 * t**3 / (3 * d)
        queries = (2 * (target + 3) + b - 1) // b
        error += Fraction(a - 1, n) ** queries
        error += Fraction(math.comb(size, 2) * (2**m - 1), P**3 * (P - 1))
        error += (k * (exceptional + 3 * size) + (previous + 3) * size) / P**4
        m -= k
        layer += 1
        b = 2 + 2 * layer
        previous = queries
    return error


def check_sweep():
    expected = set(product(range(15, 21), (2, 3), (32, 40, 48), (128, 160)))
    with (HERE / "measurements.csv").open() as source:
        for row in csv.DictReader(source):
            m, b, h, target = (int(row[k]) for k in ("m", "log_blowup", "digest", "target"))
            expected.remove((m, b, h, target))
            error = exact_error(m, b, target)
            assert error < Fraction(1, 2**target)
            assert abs(float(row["interactive_bits"]) + math.log2(error)) < 0.000051
            length = int(row["measured_bytes"])
            assert 0 < length <= int(row["max_bytes"])
            if m == 15:
                base = HERE / "fixtures" / f"{b}-{h}-{target}"
                assert base.with_suffix(".bin").stat().st_size == length
                statement = base.with_suffix(".public").read_bytes()
                assert len(statement) == 612 + h and statement[:4] == bytes((m, b, h, target))
    assert not expected


if __name__ == "__main__":
    if not __debug__:
        raise RuntimeError("Run with Python assertions enabled")
    code = runtime("out", "prague")
    assert code == runtime("out-osaka", "osaka")
    assert 0 < len(code) <= 24576
    print("Identical runtime bytes", len(code), "SHA-256", hashlib.sha256(code).hexdigest())
    check_sweep()
    print("All 72 finite error budgets and measured lengths checked")
