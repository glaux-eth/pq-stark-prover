#!/usr/bin/env python3
"""Differential check for the header negative corpus.

1. Regenerates cases.json in memory and requires a byte-identical match.
2. Rebuilds every mutated 352-byte header from the pinned fixture and the recorded
   xorMask, then hashes it on two independent paths: the pure Python Keccak-256 in
   gen_header_negatives.py and Foundry's cast keccak. Both must equal the recorded
   mutatedPublicInputsHash, and the same holds for the pinned and header hashes.

Usage: python3 vectors/slh/header-negatives/cross_check.py  (needs cast on PATH)
"""

import json
import pathlib
import shutil
import subprocess
import sys

HERE = pathlib.Path(__file__).resolve().parent
sys.dont_write_bytecode = True
sys.path.insert(0, str(HERE))
import gen_header_negatives as gen  # noqa: E402

ROOT = HERE.parent.parent.parent
DOMAIN = b"glaux.stark.header.v1"


def cast_keccak(data: bytes) -> str:
    out = subprocess.run(["cast", "keccak", "0x" + data.hex()], check=True, capture_output=True, text=True)
    return out.stdout.strip().lower()


def py_keccak(data: bytes) -> str:
    return "0x" + gen.keccak256(data).hex()


def both(data: bytes, want: str, what: str) -> None:
    a, b = py_keccak(data), cast_keccak(data)
    if not (a == b == want.lower()):
        raise SystemExit(f"{what}: python {a} cast {b} recorded {want}")


def main() -> None:
    if shutil.which("cast") is None:
        raise SystemExit("cast not found on PATH")
    committed = (HERE / "cases.json").read_bytes()
    if gen.build() != committed:
        raise SystemExit("cases.json is not byte-identical to the generator output")
    doc = json.loads(committed)
    pinned = {}
    for fx in doc["fixtures"]:
        header = (ROOT / fx["file"]).read_bytes()[:352]
        pinned[fx["name"]] = header
        both(header, fx["pinnedPublicInputsHash"], fx["name"] + " pinned publicInputsHash")
        both(gen.keccak256(DOMAIN) + header, fx["headerHash"], fx["name"] + " headerHash")
        if cast_keccak(DOMAIN) != py_keccak(DOMAIN):
            raise SystemExit("domain tag hash differs")
    n = 0
    for c in doc["cases"]:
        h = bytearray(pinned[c["fixture"]])
        if c["word"] >= 0:
            w = c["word"]
            v = int.from_bytes(h[32 * w:32 * w + 32], "big") ^ int(c["xorMask"], 16)
            h[32 * w:32 * w + 32] = v.to_bytes(32, "big")
            if "0x" + h[32 * w:32 * w + 32].hex() != c["mutatedWord"]:
                raise SystemExit(c["id"] + ": mutatedWord does not match xorMask")
        both(bytes(h), c["mutatedPublicInputsHash"], c["id"])
        n += 1
    if n != doc["caseCount"]:
        raise SystemExit("caseCount mismatch")
    print(f"cases.json byte-identical; {n} case hashes and {2 * len(pinned)} fixture hashes agree on pure Python Keccak-256 and cast keccak")


if __name__ == "__main__":
    main()
