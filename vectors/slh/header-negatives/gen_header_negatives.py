#!/usr/bin/env python3
"""Deterministic negative corpus for the 352-byte SLH batch header.

Reads the pinned fixtures vectors/slh/n{5,16,64,128}.bin, applies one mutation per
case to the ABI-encoded BatchHeader prefix (proof[:352]) and writes cases.json.
No randomness, no third-party packages: Keccak-256 is implemented below in pure
Python and self-tested against known answers before any output is produced.

Usage (from the repository root or anywhere):
    python3 vectors/slh/header-negatives/gen_header_negatives.py          # write cases.json
    python3 vectors/slh/header-negatives/gen_header_negatives.py --check  # byte-compare only
"""

import json
import pathlib
import sys

HERE = pathlib.Path(__file__).resolve().parent
SLH = HERE.parent
OUT = HERE / "cases.json"

# ---------------------------------------------------------------- Keccak-256 (pure Python)

_RC = [
    0x0000000000000001, 0x0000000000008082, 0x800000000000808A, 0x8000000080008000,
    0x000000000000808B, 0x0000000080000001, 0x8000000080008081, 0x8000000000008009,
    0x000000000000008A, 0x0000000000000088, 0x0000000080008009, 0x000000008000000A,
    0x000000008000808B, 0x800000000000008B, 0x8000000000008089, 0x8000000000008003,
    0x8000000000008002, 0x8000000000000080, 0x000000000000800A, 0x800000008000000A,
    0x8000000080008081, 0x8000000000008080, 0x0000000080000001, 0x8000000080008008,
]
_ROT = [
    [0, 36, 3, 41, 18],
    [1, 44, 10, 45, 2],
    [62, 6, 43, 15, 61],
    [28, 55, 25, 21, 56],
    [27, 20, 39, 8, 14],
]
_M64 = (1 << 64) - 1


def _rol(v, n):
    return ((v << n) | (v >> (64 - n))) & _M64 if n else v


def _keccak_f(a):
    # a[x][y], 5x5 lanes of 64 bits.
    for rc in _RC:
        c = [a[x][0] ^ a[x][1] ^ a[x][2] ^ a[x][3] ^ a[x][4] for x in range(5)]
        d = [c[(x - 1) % 5] ^ _rol(c[(x + 1) % 5], 1) for x in range(5)]
        a = [[a[x][y] ^ d[x] for y in range(5)] for x in range(5)]
        b = [[0] * 5 for _ in range(5)]
        for x in range(5):
            for y in range(5):
                b[y][(2 * x + 3 * y) % 5] = _rol(a[x][y], _ROT[x][y])
        a = [[b[x][y] ^ ((~b[(x + 1) % 5][y]) & b[(x + 2) % 5][y]) for y in range(5)] for x in range(5)]
        a[0][0] ^= rc
    return a


def keccak256(data: bytes) -> bytes:
    rate = 136
    msg = bytearray(data)
    # Original Keccak padding (0x01), not SHA3 (0x06).
    pad = rate - (len(msg) % rate)
    msg += b"\x01" + b"\x00" * (pad - 1)
    msg[-1] |= 0x80
    a = [[0] * 5 for _ in range(5)]
    for off in range(0, len(msg), rate):
        block = msg[off:off + rate]
        for i in range(rate // 8):
            x, y = i % 5, i // 5
            a[x][y] ^= int.from_bytes(block[8 * i:8 * i + 8], "little")
        a = _keccak_f(a)
    out = b""
    for i in range(4):
        out += a[i % 5][i // 5].to_bytes(8, "little")
    return out


def _self_test():
    kat = {
        b"": "c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470",
        b"abc": "4e03657aea45a94fc7d47ba826c8d667c0d1e6e33a64a036ec44f58fa12d6c45",
        # Multi-block input (200 bytes > one 136-byte rate block).
        b"a" * 200: "96ea54061def936c4be90b518992fdc6f12f535068a256229aca54267b4d084d",
    }
    for msg, want in kat.items():
        got = keccak256(msg).hex()
        if want is not None and got != want:
            raise SystemExit(f"keccak self-test failed for {msg[:8]!r}: {got}")
    # Constants pinned in the Solidity sources.
    if "0x" + keccak256(b"glaux.slh.sha2_128s.stark.v1.scheme1").hex() != PROGRAM_ID:
        raise SystemExit("keccak self-test failed: SLH_PROGRAM_ID")


# ---------------------------------------------------------------- Header model (v0.3.0)

PROGRAM_ID = "0x8051004fae53fb3d5b18eeb0251e0c29724a3e9809743656ef1a5263ee0e85db"
FIXTURES = ["n5", "n16", "n64", "n128"]

# StarkBatchAggregatorSlh.BatchHeader, ABI word order. bits = value width, None for bytes32.
WORDS = [
    ("version", 32),
    ("chainId", 64),
    ("entryPoint", 160),
    ("aggregator", 160),
    ("batchSeq", 64),
    ("prevHeaderHash", None),
    ("opCount", 32),
    ("merkleBatchRoot", None),
    ("validUntil", 48),
    ("programId", None),
    ("daCommitment", None),
]
SOL_TYPE = {32: "uint32", 48: "uint48", 64: "uint64", 160: "address", None: "bytes32"}

# One bit flip per word: bit 1 (0x02) of the low byte, as in upstream testRecomputedHeaderHash.
FLIP_MASK = 1 << 1

HEADER_VERSION = 2
MAX_BATCH_SIZE = 128
MAX_BATCH_TTL = 7 * 24 * 3600
# The test warps to validUntil - 1 day of the pinned header before submitBatch.
WARP_BEFORE_EXPIRY = 24 * 3600


def selector(sig: str) -> str:
    return "0x" + keccak256(sig.encode()).hex()[:8]


SEL_INVALID_HEADER = selector("InvalidHeader(uint8)")
SEL_INVALID_BATCH_PROOF = selector("InvalidBatchProof()")


def word(header: bytes, i: int) -> int:
    return int.from_bytes(header[32 * i:32 * i + 32], "big")


def hex32(v: int) -> str:
    return "0x" + v.to_bytes(32, "big").hex()


def expected_submit(pinned: bytes, mutated: bytes):
    """Model of StarkBatchAggregatorSlh.submitBatch on a deployment matching the pinned header.

    Returns (error, revertData). Mirrors _checkHeader order, then the verifier binding.
    """
    vals = [word(mutated, i) for i in range(11)]
    for i, (_, bits) in enumerate(WORDS):
        if bits is not None and vals[i] >> bits:
            # Calldata struct member access runs the ABI validator: revert with no data.
            return "abi validator (empty revert data)", "0x"
    ref = [word(pinned, i) for i in range(11)]
    now = ref[8] - WARP_BEFORE_EXPIRY

    def header_err(field):
        return f"InvalidHeader({field})", SEL_INVALID_HEADER + field.to_bytes(32, "big").hex()

    if vals[0] != HEADER_VERSION:
        return header_err(1)
    if vals[1] != ref[1]:
        return header_err(2)
    if vals[2] != ref[2]:
        return header_err(3)
    if vals[3] != ref[3]:
        return header_err(4)
    if vals[9] != int(PROGRAM_ID, 16):
        return header_err(5)
    if vals[4] == 0:
        return header_err(6)
    if vals[6] == 0 or vals[6] > MAX_BATCH_SIZE:
        return header_err(8)
    if vals[7] == 0:
        return header_err(9)
    if vals[8] <= now or vals[8] > now + MAX_BATCH_TTL:
        return header_err(10)
    if mutated == pinned:
        return None, None
    # Every remaining mutation changes publicInputsHash, so the proof no longer binds it.
    return "InvalidBatchProof()", SEL_INVALID_BATCH_PROOF


def mutations():
    yield {"id": "control", "word": None, "mutation": "none", "mask": 0}
    for i, (name, _) in enumerate(WORDS):
        yield {"id": f"{name}-flip", "word": i, "mutation": "xor bit 1 (0x02) of the low byte", "mask": FLIP_MASK}
    for i, (name, bits) in enumerate(WORDS):
        if bits is None:
            continue
        yield {"id": f"{name}-dirty-low", "word": i,
               "mutation": f"set bit {bits}, the lowest bit above the {SOL_TYPE[bits]} width", "mask": 1 << bits}
        yield {"id": f"{name}-dirty-top", "word": i,
               "mutation": f"set bit 255 above the {SOL_TYPE[bits]} width", "mask": 1 << 255}


def build() -> bytes:
    _self_test()
    fixtures = []
    cases = []
    for fx in FIXTURES:
        proof = (SLH / f"{fx}.bin").read_bytes()
        pinned = proof[:352]
        pinned_hash = keccak256(pinned)
        fixtures.append({
            "name": fx,
            "file": f"vectors/slh/{fx}.bin",
            "proofBytes": len(proof),
            "opCount": word(pinned, 6),
            "pinnedPublicInputsHash": "0x" + pinned_hash.hex(),
            "headerHash": "0x" + keccak256(keccak256(b"glaux.stark.header.v1") + pinned).hex(),
        })
        for m in mutations():
            mutated = bytearray(pinned)
            if m["word"] is not None:
                v = word(pinned, m["word"]) ^ m["mask"]
                mutated[32 * m["word"]:32 * m["word"] + 32] = v.to_bytes(32, "big")
            mutated = bytes(mutated)
            mutated_hash = keccak256(mutated)
            control = m["word"] is None
            if control != (mutated_hash == pinned_hash):
                raise SystemExit(f"{fx} {m['id']}: publicInputsHash does not move with the header")
            err, data = expected_submit(pinned, mutated)
            if control != (err is None):
                raise SystemExit(f"{fx} {m['id']}: control model mismatch")
            w = m["word"]
            cases.append({
                "id": f"{fx}/{m['id']}",
                "fixture": fx,
                "word": -1 if control else w,
                "field": "none" if control else WORDS[w][0],
                "type": "none" if control else SOL_TYPE[WORDS[w][1]],
                "byteOffset": -1 if control else 32 * w,
                "mutation": m["mutation"],
                "xorMask": hex32(m["mask"]),
                "mutatedWord": hex32(0) if control else "0x" + mutated[32 * w:32 * w + 32].hex(),
                "mutatedPublicInputsHash": "0x" + mutated_hash.hex(),
                "verifyProof": {"accepts": control},
                "submitBatch": {
                    "reverts": not control,
                    "error": err or "none",
                    "selector": (data[:10] if data and len(data) >= 10 else "0x"),
                    "revertData": data or "0x",
                },
            })
    doc = {
        "description": "Negative corpus for the 352-byte StarkBatchAggregatorSlh.BatchHeader prefix of the pinned SLH proofs. "
                       "Each case applies xorMask to one ABI word of proof[:352]; the same bytes are used as the submitBatch "
                       "header argument. Generated by gen_header_negatives.py, do not edit by hand.",
        "upstream": "glaux-eth/pq-stark-prover v0.3.0",
        "publicInputsHash": "keccak256(abi.encode(header)) == keccak256(proof[:352]); programId is header word 9",
        "submitBatchContext": "aggregator etched at the pinned header.aggregator, chainId and entryPoint from the pinned header, "
                              "block.timestamp = pinned validUntil - 86400",
        "verifyProofArgs": "verifyProof(keccak256(mutated proof[:352]), mutated proof)",
        "words": [{"index": i, "field": n, "type": SOL_TYPE[b]} for i, (n, b) in enumerate(WORDS)],
        "fixtures": fixtures,
        "caseCount": len(cases),
        "cases": cases,
    }
    return (json.dumps(doc, indent=2) + "\n").encode()


def main():
    out = build()
    if "--check" in sys.argv[1:]:
        if OUT.read_bytes() != out:
            raise SystemExit("cases.json differs from generator output")
        print(f"cases.json up to date ({len(out)} bytes)")
        return
    OUT.write_bytes(out)
    print(f"wrote {OUT.name} ({len(out)} bytes)")


if __name__ == "__main__":
    main()
