#!/usr/bin/env python3
"""Generate or replay the version-two quorum wire negative corpus.

Run with --out FILE to write the corpus, --check FILE to compare its bytes,
or --apply-case CASE_ID --base-bin FILE to print a JSON object with hex
statementHash, policyWord, and proofBytes. With no arguments, print the corpus.

Bases describe valid capacity-16 proofs supplied by the caller. Their offsets
are absolute byte indices. The end offset depends on the proof length and is
null in the corpus. Runtime hashes are null until verifier runtimes are pinned.

Operations run in order, and offsets refer to the current proof. Hex values
have a 0x prefix. The verifier arguments initially come from the original
statement. Argument operations override them using a literal or the current
prefix. Splice takes a copy of the source range before replacing the specified
destination range.

Rust errors describe the expected first rejection. Changes to absorbed values
typically invalidate the original grinding nonce before the OOD identities run.
The L2 statement-binding case supplies a coherent new statement and retains the
old proof. The public statement is also absorbed by L1b, whose grinding check
precedes L2 replay.
"""

import argparse
import json
import sys
from pathlib import Path

# Keccak-f[1600], using the same lane order as the header corpus generator.
_ROUND_CONSTANTS = (
    0x0000000000000001, 0x0000000000008082, 0x800000000000808A, 0x8000000080008000,
    0x000000000000808B, 0x0000000080000001, 0x8000000080008081, 0x8000000000008009,
    0x000000000000008A, 0x0000000000000088, 0x0000000080008009, 0x000000008000000A,
    0x000000008000808B, 0x800000000000008B, 0x8000000000008089, 0x8000000000008003,
    0x8000000000008002, 0x8000000000000080, 0x000000000000800A, 0x800000008000000A,
    0x8000000080008081, 0x8000000000008080, 0x0000000080000001, 0x8000000080008008,
)
_ROTATIONS = (
    (0, 36, 3, 41, 18),
    (1, 44, 10, 45, 2),
    (62, 6, 43, 15, 61),
    (28, 55, 25, 21, 56),
    (27, 20, 39, 8, 14),
)
_MASK64 = (1 << 64) - 1


def _rotate(value, bits):
    return ((value << bits) | (value >> (64 - bits))) & _MASK64


def _permute(lanes):
    for constant in _ROUND_CONSTANTS:
        parity = [
            column[0] ^ column[1] ^ column[2] ^ column[3] ^ column[4]
            for column in lanes
        ]
        rotated = [[0] * 5 for _ in range(5)]
        for x in range(5):
            delta = parity[(x - 1) % 5] ^ _rotate(parity[(x + 1) % 5], 1)
            for y in range(5):
                rotated[y][(2 * x + 3 * y) % 5] = _rotate(
                    lanes[x][y] ^ delta, _ROTATIONS[x][y]
                )
        for x in range(5):
            for y in range(5):
                lanes[x][y] = rotated[x][y] ^ (
                    ~rotated[(x + 1) % 5][y] & rotated[(x + 2) % 5][y]
                )
        lanes[0][0] ^= constant


def keccak256(data: bytes) -> bytes:
    rate = 136
    padded = bytearray(data)
    padding = rate - len(padded) % rate
    padded += b"\x01" + bytes(padding - 1)
    padded[-1] |= 0x80

    lanes = [[0] * 5 for _ in range(5)]
    for offset in range(0, len(padded), rate):
        for i in range(rate // 8):
            start = offset + 8 * i
            lanes[i % 5][i // 5] ^= int.from_bytes(padded[start:start + 8], "little")
        _permute(lanes)
    return b"".join(lanes[x][0].to_bytes(8, "little") for x in range(4))


def self_test():
    known_answers = (
        (b"", "c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470"),
        (b"abc", "4e03657aea45a94fc7d47ba826c8d667c0d1e6e33a64a036ec44f58fa12d6c45"),
        (b"a" * 200, "96ea54061def936c4be90b518992fdc6f12f535068a256229aca54267b4d084d"),
    )
    for message, digest in known_answers:
        if keccak256(message).hex() != digest:
            raise ValueError(f"Keccak-256 self-test failed for {len(message)} bytes")
    if keccak256(b"glaux.quorum.stark.zk.v1") != PROGRAM_ID:
        raise ValueError("Keccak-256 self-test failed for the quorum program ID")


PROGRAM_ID = bytes.fromhex("bbbd2665219018f248fb1c9f4dada14c3af0b44de983362fd56beb883735ed56")
ROTATE_TAG = bytes.fromhex("bd75aa47e101fd4e9cdd95144319e40f4e7a79481a9bc3e1727bccbb89dbe522")
GOLDILOCKS_MODULUS = bytes.fromhex("ffffffff00000001")
RUNTIME_NAMES = ("transcriptAndFri", "wrapBinding", "wrapAirEval", "recAirEval", "foldEval")

WORD_BYTES = 32
FIELD_BYTES = 8
CUBIC_BYTES = 3 * FIELD_BYTES
ROOT_BYTES = 48
DIGEST_OFFSET = ROOT_BYTES
POLICY_OFFSET = ROOT_BYTES + WORD_BYTES
STATEMENT_BYTES = POLICY_OFFSET + WORD_BYTES
TAG_OFFSET = STATEMENT_BYTES
PREIMAGE_OFFSET = TAG_OFFSET + 1
BASE_CAPACITY = 16
BASE_LAYOUTS = {
    "execute": (0, 14 * WORD_BYTES),
    "cancel": (1, 9 * WORD_BYTES),
    "rotate": (2, 13 * WORD_BYTES),
}
KIND_BY_TAG = {tag: kind for kind, (tag, _) in BASE_LAYOUTS.items()}

# Upper bound with all 17 queries opening distinct leaves and full sibling paths.
MAX_MULTIPROOF_BYTES = 17 * (
    5 * 32 + FIELD_BYTES * (70 + 27 + 3 * 24) + ROOT_BYTES * (24 + 24 + 21 + 18 + 15)
)


def section_offsets(kind, proof_length=None):
    """Return all section starts and the exclusive end for a given layout."""
    _, preimage_bytes = BASE_LAYOUTS[kind]
    sizes = (
        ("statement", STATEMENT_BYTES),
        ("tag", 1),
        ("preimage", preimage_bytes),
        ("l1b.roots", 7 * ROOT_BYTES),
        ("l1b.ood", 297 * CUBIC_BYTES),
        ("l1b.final", 65 * CUBIC_BYTES),
        ("l1b.nonce", 8),
        ("l2.roots", 2 * ROOT_BYTES),
        ("l2.ood", 123 * CUBIC_BYTES),
        ("l2.friRoots", 3 * ROOT_BYTES),
        ("l2.final", 65 * CUBIC_BYTES),
        ("l2.nonce", 8),
    )
    offsets = {}
    offset = 0
    for name, size in sizes:
        offsets[name] = offset
        offset += size
    if proof_length is not None and proof_length < offset:
        raise ValueError(f"{kind} base proof is shorter than its fixed header")
    offsets["l2.multiproof"] = offset
    offsets["end"] = proof_length
    return offsets


def _hex(data):
    return "0x" + data.hex()


def _unhex(value):
    if not value.startswith("0x"):
        raise ValueError("hex bytes must start with 0x")
    return bytes.fromhex(value[2:])


def _range(proof, offset, length):
    if offset < 0 or length < 0 or offset + length > len(proof):
        raise ValueError(f"byte range {offset}..{offset + length} is outside the proof")
    return slice(offset, offset + length)


def _literal_word(value):
    word = _unhex(value)
    if len(word) != WORD_BYTES:
        raise ValueError("argument literals must be 32 bytes")
    return word


def _statement_hash(proof):
    prefix = _range(proof, 0, STATEMENT_BYTES)
    return keccak256(PROGRAM_ID + proof[prefix])


def apply_ops(base, ops):
    """Return (statement hash, policy word, proof bytes) after replaying ops."""
    statement_hash = _statement_hash(base)
    policy_word = bytes(base[POLICY_OFFSET:STATEMENT_BYTES])
    proof = bytearray(base)
    for operation in ops:
        match operation["op"]:
            case "flip":
                offset, mask = operation["offset"], operation["mask"]
                proof[_range(proof, offset, 1).start] ^= mask
            case "set":
                data = _unhex(operation["hex"])
                proof[_range(proof, operation["offset"], len(data))] = data
            case "truncate":
                del proof[_range(proof, 0, operation["length"]).stop:]
            case "append":
                count = operation.get("repeat", 1)
                if count < 0:
                    raise ValueError("append repeat must be nonnegative")
                proof.extend(_unhex(operation["hex"]) * count)
            case "splice":
                source = _range(proof, operation["source"], operation["length"])
                target = _range(proof, operation["offset"], operation["delete"])
                proof[target] = proof[source]
            case "rehashPreimage":
                kind = KIND_BY_TAG.get(proof[_range(proof, TAG_OFFSET, 1).start])
                if kind is None:
                    raise ValueError("cannot rehash a preimage with an unknown wire tag")
                _, length = BASE_LAYOUTS[kind]
                preimage = proof[_range(proof, PREIMAGE_OFFSET, length)]
                proof[DIGEST_OFFSET:POLICY_OFFSET] = keccak256(preimage)
            case "argStatementHash":
                value = operation["value"]
                statement_hash = _statement_hash(proof) if value == "recompute" else _literal_word(value)
            case "argPolicyWord":
                value = operation["value"]
                if value == "fromPrefix":
                    policy_word = bytes(proof[_range(proof, POLICY_OFFSET, WORD_BYTES)])
                else:
                    policy_word = _literal_word(value)
            case _:
                raise ValueError(f"unknown operation {operation['op']!r}")
    return statement_hash, policy_word, bytes(proof)


def apply_case(case, base):
    kind = case["base"]
    tag, _ = BASE_LAYOUTS[kind]
    if (len(base) < PREIMAGE_OFFSET
            or base[TAG_OFFSET] != tag
            or base[POLICY_OFFSET + 3] != BASE_CAPACITY):
        raise ValueError(f"case {case['id']} needs a capacity-{BASE_CAPACITY} {kind} proof")
    section_offsets(kind, len(base))
    return apply_ops(base, case["ops"])


def _flip(offset, mask=1):
    return {"op": "flip", "offset": offset, "mask": mask}


def _set(offset, data):
    return {"op": "set", "offset": offset, "hex": _hex(data)}


def _flip_field(offset):
    # Changing the low byte guarantees a mutation. Clearing the high byte
    # keeps the result canonical even when the input limb is P - 1.
    return _flip(offset + FIELD_BYTES - 1), _set(offset, b"\x00")


def _change_epoch(policy_offset):
    start = policy_offset + 12
    # The first two epoch bytes will differ, so the new epoch cannot be zero.
    return (
        {"op": "splice", "offset": start + 1, "delete": 1, "source": start, "length": 1},
        _flip(start, 0x80),
    )


def _cases(kind):
    offsets = section_offsets(kind)
    preimage, l1_ood = offsets["preimage"], offsets["l1b.ood"]
    preimage_policy = preimage + 6 * WORD_BYTES
    new_policy = preimage + 10 * WORD_BYTES
    rehash = {"op": "rehashPreimage"}
    recompute = {"op": "argStatementHash", "value": "recompute"}
    policy_from_prefix = {"op": "argPolicyWord", "value": "fromPrefix"}
    zero_word = _hex(bytes(WORD_BYTES))
    cases = []

    def add(category, rust, layer, *ops, cheap=False, suffix=""):
        expect = {"solidity": "reject", "rust": rust, "layer": layer}
        if cheap:
            expect["maxGas"] = 60_000
        cases.append({
            "id": f"{kind}/{category}{suffix}",
            "class": category,
            "base": kind,
            "ops": list(ops),
            "expect": expect,
        })

    add("wire.empty", "Shape", "wire", {"op": "truncate", "length": 0}, cheap=True)
    add("wire.short-prefix", "Shape", "wire",
        {"op": "truncate", "length": STATEMENT_BYTES}, cheap=True)
    add("wire.unknown-tag", "Tag", "wire", _set(TAG_OFFSET, b"\xff"), cheap=True)
    add("wire.truncated", "Shape", "wire",
        {"op": "truncate", "length": offsets["l2.multiproof"] - 1}, cheap=True)
    add("wire.trailing-byte", "Multiproof", "l2", {"op": "append", "hex": "0x00"})
    add("wire.oversized", "Multiproof", "l2",
        {"op": "append", "hex": "0x00", "repeat": MAX_MULTIPROOF_BYTES + 1})
    add("wire.noncanonical-l1b", "Canonical", "l1b", _set(l1_ood, GOLDILOCKS_MODULUS))
    add("wire.noncanonical-l2", "Canonical", "l2", _set(offsets["l2.ood"], GOLDILOCKS_MODULUS))
    add("wire.unused-fri-root", "UnusedRoot", "l1b",
        _set(l1_ood - ROOT_BYTES, (1).to_bytes(FIELD_BYTES, "big")))

    add("statement.hash-arg", "Statement", "statement",
        {"op": "argStatementHash", "value": zero_word}, cheap=True)
    add("statement.prefix-mutated", "Statement", "statement", _flip(0), cheap=True)
    add("statement.rehashed-stale-proof", "Grinding", "l1b",
        *_flip_field(0), *_flip_field(preimage + 4 * WORD_BYTES), rehash, recompute)

    add("policy.arg-mismatch", "Policy", "policy",
        {"op": "argPolicyWord", "value": zero_word}, cheap=True)
    add("policy.field-invalid", "Policy", "policy",
        _set(POLICY_OFFSET + 20, b"\x01"), _set(preimage_policy + 20, b"\x01"),
        rehash, recompute, policy_from_prefix, cheap=True)
    # _change_epoch produces unequal leading bytes, hence an epoch below uint64.max.
    advance = [_set(new_policy + 12, b"\xff" * 8)] if kind == "rotate" else []
    add("policy.alternate-valid-stale", "Grinding", "l1b",
        *_change_epoch(POLICY_OFFSET), *_change_epoch(preimage_policy),
        *advance, rehash, recompute, policy_from_prefix)
    add("policy.capacity-geometry", "Grinding", "l1b",
        _set(POLICY_OFFSET + 3, b"\x40"), _set(preimage_policy + 3, b"\x40"),
        rehash, recompute, policy_from_prefix)
    add("policy.capacity-geometry", "Capacity", "policy",
        _set(POLICY_OFFSET + 3, b"\x20"), _set(preimage_policy + 3, b"\x20"), rehash,
        recompute, policy_from_prefix, cheap=True, suffix="-unsupported")

    add("preimage.tag", "Preimage", "preimage",
        {"op": "splice", "offset": preimage, "delete": WORD_BYTES,
         "source": preimage + 3 * WORD_BYTES, "length": WORD_BYTES}, rehash, recompute, cheap=True)
    if kind == "rotate":
        def reject(category, *ops, suffix=""):
            add(category, "Preimage", "preimage", *ops, rehash, recompute, cheap=True, suffix=suffix)

        for domain in ("action", "cancel"):
            tag = keccak256(f"glaux.quorum.{domain}.v1".encode())
            reject("preimage.cross-tag", _set(preimage, tag), suffix=f"-{domain}")
        root = preimage + 8 * WORD_BYTES
        reject("rotate.zero-root", _set(root, bytes(ROOT_BYTES)))
        reject("rotate.dirty-width", _set(root + ROOT_BYTES, b"\x01"), suffix="-root")
        for limb in range(6):
            reject("rotate.noncanonical-root", _set(root + limb * FIELD_BYTES, GOLDILOCKS_MODULUS),
                   suffix=f"-{limb}")
        reject("rotate.invalid-policy", _set(new_policy + 20, b"\x01"))
        reject("rotate.nonincreasing-epoch", {
            "op": "splice", "offset": new_policy + 12, "delete": 8,
            "source": POLICY_OFFSET + 12, "length": 8,
        })
        reject("rotate.reversed-window", _set(preimage + 11 * WORD_BYTES, (1).to_bytes(32, "big")),
               _set(preimage + 12 * WORD_BYTES, bytes(WORD_BYTES)))
        for index, field in ((7, "nonce"), (11, "valid-after"), (12, "valid-until")):
            reject("rotate.dirty-width", _set(preimage + index * WORD_BYTES + 23, b"\x01"),
                   suffix=f"-{field}")
    else:
        add("preimage.cross-tag", "Preimage", "preimage",
            _set(preimage, ROTATE_TAG), rehash, recompute, cheap=True, suffix="-rotate")
    add("preimage.dirty-width", "Preimage", "preimage", _set(preimage + 2 * WORD_BYTES, b"\x01"),
        rehash, recompute, cheap=True)
    add("preimage.program", "Preimage", "preimage",
        _flip(preimage + 3 * WORD_BYTES), rehash, recompute, cheap=True)
    add("preimage.root", "Preimage", "preimage",
        _flip(preimage + 4 * WORD_BYTES), rehash, recompute, cheap=True)
    add("preimage.dirty-width", "Preimage", "preimage",
        _set(preimage + 4 * WORD_BYTES + ROOT_BYTES, b"\x01"), rehash, recompute, cheap=True, suffix="-root")
    for limb in range(6):
        offset = limb * FIELD_BYTES
        add("preimage.root", "Preimage", "preimage", _set(offset, GOLDILOCKS_MODULUS),
            _set(preimage + 4 * WORD_BYTES + offset, GOLDILOCKS_MODULUS),
            rehash, recompute, cheap=True, suffix=f"-noncanonical-{limb}")
    add("preimage.policy", "Preimage", "preimage",
        _flip(preimage_policy), rehash, recompute, cheap=True)
    add("preimage.digest", "Preimage", "preimage", _flip(DIGEST_OFFSET), recompute, cheap=True)
    add("preimage.field-rehashed-stale", "Grinding", "l1b",
        _flip(preimage + 7 * WORD_BYTES + 31), rehash, recompute)
    if kind == "execute":
        add("preimage.modexp-target", "ModexpTarget", "preimage",
            _set(preimage + 8 * WORD_BYTES, (5).to_bytes(WORD_BYTES, "big")),
            rehash, recompute, cheap=True)

    add("l2.salt", "Multiproof", "l2", _flip(offsets["l2.multiproof"]))
    for layer, last_chunk in (("l1b", 258), ("l2", 77)):
        add(layer + ".u7", "Grinding", layer,
            *_flip_field(offsets[layer + ".ood"] + last_chunk * CUBIC_BYTES))
        add(layer + ".c64", "Grinding", layer,
            *_flip_field(offsets[layer + ".final"] + 64 * CUBIC_BYTES))
    add("l1b.root", "Grinding", "l1b", *_flip_field(offsets["l1b.roots"]))
    add("l1b.final", "Grinding", "l1b", *_flip_field(offsets["l1b.final"]))
    add("l1b.grinding", "Grinding", "l1b", _flip(offsets["l1b.nonce"] + 7))
    add("ood.l1b-base", "Grinding", "l1b", *_flip_field(l1_ood))
    # Column 177 is the first quorum extension column of the L1b main trace.
    add("ood.l1b-quorum", "Grinding", "l1b", *_flip_field(l1_ood + 177 * CUBIC_BYTES))
    add("ood.l2", "Grinding", "l2", *_flip_field(offsets["l2.ood"]))
    add("l2.root", "Grinding", "l2", _flip(offsets["l2.roots"]))
    add("l2.fri-root", "Grinding", "l2", _flip(offsets["l2.friRoots"]))
    add("l2.final", "Grinding", "l2", *_flip_field(offsets["l2.final"]))
    add("l2.grinding", "Grinding", "l2", _flip(offsets["l2.nonce"] + 7))
    add("l2.statement-binding", "Grinding", "l1b",
        _flip(preimage + 2 * WORD_BYTES + 31), rehash, recompute)
    return cases


def build_corpus():
    return {
        "version": 2,
        "programId": _hex(PROGRAM_ID),
        "runtimeHashes": dict.fromkeys(RUNTIME_NAMES),
        "bases": {
            kind: {
                "tag": tag,
                "capacity": BASE_CAPACITY,
                "preimageBytes": length,
                "offsets": section_offsets(kind),
            }
            for kind, (tag, length) in BASE_LAYOUTS.items()
        },
        "cases": [case for kind in BASE_LAYOUTS for case in _cases(kind)],
    }


def _json_bytes(value):
    return (json.dumps(value, indent=2) + "\n").encode("utf-8")


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n", 1)[0])
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--out", type=Path, metavar="FILE", help="write the corpus")
    mode.add_argument("--check", type=Path, metavar="FILE", help="compare against the corpus")
    mode.add_argument("--apply-case", metavar="CASE_ID", help="replay one case as JSON")
    parser.add_argument("--base-bin", type=Path, metavar="FILE", help="base proof for replay")
    args = parser.parse_args(argv)
    if (args.apply_case is None) != (args.base_bin is None):
        parser.error("--apply-case and --base-bin must be used together")

    try:
        self_test()
        corpus = build_corpus()
        if args.apply_case is not None:
            case = next((case for case in corpus["cases"] if case["id"] == args.apply_case), None)
            if case is None:
                raise ValueError(f"unknown case {args.apply_case!r}")
            statement_hash, policy_word, proof = apply_case(case, args.base_bin.read_bytes())
            output = {"statementHash": _hex(statement_hash), "policyWord": _hex(policy_word),
                      "proofBytes": _hex(proof)}
            sys.stdout.buffer.write(_json_bytes(output))
        else:
            encoded = _json_bytes(corpus)
            if args.check is not None:
                if args.check.read_bytes() != encoded:
                    raise ValueError(f"{args.check} differs from generator output")
            elif args.out is not None:
                args.out.write_bytes(encoded)
            else:
                sys.stdout.buffer.write(encoded)
    except (OSError, ValueError) as error:
        parser.exit(1, f"{parser.prog}: {error}\n")


if __name__ == "__main__":
    main()
