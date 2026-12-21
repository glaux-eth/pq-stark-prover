"""Tests for corpus generation and wire mutation replay."""

import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

import gen_wire_negatives as gen

REQUIRED_CLASSES = {
    "wire.empty", "wire.short-prefix", "wire.unknown-tag", "wire.truncated",
    "wire.trailing-byte", "wire.oversized", "wire.noncanonical-l1b", "wire.noncanonical-l2",
    "wire.unused-fri-root", "statement.hash-arg", "statement.prefix-mutated",
    "statement.rehashed-stale-proof", "policy.arg-mismatch", "policy.field-invalid",
    "policy.alternate-valid-stale", "policy.capacity-geometry", "preimage.tag",
    "preimage.cross-tag", "preimage.dirty-width", "preimage.program", "preimage.root",
    "rotate.zero-root", "rotate.noncanonical-root", "rotate.invalid-policy",
    "rotate.nonincreasing-epoch", "rotate.reversed-window", "rotate.dirty-width",
    "preimage.policy", "preimage.digest", "preimage.field-rehashed-stale",
    "preimage.modexp-target", "l1b.root", "l1b.final", "l1b.grinding", "ood.l1b-base",
    "ood.l1b-quorum", "ood.l2", "l2.root", "l2.fri-root", "l2.final", "l2.grinding",
    "l2.statement-binding", "l2.salt", "l1b.c64", "l2.c64", "l1b.u7", "l2.u7",
}
WIRE_ERRORS = {
    "Shape", "Tag", "Statement", "Policy", "Preimage", "ModexpTarget",
    "Canonical", "UnusedRoot", "Grinding", "Transcript", "Multiproof", "Fri", "OodL1b",
    "OodL2", "Capacity",
}
OPS = {
    "flip", "set", "truncate", "append", "splice", "rehashPreimage",
    "argStatementHash", "argPolicyWord",
}

SCRIPT = Path(gen.__file__).resolve()
POLICY = bytes.fromhex("0100071000000000000000010000000000000001" + "00" * 12)


def synthetic_base(kind):
    execute = kind == "execute"
    root = bytes(range(48))
    domain = f"glaux.quorum.{'action' if execute else kind}.v1".encode()
    words = [
        gen.keccak256(domain),
        (1).to_bytes(32, "big"),
        (0x11).to_bytes(32, "big"),
        gen.PROGRAM_ID,
        root + bytes(16),
        POLICY,
        (1).to_bytes(32, "big"),
    ]
    if execute:
        words.extend([(0x22).to_bytes(32, "big"), *([bytes(32)] * 4)])
    elif kind == "rotate":
        successor = POLICY[:12] + (2).to_bytes(8, "big") + POLICY[20:]
        words.extend([bytes([7]) * 32, bytes(32), successor, (1).to_bytes(32, "big")])
    words.append((2).to_bytes(32, "big"))
    preimage = b"".join(words)
    return (
        root + gen.keccak256(preimage) + POLICY + bytes([gen.BASE_LAYOUTS[kind][0]])
        + preimage + bytes(9_032 + 4_760) + b"\x91\x82\x73\x64"
    )


def statement_hash(proof):
    return gen.keccak256(gen.PROGRAM_ID + proof[:112])


class KeccakTests(unittest.TestCase):
    def test_known_answers(self):
        vectors = {
            b"": "c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470",
            b"abc": "4e03657aea45a94fc7d47ba826c8d667c0d1e6e33a64a036ec44f58fa12d6c45",
            b"a" * 200: "96ea54061def936c4be90b518992fdc6f12f535068a256229aca54267b4d084d",
        }
        for data, digest in vectors.items():
            with self.subTest(length=len(data)):
                self.assertEqual(gen.keccak256(data), bytes.fromhex(digest))
        gen.self_test()


class CorpusTests(unittest.TestCase):
    def test_layouts(self):
        sections = (
            "statement", "tag", "preimage", "l1b.roots", "l1b.ood", "l1b.final",
            "l1b.nonce", "l2.roots", "l2.ood", "l2.friRoots", "l2.final", "l2.nonce",
            "l2.multiproof", "end",
        )
        for kind, starts in (
            ("execute", (0, 112, 113, 561, 897, 8025, 9585, 9593, 9689, 12641, 12785, 14345, 14353)),
            ("cancel", (0, 112, 113, 401, 737, 7865, 9425, 9433, 9529, 12481, 12625, 14185, 14193)),
            ("rotate", (0, 112, 113, 529, 865, 7993, 9553, 9561, 9657, 12609, 12753, 14313, 14321)),
        ):
            with self.subTest(kind=kind):
                length = len(synthetic_base(kind))
                self.assertEqual(gen.section_offsets(kind), dict(zip(sections, (*starts, None))))
                self.assertEqual(gen.section_offsets(kind, length)["end"], starts[-1] + 4)
                with self.assertRaises(ValueError):
                    gen.section_offsets(kind, starts[-1] - 1)

    def test_corpus_schema(self):
        corpus = gen.build_corpus()
        self.assertEqual(set(corpus), {"version", "programId", "runtimeHashes", "bases", "cases"})
        self.assertEqual(corpus["version"], 2)
        self.assertEqual(corpus["programId"],
                         "0xbbbd2665219018f248fb1c9f4dada14c3af0b44de983362fd56beb883735ed56")
        self.assertEqual(corpus["runtimeHashes"], dict.fromkeys(
            ("transcriptAndFri", "wrapBinding", "wrapAirEval", "recAirEval", "foldEval")
        ))
        bases = corpus["bases"]
        self.assertEqual(set(bases), {"execute", "cancel", "rotate"})
        for kind, tag, length in (("execute", 0, 448), ("cancel", 1, 288), ("rotate", 2, 416)):
            self.assertEqual(bases[kind], {
                "tag": tag, "capacity": 16, "preimageBytes": length,
                "offsets": gen.section_offsets(kind),
            })

        cases = corpus["cases"]
        self.assertEqual(len(REQUIRED_CLASSES), 47)
        self.assertEqual({case["class"] for case in cases}, REQUIRED_CLASSES)
        self.assertEqual(len(cases), len({case["id"] for case in cases}))
        self.assertEqual({op["op"] for case in cases for op in case["ops"]}, OPS)
        for case in cases:
            with self.subTest(case=case["id"]):
                self.assertEqual(set(case), {"id", "class", "base", "ops", "expect"})
                self.assertIn(case["base"], bases)
                self.assertTrue(case["id"].startswith(f"{case['base']}/{case['class']}"))
                self.assertIsInstance(case["ops"], list)
                self.assertTrue(case["ops"])
                expect = case["expect"]
                self.assertEqual(expect["solidity"], "reject")
                self.assertIn(expect["rust"], WIRE_ERRORS)
                self.assertIn(expect["layer"], {"wire", "statement", "policy", "preimage", "l1b", "l2"})
                self.assertLessEqual(set(expect), {"solidity", "rust", "layer", "maxGas", "controller"})
                if "maxGas" in expect:
                    self.assertIsInstance(expect["maxGas"], int)
                    self.assertGreater(expect["maxGas"], 0)
                    self.assertLessEqual(expect["maxGas"], 60_000)
                    self.assertIn(expect["layer"], {"wire", "statement", "policy", "preimage"})
                if "controller" in expect:
                    self.assertIsInstance(expect["controller"], str)
        self.assertEqual(gen.build_corpus(), corpus)

    def test_every_case_replays(self):
        bases = {kind: synthetic_base(kind) for kind in gen.BASE_LAYOUTS}
        for case in gen.build_corpus()["cases"]:
            with self.subTest(case=case["id"]):
                base = bases[case["base"]]
                result = gen.apply_case(case, base)
                self.assertNotEqual(result, (statement_hash(base), POLICY, base))
                self.assertEqual(result, gen.apply_case(case, base))
                self.assertEqual(len(result[0]), 32)
                self.assertEqual(len(result[1]), 32)

    def test_rotation_mutations_rebind_only_the_intended_fields(self):
        base = synthetic_base("rotate")
        changes = {
            "preimage.cross-tag-action": (113, gen.keccak256(b"glaux.quorum.action.v1")),
            "preimage.cross-tag-cancel": (113, gen.keccak256(b"glaux.quorum.cancel.v1")),
            "rotate.zero-root": (369, bytes(48)),
            "rotate.dirty-width-root": (417, b"\x01"),
            "rotate.invalid-policy": (453, b"\x01"),
            "rotate.nonincreasing-epoch": (445, POLICY[12:20]),
            "rotate.reversed-window": (465, (1).to_bytes(32, "big") + bytes(32)),
            "rotate.dirty-width-nonce": (360, b"\x01"),
            "rotate.dirty-width-valid-after": (488, b"\x01"),
            "rotate.dirty-width-valid-until": (520, b"\x01"),
        }
        for i in range(6):
            changes[f"rotate.noncanonical-root-{i}"] = (369 + 8 * i, gen.GOLDILOCKS_MODULUS)
        cases = {case["id"]: case for case in gen.build_corpus()["cases"]}
        for name, (offset, data) in changes.items():
            with self.subTest(case=name):
                case = cases[f"rotate/{name}"]
                expected = bytearray(base)
                expected[offset:offset + len(data)] = data
                expected[48:80] = gen.keccak256(expected[113:529])
                self.assertEqual(gen.apply_case(case, base), (statement_hash(expected), POLICY, expected))
                self.assertEqual(case["expect"]["rust"], "Preimage")
        for kind, end in (("execute", 561), ("cancel", 401)):
            case = cases[f"{kind}/preimage.cross-tag-rotate"]
            digest, _, proof = gen.apply_case(case, synthetic_base(kind))
            self.assertEqual(proof[113:145], gen.keccak256(b"glaux.quorum.rotate.v1"))
            self.assertEqual(proof[48:80], gen.keccak256(proof[113:end]))
            self.assertEqual(digest, statement_hash(proof))

    def test_rotation_vector_matches_rust_and_solidity(self):
        # Same fields as sample(ROTATE) and testRotationWireVector.
        base = bytearray(synthetic_base("rotate"))
        base[:48] = base[241:289] = bytes([7]) * 48
        base[369:401] = (5).to_bytes(32, "big")
        base[433:437] = bytes.fromhex("01010740")
        base[441:445] = (3).to_bytes(4, "big")
        base[521:529] = bytes([255]) * 8
        digest, _, proof = gen.apply_ops(base, [
            {"op": "rehashPreimage"}, {"op": "argStatementHash", "value": "recompute"},
        ])
        self.assertEqual(proof[48:80].hex(),
                         "58bcca0b693054af71f81463ad23c0cf74fdb40409e76f8b11b62c306d7ac956")
        self.assertEqual(digest.hex(),
                         "28743215ab1bc95e7446eccf854c813e11e8b1d19938c4c58070c130c954b5a4")

    def test_coherent_rebindings_keep_stark_bytes(self):
        rebound = {
            "statement.rehashed-stale-proof", "policy.alternate-valid-stale",
            "preimage.field-rehashed-stale", "l2.statement-binding",
        }
        for case in gen.build_corpus()["cases"]:
            if case["class"] not in rebound:
                continue
            with self.subTest(case=case["id"]):
                base = synthetic_base(case["base"])
                end_preimage = gen.section_offsets(case["base"])["l1b.roots"]
                digest, policy, mutated = gen.apply_case(case, base)
                self.assertEqual(digest, statement_hash(mutated))
                self.assertNotEqual(digest, statement_hash(base))
                self.assertEqual(mutated[48:80], gen.keccak256(mutated[113:end_preimage]))
                self.assertEqual(mutated[:48], mutated[241:289])
                self.assertEqual(policy, mutated[80:112])
                self.assertEqual(policy, mutated[305:337])
                self.assertEqual(mutated[end_preimage:], base[end_preimage:])
                if case["base"] == "rotate":
                    self.assertGreater(mutated[445:453], policy[12:20])

    def test_alternate_policy_keeps_boundary_epoch_nonzero(self):
        case = next(case for case in gen.build_corpus()["cases"]
                    if case["id"] == "execute/policy.alternate-valid-stale")
        base = bytearray(synthetic_base("execute"))
        base[92:100] = base[317:325] = b"\x80" + bytes(7)
        base[48:80] = gen.keccak256(base[113:561])
        digest, policy, mutated = gen.apply_case(case, bytes(base))
        self.assertEqual(policy, POLICY[:12] + b"\x00\x80" + bytes(6) + POLICY[20:])
        self.assertEqual(mutated[305:337], policy)
        self.assertEqual(mutated[48:80], gen.keccak256(mutated[113:561]))
        self.assertEqual(digest, statement_hash(mutated))

    def test_canonical_mutations_keep_boundary_limb_canonical(self):
        cases = {case["id"]: case for case in gen.build_corpus()["cases"]}
        for category, offset in (
            ("l1b.root", 561), ("ood.l1b-base", 897), ("ood.l1b-quorum", 5145),
            ("l1b.final", 8025), ("ood.l2", 9689), ("l2.final", 12785),
        ):
            with self.subTest(category=category):
                base = bytearray(synthetic_base("execute"))
                base[offset:offset + 8] = bytes.fromhex("ffffffff00000000")
                digest, policy, mutated = gen.apply_case(cases[f"execute/{category}"], bytes(base))
                self.assertEqual(digest, statement_hash(base))
                self.assertEqual(policy, POLICY)
                self.assertEqual(mutated, base[:offset] + bytes.fromhex("00ffffff00000001")
                                 + base[offset + 8:])


class MutationTests(unittest.TestCase):
    def setUp(self):
        self.base = synthetic_base("execute")
        self.hash = statement_hash(self.base)

    def assert_replay(self, op, expected):
        self.assertEqual(gen.apply_ops(self.base, [op]), (self.hash, POLICY, expected))

    def test_flip(self):
        self.assert_replay({"op": "flip", "offset": 1, "mask": 0xA0},
                           b"\x00\xa1" + self.base[2:])

    def test_set(self):
        self.assert_replay({"op": "set", "offset": 2, "hex": "0xfefd"},
                           self.base[:2] + b"\xfe\xfd" + self.base[4:])

    def test_truncate(self):
        for length in (0, 3, 112, len(self.base)):
            with self.subTest(length=length):
                self.assert_replay({"op": "truncate", "length": length}, self.base[:length])

    def test_append(self):
        self.assert_replay({"op": "append", "hex": "0xfefd"}, self.base + b"\xfe\xfd")
        self.assert_replay({"op": "append", "hex": "0x12ff", "repeat": 3},
                           self.base + b"\x12\xff" * 3)

    def test_splice_uses_original_source_range_even_on_overlap(self):
        self.assert_replay(
            {"op": "splice", "offset": 1, "delete": 2, "source": 2, "length": 4},
            b"\x00\x02\x03\x04\x05" + self.base[3:],
        )

    def test_rehash_preimage(self):
        for kind, end in (("execute", 561), ("cancel", 401), ("rotate", 529)):
            with self.subTest(kind=kind):
                base = synthetic_base(kind)
                ops = [{"op": "set", "offset": end - 1, "hex": "0xff"}, {"op": "rehashPreimage"}]
                changed = base[:end - 1] + b"\xff" + base[end:]
                digest = gen.keccak256(changed[113:end])
                self.assertEqual(gen.apply_ops(base, ops), (
                    statement_hash(base), POLICY, changed[:48] + digest + changed[80:]
                ))

    def test_argument_operations_evaluate_current_prefix(self):
        ops = [
            {"op": "set", "offset": 80, "hex": "0x02"},
            {"op": "argStatementHash", "value": "recompute"},
            {"op": "argPolicyWord", "value": "fromPrefix"},
            {"op": "set", "offset": 80, "hex": "0x03"},
        ]
        intermediate = self.base[:80] + b"\x02" + self.base[81:]
        final = self.base[:80] + b"\x03" + self.base[81:]
        self.assertEqual(gen.apply_ops(self.base, ops),
                         (statement_hash(intermediate), intermediate[80:112], final))

    def test_argument_operations_accept_literals(self):
        ops = [
            {"op": "truncate", "length": 0},
            {"op": "argStatementHash", "value": "0x" + "87" * 32},
            {"op": "argPolicyWord", "value": "0x" + "fe" * 32},
        ]
        self.assertEqual(gen.apply_ops(self.base, ops), (b"\x87" * 32, b"\xfe" * 32, b""))

    def test_invalid_operation_ranges_and_arguments(self):
        for op in (
            {"op": "flip", "offset": -1, "mask": 1},
            {"op": "set", "offset": len(self.base), "hex": "0xff"},
            {"op": "truncate", "length": len(self.base) + 1},
            {"op": "splice", "offset": 0, "delete": 1, "source": len(self.base), "length": 1},
            {"op": "argStatementHash", "value": "0x00"},
        ):
            with self.subTest(op=op), self.assertRaises(ValueError):
                gen.apply_ops(self.base, [op])


class CliTests(unittest.TestCase):
    def setUp(self):
        # Keep test artifacts in the worktree on systems with a restricted /tmp.
        temporary = tempfile.TemporaryDirectory(dir=SCRIPT.parent)
        self.addCleanup(temporary.cleanup)
        self.directory = Path(temporary.name)

    def cli(self, *args):
        return subprocess.run([sys.executable, str(SCRIPT), *args],
                              check=False, capture_output=True)

    def test_out_and_check_detect_byte_drift(self):
        target = self.directory / "corpus.json"
        result = self.cli("--out", target)
        self.assertEqual(result.returncode, 0, result.stderr)
        data = target.read_bytes()
        self.assertEqual(json.loads(data), gen.build_corpus())
        self.assertEqual(self.cli().stdout, data)
        result = self.cli("--check", target)
        self.assertEqual(result.returncode, 0, result.stderr)
        target.write_bytes(data[:-1] + b" ")
        self.assertEqual(json.loads(target.read_bytes()), json.loads(data))
        result = self.cli("--check", target)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn(b"differs from generator output", result.stderr)
        self.assertEqual(target.read_bytes(), data[:-1] + b" ")

    def test_apply_case_json_contains_replay_tuple(self):
        target = self.directory / "base.bin"
        base = synthetic_base("cancel")
        target.write_bytes(base)
        result = self.cli("--apply-case", "cancel/wire.trailing-byte", "--base-bin", target)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(json.loads(result.stdout), {
            "statementHash": "0x" + statement_hash(base).hex(),
            "policyWord": "0x" + POLICY.hex(),
            "proofBytes": "0x" + (base + b"\x00").hex(),
        })
        result = self.cli("--apply-case", "execute/wire.trailing-byte", "--base-bin", target)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn(b"needs a capacity-16 execute proof", result.stderr)


if __name__ == "__main__":
    unittest.main()
