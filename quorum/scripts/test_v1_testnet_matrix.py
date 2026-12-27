"""Offline tests for the v1.0.0 testnet matrix harness. No network access."""

import gc
import io
import json
import re
import tempfile
import traceback
import unittest
import urllib.error
import warnings
import weakref
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest.mock import patch

import bench_quorum_comparison as bench
import v1_testnet_matrix as matrix

SEPOLIA, ARBITRUM, BASE = 11_155_111, 421_614, 84_532
SLH = "slh-dsa-sha2-128s"
TBD = "TBD (unmeasured)"
TARGET = "0x" + "ab" * 20
QUORUM = bytes.fromhex("cf61b5e4")


def evidence(regime="direct_1sig", chain=SEPOLIA, n=1, *, scheme=SLH, gas=1_004_029,
             size=7_888, rlp=None, **changes):
    """One valid manifest row with all-nonzero calldata."""
    rlp = size + 116 if rlp is None else rlp
    row = {
        "scheme": scheme,
        "regime": regime,
        "chainId": chain,
        "txHash": f"0x{n:064x}",
        "blockNumber": 100 + n,
        "status": 1,
        "gasUsed": gas,
        "to": TARGET,
        "codeHash": "0x" + "cd" * 32,
        "codeBytes": 2_058,
        "selector": "0x12345678",
        "successCheck": "returns_true",
        "txType": 2,
        "calldataBytes": size,
        "zeroBytes": 0,
        "nonzeroBytes": size,
        "calldataTokens": 4 * size,
        "eip7623FloorGas": 21_000 + 40 * size,
        "rlpBytes": rlp,
        "exceeds128KiB": rlp > 131_072,
        "fixture_mode": "distinct_keys",
        "distinctKeys": True,
        "signers": matrix.REGIMES[regime] or 256,
    }
    row.update(changes)
    return row


def manifest(*rows):
    return {"schema_version": 1, "kind": "glaux-v1-testnet-evidence", "rows": list(rows)}


def bench_output(**changes):
    """The shape printed by `quorum-prover bench --json`."""
    output = {
        "capacity": 16,
        "approvals": 2,
        "roster_size": 16,
        "skip_l2": False,
        "hardware": {"os": "macos", "arch": "aarch64", "cpu_threads": 8},
        "l0_prove_total_ms": 130_000.0,
        "l1a_prove_total_ms": 70_500.0,
        "l1b_prove_ms": 20_250.0,
        "l2_wrap_prove_ms": 33_000.0,
        "verify_ms": 12.5,
        "wire_bytes": 103_993,
        "peak_rss_kib": 2_097_152,
        "distinct_keys": 2,
        "l0_real_prove_ms": 120_000.0,
        "l0_real_proved": 2,
    }
    output.update(changes)
    return output


def prover(*runs):
    return {"schema_version": 1, "runs": list(runs)}


def section(report, start, end):
    return report[report.index(start) : report.index(end)]


class EncodingTests(unittest.TestCase):
    def test_keccak_known_answers(self):
        for data, digest in (
            (b"", "c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470"),
            (b"abc", "4e03657aea45a94fc7d47ba826c8d667c0d1e6e33a64a036ec44f58fa12d6c45"),
        ):
            self.assertEqual(matrix.keccak256(data).hex(), digest)
        self.assertEqual(matrix.selector("isValidSignature(bytes32,bytes)"), "0x1626ba7e")
        self.assertEqual(matrix.QUORUM_SELECTOR, "0xcf61b5e4")

    def test_keccak_multiblock_repository_vector(self):
        # Hash published in quorum/docs/single-statement-l2.md.
        vector = Path(__file__).resolve().parent.parent / "vectors/quorum"
        data = (vector / "fp4-single-l2-c16-test.bin").read_bytes()
        self.assertEqual(
            matrix.keccak256(data).hex(),
            "75770edb895ef85291cab9570b7b89e15004ca585d4aee441d23f601397ca417",
        )

    def test_legacy_encoding_matches_the_eip155_example(self):
        r = "28ef61340bd939bc2195fe537567866003e1a15d3c71ff63e1590620aa636276"
        s = "67cbe9d8997f761aecb703304b3800ccf555c9f3dc64214b297fb1966a3b6d83"
        tx = {
            "type": "0x0",
            "nonce": "0x9",
            "gasPrice": "0x4a817c800",
            "gas": "0x5208",
            "to": "0x" + "35" * 20,
            "value": "0xde0b6b3a7640000",
            "input": "0x",
            "v": "0x25",
            "r": "0x" + r,
            "s": "0x" + s,
        }
        self.assertEqual(
            matrix.signed_transaction(tx).hex(),
            "f86c098504a817c800825208943535353535353535353535353535353535353535"
            "880de0b6b3a764000080" + "25a0" + r + "a0" + s,
        )

    def test_type2_length_matches_the_comparison_envelope(self):
        for size in (2, 55, 56, 256, 65_536):
            with self.subTest(size=size):
                tx = {
                    "type": "0x2",
                    "chainId": "0x1",
                    "nonce": "0x0",
                    "maxPriorityFeePerGas": "0x3b9aca00",
                    "maxFeePerGas": "0x77359400",
                    "gas": "0x1000000",
                    "to": TARGET,
                    "value": "0x0",
                    "input": "0x" + "ff" * size,
                    "accessList": [],
                    "yParity": "0x1",
                    "r": "0x" + "ff" * 32,
                    "s": "0x" + "ff" * 32,
                }
                self.assertEqual(len(matrix.signed_transaction(tx)), bench.rlp_tx_bytes(size))

    def test_blob_transactions_are_rejected(self):
        with self.assertRaisesRegex(ValueError, "unsupported transaction type"):
            matrix.signed_transaction({"type": "0x3"})
        with self.assertRaisesRegex(ValueError, "invalid accessList"):
            matrix.signed_transaction(
                {
                    "type": "0x2",
                    "chainId": "0x1",
                    "nonce": "0x0",
                    "maxPriorityFeePerGas": "0x1",
                    "maxFeePerGas": "0x1",
                    "gas": "0x5208",
                    "to": TARGET,
                    "value": "0x0",
                    "input": "0x",
                    "accessList": "bad",
                    "yParity": "0x0",
                    "r": "0x1",
                    "s": "0x1",
                }
            )

    def test_mutate_calldata_targets_authenticated_bytes(self):
        for sel, offset in (
            (matrix.QUORUM_SELECTOR, 36),
            (matrix.QUORUM_PROOF_SELECTOR, 4),
            (matrix.VERIFY_SELECTOR, 36),
            (matrix.ERC1271_SELECTOR, 4),
            (matrix.L2_PROOF_SELECTOR, 36),
            (matrix.L2_QUORUM_PROOF_SELECTOR, 36),
            (matrix.MERGE_PROOF_SELECTOR, 4),
            (matrix.BATCH_PROOF_SELECTOR, 4),
        ):
            payload = bytes.fromhex(sel[2:]) + b"\xaa" * 100
            mutated = matrix.mutate_calldata(payload, sel)
            self.assertIsNotNone(mutated)
            self.assertEqual(mutated[offset], payload[offset] ^ 0x01)
            self.assertEqual(mutated[:offset], payload[:offset])
            self.assertEqual(mutated[offset + 1 :], payload[offset + 1 :])
        # verifyPure(bytes pk, bytes ctx, bytes m, bytes sig): pk starts at 4 + 128 + 32 = 164
        vp = bytes.fromhex(matrix.VERIFY_PURE_SELECTOR[2:])
        heads = (128).to_bytes(32, "big") + (192).to_bytes(32, "big") + (224).to_bytes(32, "big") + (256).to_bytes(32, "big")
        pk_tail = (32).to_bytes(32, "big") + b"\x55" * 32
        payload = vp + heads + pk_tail
        mutated = matrix.mutate_calldata(payload, matrix.VERIFY_PURE_SELECTOR)
        self.assertEqual(mutated[164], 0x54)
        # verify(bytes pk, bytes message, bytes sig): pk starts at 4 + 96 + 32 = 132
        heads = (96).to_bytes(32, "big") + (160).to_bytes(32, "big") + (192).to_bytes(32, "big")
        payload = bytes.fromhex(matrix.VERIFY_BYTES_SELECTOR[2:]) + heads + pk_tail
        mutated = matrix.mutate_calldata(payload, matrix.VERIFY_BYTES_SELECTOR)
        self.assertEqual(mutated[132], 0x54)
        self.assertEqual(mutated[:132] + mutated[133:], payload[:132] + payload[133:])
        self.assertIsNone(matrix.mutate_calldata(b"\xde\xad\xbe\xef", "0xdeadbeef"))

    def test_eip7623_tokens(self):
        metrics = matrix.calldata_metrics(bytes(3) + b"\xff" * 7)
        self.assertEqual(
            metrics,
            {
                "calldataBytes": 10,
                "zeroBytes": 3,
                "nonzeroBytes": 7,
                "calldataTokens": 31,
                "eip7623FloorGas": 21_310,
            },
        )
        self.assertEqual(
            metrics["eip7623FloorGas"],
            bench.transaction(10, 1, zero_bytes=3)["eip7623_floor_gas"],
        )


REPOSITORY = Path(__file__).resolve().parent.parent.parent
EXAMPLES = "quorum/examples/"
# Solidity declarations of the view verifiers a v1 receipt can call, with the
# canonical signature each one must have.
VIEW_VERIFIER_SOURCES = (
    (EXAMPLES + "direct-falcon512/DirectFalcon512Verifier.sol", "verify", "verify(bytes,bytes,bytes)"),
    (
        EXAMPLES + "calendar-shrincs-stark-l2/CalendarShrincsL2Verifier.sol",
        "verifyProof",
        "verifyProof(bytes32,bytes32,uint256,bytes)",
    ),
    (
        EXAMPLES + "mldsa65-stark-l2/MlDsa65L2Verifier.sol",
        "verifyProof",
        "verifyProof(bytes32,bytes32,uint256,bytes)",
    ),
    (
        EXAMPLES + "leansphincs-stark-l2/LeanSphincsL2Verifier.sol",
        "verifyProof",
        "verifyProof(bytes32,bytes32,uint256,bytes)",
    ),
    (
        EXAMPLES + "lean-xmss-stark-l2/LeanXmssL2Verifier.sol",
        "verifyQuorumProof",
        "verifyQuorumProof(bytes32,bytes32,uint256,bytes)",
    ),
    (
        EXAMPLES + "merge-tree-l2/MergeTreeL2Verifier.sol",
        "verifyMergeProof",
        "verifyMergeProof(bytes32,bytes)",
    ),
    (
        EXAMPLES + "falcon512-stark-l2/Falcon512L2Verifier.sol",
        "verifyQuorumProof",
        "verifyQuorumProof(bytes32,uint256,bytes)",
    ),
    (
        "quorum/contracts/src/QuorumRecursiveVerifier.sol",
        "verifyQuorumProof",
        "verifyQuorumProof(bytes32,uint256,bytes)",
    ),
    (EXAMPLES + "IQuorumVerifier.sol", "verifyQuorum", "verifyQuorum(bytes32,bytes32,uint256,bytes)"),
    (EXAMPLES + "ISlhDsaVerifier.sol", "verifyPure", "verifyPure(bytes,bytes,bytes,bytes)"),
    (EXAMPLES + "ILeanSphincsVerifier.sol", "verify", "verify(bytes,bytes32,bytes)"),
    (EXAMPLES + "DirectCalendarShrincsVerifier.sol", "verify", "verify(bytes,bytes32,bytes)"),
    ("contracts/src/IStarkBatchVerifier.sol", "verifyProof", "verifyProof(bytes32,bytes)"),
)
# Struct-taking entry points that revert on a rejected proof: file, struct, function.
REVERTING_SOURCES = (
    ("quorum/contracts/src/ZeroDkgQuorumController.sol", "Action", "execute"),
    ("quorum/contracts/src/ZeroDkgQuorumController.sol", None, "cancelNonce"),
    ("quorum/contracts/src/ZeroDkgQuorumController.sol", "Rotation", "rotateRoster"),
    ("contracts/test/StarkBatchAggregatorSlh.sol", "BatchHeader", "submitBatch"),
    ("contracts/test/StarkBatchAggregatorV2.sol", "BatchHeader", "submitBatch"),
    ("contracts/test/StarkBatchAggregatorScheme3.sol", "BatchHeader", "submitBatch"),
)


def solidity_signatures(path, name, struct=None):
    """Canonical signatures of every external declaration of `name` in a Solidity file."""
    source = (REPOSITORY / path).read_text(encoding="utf-8")
    types = {}
    if struct is not None:
        body = re.search(r"\bstruct\s+" + struct + r"\s*\{([^}]*)\}", source).group(1)
        members = [member.split()[0] for member in body.split(";") if member.strip()]
        types[struct] = "(" + ",".join(members) + ")"
    found = set()
    for arguments, tail in re.findall(
        r"\bfunction\s+" + name + r"\s*\(([^)]*)\)([^{;]*)", source
    ):
        if "external" not in tail and "public" not in tail:
            continue
        kinds = [argument.split()[0] for argument in arguments.split(",") if argument.strip()]
        found.add(f"{name}({','.join(types.get(kind, kind) for kind in kinds)})")
    return found


class SelectorTableTests(unittest.TestCase):
    def test_every_view_verifier_in_the_tree_requires_returns_true(self):
        for path, name, expected in VIEW_VERIFIER_SOURCES:
            with self.subTest(path=path):
                # Fails if the contract's signature drifts from the table.
                self.assertEqual(solidity_signatures(path, name), {expected})
                self.assertIn(expected, matrix.VIEW_SIGNATURES)
                self.assertEqual(matrix.REQUIRED_CHECKS[matrix.selector(expected)], "returns_true")
                self.assertNotIn(matrix.selector(expected), matrix.REVERTING_SELECTORS)

    def test_reverting_allowlist_matches_the_solidity_sources(self):
        derived = set()
        for path, struct, name in REVERTING_SOURCES:
            with self.subTest(path=path, name=name):
                signatures = solidity_signatures(path, name, struct)
                self.assertEqual(len(signatures), 1)
                derived |= signatures
        self.assertEqual(derived, set(matrix.REVERTING_SIGNATURES))
        for signature in derived:
            self.assertEqual(
                matrix.REQUIRED_CHECKS[matrix.selector(signature)], "reverts_on_failure"
            )
        self.assertEqual(matrix.EXECUTE_SELECTOR, matrix.selector(matrix.REVERTING_SIGNATURES[0]))
        self.assertTrue(matrix.REVERTING_SIGNATURES[0].startswith("execute("))

    def test_table_is_complete_and_selectors_are_distinct(self):
        signatures = (
            *matrix.VIEW_SIGNATURES,
            *matrix.REVERTING_SIGNATURES,
            "isValidSignature(bytes32,bytes)",
        )
        selectors = {matrix.selector(signature) for signature in signatures}
        self.assertEqual(len(selectors), len(signatures))
        self.assertEqual(set(matrix.REQUIRED_CHECKS), selectors)
        self.assertEqual(matrix.VIEW_SELECTORS & matrix.REVERTING_SELECTORS, frozenset())
        # reverts_on_failure is reachable only through the allowlist.
        reverting = {s for s, check in matrix.REQUIRED_CHECKS.items() if check == "reverts_on_failure"}
        self.assertEqual(reverting, matrix.REVERTING_SELECTORS)
        for name in (
            "QUORUM_SELECTOR",
            "QUORUM_PROOF_SELECTOR",
            "L2_PROOF_SELECTOR",
            "L2_QUORUM_PROOF_SELECTOR",
            "MERGE_PROOF_SELECTOR",
            "BATCH_PROOF_SELECTOR",
            "VERIFY_PURE_SELECTOR",
            "VERIFY_SELECTOR",
            "VERIFY_BYTES_SELECTOR",
        ):
            self.assertIn(getattr(matrix, name), matrix.VIEW_SELECTORS, name)

    def test_success_check_rules(self):
        unknown = "0xdeadbeef"
        self.assertNotIn(unknown, matrix.REQUIRED_CHECKS)
        for function, check, accepted in (
            (matrix.L2_PROOF_SELECTOR, "returns_true", True),
            (matrix.L2_PROOF_SELECTOR, "reverts_on_failure", False),
            (matrix.L2_PROOF_SELECTOR, "erc1271", False),
            (matrix.L2_QUORUM_PROOF_SELECTOR, "reverts_on_failure", False),
            (matrix.MERGE_PROOF_SELECTOR, "reverts_on_failure", False),
            (matrix.VERIFY_BYTES_SELECTOR, "reverts_on_failure", False),
            (matrix.BATCH_PROOF_SELECTOR, "reverts_on_failure", False),
            (matrix.ERC1271_SELECTOR, "erc1271", True),
            (matrix.ERC1271_SELECTOR, "returns_true", False),
            (matrix.EXECUTE_SELECTOR, "reverts_on_failure", True),
            (matrix.EXECUTE_SELECTOR, "returns_true", False),
            (unknown, "returns_true", True),
            (unknown, "erc1271", True),
            (unknown, "reverts_on_failure", False),
            ("0x", "reverts_on_failure", False),
            ("0x", "returns_true", True),
        ):
            with self.subTest(function=function, check=check):
                if accepted:
                    matrix.check_success_check(function, check, "row")
                else:
                    with self.assertRaisesRegex(ValueError, "successCheck|allowlisted"):
                        matrix.check_success_check(function, check, "row")


class PolicyTests(unittest.TestCase):
    """check_policy decodes the policy word by scheme and selector, and fails closed."""

    def check(self, scheme, function, policy, regime, signers=None):
        signers = matrix.REGIMES[regime] if signers is None else signers
        # The three-argument verifyQuorumProof has one word before the policy, the rest two.
        head = 1 if function == matrix.QUORUM_PROOF_SELECTOR else 2
        data = bytes.fromhex(function[2:]) + b"\x11" * (32 * head) + policy + b"\x33" * 40
        matrix.check_policy(scheme, function, data, regime, signers, "tx")

    def rejects(self, pattern, *args, **kwargs):
        with self.assertRaisesRegex(ValueError, pattern):
            self.check(*args, **kwargs)

    def test_calendar_shrincs_word_is_the_signer_count(self):
        for function in (matrix.L2_PROOF_SELECTOR, matrix.QUORUM_SELECTOR):
            self.check(CALENDAR, function, word(16), "stark_n16")
            self.check(CALENDAR, function, word(2), "stark_n2")
            self.rejects("policy signer count 2 does not match", CALENDAR, function, word(2), "stark_n16")
            self.rejects("policy signer count 16 does not match", CALENDAR, function, word(16), "stark_n2")
            for bad in (0, 17, 1 << 192, (1 << 255) | 16):
                self.rejects("unknown policy format", CALENDAR, function, word(bad), "stark_n16")
        # The L2 verifier itself takes no version-1 word. A generic adapter does.
        self.rejects(
            "unknown policy format", CALENDAR, matrix.L2_PROOF_SELECTOR, v1_policy(16), "stark_n16"
        )
        self.check(CALENDAR, matrix.QUORUM_SELECTOR, v1_policy(16), "stark_n16")
        self.rejects(
            "policy threshold 2", CALENDAR, matrix.QUORUM_SELECTOR, v1_policy(2), "stark_n16"
        )

    def test_leansphincs_count_is_the_low_192_bits(self):
        for function in (matrix.L2_PROOF_SELECTOR, matrix.QUORUM_SELECTOR):
            # The last prefix has the leading bytes of a capacity-16 version-1 word.
            for prefix in (0, LEANSPHINCS_PREFIX, ((1 << 64) - 1) << 192, 0x01000710 << 224):
                self.check(LEANSPHINCS, function, word(prefix | 16), "stark_n16")
                self.check(LEANSPHINCS, function, word(prefix | 2), "stark_n2")
                self.rejects(
                    "policy signer count 2 does not match",
                    LEANSPHINCS,
                    function,
                    word(prefix | 2),
                    "stark_n16",
                )
                for bad in (0, 17, 1 << 191, 1 << 8):
                    self.rejects(
                        "unknown policy format", LEANSPHINCS, function, word(prefix | bad), "stark_n16"
                    )

    def test_mldsa_and_lean_xmss_use_the_capacity_16_version_1_word(self):
        for scheme, function in (
            (MLDSA, matrix.L2_PROOF_SELECTOR),
            (LEANXMSS, matrix.L2_QUORUM_PROOF_SELECTOR),
        ):
            self.check(scheme, function, v1_policy(16), "stark_n16")
            self.check(scheme, function, v1_policy(2), "stark_n2")
            self.rejects("policy threshold 2", scheme, function, v1_policy(2), "stark_n16")
            for name, policy in (
                ("capacity 64", v1_policy(16, cap=64)),
                ("version 2", v1_policy(16, version=2)),
                ("zero epoch", v1_policy(16, epoch=0)),
                ("compact count", word(16)),
                ("zero", word(0)),
            ):
                with self.subTest(scheme=scheme, name=name):
                    self.rejects("unknown policy format", scheme, function, policy, "stark_n16")
        # Weighted policies do not commit to a signer count: ML-DSA rejects mode 1 with
        # the weighted-policy error, while leanXMSS has no weighted mode at all.
        self.rejects(
            "weighted policy does not commit to a signer count",
            MLDSA,
            matrix.L2_PROOF_SELECTOR,
            v1_policy(40, mode=1),
            "stark_n16",
        )
        self.rejects(
            "unknown policy format",
            LEANXMSS,
            matrix.L2_QUORUM_PROOF_SELECTOR,
            v1_policy(40, mode=1),
            "stark_n16",
        )
        # SLH-DSA and Falcon-512 also reject weighted policies and enforce threshold == signers.
        for scheme in (SLH, "falcon-512"):
            self.rejects(
                "weighted policy does not commit to a signer count",
                scheme,
                matrix.QUORUM_PROOF_SELECTOR,
                v1_policy(40, mode=1),
                "stark_n16",
            )
            self.rejects(
                "policy threshold 2 does not match the regime",
                scheme,
                matrix.QUORUM_PROOF_SELECTOR,
                v1_policy(2, mode=0),
                "stark_n16",
            )

    def test_l2_selector_with_another_scheme_or_a_direct_regime_is_rejected(self):
        for scheme, function in (
            (SLH, matrix.L2_PROOF_SELECTOR),
            ("falcon-512", matrix.L2_PROOF_SELECTOR),
            (LEANXMSS, matrix.L2_PROOF_SELECTOR),
            (CALENDAR, matrix.L2_QUORUM_PROOF_SELECTOR),
            (MLDSA, matrix.L2_QUORUM_PROOF_SELECTOR),
        ):
            for policy in (word(16), v1_policy(16)):
                self.rejects("unknown policy format", scheme, function, policy, "stark_n16")
        for scheme, function, policy in (
            (CALENDAR, matrix.L2_PROOF_SELECTOR, word(1)),
            (LEANSPHINCS, matrix.L2_PROOF_SELECTOR, word(1)),
            (MLDSA, matrix.L2_PROOF_SELECTOR, v1_policy(1)),
            (LEANXMSS, matrix.L2_QUORUM_PROOF_SELECTOR, v1_policy(1)),
        ):
            self.rejects("unknown policy format", scheme, function, policy, "direct_1sig")

    def test_version_1_selectors_reject_every_other_format(self):
        for function in (matrix.QUORUM_SELECTOR, matrix.QUORUM_PROOF_SELECTOR):
            self.check(SLH, function, v1_policy(16), "stark_n16")
            self.check(SLH, function, v1_policy(64, cap=64), "stark_n64")
            self.check(SLH, function, v1_policy(1), "direct_1sig")
            self.rejects("policy capacity 16", SLH, function, v1_policy(9, mode=1), "stark_n64")
            self.rejects("policy threshold 2", SLH, function, v1_policy(2), "stark_n16")
            self.rejects("policy threshold 1", SLH, function, v1_policy(1), "direct_2sig")
            self.rejects("policy threshold 1", SLH, function, v1_policy(1, mode=1), "direct_1sig")
            for regime in ("stark_n16", "direct_1sig"):
                for policy in (
                    word(0),
                    word(16),
                    v1_policy(16, version=2),
                    v1_policy(16, version=0),
                    v1_policy(16, epoch=0),
                    v1_policy(16, depth=6),
                    v1_policy(16, cap=32),
                    v1_policy(16, reserved=1),
                    v1_policy(16, low=1),
                    v1_policy(16, mode=2),
                    v1_policy(0),
                ):
                    self.rejects("unknown policy format", SLH, function, policy, regime)
        # The three-argument verifyQuorumProof never takes a compact count.
        for scheme, policy in ((CALENDAR, word(16)), (LEANSPHINCS, word(LEANSPHINCS_PREFIX | 16))):
            self.rejects(
                "unknown policy format", scheme, matrix.QUORUM_PROOF_SELECTOR, policy, "stark_n16"
            )

    def test_short_calldata_and_selectors_without_a_policy_word(self):
        for function in matrix.POLICY_OFFSETS:
            offset = matrix.POLICY_OFFSETS[function]
            data = bytes.fromhex(function[2:]) + bytes(offset + 27)
            with self.assertRaisesRegex(ValueError, "calldata too short for policy word"):
                matrix.check_policy(SLH, function, data, "stark_n16", 16, "tx")
        for function in (matrix.MERGE_PROOF_SELECTOR, matrix.EXECUTE_SELECTOR, "0xdeadbeef", "0x"):
            matrix.check_policy(SLH, function, b"\x00" * 8, "stark_n16", 16, "tx")

    def test_policy_offsets_follow_the_argument_order(self):
        # (rosterRoot, actionDigest, policy, proof) and (statementHash, policy, proof).
        self.assertEqual(
            matrix.POLICY_OFFSETS,
            {
                matrix.QUORUM_SELECTOR: 4 + 2 * 32,
                matrix.L2_PROOF_SELECTOR: 4 + 2 * 32,
                matrix.L2_QUORUM_PROOF_SELECTOR: 4 + 2 * 32,
                matrix.QUORUM_PROOF_SELECTOR: 4 + 32,
            },
        )


class RedactionTests(unittest.TestCase):
    URL = "https://user:PASSWORD1@rpc.invalid:8545/v2/SECRETKEY?apikey=QUERYKEY#FRAGMENT"

    def test_every_part_of_the_rpc_url_is_removed(self):
        text = (
            "denied https://rpc.invalid:8545/v2/SECRETKEY?apikey=QUERYKEY and rpc.invalid, "
            "key SECRETKEY, secretkey, QUERYKEY, PASSWORD1, FRAGMENT"
        )
        clean = matrix.redact_rpc_text(text, [self.URL])
        self.assertTrue(clean.startswith("denied [url] and"))
        for secret in ("SECRETKEY", "QUERYKEY", "PASSWORD1", "FRAGMENT", "rpc.invalid"):
            self.assertNotIn(secret.lower(), clean.lower())

    def test_text_is_redacted_before_it_is_capped(self):
        # Capping first would cut the key and leave its first five characters.
        text = "a" * (matrix.RPC_DETAIL_LIMIT - 5) + "SECRETKEY"
        clean = matrix.redact_rpc_text(text, [self.URL])
        self.assertEqual(len(clean), matrix.RPC_DETAIL_LIMIT)
        self.assertNotIn("SECRE", clean)
        self.assertLessEqual(len(matrix.redact_rpc_text("x" * 5_000, [self.URL])), 120)

    def test_other_urls_and_control_characters(self):
        clean = matrix.redact_rpc_text("see wss://other.invalid/OTHERKEY\nnext\x1b[0m", [self.URL])
        self.assertNotIn("OTHERKEY", clean)
        self.assertTrue(clean.isprintable())
        self.assertEqual(matrix.redact_rpc_text("execution reverted", [self.URL]), "execution reverted")


class RpcHttpErrorTests(unittest.TestCase):
    URL = "https://user:SECRETPASSWORD@rpc.invalid/v2/SECRETKEY"
    MESSAGE = "RPC eth_chainId failed with HTTP 401"

    def http_error(self, body):
        headers = {"X-Api-Key": "SECRETHEADER"}
        return urllib.error.HTTPError(self.URL, 401, "SECRETREASON", headers, body)

    def call_failing_with(self, error):
        with (
            patch.object(matrix.urllib.request, "urlopen", side_effect=error),
            self.assertRaises(ValueError) as raised,
        ):
            matrix.Rpc(self.URL).call("eth_chainId")
        return raised.exception

    def test_handler_closes_http_error(self):
        # No close() here: only the handler under test may close the error.
        gc.collect()  # keep garbage from earlier tests out of the record
        with warnings.catch_warnings(record=True) as caught:
            warnings.simplefilter("always", ResourceWarning)
            body = io.BytesIO(b"SECRETBODY")
            error = self.http_error(body)
            failure = self.call_failing_with(error)
            self.assertTrue(error.closed)
            self.assertTrue(body.closed)
            self.assertEqual(str(failure), self.MESSAGE)
            # The ValueError still reaches the HTTPError through __context__.
            collected = weakref.ref(error)
            del error, failure
            gc.collect()
            self.assertIsNone(collected())
        self.assertEqual([str(w.message) for w in caught if w.category is ResourceWarning], [])

    def test_failing_close_keeps_the_sanitized_error(self):
        error = self.http_error(io.BytesIO(b"SECRETBODY"))
        self.addCleanup(error.close)  # the real close, bound before the patch
        with patch.object(error, "close", side_effect=RuntimeError("SECRETCLOSE")) as close:
            failure = self.call_failing_with(error)
        close.assert_called_once_with()
        self.assertEqual(str(failure), self.MESSAGE)
        self.assertIsNone(failure.__cause__)
        self.assertTrue(failure.__suppress_context__)
        self.assertNotIn("SECRET", "".join(traceback.format_exception(failure)))


class BreakEvenTests(unittest.TestCase):
    def test_matches_documented_crossovers_and_comparison_tool(self):
        # docs/pq-signature-comparison.md, section 4.
        for gas, size, t_gas, t_cd in ((1_004_029, 7_888, 5, 14), (293_480, 6_812, 18, 16)):
            self.assertEqual(matrix.break_even_t(4_915_856, gas, 1, 21_000), t_gas)
            self.assertEqual(matrix.break_even_t(104_388, size, 1, 0), t_cd)
        raw = bench.Regime("raw", 7_856, 856_821)
        proof = bench.Regime("proof", 104_388, 3_224_648, False)
        expected = bench.break_even(raw, {"proof": proof})["proof"]
        direct = bench.transaction(7_856, 856_821)["total_gas"]
        total = bench.transaction(104_388, 3_224_648)["total_gas"]
        self.assertEqual(matrix.break_even_t(total, direct, 1, 21_000), expected["total_gas_t"])
        self.assertEqual(matrix.break_even_t(104_388, 7_856, 1, 0), expected["calldata_t"])

    def test_ties_two_signature_baselines_and_undefined_marginal(self):
        for k in (1, 2):
            self.assertEqual(matrix.break_even_t(21_000 + 4 * 500, 21_000 + k * 500, k, 21_000), 5)
        self.assertEqual(matrix.break_even_t(22_000, 90_000, 1, 21_000), 1)
        self.assertIsNone(matrix.break_even_t(100_000, 21_000, 1, 21_000))


class ValidateTests(unittest.TestCase):
    def reject(self, data, pattern):
        with self.assertRaisesRegex(ValueError, pattern):
            matrix.validate_manifest(data)

    def test_accepts_all_schemes_regimes_and_explicit_repeats(self):
        rows = [
            evidence(regime, scheme=scheme, n=i * 10 + j + 1)
            for i, scheme in enumerate(matrix.SCHEMES)
            for j, regime in enumerate(matrix.REGIMES)
        ]
        rows.append(evidence("stark_n16", BASE, 900, l1FeeWei=0, l1GasUsed=1_600))
        rows.append(
            evidence(
                "stark_n64",
                ARBITRUM,
                901,
                gasUsedForL1=5,
                fixture_mode="repeated_witness",
                distinctKeys=False,
                proverCommand="xtask bench-slh-recursion --n 64 --repeat",
            )
        )
        self.assertEqual(len(matrix.validate_manifest(manifest(*rows))), 44)

    def test_bad_values_fail_closed(self):
        for changes, pattern in (
            ({"txHash": "1" * 64}, "txHash"),
            ({"txHash": "0x" + "1" * 63}, "txHash"),
            ({"txHash": "0x" + "1" * 65}, "txHash"),
            ({"txHash": "0x" + "g" * 64}, "txHash"),
            ({"txHash": "0x" + "1" * 64 + "\n"}, "txHash"),
            ({"txHash": 1}, "txHash"),
            ({"status": 0}, "status must be 1"),
            ({"status": "0x1"}, "status must be 1"),
            ({"status": True}, "status must be 1"),
            ({"blockNumber": 0}, "blockNumber"),
            ({"gasUsed": 0}, "gasUsed"),
            ({"gasUsed": True}, "gasUsed"),
            ({"gasUsed": 1.5}, "gasUsed"),
            ({"chainId": 1}, "chainId"),
            ({"scheme": "rsa"}, "scheme"),
            ({"regime": "stark_n3"}, "regime"),
            ({"signers": 2}, "exactly 1"),
            ({"exceeds128KiB": True}, "exceeds128KiB"),
            ({"rlpBytes": 131_073}, "exceeds128KiB"),
            ({"exceeds128KiB": 0}, "exceeds128KiB"),
            ({"rlpBytes": 7_888}, "rlpBytes must exceed"),
            ({"calldataBytes": 7_889}, "counts disagree"),
            ({"calldataTokens": 1}, "counts disagree"),
            ({"eip7623FloorGas": 1}, "eip7623FloorGas"),
            ({"l1FeeWei": 1}, "only valid on an L2"),
            (
                {"selector": "0xcf61b5e4", "successCheck": "reverts_on_failure"},
                "requires successCheck returns_true",
            ),
            ({"selector": "0xcf61b5e4", "successCheck": "erc1271"}, "requires successCheck returns_true"),
            ({"selector": "0x1626ba7e"}, "requires successCheck erc1271"),
            ({"successCheck": "reverts_on_failure"}, "not an allowlisted reverting entry point"),
            (
                {"selector": "0x", "successCheck": "reverts_on_failure"},
                "not an allowlisted reverting entry point",
            ),
            ({"selector": matrix.EXECUTE_SELECTOR}, "requires successCheck reverts_on_failure"),
            ({"successCheck": "trust_me"}, "successCheck"),
            ({"privateKey": "x"}, "unknown fields"),
        ):
            with self.subTest(changes=changes):
                # update() so that "regime" reaches the row, not the fixture builder.
                row = evidence()
                row.update(changes)
                self.reject(manifest(row), pattern)
        self.reject(manifest(evidence(chain=BASE, l1FeeWei=-1)), "l1FeeWei")
        self.reject(manifest(evidence(chain=BASE, l1GasUsed="0x1")), "l1GasUsed")
        self.reject(manifest(evidence("stark_merge_256plus", signers=255)), "signers >= 256")

    def test_every_required_field_is_enforced(self):
        for name in evidence():
            with self.subTest(name=name):
                row = evidence()
                del row[name]
                self.reject(manifest(row), name)

    def test_size_limit_boundary(self):
        matrix.validate_manifest(manifest(evidence(rlp=131_072)))
        row = evidence(rlp=131_073)
        self.assertIs(row["exceeds128KiB"], True)
        matrix.validate_manifest(manifest(row))

    def test_hidden_repeated_witness_claims_are_rejected(self):
        for changes, pattern in (
            ({"distinctKeys": False}, "repeated_witness"),
            ({"distinctKeys": None}, "distinctKeys must be true"),
            ({"distinctKeys": 1}, "distinctKeys must be true"),
            ({"proverCommand": "bench --n 16 --repeat"}, "--repeat"),
            ({"proverCommand": "--repeat"}, "--repeat"),
            ({"proverCommand": 'bench "--repeat"'}, "--repeat"),
            ({"proverCommand": "bench --repeat-witness"}, "--repeat"),
            ({"proverCommand": "bench --repeat_witness 16"}, "--repeat"),
            ({"proverCommand": "bench --repeat=16"}, "--repeat"),
            ({"fixture_mode": "repeated_witness"}, "require distinctKeys false"),
            ({"fixture_mode": "production"}, "fixture_mode"),
        ):
            with self.subTest(changes=changes):
                self.reject(manifest(evidence("stark_n16", **changes)), pattern)

    def test_header_and_duplicates(self):
        for key, value in (("schema_version", 2), ("schema_version", True), ("kind", "x")):
            data = manifest()
            data[key] = value
            self.reject(data, key)
        self.reject(manifest(evidence(n=1), evidence("direct_2sig", n=1)), "used twice")
        self.reject(manifest(evidence(n=1), evidence(n=2)), "duplicate measurement slot")


class Node:
    """A minimal in-memory JSON-RPC endpoint for one chain."""

    def __init__(self, chain):
        self.chain = chain
        self.txs = {}
        self.receipts = {}
        self.blocks = {}
        self.valid_inputs = set()
        self.code = "0x60006000"
        self.call_result = "0x" + "00" * 31 + "01"
        self.tautological = False
        self.mutated_error = None
        self.methods = []

    def add(self, data, gas_used, **receipt):
        tx = {
            "type": "0x2",
            "chainId": hex(self.chain),
            "nonce": hex(len(self.txs)),
            "maxPriorityFeePerGas": "0x3b9aca00",
            "maxFeePerGas": "0x77359400",
            "gas": "0x1000000",
            "from": "0x" + "12" * 20,
            "to": TARGET,
            "value": "0x0",
            "input": "0x" + data.hex(),
            "accessList": [{"address": TARGET, "storageKeys": ["0x" + "00" * 32]}],
            "yParity": "0x1",
            "r": "0x" + "11" * 32,
            "s": "0x" + "22" * 32,
        }
        return self.add_raw(tx, gas_used, **receipt)

    def add_raw(self, tx, gas_used, **receipt):
        digest = "0x" + matrix.keccak256(matrix.signed_transaction(tx)).hex()
        block_num = receipt.get("blockNumber", "0x10")
        block_hash = receipt.get("blockHash", "0x" + "ee" * 32)
        tx = {"hash": digest, "blockNumber": block_num, "blockHash": block_hash, **tx}
        self.txs[digest] = tx
        self.valid_inputs.add(tx["input"].lower())
        self.blocks[block_num] = {"number": block_num, "hash": block_hash}
        self.receipts[digest] = {
            "status": "0x1",
            "transactionHash": digest,
            "blockNumber": block_num,
            "blockHash": block_hash,
            "to": tx.get("to"),
            "gasUsed": hex(gas_used),
            **receipt,
        }
        return digest

    def reply(self, method, params):
        self.methods.append(method)
        if method == "eth_chainId":
            return hex(self.chain)
        if method == "eth_getTransactionReceipt":
            return self.receipts.get(params[0])
        if method == "eth_getTransactionByHash":
            return self.txs.get(params[0])
        if method == "eth_getCode":
            return self.code
        if method == "eth_getBlockByNumber":
            return self.blocks.get(params[0])
        if method == "eth_call":
            call_data = str(params[0].get("data", "")).lower()
            if self.tautological or call_data in self.valid_inputs:
                return self.call_result
            if self.mutated_error is not None:
                return {"__rpc_error__": self.mutated_error}
            return "0x" + "00" * 32
        raise AssertionError(f"unexpected method {method}")


def v1_policy(threshold, *, mode=0, cap=16, version=1, depth=7, reserved=0, epoch=1, low=0):
    """Version-1 policy word: version, mode, depth, capacity, reserved, threshold, epoch."""
    return (
        bytes((version, mode, depth, cap))
        + reserved.to_bytes(4, "big")
        + threshold.to_bytes(4, "big")
        + epoch.to_bytes(8, "big")
        + low.to_bytes(12, "big")
    )


def word(value):
    return value.to_bytes(32, "big")


def quorum_call(threshold, **fields):
    """verifyQuorum calldata whose policy word carries the given threshold."""
    return QUORUM + b"\x11" * 32 + b"\x22" * 32 + v1_policy(threshold, **fields) + b"\x33" * 10


def quorum_proof_call(threshold, **fields):
    """verifyQuorumProof calldata with a policy word at offset 36."""
    sel = bytes.fromhex(matrix.QUORUM_PROOF_SELECTOR[2:])
    return sel + b"\x11" * 32 + v1_policy(threshold, **fields) + b"\x33" * 40


def l2_call(function, policy):
    """(rosterRoot, actionDigest, policy, proof) calldata for a 4-argument selector."""
    return bytes.fromhex(function[2:]) + b"\x11" * 32 + b"\x22" * 32 + policy + b"\x33" * 40


# A state-changing entry point that reverts on a rejected proof.
EXECUTE = bytes.fromhex(matrix.EXECUTE_SELECTOR[2:])
CALENDAR, LEANSPHINCS, MLDSA, LEANXMSS = (
    "calendar-shrincs",
    "leansphincs-160",
    "ml-dsa-65",
    "lean-xmss-poseidon2",
)
# The top 64 bits of a leanSPHINCS-160 L2 policy word are a message prefix, not a count.
LEANSPHINCS_PREFIX = 0x0123456789ABCDEF << 192


def plan_row(tx, chain, regime, check, **changes):
    row = {
        "scheme": SLH,
        "regime": regime,
        "chainId": chain,
        "txHash": tx,
        "fixture_mode": "distinct_keys",
        "distinctKeys": True,
        "successCheck": check,
    }
    row.update(changes)
    return row


class CommandCase(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)
        self.plan = self.root / "plan.json"
        self.out = self.root / "manifest.json"

    def save(self, name, data):
        path = self.root / name
        path.write_text(json.dumps(data), encoding="utf-8")
        return path

    def invoke(self, *args):
        out = io.StringIO()
        with redirect_stdout(out):
            self.assertEqual(matrix.main(list(map(str, args))), 0)
        return out.getvalue()

    def reject(self, *args, pattern="error:"):
        err = io.StringIO()
        with redirect_stderr(err), self.assertRaises(SystemExit) as caught:
            matrix.main(list(map(str, args)))
        self.assertEqual(caught.exception.code, 2)
        self.assertRegex(err.getvalue(), pattern)
        self.assertNotIn("Traceback", err.getvalue())
        return err.getvalue()


class CollectTests(CommandCase):
    def setUp(self):
        super().setUp()
        self.l1, self.base, self.arb = Node(SEPOLIA), Node(BASE), Node(ARBITRUM)
        self.nodes = {
            "https://l1.invalid/v2/SECRETKEY": self.l1,
            "https://base.invalid": self.base,
            "https://arb.invalid": self.arb,
        }
        self.direct = self.l1.add(quorum_call(1), 1_004_029, l1Fee="0x5")
        stark = EXECUTE + bytes(30) + b"\x44" * 70
        self.stark = self.base.add(stark, 4_915_856, l1Fee="0x2386f26fc10000", l1GasUsed="0x640")
        self.nitro = self.arb.add(stark, 5_000_000, gasUsedForL1="0x1f4")
        self.rows = [
            plan_row(self.direct, SEPOLIA, "direct_1sig", "returns_true"),
            plan_row(self.stark, BASE, "stark_n16", "reverts_on_failure"),
            plan_row(self.nitro, ARBITRUM, "stark_n16", "reverts_on_failure"),
        ]
        patcher = patch.object(matrix.urllib.request, "urlopen", self.urlopen)
        patcher.start()
        self.addCleanup(patcher.stop)

    def urlopen(self, request, timeout):
        node = self.nodes[request.full_url]
        body = json.loads(request.data)
        result = node.reply(body["method"], body["params"])
        if isinstance(result, dict) and "__rpc_error__" in result:
            payload = {"jsonrpc": "2.0", "id": 1, "error": result["__rpc_error__"]}
        else:
            payload = {"jsonrpc": "2.0", "id": 1, "result": result}
        return io.BytesIO(json.dumps(payload).encode())

    def arguments(self, urls=None):
        self.save("plan.json", {"schema_version": 1, "rows": self.rows})
        flags = [item for url in (urls or self.nodes) for item in ("--rpc", url)]
        return ["collect", *flags, "--plan", self.plan, "--out", self.out]

    def fails(self, pattern, urls=None):
        message = self.reject(*self.arguments(urls), pattern=pattern)
        self.assertNotIn("SECRETKEY", message)
        self.assertFalse(self.out.exists())

    def test_sepolia_and_l2_receipts(self):
        self.invoke(*self.arguments())
        first = self.out.read_bytes()
        rows = {row["chainId"]: row for row in json.loads(first)["rows"]}
        l1, base, arb = rows[SEPOLIA], rows[BASE], rows[ARBITRUM]
        self.assertEqual((l1["gasUsed"], l1["blockNumber"], l1["signers"]), (1_004_029, 16, 1))
        self.assertNotIn("l1FeeWei", l1)
        self.assertEqual((base["l1FeeWei"], base["l1GasUsed"]), (10**16, 1_600))
        self.assertEqual(arb["gasUsedForL1"], 500)
        self.assertNotIn("l1FeeWei", arb)
        # 4 selector bytes, 30 zero bytes and 70 non-zero bytes.
        zeros = 30 + EXECUTE.count(0)
        tokens = zeros + 4 * (104 - zeros)
        self.assertEqual(
            (base["calldataBytes"], base["zeroBytes"], base["calldataTokens"]), (104, zeros, tokens)
        )
        self.assertEqual(base["eip7623FloorGas"], 21_000 + 10 * tokens)
        self.assertEqual(base["selector"], matrix.EXECUTE_SELECTOR)
        self.assertEqual(base["rlpBytes"], len(matrix.signed_transaction(self.base.txs[self.stark])))
        self.assertIs(base["exceeds128KiB"], False)
        self.assertEqual(l1["codeHash"], "0x" + matrix.keccak256(bytes.fromhex("60006000")).hex())
        self.assertEqual(l1["selector"], "0xcf61b5e4")
        self.assertIn("eth_call", self.l1.methods)
        self.assertNotIn("eth_call", self.base.methods)
        self.assertNotIn(b"SECRETKEY", first)
        self.assertNotIn(b"invalid", first)
        self.assertTrue(self.invoke("validate", self.out).startswith("valid: 3 rows"))
        self.rows.reverse()
        self.invoke(*self.arguments(list(self.nodes)[::-1]))
        self.assertEqual(self.out.read_bytes(), first)

    def test_failed_receipt(self):
        self.base.receipts[self.stark]["status"] = "0x0"
        self.fails("status is not 1")

    def test_successful_receipt_with_false_verification(self):
        self.l1.call_result = "0x" + "00" * 32
        self.fails("did not return success")

    def test_view_verifier_cannot_skip_the_return_check(self):
        self.rows[0]["successCheck"] = "reverts_on_failure"
        self.fails("requires successCheck returns_true")

    def test_l2_view_verifiers_cannot_skip_the_return_check(self):
        # Each of these returns false on a bad proof. Recorded as reverts_on_failure,
        # a successful transaction that carried an invalid proof would pass unseen.
        calls = {
            "calendar verifyProof": (CALENDAR, l2_call(matrix.L2_PROOF_SELECTOR, word(16))),
            "leanSPHINCS verifyProof": (
                LEANSPHINCS,
                l2_call(matrix.L2_PROOF_SELECTOR, word(LEANSPHINCS_PREFIX | 16)),
            ),
            "ML-DSA verifyProof": (MLDSA, l2_call(matrix.L2_PROOF_SELECTOR, v1_policy(16))),
            "leanXMSS verifyQuorumProof": (
                LEANXMSS,
                l2_call(matrix.L2_QUORUM_PROOF_SELECTOR, v1_policy(16)),
            ),
            "merge verifyMergeProof": (
                SLH,
                bytes.fromhex(matrix.MERGE_PROOF_SELECTOR[2:]) + b"\x55" * 96,
            ),
            "batch verifyProof": (SLH, bytes.fromhex(matrix.BATCH_PROOF_SELECTOR[2:]) + b"\x55" * 96),
            "Falcon verify": (
                "falcon-512",
                bytes.fromhex(matrix.VERIFY_BYTES_SELECTOR[2:]) + b"\x55" * 96,
            ),
        }
        for name, (scheme, data) in calls.items():
            with self.subTest(name=name):
                tx = self.base.add(data, 4_915_856)
                self.base.methods.clear()
                self.rows[1] = plan_row(tx, BASE, "stark_n16", "reverts_on_failure", scheme=scheme)
                self.fails("requires successCheck returns_true")
                # With the required check the result comes from eth_call, so a
                # verifier that returned false is caught.
                self.rows[1]["successCheck"] = "returns_true"
                self.base.call_result = "0x" + "00" * 32
                self.fails("did not return success")
                self.assertIn("eth_call", self.base.methods)
                self.base.call_result = "0x" + "00" * 31 + "01"
                self.invoke(*self.arguments())
                self.out.unlink()
                # An always-true stub fails the mutated-input call.
                self.base.tautological = True
                self.fails("tautological verifier")
                self.base.tautological = False

    def test_unknown_selector_cannot_claim_to_revert(self):
        unknown = self.base.add(b"\xde\xad\xbe\xef" + bytes(30) + b"\x44" * 70, 4_915_856)
        self.rows[1] = plan_row(unknown, BASE, "stark_n16", "reverts_on_failure")
        self.fails("not an allowlisted reverting entry point")
        self.assertNotIn("eth_call", self.base.methods)
        # Calldata shorter than a selector is not an allowlisted entry point either.
        short = self.base.add(b"\xde\xad", 4_915_856)
        self.rows[1] = plan_row(short, BASE, "stark_n16", "reverts_on_failure")
        self.fails("not an allowlisted reverting entry point")
        # The same unknown call is accepted once its result is checked with eth_call.
        self.rows[1] = plan_row(unknown, BASE, "stark_n16", "returns_true")
        self.invoke(*self.arguments())
        self.assertIn("eth_call", self.base.methods)

    def test_allowlisted_entry_point_must_be_recorded_as_reverting(self):
        self.rows[1]["successCheck"] = "returns_true"
        self.fails("requires successCheck reverts_on_failure")

    def test_l2_policy_word_must_match_the_regime(self):
        # A two-signer proof cannot be recorded as a sixteen-signer row.
        for name, scheme, function, two, sixteen in (
            ("calendar", CALENDAR, matrix.L2_PROOF_SELECTOR, word(2), word(16)),
            (
                "leanSPHINCS",
                LEANSPHINCS,
                matrix.L2_PROOF_SELECTOR,
                word(LEANSPHINCS_PREFIX | 2),
                word(LEANSPHINCS_PREFIX | 16),
            ),
            ("ML-DSA", MLDSA, matrix.L2_PROOF_SELECTOR, v1_policy(2), v1_policy(16)),
            ("leanXMSS", LEANXMSS, matrix.L2_QUORUM_PROOF_SELECTOR, v1_policy(2), v1_policy(16)),
            ("calendar adapter", CALENDAR, matrix.QUORUM_SELECTOR, word(2), word(16)),
            (
                "leanSPHINCS adapter",
                LEANSPHINCS,
                matrix.QUORUM_SELECTOR,
                word(LEANSPHINCS_PREFIX | 2),
                word(LEANSPHINCS_PREFIX | 16),
            ),
        ):
            with self.subTest(name=name):
                tx = self.base.add(l2_call(function, two), 4_915_856)
                self.rows[1] = plan_row(tx, BASE, "stark_n16", "returns_true", scheme=scheme)
                self.fails("policy (signer count|threshold) 2 does not match the regime")
                self.rows[1]["regime"] = "stark_n2"
                self.invoke(*self.arguments())
                self.out.unlink()
                tx = self.base.add(l2_call(function, sixteen), 4_915_856)
                self.rows[1] = plan_row(tx, BASE, "stark_n16", "returns_true", scheme=scheme)
                self.invoke(*self.arguments())
                self.out.unlink()

    def test_stark_policy_word_in_an_unknown_format_is_rejected(self):
        # Before the fix a STARK row whose word was not version 1 skipped the count check.
        for name, data in (
            ("version 2", quorum_proof_call(2, version=2)),
            ("version 0", quorum_proof_call(2, version=0)),
            ("zero word", bytes.fromhex(matrix.QUORUM_PROOF_SELECTOR[2:]) + bytes(104)),
            ("verifyQuorum version 2", quorum_call(2, version=2)),
            ("zero epoch", quorum_proof_call(16, epoch=0)),
            ("bad depth", quorum_proof_call(16, depth=6)),
            ("bad capacity", quorum_proof_call(16, cap=32)),
            ("reserved bits", quorum_proof_call(16, reserved=1)),
            ("low bits", quorum_proof_call(16, low=1)),
            ("mode 2", quorum_proof_call(16, mode=2)),
            ("zero threshold", quorum_proof_call(0, mode=1)),
            ("compact count for a v1 scheme", l2_call(matrix.QUORUM_SELECTOR, word(16))),
        ):
            with self.subTest(name=name):
                tx = self.base.add(data, 4_915_856)
                self.rows[1] = plan_row(tx, BASE, "stark_n16", "returns_true")
                self.fails("unknown policy format")

    def test_rpc_error_text_does_not_leak_the_url(self):
        # Gateways echo the request URL, or just the key, in quota and auth errors.
        for message in (
            "quota exceeded for https://l1.invalid/v2/SECRETKEY",
            "quota exceeded for l1.invalid/v2/SECRETKEY",
            "quota exceeded for key secretkey",
            "quota exceeded, see wss://other.invalid/v3/OTHERSECRET",
        ):
            with self.subTest(message=message):
                self.l1.mutated_error = {"code": -32005, "message": message}
                output = self.reject(*self.arguments(), pattern="quota exceeded")
                for secret in ("secretkey", "othersecret", "l1.invalid", "other.invalid"):
                    self.assertNotIn(secret, output.lower())
                self.assertFalse(self.out.exists())

    def test_revert_is_detected_before_the_error_text_is_redacted(self):
        # "revert" is part of this URL, so redaction removes it from the error text.
        url = "https://l1.invalid/revert/SECRETKEY"
        self.nodes = {url: self.l1, **{k: v for k, v in self.nodes.items() if v is not self.l1}}
        self.l1.mutated_error = {"code": -32000, "message": "execution reverted"}
        self.invoke(*self.arguments())

    def test_threshold_must_match_direct_regime(self):
        self.rows[0]["regime"] = "direct_2sig"
        self.fails("policy threshold 1")

    def test_tampered_calldata_does_not_match_the_hash(self):
        self.base.txs[self.stark]["input"] += "00"
        self.fails("does not hash to txHash")

    def test_missing_code_and_receipt(self):
        self.l1.code = "0x"
        self.fails("no contract code")
        del self.l1.receipts[self.direct]
        self.fails("no receipt")

    def test_chain_routing(self):
        self.fails("no --rpc URL for chain", ["https://base.invalid"])
        self.nodes["https://mainnet.invalid"] = Node(1)
        self.fails("not an accepted testnet", ["https://mainnet.invalid"])
        self.fails("two --rpc URLs", ["https://base.invalid", "https://base.invalid"])
        self.fails("http", ["file:///etc/passwd"])

    def test_transport_errors_do_not_leak_the_url(self):
        http_err = urllib.error.HTTPError(
            "https://x/SECRETKEY", 401, "SECRETKEY", None, io.BytesIO()
        )
        try:
            for error in (
                http_err,
                urllib.error.URLError("SECRETKEY"),
                ValueError("unknown url type: SECRETKEY"),
            ):
                with patch.object(matrix.urllib.request, "urlopen", side_effect=error):
                    self.fails("RPC eth_chainId failed")
        finally:
            http_err.close()

    def test_counterfactual_eth_call_catches_tautological_verifier(self):
        self.l1.tautological = True
        self.fails("tautological verifier")
        self.l1.tautological = False
        # Execution revert on mutated input is an accepted rejection.
        self.l1.mutated_error = {"code": 3, "message": "execution reverted"}
        self.invoke(*self.arguments())
        self.out.unlink()
        # Non-revert RPC error (e.g. rate limit) must still fail closed.
        self.l1.mutated_error = {"code": -32005, "message": "limit exceeded"}
        self.fails("limit exceeded")

    def test_reorg_and_receipt_consistency_fail_closed(self):
        # Pending / mismatched tx blockNumber
        self.l1.txs[self.direct]["blockNumber"] = None
        self.fails("blockNumber disagrees")
        self.l1.txs[self.direct]["blockNumber"] = "0x10"
        # Forked tx blockHash
        self.l1.txs[self.direct]["blockHash"] = "0x" + "dd" * 32
        self.fails("blockHash disagrees")
        self.l1.txs[self.direct]["blockHash"] = "0x" + "ee" * 32
        # Receipt target disagrees with tx target
        self.l1.receipts[self.direct]["to"] = "0x" + "99" * 20
        self.fails("receipt target disagrees")
        self.l1.receipts[self.direct]["to"] = TARGET
        # Canonical block hash changed between receipt fetch and eth_call
        self.l1.blocks["0x10"] = {"number": "0x10", "hash": "0x" + "ff" * 32}
        self.fails("canonical block hash changed")

    def test_stark_policy_word_and_short_calldata_guards(self):
        # Truncated verifyQuorum calldata must not silently shift bit positions.
        short = self.l1.add(QUORUM + b"\x00" * 70, 50_000)
        self.rows[0] = plan_row(short, SEPOLIA, "direct_1sig", "returns_true")
        self.fails("calldata too short")
        # Direct verifier rejects weighted mode (mode == 1).
        weighted_direct = self.l1.add(quorum_call(1, mode=1), 1_004_029)
        self.rows[0] = plan_row(weighted_direct, SEPOLIA, "direct_1sig", "returns_true")
        self.fails("policy threshold")
        # STARK verifyQuorumProof: weighted policy is rejected even when capacity suffices,
        # and fails capacity first when capacity < signers.
        n2_weighted = self.l1.add(quorum_proof_call(0xFFFFFFFF, mode=1, cap=16), 4_915_856)
        self.rows[0] = plan_row(n2_weighted, SEPOLIA, "stark_n2", "returns_true")
        self.fails("weighted policy does not commit to a signer count")
        self.rows[0] = plan_row(n2_weighted, SEPOLIA, "stark_n64", "returns_true")
        self.fails("policy capacity 16")
        # STARK verifyQuorumProof count mode: threshold=2 cannot pass as stark_n16.
        n2_count = self.l1.add(quorum_proof_call(2, mode=0, cap=16), 4_915_856)
        self.rows[0] = plan_row(n2_count, SEPOLIA, "stark_n16", "returns_true")
        self.fails("policy threshold 2")
        # Count mode threshold=16 on C=16 passes stark_n16.
        n16_count = self.l1.add(quorum_proof_call(16, mode=0, cap=16), 4_915_856)
        self.rows[0] = plan_row(n16_count, SEPOLIA, "stark_n16", "returns_true")
        self.invoke(*self.arguments())

    def test_legacy_eip155_chain_id_and_null_yparity(self):
        # Type-0 EIP-155 tx with Mainnet v=37 and omitted chainId field must fail closed.
        legacy_mainnet = {
            "type": "0x0",
            "nonce": "0x0",
            "gasPrice": "0x3b9aca00",
            "gas": "0x1000000",
            "from": "0x" + "12" * 20,
            "to": TARGET,
            "value": "0x0",
            "input": "0x" + quorum_call(1).hex(),
            "v": hex(1 * 2 + 35),
            "r": "0x" + "11" * 32,
            "s": "0x" + "22" * 32,
        }
        bad_tx = self.l1.add_raw(legacy_mainnet, 1_004_029)
        self.rows[0] = plan_row(bad_tx, SEPOLIA, "direct_1sig", "returns_true")
        self.fails("legacy EIP-155 chainId")
        # Same with Sepolia EIP-155 v passes.
        legacy_sepolia = {**legacy_mainnet, "v": hex(SEPOLIA * 2 + 35)}
        good_tx = self.l1.add_raw(legacy_sepolia, 1_004_029)
        self.rows[0] = plan_row(good_tx, SEPOLIA, "direct_1sig", "returns_true")
        # Type-2 tx with explicit "yParity": None falls back cleanly to "v".
        null_yp = {
            "type": "0x2",
            "chainId": hex(BASE),
            "nonce": "0x9",
            "maxPriorityFeePerGas": "0x3b9aca00",
            "maxFeePerGas": "0x77359400",
            "gas": "0x1000000",
            "from": "0x" + "12" * 20,
            "to": TARGET,
            "value": "0x0",
            "input": matrix.EXECUTE_SELECTOR + "44" * 40,
            "accessList": [],
            "yParity": None,
            "v": "0x1",
            "r": "0x" + "11" * 32,
            "s": "0x" + "22" * 32,
        }
        yp_tx = self.base.add_raw(null_yp, 4_915_856)
        self.rows[1] = plan_row(yp_tx, BASE, "stark_n16", "reverts_on_failure")
        self.invoke(*self.arguments())

    def test_plan_is_checked_before_any_request(self):
        self.rows[0]["privateKey"] = "0x1"
        self.fails("unknown fields")
        del self.rows[0]["privateKey"]
        self.rows[0]["distinctKeys"] = False
        self.fails("repeated_witness")
        self.assertEqual(self.l1.methods + self.base.methods + self.arb.methods, [])


class RenderTests(CommandCase):
    def rows(self):
        return [
            evidence(n=1),
            evidence("stark_n16", n=3, gas=4_915_856, size=104_388, rlp=104_504),
            evidence("stark_n2", n=4, gas=4_915_856, size=104_388, rlp=104_504),
        ]

    def test_empty_manifest_fabricates_nothing(self):
        report = matrix.render(manifest())
        self.assertIn("# Glaux Signature Selection", report)
        self.assertIn("UNAUDITED", report)
        self.assertIn("**0 of 84**", report)
        self.assertIn("no Ethereum Sepolia receipt", report)
        self.assertIn("no L2 Sepolia receipt", report)
        table_a = section(report, "## Table A", "## Table B")
        for scheme in matrix.SCHEMES:
            for network in ("Ethereum Sepolia", "L2 Sepolia"):
                cells = " | ".join([TBD] * 7)
                self.assertIn(f"| `{scheme}` | `direct_2sig` | {network} | {cells} |", table_a)
        table_b = section(report, "## Table B", "`t*` is")
        self.assertEqual(table_b.count(" | ".join([TBD] * 10)), 6 * 5 * 2)
        table_c = section(report, "## Table C", "## Table D")
        self.assertEqual(table_c.count(" | ".join([TBD] * 10)), 6 * 5)
        table_d = section(report, "## Table D", "## Receipt provenance")
        for phrase in (
            "EXPERIMENTAL / PROTOTYPE / NON-NIST",
            "STATEFUL",
            "95.9%",
            "floating-point",
            "EIP-8563",
            "EIP-8141",
            "leanVM",
            "Hegota",
        ):
            self.assertIn(phrase, table_d)
        # Key and signature sizes are specification facts, so no cell may be left open.
        self.assertNotIn("TBD", table_d)

    def test_lean_xmss_sizes_match_the_direct_verifier_sources(self):
        directory = REPOSITORY / EXAMPLES / "direct-lean-xmss"
        adapter = (directory / "DirectLeanXmssQuorumErc8569Verifier.sol").read_text(encoding="utf-8")
        verifier = (directory / "DirectLeanXmssVerifier.sol").read_text(encoding="utf-8")

        def constant(source, name):
            pattern = r"\bconstant\s+" + name + r"\s*=\s*(\d+)\s*;"
            return int(re.search(pattern, source).group(1))

        base, shift = re.search(
            r"return (\d+) \+ \(uint256\(height\) << (\d+)\);", verifier
        ).groups()
        height = constant(adapter, "TREE_HEIGHT")
        scheme = matrix.SCHEMES[LEANXMSS]
        self.assertEqual((scheme.public_key, scheme.signatures), (56, (2_524,)))
        self.assertEqual(constant(adapter, "PUBLIC_KEY_BYTES"), scheme.public_key)
        self.assertEqual(constant(verifier, "PUBLIC_KEY_BYTES"), scheme.public_key)
        self.assertEqual((constant(adapter, "SIGNATURE_BYTES"),), scheme.signatures)
        self.assertEqual((int(base) + (height << int(shift)),), scheme.signatures)
        (row,) = (row for row in matrix.decision_rows() if row[0] == f"`{LEANXMSS}`")
        self.assertEqual(row[3:6], ["56", "2,524", "30.8%"])

    def test_published_direct_report_has_the_current_table_d(self):
        # Table D does not depend on receipts, so any manifest renders the same section.
        path = REPOSITORY / "quorum/reports/v1-testnet/v1-testnet-matrix-direct.md"
        bounds = ("## Table D", "## Receipt provenance")
        self.assertEqual(
            section(path.read_text(encoding="utf-8"), *bounds),
            section(matrix.render(manifest()), *bounds),
        )

    def test_receipts_and_break_even(self):
        report = matrix.render(manifest(*self.rows()))
        link = "[`0x00000000…`](https://sepolia.etherscan.io/tx/0x" + "0" * 63
        self.assertIn(
            f"| `{SLH}` | `direct_1sig` | Ethereum Sepolia | 1,004,029 | 7,888 | 8,004 | no "
            f"| n/a (L1) | n/a (L1) | {link}1) |",
            report,
        )
        lead = f"| `{SLH}` | `stark_n16` | Ethereum Sepolia | 16 | 4,915,856 | 307,241.0 "
        self.assertIn(
            lead + f"| 104,388 | 104,504 | no | n/a (L1) | 5 / {TBD} | 14 / {TBD} |", report
        )
        two = evidence("direct_2sig", n=2, gas=1_987_058, size=15_776)
        report = matrix.render(manifest(two, *self.rows()))
        self.assertIn(lead + "| 104,388 | 104,504 | no | n/a (L1) | 5 / 5 | 14 / 14 |", report)
        self.assertIn("| 5† / 5† | 14† / 14† |", report)

    def test_l2_fee_and_network_isolation(self):
        rows = [
            evidence(n=1),
            # Above 2**53, where float formatting would round.
            evidence(
                "stark_n16", BASE, 2, gas=4_915_856, size=104_388, l1FeeWei=12_345_678_901_234_567
            ),
            evidence("stark_n16", ARBITRUM, 3, gas=4_915_856, size=104_388, gasUsedForL1=777),
        ]
        table_b = section(matrix.render(manifest(*rows)), "## Table B", "`t*` is")
        base = next(line for line in table_b.splitlines() if "[`0x" in line and "Base" in line)
        self.assertIn("| 12,345,678,901,234,567 |", base)
        # A Sepolia direct receipt is never a baseline for an L2 row.
        self.assertIn(f"| {TBD} / {TBD} | {TBD} / {TBD} |", base)
        self.assertIn("| not returned |", table_b)

    def test_repeated_witness_is_separated(self):
        repeated = evidence(
            "stark_n64", n=9, gas=7_777_777, fixture_mode="repeated_witness", distinctKeys=False
        )
        report = matrix.render(manifest(evidence(n=1), repeated))
        self.assertNotIn("7,777,777", section(report, "## Table A", "## Repeated-witness"))
        self.assertIn("7,777,777", section(report, "## Repeated-witness", "## Table C"))
        self.assertIn("Not distinct-signer evidence", report)
        self.assertIn("**1 of 84**", report)
        # An L2 repeated-witness receipt alone must not satisfy L2 completeness.
        l2_repeated = evidence(
            "stark_n64", BASE, n=10, gas=8_888_888, fixture_mode="repeated_witness", distinctKeys=False
        )
        l2_only = matrix.render(manifest(l2_repeated))
        self.assertIn("**0 of 84**", l2_only)
        self.assertIn("no L2 Sepolia receipt is recorded", l2_only)

    def test_lean_xmss_end_to_end_and_merge_256plus(self):
        xmss_direct = evidence("direct_1sig", SEPOLIA, n=21, scheme="lean-xmss-poseidon2", gas=250_000, size=3_200)
        xmss_merge = evidence(
            "stark_merge_256plus", SEPOLIA, n=22, scheme="lean-xmss-poseidon2", gas=6_000_000, size=100_000, signers=256
        )
        xmss_prover = {
            "scheme": "lean-xmss-poseidon2",
            "fixture_mode": "distinct_keys",
            "approvals": 256,
            "capacity": 256,
            "distinct_keys": 256,
            "l0_prove_s": 12.5,
            "verify_ms": 9.25,
            "proof_bytes": 99_000,
            "hardware": "linux/x86_64",
        }
        report = matrix.render(manifest(xmss_direct, xmss_merge), prover(xmss_prover))
        self.assertIn("`lean-xmss-poseidon2` | `direct_1sig` | Ethereum Sepolia | 250,000", report)
        self.assertIn("`lean-xmss-poseidon2` | `stark_merge_256plus` | Ethereum Sepolia | 256 | 6,000,000", report)
        table_c = section(report, "## Table C", "## Table D")
        self.assertIn("| `lean-xmss-poseidon2` | 256 | 256 | 12.50 |", table_c)
        self.assertNotIn("| `lean-xmss-poseidon2` | Merge 256+ |", table_c)

    def test_prover_metrics(self):
        run = {
            "scheme": SLH,
            "fixture_mode": "distinct_keys",
            "johnson_bits": 101.578338,
            "bench": bench_output(),
        }
        padded = {
            "scheme": "falcon-512",
            "fixture_mode": "repeated_witness",
            "approvals": 16,
            "l0_prove_s": 5.357,
            "peak_rss_kib": 512_000,
        }
        report = matrix.render(manifest(), prover(run, padded))
        table_c = section(report, "## Table C", "## Table D")
        self.assertIn(
            f"| `{SLH}` | 2 | 16 | 120.00 | 70.50 | 20.25 | 33.00 | 2.00 GiB | 12.500 "
            "| 103,993 | 101.58 | macos/aarch64, 8 threads |",
            table_c,
        )
        main, repeated = table_c.split("### Repeated-witness")
        self.assertNotIn("500.0 MiB", main)
        self.assertIn(f"| `falcon-512` | 16 | {TBD} | 5.36 | {TBD} |", repeated)
        self.assertIn("500.0 MiB", repeated)

    def test_bare_bench_output_resume_and_skip_l2(self):
        (run,) = matrix.prover_runs(bench_output())
        self.assertEqual((run["l0_prove_s"], run["l2_prove_s"]), (120.0, 33.0))
        self.assertIsNone(run["johnson_bits"])
        (run,) = matrix.prover_runs(bench_output(l0_real_proved=0))
        self.assertIsNone(run["l0_prove_s"])
        self.assertIsNone(run["l1a_prove_s"])
        self.assertIsNone(run["peak_rss_kib"])
        # Resumed padding slots also taint l1a_prove_s and peak_rss_kib.
        (run,) = matrix.prover_runs(bench_output(l0_padding_proved=0))
        self.assertEqual(run["l0_prove_s"], 120.0)
        self.assertIsNone(run["l1a_prove_s"])
        self.assertIsNone(run["peak_rss_kib"])
        (run,) = matrix.prover_runs(
            bench_output(hardware={"os": "linux", "arch": "x86_64", "cpu_threads": None})
        )
        self.assertEqual(run["hardware"], "linux/x86_64")
        (run,) = matrix.prover_runs(bench_output(skip_l2=True))
        for name in ("l2_prove_s", "verify_ms", "proof_bytes"):
            self.assertIsNone(run[name])
        with self.assertRaisesRegex(ValueError, "skip_l2 must be a boolean"):
            matrix.prover_runs(bench_output(skip_l2=0))

    def test_prover_claims_fail_closed(self):
        base = {"scheme": SLH, "fixture_mode": "distinct_keys", "approvals": 2}
        for data, pattern in (
            (bench_output(distinct_keys=None), "distinctKeys must be true"),
            (prover(base), "distinctKeys must be true"),
            (prover({**base, "distinct_keys": 1}), "distinct_keys must equal"),
            (prover({**base, "distinct_keys": 2, "command": "x --repeat"}), "--repeat"),
            (prover({**base, "distinct_keys": 2, "command": "x --repeat|tee out"}), "--repeat"),
            (prover({**base, "distinct_keys": 2, "command": "x --repeat;true"}), "--repeat"),
            (prover({**base, "distinct_keys": 2, "command": "(x --repeat)"}), "--repeat"),
            (prover({**base, "distinct_keys": 2, "l0_prove_s": -1}), "non-negative"),
            (prover({**base, "distinct_keys": 2}, {**base, "distinct_keys": 2}), "duplicate"),
        ):
            with self.subTest(pattern=pattern), self.assertRaisesRegex(ValueError, pattern):
                matrix.prover_runs(data)

    def test_command_is_deterministic_and_protects_inputs(self):
        path = self.save("m.json", manifest(*self.rows()))
        first, second = self.root / "a.md", self.root / "b.md"
        self.invoke("render", path, "--out", first)
        self.save("m.json", manifest(*self.rows()[::-1]))
        self.invoke("render", path, "--out", second)
        self.assertEqual(first.read_bytes(), second.read_bytes())
        original = path.read_bytes()
        self.reject("render", path, "--out", path)
        self.assertEqual(path.read_bytes(), original)
        link = self.root / "link.md"
        link.symlink_to(first)
        self.reject("render", path, "--out", link)
        self.reject("render", path, "--out", self.root / ".env")

    def test_validate_command(self):
        good = self.save("good.json", manifest(evidence()))
        self.assertIn("valid: 1 rows", self.invoke("validate", good))
        bad = self.save("bad.json", manifest(evidence(status=0)))
        self.reject("validate", bad, pattern="status must be 1")
        for text in ("{", '{"rows": [], "rows": []}', "NaN", "[" * 100_000):
            bad.write_text(text, encoding="utf-8")
            self.reject("validate", bad, pattern="invalid JSON")
        self.reject("validate", self.save(".env", manifest()), pattern="environment file")


if __name__ == "__main__":
    unittest.main()
