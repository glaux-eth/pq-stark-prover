"""Offline tests for the v1.0.0 testnet matrix harness. No network access."""

import io
import json
import tempfile
import unittest
import urllib.error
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
        "successCheck": "reverts_on_failure",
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
            ({"selector": "0xcf61b5e4"}, "requires successCheck returns_true"),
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


def quorum_call(threshold, *, mode=0, cap=16):
    """verifyQuorum calldata whose policy word carries the given threshold."""
    policy = bytes((1, mode, 7, cap)) + bytes(4) + threshold.to_bytes(4, "big") + bytes(20)
    return QUORUM + b"\x11" * 32 + b"\x22" * 32 + policy + b"\x33" * 10


def quorum_proof_call(threshold, *, mode=0, cap=16):
    """verifyQuorumProof calldata with a policy word at offset 36."""
    sel = bytes.fromhex(matrix.QUORUM_PROOF_SELECTOR[2:])
    policy = bytes((1, mode, 7, cap)) + bytes(4) + threshold.to_bytes(4, "big") + bytes(20)
    return sel + b"\x11" * 32 + policy + b"\x33" * 40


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
        stark = b"\xde\xad\xbe\xef" + bytes(30) + b"\x44" * 70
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
        self.assertEqual(
            (base["calldataBytes"], base["zeroBytes"], base["calldataTokens"]), (104, 30, 326)
        )
        self.assertEqual(base["eip7623FloorGas"], 24_260)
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
        # STARK verifyQuorumProof: N=2 weighted C=16 passes stark_n2, fails stark_n64.
        n2_weighted = self.l1.add(quorum_proof_call(0xFFFFFFFF, mode=1, cap=16), 4_915_856)
        self.rows[0] = plan_row(n2_weighted, SEPOLIA, "stark_n2", "returns_true")
        self.invoke(*self.arguments())
        self.out.unlink()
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
            "input": "0xdeadbeef" + "44" * 40,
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
            "TBD (not in this tree)",
        ):
            self.assertIn(phrase, table_d)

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
