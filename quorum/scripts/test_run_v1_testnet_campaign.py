"""Network-free tests of the v1 transaction runner and its consumer schemas."""

import fcntl
import gc
import io
import json
import os
import tempfile
import unittest
import urllib.error
import urllib.request
import warnings
from contextlib import chdir, redirect_stderr, redirect_stdout
from pathlib import Path
from unittest import mock

import bench_scheme_capacity as capacity
import run_v1_testnet_campaign as runner
import v1_testnet_matrix as matrix
import verify_v1_testnet_receipts as verifier

BASE = verifier.BASE_SEPOLIA
OP = verifier.OP_SEPOLIA
ARB = verifier.ARBITRUM_SEPOLIA
SEPOLIA = matrix.SEPOLIA
CHAINS = (SEPOLIA, BASE, OP, ARB)
CODE = bytes.fromhex("6001600052")
CODE_HASH = runner.transaction_hash(CODE)
SENDER = "0x" + "12" * 20
TARGET = "0x" + "34" * 20
BLOCK_HASH = "0x" + "56" * 32
NAME = "FixtureVerifier"
FEES = (10**10, 10**8, 10**9)


def fixture(scheme, regime, index):
    return {
        "scheme": scheme, "regime": regime, "contract_name": NAME,
        "calldata_hex": matrix.VERIFY_SELECTOR + f"{index:064x}" + "12" * 32,
        "fixture_mode": "distinct_keys", "distinctKeys": True, "successCheck": "returns_true",
        "exec_gas": 10_000, "signers": matrix.REGIMES[regime] or matrix.MERGE_MIN,
    }


def deployment(chain):
    return {"chain_id": chain, "contract_name": NAME, "address": TARGET,
            "codehash": CODE_HASH, "codeBytes": len(CODE)}


class MockNetwork:
    """Interprets the HTTP request body and returns JSON-RPC envelopes."""

    def __init__(self):
        self.calls = []
        self.signed = {}
        self.mined = {}
        self.sent = []
        self.gas = 29_000
        self.poster_gas = 700
        self.l1_fee = 400
        self.fail_send_once = False
        self.raw_unavailable = False
        self.mutate_raw = False
        self.bad_code = False
        self.bad_receipt_code = False
        self.reorg = False
        self.revert = False
        self.tautology = False
        self.false_result = False
        self.allowed_data = set()
        self.pending = False
        self.pending_nonce = None
        self.sign_calls = 0
        self.change_tx = False

    def sign(self, fields):
        chain, nonce, priority, max_fee, gas, to, value, data, _ = fields
        self.sign_calls += 1
        signature = bytes([73]) * 32 + bytes([35]) * 32 + b"\x1c"
        r = int.from_bytes(signature[:32], "big")
        s = int.from_bytes(signature[32:64], "big")
        raw = runner.type2([*fields, 1, r, s])
        wanted = runner.transaction_hash(raw)
        tx = {
            "hash": wanted, "from": SENDER, "to": "0x" + to.hex(), "type": "0x2",
            "value": hex(value), "nonce": hex(nonce), "gas": hex(gas), "input": "0x" + data.hex(),
            "chainId": hex(chain), "maxPriorityFeePerGas": hex(priority), "maxFeePerGas": hex(max_fee),
            "r": hex(r), "s": hex(s), "yParity": "0x1", "accessList": [],
            "blockNumber": hex(100 + nonce), "blockHash": BLOCK_HASH,
        }
        self.signed[wanted] = (raw, tx)
        return signature

    def open(self, request, timeout):
        self.assert_request(request, timeout)
        chain = int(request.host.split(".")[0][3:])
        body = json.loads(request.data)
        method, params = body["method"], body["params"]
        self.calls.append((chain, method))
        reply = {"jsonrpc": "2.0", "id": body["id"]}
        if method == "eth_getRawTransactionByHash" and self.raw_unavailable:
            reply["error"] = {"code": -32601, "message": "provider does not implement this method"}
        else:
            reply["result"] = self.result(chain, method, params)
        return io.BytesIO(json.dumps(reply).encode())

    @staticmethod
    def assert_request(request, timeout):
        if request.method != "POST" or timeout != 30 or request.get_header("Content-type") != "application/json":
            raise AssertionError("incorrect HTTP request")

    def result(self, chain, method, params):
        if method == "eth_chainId":
            return hex(chain)
        if method == "eth_getCode":
            bad = self.bad_code or (self.bad_receipt_code and params[1] != "latest")
            return ("0x" + CODE.hex()) if not bad else "0x" + "33" * len(CODE)
        if method == "eth_estimateGas":
            return hex(self.gas)
        if method == "eth_call":
            call, tag = params
            if call["to"] == runner.ARB_NODE:
                data = call["data"]
                if tag != "pending" or not data.startswith(runner.ARB_ESTIMATE):
                    raise AssertionError("wrong NodeInterface call")
                body = bytes.fromhex(data[10:])
                length = int.from_bytes(body[96:128], "big")
                if (
                    body[:32] != bytes(12) + bytes.fromhex(TARGET[2:])
                    or body[32:64] != bytes(32) or int.from_bytes(body[64:96], "big") != 96
                    or "0x" + body[128:128 + length].hex() not in self.allowed_data
                ):
                    raise AssertionError("invalid NodeInterface arguments")
                return "0x" + b"".join(
                    n.to_bytes(32, "big") for n in (self.gas + self.poster_gas, self.poster_gas, 1, 1)
                ).hex()
            accepts = not self.false_result and (call["data"] in self.allowed_data or self.tautology)
            return "0x" + int(accepts).to_bytes(32, "big").hex()
        if method == "eth_getTransactionCount":
            if params != [SENDER, "pending"]:
                raise AssertionError("incorrect sender or nonce block tag")
            if self.pending_nonce is not None:
                return hex(self.pending_nonce)
            return hex(sum(tx["chainId"] == hex(chain) for tx in self.mined.values()))
        if method == "eth_sendRawTransaction":
            wire = bytes.fromhex(params[0][2:])
            wanted = runner.transaction_hash(wire)
            _, tx = self.signed[wanted]
            self.mined[wanted] = tx
            self.sent.append(wanted)
            if self.fail_send_once:
                self.fail_send_once = False
                raise OSError("the response was lost")
            return wanted
        if method == "eth_getTransactionByHash":
            tx = self.mined.get(params[0])
            if tx is not None and self.change_tx:
                return {**tx, "input": tx["input"] + "01"}
            return tx
        if method == "eth_getRawTransactionByHash":
            raw, _ = self.signed[params[0]]
            return "0x" + (raw + b"\x00" if self.mutate_raw else raw).hex()
        if method == "eth_getBlockByNumber":
            return {"hash": "0x" + "61" * 32 if self.reorg else BLOCK_HASH}
        if method == "eth_getTransactionReceipt":
            tx = self.mined.get(params[0])
            if tx is None or self.pending:
                return None
            receipt = {
                "status": "0x0" if self.revert else "0x1", "transactionHash": tx["hash"],
                "to": tx["to"], "blockNumber": tx["blockNumber"], "blockHash": BLOCK_HASH,
                "gasUsed": tx["gas"],
            }
            if chain in runner.OP_STACK and self.l1_fee is not None:
                receipt.update(l1Fee=hex(self.l1_fee), l1GasUsed="0x1")
            if chain == ARB and self.poster_gas is not None:
                receipt["gasUsedForL1"] = hex(self.poster_gas)
            return receipt
        raise AssertionError(f"unmocked method: {method}")


class CampaignTests(unittest.TestCase):
    def setUp(self):
        workspace = Path(__file__).absolute().parents[2]
        self.temp = self.enterContext(tempfile.TemporaryDirectory(dir=workspace))
        self.directory = Path(self.temp)
        self.fixtures = self.directory / "fixtures"
        self.fixtures.mkdir()
        self.manifest = self.directory / "deployments.json"
        self.output = self.directory / "receipts.json"
        self.journal = self.directory / "journal.jsonl"
        self.plan = self.directory / "plan.json"
        self.summary = self.directory / "summary.json"
        self.network = MockNetwork()
        self.write_manifest()
        self.files = []
        for scheme in matrix.SCHEMES:
            for regime in matrix.REGIMES:
                index = len(self.files)
                doc = fixture(scheme, regime, index)
                file = self.fixtures / f"{index:02}.json"
                self.files.append(file)
                self.write(file, doc)
                self.network.allowed_data.add(doc["calldata_hex"])
        self.enterContext(mock.patch.object(runner, "ROOT", self.directory))
        self.open = self.enterContext(mock.patch.object(
            urllib.request.OpenerDirector, "open", side_effect=self.network.open
        ))
        self.enterContext(mock.patch.object(
            urllib.request, "urlopen", side_effect=AssertionError("unexpected network call")
        ))
        self.tools = self.enterContext(mock.patch.object(runner.shutil, "which", return_value="/mock/cast"))
        self.address = self.enterContext(mock.patch.object(runner.CastSigner, "address", return_value=SENDER))
        self.enterContext(mock.patch.object(runner.CastSigner, "sign", side_effect=self.network.sign))
        self.env = {f"RPC_{chain}": f"https://rpc{chain}.example.invalid/rpc" for chain in CHAINS}
        self.enterContext(mock.patch.dict(os.environ, self.env))

    @staticmethod
    def write(path, doc):
        path.write_text(json.dumps(doc), encoding="utf-8")

    @staticmethod
    def read(path):
        return json.loads(path.read_text(encoding="utf-8"))

    def write_manifest(self, chains=CHAINS):
        self.write(self.manifest, {
            "schema_version": 1, "kind": verifier.DEPLOYMENT_KIND,
            "deployments": [deployment(chain) for chain in chains],
        })

    def change(self, file, **fields):
        doc = self.read(file)
        doc.update(fields)
        self.write(file, doc)

    def invoke(self, command, *args, chain=None, success=True):
        cli = [command]
        if command != "check-receipts":
            cli += ["--manifest", str(self.manifest), "--fixtures", str(self.fixtures)]
            if chain:
                cli += ["--chain", str(chain)]
        stdout, stderr = io.StringIO(), io.StringIO()
        with redirect_stdout(stdout), redirect_stderr(stderr):
            try:
                status = runner.main([*cli, *map(str, args)])
            except SystemExit as exc:
                status = exc.code
        self.assertEqual(status, 0 if success else 2, stderr.getvalue())
        self.assertEqual(stderr.getvalue() if success else stdout.getvalue(), "")
        return stdout.getvalue() if success else stderr.getvalue()

    def execute(self, chain=SEPOLIA, *, dry=False, success=True, extra=()):
        args = ["--dry-run"] if dry else ["--rpc-env", f"RPC_{chain}", "--key-env", "MOCK_SIGNER_PK"]
        return self.invoke(
            "execute", *args, "--out", self.output, "--journal", self.journal, *extra,
            chain=chain, success=success,
        )

    def test_plan_covers_all_chains_and_is_deterministic(self):
        self.invoke("plan", "--out", self.plan)
        original = self.plan.read_bytes()
        self.invoke("plan", "--out", self.plan)
        self.assertEqual(self.plan.read_bytes(), original)
        report = self.read(self.plan)
        rows = report["transactions"]
        self.assertEqual(len(rows), 140)
        self.assertEqual({row["chainId"] for row in rows}, set(CHAINS))
        self.assertEqual({(row["mode"], row["signers"]) for row in rows}, {
            ("direct_1sig", 1), ("direct_2sig", 2), ("stark_l2", 2), ("stark_l2", 16),
            ("stark_l2", 64), ("stark_l2", 128), ("merge_tree", 256),
        })
        self.assertEqual({row["scheme"] for row in rows}, set(matrix.SCHEMES))
        self.open.assert_not_called()

    def test_gas_and_eth_budget(self):
        doc = json.loads(self.invoke("plan", "--max-fee-gwei", "12.5", "--l1-blob-gwei", "2"))
        self.assertEqual(doc["max_fee_wei_per_gas"], 12_500_000_000)
        for row in doc["transactions"]:
            chain = row["chainId"]
            tokens = row["calldataTokens"]
            self.assertEqual(row["gas_floor"], 21_000 + (4 if chain == ARB else 10) * tokens)
            self.assertEqual(row["execution_tx_gas_cap"], 32_000_000 if chain == ARB else 16_777_216)
            self.assertEqual(row["estimated_worst_case_execution_tx_gas"], 31_000 + 4 * tokens)
            self.assertEqual(row["estimated_budget_wei"],
                             (31_000 + 4 * tokens) * 12_500_000_000 + row["l1_blob_allowance_wei"])
            self.assertEqual(row["l1_blob_allowance_wei"] == 0, chain == SEPOLIA)
        self.assertEqual(doc["estimated_budget_wei"],
                         sum(row["estimated_budget_wei"] for row in doc["transactions"]))
        self.assertEqual(doc["estimated_budget_eth"], runner.eth(doc["estimated_budget_wei"]))

    def test_custom_merge_count(self):
        merged = self.files[6]
        self.change(merged, signers=1024)
        rows = json.loads(self.invoke("plan", chain=SEPOLIA))["transactions"]
        self.assertIn(1024, {r["signers"] for r in rows})

    def test_c16_only_schemes_do_not_require_larger_single_statement_fixtures(self):
        larger = {"stark_n64", "stark_n128"}
        wide_schemes = {"slh-dsa-sha2-128s", "falcon-512"}
        for path in self.files:
            row = self.read(path)
            if row["regime"] in larger and row["scheme"] not in wide_schemes:
                path.unlink()
        rows = json.loads(self.invoke("plan", chain=SEPOLIA))["transactions"]
        expected = {
            (scheme, regime) for scheme in matrix.SCHEMES for regime in matrix.REGIMES
            if regime not in larger or scheme in wide_schemes
        }
        self.assertEqual({(row["scheme"], row["regime"]) for row in rows}, expected)
        self.assertEqual(len(rows), len(expected))

    def test_direct_only_scope_selects_both_regimes(self):
        rows = json.loads(self.invoke(
            "plan", "--scope", "direct-only", "--regimes", "direct_1sig,direct_2sig",
            chain=SEPOLIA,
        ))
        self.assertEqual(rows["scope"], "direct-only")
        self.assertEqual(len(rows["transactions"]), 10)
        all_chains = json.loads(self.invoke("plan", "--scope", "direct-only"))
        self.assertEqual(len(all_chains["transactions"]), 40)
        self.assertEqual({(row["scheme"], row["regime"]) for row in rows["transactions"]},
                         {(scheme, regime) for scheme in matrix.SCHEMES for regime in matrix.DIRECT})
        self.assertIn("requires both Direct regimes", self.invoke(
            "plan", "--scope", "direct-only", "--regimes", "direct_1sig", success=False,
        ))

    def test_unknown_and_duplicate_regimes_are_rejected(self):
        for regimes in ("direct_1sig,unknown", "direct_1sig,direct_1sig", "direct_1sig,"):
            with self.subTest(regimes=regimes):
                self.invoke("plan", "--regimes", regimes, "--out", self.plan, success=False)
                self.assertFalse(self.plan.exists())

    def test_chain_fee_overrides_apply_to_budget_and_signed_transactions(self):
        options = ("--scope", "direct-only", "--chain-max-fee-gwei", f"{BASE}=0.000000019",
                   "--chain-max-fee-gwei", f"{SEPOLIA}=2.5")
        plan = json.loads(self.invoke("plan", *options))
        fees = {SEPOLIA: (2_500_000_000, 100_000_000), BASE: (19, 1),
                OP: FEES[:2], ARB: FEES[:2]}
        self.assertEqual(plan["fees_by_chain"], {
            str(chain): {"max_fee_wei_per_gas": max_fee, "priority_fee_wei_per_gas": tip}
            for chain, (max_fee, tip) in fees.items()
        })
        for row in plan["transactions"]:
            self.assertEqual(row["estimated_budget_wei"],
                             row["estimated_worst_case_execution_tx_gas"] * fees[row["chainId"]][0]
                             + row["l1_blob_allowance_wei"])
        self.execute(chain=BASE, extra=("--scope", "direct-only", "--chain-max-fee-gwei", f"{BASE}=0.000000019"))
        self.assertTrue(self.network.signed)
        self.assertEqual({(tx["maxFeePerGas"], tx["maxPriorityFeePerGas"])
                          for _, tx in self.network.signed.values()}, {("0x13", "0x1")})

    def test_invalid_chain_fee_overrides_fail_before_writing_plan(self):
        for value in (f"{SEPOLIA}", f"{SEPOLIA}=NaN", f"{SEPOLIA}=-1", f"{SEPOLIA}=0",
                      f"{SEPOLIA}=0.0000000001", "1=2", f"{BASE}=2"):
            with self.subTest(value=value):
                self.invoke("plan", "--chain-max-fee-gwei", value, "--out", self.plan,
                            chain=SEPOLIA, success=False)
                self.assertFalse(self.plan.exists())
        self.assertIn("unique selected chains", self.invoke(
            "plan", "--chain-max-fee-gwei", f"{SEPOLIA}=2", "--chain-max-fee-gwei", f"{SEPOLIA}=3",
            success=False,
        ))
        self.assertIn("cover the priority fee", self.invoke(
            "plan", "--chain-max-fee-gwei", f"{SEPOLIA}=1", "--priority-fee-gwei", "2", success=False,
        ))

    def test_missing_fixture(self):
        self.files[0].unlink()
        self.assertIn("missing fixture", self.invoke("plan", chain=SEPOLIA, success=False))

    def test_duplicate_fixture(self):
        self.write(self.fixtures / "duplicate.json", self.read(self.files[0]))
        self.assertIn("duplicate fixture", self.invoke("plan", success=False))

    def test_chain_specific_fixture_overrides_shared(self):
        doc = {**self.read(self.files[0]), "chainId": ARB, "exec_gas": 1_000_000}
        self.write(self.fixtures / "arb.json", doc)
        tuples = {
            (row["chainId"], row["estimated_worst_case_execution_tx_gas"] > 1_000_000)
            for row in json.loads(self.invoke("plan"))["transactions"]
            if row["scheme"] == doc["scheme"] and row["regime"] == doc["regime"]
        }
        self.assertEqual(tuples, {(chain, chain == ARB) for chain in CHAINS})

    def test_native_deployer_manifest_bridge(self):
        role = runner.deploy.role("slh-dsa-sha2-128s", runner.deploy.DIRECT_VERIFIER)
        self.write(self.manifest, {
            "schema_version": 1, "chain_id": SEPOLIA,
            "contracts": [{"role": role, "depends_on": [], "address": TARGET,
                           "codehash": CODE_HASH, "runtime_size_bytes": len(CODE)}],
        })
        for file in self.files:
            self.change(file, contract_name="GlauxSlhVerifier")
        rows = json.loads(self.invoke("plan"))["transactions"]
        self.assertEqual(len(rows), 35)
        self.assertEqual({r["contract_name"] for r in rows}, {"GlauxSlhVerifier"})

    def test_manifest_requires_nonempty_codehash(self):
        doc = self.read(self.manifest)
        doc["deployments"][0]["codehash"] = "0x" + "00" * 32
        self.write(self.manifest, doc)
        self.assertIn("nonempty code", self.invoke("plan", success=False))

    def test_manifest_rejects_bad_address(self):
        doc = self.read(self.manifest)
        doc["deployments"][0]["address"] = "0x" + "00" * 20
        self.write(self.manifest, doc)
        self.assertIn("zero address", self.invoke("preflight", "--dry-run", success=False))

    def test_dry_preflight_checks_no_tools_or_network(self):
        self.assertIn("140 transactions", self.invoke("preflight", "--dry-run"))
        self.open.assert_not_called()
        self.tools.assert_not_called()

    def test_live_preflight_checks_configured_tools(self):
        self.tools.return_value = None
        self.assertIn("cast and forge", self.invoke("preflight", chain=SEPOLIA, success=False))
        self.open.assert_not_called()

    def test_live_preflight_validates_code_and_estimates_gas(self):
        self.invoke("preflight", "--rpc-env", f"RPC_{SEPOLIA}", chain=SEPOLIA)
        self.assertIn((SEPOLIA, "eth_getCode"), self.network.calls)
        self.assertEqual(self.network.calls.count((SEPOLIA, "eth_estimateGas")), 35)
        self.assertFalse(self.network.sent)

    def test_live_preflight_rejects_code_hash_mismatch(self):
        self.network.bad_code = True
        error = self.invoke("preflight", "--rpc-env", f"RPC_{SEPOLIA}", chain=SEPOLIA, success=False)
        self.assertIn("codeHash", error)
        self.assertNotIn((SEPOLIA, "eth_estimateGas"), self.network.calls)

    def test_live_preflight_rejects_wrong_chain(self):
        error = self.invoke("preflight", "--rpc-env", f"RPC_{BASE}", chain=SEPOLIA, success=False)
        self.assertIn("unexpected or duplicate chain", error)

    def test_refund_headroom_counts_against_sepolia_cap(self):
        row = self.read(self.files[0])
        data = bytes.fromhex(row["calldata_hex"][2:])
        intrinsic = 21_000 + 4 * matrix.calldata_metrics(data)["calldataTokens"]
        self.change(self.files[0], exec_gas=16_777_216 - intrinsic, refund_gas=1)
        self.assertIn("transaction cap", self.invoke("preflight", "--dry-run", chain=SEPOLIA, success=False))

    def test_gas_estimate_cannot_exceed_osaka_cap(self):
        self.network.gas = 16_777_217
        self.assertIn("floor or cap", self.execute(success=False))
        self.assertFalse(self.network.sent)

    def test_oversized_rlp_rejected_even_when_calldata_below_ceiling(self):
        calldata = matrix.EXECUTE_SELECTOR + "cc" * (matrix.GOSSIP_LIMIT - 5)
        self.change(self.files[0], calldata_hex=calldata, successCheck="reverts_on_failure")
        error = self.invoke("preflight", "--dry-run", chain=SEPOLIA, success=False)
        self.assertIn("signed RLP exceeds 128 KiB", error)
        error = self.invoke("preflight", "--dry-run", "--allow-over-128kib-builder",
                            chain=SEPOLIA, success=False)
        self.assertIn("signed RLP exceeds 128 KiB", error)
        self.open.assert_not_called()

    def test_oversized_stark_and_merge_are_opt_in_and_resumable(self):
        regimes = ("stark_n16", "stark_merge_256plus")
        for path in self.files:
            row = self.read(path)
            if row["scheme"] == "slh-dsa-sha2-128s" and row["regime"] in regimes:
                self.change(path, calldata_hex=row["calldata_hex"] + "ab" * (matrix.GOSSIP_LIMIT + 5000))
        selected = ("--regimes", ",".join(regimes))
        self.assertIn("signed RLP exceeds 128 KiB", self.execute(dry=True, extra=selected, success=False))
        self.assertFalse(self.journal.exists())
        self.assertFalse(self.output.exists())
        options = (*selected, "--allow-over-128kib-builder")
        self.execute(dry=True, extra=options)
        data = self.read(self.output)
        over = [row for row in data["receipts"] if row["rlpBytes"] > matrix.GOSSIP_LIMIT]
        self.assertEqual(sorted(row["regime"] for row in over), sorted(regimes))
        for row in over:
            self.assertIs(row["over_128kib_mempool_cap"], True)
            self.assertEqual(row["submission_channel"], verifier.BUILDER_CHANNEL)
        saved = self.journal.read_bytes(), self.output.read_bytes()
        self.execute(dry=True, extra=options)
        self.assertEqual(saved, (self.journal.read_bytes(), self.output.read_bytes()))
        self.open.assert_not_called()

    def test_raw_key_argument_rejected_and_not_echoed(self):
        value = "0x" + "7a" * 32
        for option in ("--key-env", "--private-key"):
            error = self.invoke("execute", "--dry-run", option, value, success=False)
            self.assertNotIn(value, error)
        self.open.assert_not_called()

    def test_cast_receives_signing_value_only_over_private_terminal(self):
        dummy = "0x" + "6d" * 32
        process = mock.MagicMock()
        process.__enter__.return_value = process
        process.poll.return_value = 0
        process.returncode = 0
        process.communicate.return_value = (SENDER.encode() + b"\n", b"")
        with (
            mock.patch.object(runner, "environment_value", return_value=dummy),
            mock.patch.object(runner.pty, "openpty", return_value=(17, 18)),
            mock.patch.object(runner.termios, "tcgetattr", return_value=[0, 0, 0, runner.termios.ECHO]),
            mock.patch.object(runner.termios, "tcsetattr") as tty,
            mock.patch.object(runner.select, "select", return_value=([17], [], [])),
            mock.patch.object(runner.os, "read", return_value=b"Enter private key:"),
            mock.patch.object(runner.os, "write", return_value=65) as write,
            mock.patch.object(runner.os, "close"),
            mock.patch.object(runner.subprocess, "Popen", return_value=process) as popen,
        ):
            self.assertEqual(runner.CastSigner("/mock/cast", "MOCK_SIGNER_PK").wallet(
                "address", "--interactive"
            ), SENDER)
        write.assert_called_once_with(17, dummy[2:].encode() + b"\n")
        self.assertEqual(tty.call_args.args[-1][3] & runner.termios.ECHO, 0)
        self.assertNotIn(dummy[2:], str(popen.call_args))
        self.assertNotIn("MOCK_SIGNER_PK", popen.call_args.kwargs["env"])

    def test_secret_rpc_url_rejected_and_not_echoed(self):
        for suffix in ("?api_key=short", "/xv90q", "/v2/ac", "/%61"):
            with self.subTest(suffix=suffix), mock.patch.dict(
                os.environ, {"BAD_RPC": "https://rpc.example.invalid" + suffix}
            ):
                error = self.invoke("preflight", "--rpc-env", "BAD_RPC", chain=SEPOLIA, success=False)
                self.assertIn("without credentials", error)
                self.assertNotIn(suffix, error)
        self.open.assert_not_called()

    def test_raw_rpc_url_argument_rejected_and_not_echoed(self):
        url = "https://provider.invalid/?api_key=short"
        error = self.invoke("preflight", "--rpc-env", url, chain=SEPOLIA, success=False)
        self.assertNotIn(url, error)
        self.open.assert_not_called()

    def test_rpc_error_message_is_not_echoed(self):
        message = "private provider output"
        response = {"jsonrpc": "2.0", "id": 1, "error": {"code": -32000, "message": message}}
        self.open.side_effect = lambda *a, **k: io.BytesIO(json.dumps(response).encode())
        error = self.invoke("preflight", "--rpc-env", f"RPC_{SEPOLIA}", chain=SEPOLIA, success=False)
        self.assertNotIn(message, error)
        self.assertIn("eth_chainId", error)

    def test_keyed_rpc_opt_in_keeps_credentials_out_of_errors_and_artifacts(self):
        fake_key = "fixture-rpc-credential"
        url = f"https://rpc{SEPOLIA}.g.alchemy.com/v2/{fake_key}?key={fake_key}"
        opts = ("--scope", "direct-only")
        with mock.patch.dict(os.environ, {f"RPC_{SEPOLIA}": url}):
            rejected = self.execute(success=False, extra=opts)
            self.assertIn("without credentials", rejected)
            self.open.assert_not_called()
            self.assertFalse(self.journal.exists())
            self.assertFalse(self.output.exists())

            opened_fps = []

            def failing_http(request, timeout):
                if json.loads(request.data)["method"] == "eth_sendRawTransaction":
                    err = urllib.error.HTTPError(url, 503, fake_key, {}, io.BytesIO(url.encode()))
                    opened_fps.append(err.fp)
                    raise err
                return self.network.open(request, timeout)

            self.open.side_effect = failing_http
            allowed = (*opts, "--allow-keyed-rpc")
            with warnings.catch_warnings(record=True) as caught:
                warnings.simplefilter("always", ResourceWarning)
                failure = self.execute(success=False, extra=allowed)
                self.assertEqual(len(opened_fps), 1)
                self.assertTrue(opened_fps[0].closed)
                gc.collect()
            self.assertEqual(
                [str(w.message) for w in caught if issubclass(w.category, ResourceWarning)],
                [],
            )
            self.assertIn("eth_sendRawTransaction returned an unreadable response", failure)
            self.assertFalse(self.output.exists())
            self.assertTrue(self.journal.exists())
            self.assertEqual(self.open.call_args.args[0].full_url, url)
            self.open.side_effect = self.network.open
            stdout = self.execute(extra=allowed)
            self.assertIn("Collected 10 receipts", stdout)

        for artifact in (rejected, failure, stdout, self.journal.read_text(), self.output.read_text()):
            self.assertNotIn(fake_key, artifact)
            self.assertNotIn(url, artifact)
            self.assertNotIn("g.alchemy.com", artifact)

    def test_http_error_close_failure_still_returns_sanitized_error(self):
        fake_key = "fixture-rpc-close-failure"
        url = f"https://rpc{SEPOLIA}.g.alchemy.com/v2/{fake_key}"
        err = urllib.error.HTTPError(url, 503, fake_key, {}, io.BytesIO(url.encode()))
        orig_close = err.close
        close_called = False

        def failing_close():
            nonlocal close_called
            close_called = True
            raise OSError(f"close failed for {fake_key}")

        err.close = failing_close
        self.open.side_effect = lambda request, timeout: (_ for _ in ()).throw(err)
        try:
            with mock.patch.dict(os.environ, {f"RPC_{SEPOLIA}": url}):
                failure = self.invoke(
                    "preflight", "--rpc-env", f"RPC_{SEPOLIA}", "--allow-keyed-rpc",
                    "--scope", "direct-only", chain=SEPOLIA, success=False,
                )
        finally:
            orig_close()
        self.assertTrue(close_called)
        self.assertIn("eth_chainId returned an unreadable response", failure)
        self.assertNotIn(fake_key, failure)
        self.assertNotIn(url, failure)

    def test_keyed_rpc_userinfo_is_only_sent_as_an_authorization_header(self):
        url = f"https://fixture-user:fixture-password@rpc{SEPOLIA}.infura.io/v3/project"
        with mock.patch.dict(os.environ, {f"RPC_{SEPOLIA}": url}):
            self.invoke("preflight", "--rpc-env", f"RPC_{SEPOLIA}", "--allow-keyed-rpc",
                        "--scope", "direct-only", chain=SEPOLIA)
        request = self.open.call_args.args[0]
        self.assertEqual(request.full_url, f"https://rpc{SEPOLIA}.infura.io/v3/project")
        self.assertEqual(request.get_header("Authorization"),
                         "Basic Zml4dHVyZS11c2VyOmZpeHR1cmUtcGFzc3dvcmQ=")

    def test_env_files_rejected_without_opening_them(self):
        for name in (".env", ".envrc", ".env.local"):
            with self.subTest(name=name):
                listing = [(str(self.directory), ["fixtures"], []), (str(self.fixtures), [], [name])]
                with mock.patch.object(runner.os, "walk", return_value=iter(listing)):
                    self.assertIn("environment", self.invoke("preflight", "--dry-run", success=False))

    def test_env_output_path_rejected(self):
        target = self.directory / ".env.output"
        self.assertIn("environment paths", self.invoke("plan", "--out", target, success=False))
        self.assertFalse(target.exists())

    def test_symlink_input_rejected(self):
        target = self.directory / "link.json"
        target.symlink_to(self.manifest)
        self.manifest = target
        self.assertIn("without symlinks", self.invoke("plan", success=False))

    def test_symlink_output_parent_rejected(self):
        link = self.directory / "alias"
        link.symlink_to(self.fixtures, target_is_directory=True)
        self.assertIn("without symlinks", self.invoke("plan", "--out", link / "plan.json", success=False))

    def test_root_traversal_rejected(self):
        self.assertIn("traversal", self.invoke("plan", "--out", self.fixtures / ".." / "plan.json",
                                              success=False))

    def test_output_must_not_replace_input(self):
        self.assertIn("distinct", self.invoke("plan", "--out", self.manifest, success=False))

    def test_journal_and_output_cannot_alias_by_case(self):
        error = self.invoke(
            "execute", "--dry-run", "--out", self.output,
            "--journal", self.output.with_name(self.output.name.upper()), success=False,
        )
        self.assertIn("must be distinct", error)
        self.assertFalse(self.output.exists())

    def test_existing_receipts_from_another_journal_are_protected(self):
        self.execute(dry=True)
        before = self.output.read_bytes()
        self.journal = self.directory / "another.jsonl"
        self.assertIn("disagree with this journal", self.execute(dry=True, success=False))
        self.assertEqual(self.output.read_bytes(), before)

    def test_dry_run_strict_roundtrip_and_benchmark_import(self):
        self.assertIn("Simulated 35 receipts", self.execute(dry=True))
        self.open.assert_not_called()
        self.address.assert_not_called()
        self.assertFalse(self.network.sign_calls)
        stdout = io.StringIO()
        with redirect_stdout(stdout):
            status = verifier.main(["--input", str(self.output), "--out", str(self.summary), "--strict"])
        self.assertEqual(status, 0)
        self.assertIn("consistent: 35 receipts", stdout.getvalue())
        imported = capacity.parse_receipts(self.read(self.summary))
        self.assertEqual(len(imported), 35)
        self.assertTrue(all(row["synthetic"] for entries in imported.values() for row in entries.values()))
        table = self.invoke("check-receipts", "--input", self.output, "--manifest", self.manifest)
        self.assertIn("| falcon-512 | 1 | 1 | 4 | 1 |", table)

    def test_dry_run_journal_idempotent(self):
        self.execute(dry=True)
        before = self.journal.read_bytes(), self.output.read_bytes()
        self.execute(dry=True)
        self.assertEqual(before, (self.journal.read_bytes(), self.output.read_bytes()))

    def test_dry_run_and_live_default_receipts_can_coexist(self):
        with chdir(self.directory):
            self.invoke("execute", "--dry-run", chain=SEPOLIA)
            dry_output = self.directory / "dry-run-receipts.json"
            before = dry_output.read_bytes()
            self.assertFalse(self.output.exists())
            self.invoke("execute", "--rpc-env", f"RPC_{SEPOLIA}", "--key-env", "MOCK_SIGNER_PK",
                        chain=SEPOLIA)
        self.assertEqual(dry_output.read_bytes(), before)
        self.assertEqual(len(self.read(self.output)["receipts"]), 35)

    def test_changed_plan_rejected_by_journal(self):
        self.execute(dry=True)
        self.change(self.files[0], exec_gas=20_000)
        self.assertIn("different campaign", self.execute(dry=True, success=False))

    def test_journal_rejects_header_values_with_wrong_types(self):
        self.execute(dry=True)
        header_line, records = self.journal.read_bytes().split(b"\n", 1)
        header = json.loads(header_line)
        for field, value in (("schema_version", True), ("schema_version", 1.0), ("dry_run", 1)):
            with self.subTest(field=field, value=value):
                changed_header = json.dumps({**header, field: value}).encode() + b"\n"
                changed_journal = changed_header + records
                self.journal.write_bytes(changed_journal)
                self.assertIn("different campaign", self.execute(dry=True, success=False))
                self.assertEqual(changed_journal, self.journal.read_bytes())

    def test_torn_final_record_is_repaired(self):
        self.execute(dry=True)
        before = self.journal.read_bytes()
        with self.journal.open("ab") as stream:
            stream.write(b'{"index":')
        self.execute(dry=True)
        self.assertEqual(before, self.journal.read_bytes())

    def test_torn_matching_header_is_repaired(self):
        self.execute(dry=True)
        before = self.journal.read_bytes()
        header = before.split(b"\n", 1)[0]
        self.journal.write_bytes(header[:-1])
        self.output.unlink()
        self.execute(dry=True)
        self.assertEqual(self.journal.read_bytes(), before)

    def test_unrelated_unterminated_file_is_rejected_without_truncating(self):
        self.journal.write_bytes(b"abc")
        self.journal.chmod(0o600)
        error = self.execute(dry=True, success=False)
        self.assertIn("journal belongs to a different campaign or is not a journal", error)
        self.assertEqual(self.journal.read_bytes(), b"abc")

    def test_invalid_complete_journal_record_is_not_truncated(self):
        self.execute(dry=True)
        with self.journal.open("ab") as stream:
            stream.write(b'not-json\n')
        before = self.journal.read_bytes()
        self.execute(dry=True, success=False)
        self.assertEqual(before, self.journal.read_bytes())

    def test_concurrent_journal_access_rejected(self):
        with self.journal.open("wb") as stream:
            self.journal.chmod(0o600)
            fcntl.flock(stream, fcntl.LOCK_EX | fcntl.LOCK_NB)
            self.assertIn("holds the journal", self.execute(dry=True, success=False))

    def test_live_sepolia_raw_rlp_matches_and_is_idempotent(self):
        self.execute()
        rows = self.read(self.output)["receipts"]
        self.assertEqual(len(rows), 35)
        first = rows[0]
        self.assertEqual(first["rlpBytes"], len(self.network.signed[first["txHash"]][0]))
        self.assertNotIn("l1FeeWei", first)
        self.execute()
        self.assertEqual(len(self.network.sent), 35)
        self.assertEqual(self.network.sign_calls, 35)
        self.assertIn((SEPOLIA, "eth_getRawTransactionByHash"), self.network.calls)

    def test_live_base_l1_fee_and_exact_rlp_with_unavailable_raw_method(self):
        self.network.raw_unavailable = True
        self.execute(BASE)
        row = self.read(self.output)["receipts"][0]
        self.assertEqual(row["l1FeeWei"], self.network.l1_fee)
        self.assertEqual(row["l1GasUsed"], 1)
        self.assertEqual(row["rlpBytes"], len(self.network.signed[row["txHash"]][0]))
        summary = verifier.verify(self.read(self.output), strict=True)
        indexed = capacity.parse_receipts(summary)
        self.assertEqual(len(indexed), 35)
        self.assertTrue(all(not r["synthetic"] for group in indexed.values() for r in group.values()))

    def test_live_op_l1_fee(self):
        self.execute(OP)
        self.assertEqual(self.read(self.output)["receipts"][0]["l1FeeWei"], self.network.l1_fee)

    def test_live_arbitrum_allows_poster_gas_above_32m_total(self):
        self.network.gas = 32_000_000
        self.execute(ARB)
        row = self.read(self.output)["receipts"][0]
        self.assertEqual(row["gasUsedForL1"], self.network.poster_gas)
        self.assertEqual(row["gasUsed"], 32_000_000 + self.network.poster_gas)
        verifier.verify(self.read(self.output), strict=True)

    def test_live_arbitrum_estimates_current_poster_gas_before_each_signature(self):
        self.network.gas = 100_000
        rpc_result = self.network.result
        initial_poster_gas = self.network.poster_gas
        updated_poster_gas = initial_poster_gas + 400

        def result(chain, method, params):
            if method == "eth_call" and params[0]["to"] == runner.ARB_NODE and self.network.sent:
                self.network.poster_gas = updated_poster_gas
            return rpc_result(chain, method, params)

        with mock.patch.object(self.network, "result", side_effect=result):
            self.execute(ARB)
        rows = self.read(self.output)["receipts"]
        self.assertEqual(rows[0]["gasUsed"], self.network.gas + initial_poster_gas)
        self.assertTrue(all(row["gasUsed"] == self.network.gas + updated_poster_gas for row in rows[1:]))

    def test_live_arbitrum_rejects_execution_gas_above_32m(self):
        self.network.gas = 32_000_001
        self.assertIn("floor or cap", self.execute(ARB, success=False))
        self.assertFalse(self.network.sent)

    def test_interruption_after_broadcast_resumes_without_resending(self):
        self.network.fail_send_once = True
        self.execute(success=False)
        self.assertEqual(len(self.network.sent), 1)
        first = self.network.sent[0]
        self.assertFalse(self.output.exists())
        self.execute()
        self.assertEqual(len(self.network.sent), 35)
        self.assertEqual(self.network.sent.count(first), 1)
        self.assertEqual(self.network.sign_calls, 35)

    def test_stale_pending_nonce_stays_increasing_and_unique_after_resume(self):
        self.network.pending_nonce = 7
        self.network.fail_send_once = True
        self.execute(success=False)
        self.assertEqual(len(self.network.sent), 1)
        self.execute()
        nonces = [int(self.network.mined[tx_hash]["nonce"], 16) for tx_hash in self.network.sent]
        self.assertEqual(nonces, list(range(7, 42)))
        entries = map(json.loads, self.journal.read_bytes().splitlines())
        self.assertEqual([entry["nonce"] for entry in entries if "nonce" in entry], nonces)

    def test_pending_hash_is_not_resent_on_resume(self):
        self.network.pending = True
        with mock.patch.object(runner.time, "monotonic", side_effect=range(100)):
            self.assertIn("still pending", self.execute(success=False, extra=("--receipt-timeout", "1")))
        self.assertEqual(len(self.network.sent), 1)
        self.network.pending = False
        self.execute()
        self.assertEqual(len(self.network.sent), 35)

    def test_reverted_live_receipt_rejected(self):
        self.network.revert = True
        self.assertIn("status must be 1", self.execute(success=False))
        self.assertFalse(self.output.exists())
        self.execute(success=False)
        self.assertEqual(len(self.network.sent), 1)

    def test_live_requires_rollup_fee_field(self):
        self.network.l1_fee = None
        self.assertIn("l1Fee", self.execute(BASE, success=False))
        self.assertFalse(self.output.exists())

    def test_live_raw_mismatch_rejected(self):
        self.network.mutate_raw = True
        self.assertIn("signed RLP", self.execute(success=False))

    def test_live_transaction_object_mismatch_rejected(self):
        self.network.change_tx = True
        self.assertIn("transaction fields disagree", self.execute(success=False))

    def test_live_reorg_rejected(self):
        self.network.reorg = True
        self.assertIn("no longer canonical", self.execute(success=False))

    def test_live_receipt_block_code_drift_rejected(self):
        self.network.bad_receipt_code = True
        self.assertIn("codeHash", self.execute(success=False))

    def test_live_rejects_false_and_tautological_verifiers_before_broadcast(self):
        self.network.false_result = True
        self.assertIn("did not return success", self.execute(success=False))
        self.network.false_result = False
        self.network.tautology = True
        self.assertIn("mutated input", self.execute(success=False))
        self.assertFalse(self.network.sent)

    def test_strict_check_rejects_empty_receipts(self):
        self.write(self.output, runner.receipt_bundle([]))
        self.assertIn("no receipts", self.invoke("check-receipts", "--input", self.output, success=False))


if __name__ == "__main__":
    unittest.main()
