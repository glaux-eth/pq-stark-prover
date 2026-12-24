"""Tests for replay_compact128_v2.py. Run with pytest or python3 -m unittest."""

from __future__ import annotations

import contextlib
import hashlib
import io
import json
import os
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent))

import calc_128bit_envelope as envelope
import replay_compact128_v2 as replay

ADDR_FROM = "0x1111111111111111111111111111111111111111"
ADDR_TO = "0x2222222222222222222222222222222222222222"
ADDR_OWNER = "0x3333333333333333333333333333333333333333"
ADDR_SINGLETON = "0x4444444444444444444444444444444444444444"
RUNTIME_CODE = b"\x60\x00\x60\x00\xf3"
RUNTIME_SHA = hashlib.sha256(RUNTIME_CODE).hexdigest()
SAFE_HASH = bytes.fromhex("ab" * 32)
SAFE_BIN_DIR = replay.ROOT / replay.SAFE_BIN
SAFE_PROXY_CODE = (SAFE_BIN_DIR / "SafeProxy.bin").read_bytes()
SAFE_SINGLETON_CODE = (SAFE_BIN_DIR / "Safe.bin").read_bytes()


def make_wire(capacity: int, variant: str, path: str, target: str = ADDR_TO,
              wire_len: int = 600, safe_hash: bytes = SAFE_HASH) -> bytes:
    """Build a minimal synthetic execute wire passing Fixture.from_document."""
    if wire_len < 561:
        raise ValueError("wire_len must be at least 561")
    buf = bytearray(b"\x11" * wire_len)
    buf[80:112] = b"\x01\x00\x07" + bytes([capacity]) + bytes(28)
    buf[112] = 0x90 if variant == "legacy" else 0xB0
    if path in ("signer", "safe"):
        signer_bytes = bytes.fromhex(target[2:])
        address_word = bytes(12) + signer_bytes
        buf[177:209] = address_word
        buf[369:401] = address_word
        buf[replay.SAFE_HASH_OFFSET:replay.SAFE_HASH_OFFSET + 32] = safe_hash
        start = replay.SAFE_HASH_OFFSET + 32
        buf[start:start + 32] = replay.word(100)
        buf[start + 32:start + 64] = replay.word(200)
    return bytes(buf)


def encode_calldata(path: str, wire: bytes, target: str = ADDR_TO) -> bytes:
    """Encode canonical ABI calldata matching replay.extract_proof."""
    policy = wire[80:112]
    hash_word = wire[replay.SAFE_HASH_OFFSET:replay.SAFE_HASH_OFFSET + 32]
    window = (100).to_bytes(8, "big") + (200).to_bytes(8, "big")
    if path == "direct":
        body = b"\xaa" * 32 + policy + replay.word(96) + replay.abi_bytes(wire)
    elif path == "adapter":
        body = b"\xaa" * 32 + b"\xbb" * 32 + policy + replay.word(128) + replay.abi_bytes(wire)
    elif path == "signer":
        body = hash_word + replay.word(64) + replay.abi_bytes(window + wire)
    elif path == "safe":
        raw_sig = window + wire
        owner_word = bytes(12) + bytes.fromhex(target[2:])
        signature = owner_word + replay.word(65) + b"\x00" + replay.word(len(raw_sig)) + raw_sig
        body = (
            replay.word(0x55) + replay.word(0) + replay.word(320) + bytes(6 * 32)
            + replay.word(384) + replay.abi_bytes(b"ok") + replay.abi_bytes(signature)
        )
    else:
        raise ValueError(path)
    return replay.SELECTORS[path] + body


def make_fixture_doc(fork: str = "osaka", capacity: int = 64, path: str = "direct",
                     variant: str = "retuned", wire_len: int = 600,
                     safe_hash: bytes = SAFE_HASH, **extra) -> dict:
    signer_target = ADDR_OWNER if path == "safe" else ADDR_TO
    wire = make_wire(capacity, variant, path, target=signer_target,
                     wire_len=wire_len, safe_hash=safe_hash)
    calldata = encode_calldata(path, wire, target=signer_target)
    doc = {
        "fork": fork,
        "capacity": capacity,
        "path": path,
        "variant": variant,
        "from": ADDR_FROM,
        "to": ADDR_TO,
        "calldata": replay.hex_bytes(calldata),
        "runtime_sha256": RUNTIME_SHA,
    }
    doc.update(extra)
    return doc


def make_fixture(fork: str = "osaka", capacity: int = 64, path: str = "direct",
                 variant: str = "retuned", wire_len: int = 600,
                 safe_hash: bytes = SAFE_HASH, **extra) -> replay.Fixture:
    return replay.Fixture.from_document(
        make_fixture_doc(fork, capacity, path, variant, wire_len=wire_len,
                         safe_hash=safe_hash, **extra)
    )


def make_anvil_state(fork: str = "osaka", block_gas_limit: int = 30_000_000,
                     base_fee: int = 1_000_000_000, timestamp: int = 1_700_000_000,
                     chain_id: int = 31337, version: str = "1.2.3") -> replay.AnvilState:
    return replay.AnvilState(chain_id, block_gas_limit, base_fee, timestamp, version)


class MockAnvilRPC:
    """In-memory Anvil JSON-RPC double tracking snapshots, reverts, and trials."""

    def __init__(self, *, fork: str = "osaka", block_gas_limit: int = 30_000_000,
                 base_fee: int = 1_000_000_000, timestamp: int = 1_700_000_000,
                 chain_id: int = 31337, version: str = "1.2.3",
                 pass_fn=None, runtime_map: dict[str, bytes] | None = None,
                 receipt_status: str = "0x1", trace_output: bytes | None = None,
                 trace_error: str | None = None, send_raises: bool = False,
                 gas_used_fn=None, revert_ok: bool = True,
                 safe_log_override: list[dict] | None = None,
                 safe_threshold: bytes = replay.TRUE_WORD,
                 client_version: str | None = None,
                 automine: bool = True, network=None,
                 fork_config: dict | None = None,
                 txpool: dict | None = None,
                 receipt_override_fn=None,
                 sign_tamper_fn=None,
                 threshold_by_target: dict[str, int] | None = None):
        self.fork = fork
        self.block_gas_limit = block_gas_limit
        self.base_fee = base_fee
        self.timestamp = timestamp
        self.chain_id = chain_id
        self.version = version
        self.client_version = client_version or f"anvil/v{version}-test"
        self.automine = automine
        self.network = network
        self.fork_config = {"forkUrl": None, "forkBlockNumber": None} if fork_config is None else fork_config
        self.txpool = {"pending": "0x0", "queued": "0x0"} if txpool is None else txpool
        self.pass_fn = pass_fn or (lambda tx_data, gas: True)
        self.runtime_map = {} if runtime_map is None else dict(runtime_map)
        self.receipt_status = receipt_status
        self.trace_output = trace_output
        self.trace_error = trace_error
        self.send_raises = send_raises
        self.gas_used_fn = gas_used_fn
        self.revert_ok = revert_ok
        self.safe_log_override = safe_log_override
        self.safe_threshold = safe_threshold
        self.receipt_override_fn = receipt_override_fn
        self.sign_tamper_fn = sign_tamper_fn
        self.threshold_by_target = threshold_by_target

        self.calls: list[tuple[str, tuple]] = []
        self.snapshots: list[int] = []
        self.reverts: list[int] = []
        self.next_base_fees: list[int] = []
        self.sent_gas_limits: list[int] = []
        self.active_snapshot: int | None = None
        self._snapshot_seq = 0
        self._tx_seq = 0
        self._tx_state: dict[str, dict] = {}
        self.nonce = 1

    def __call__(self, method: str, *params):
        self.calls.append((method, params))
        if method == "anvil_nodeInfo":
            return {
                "hardFork": self.fork,
                "forkConfig": self.fork_config,
                "network": self.network,
                "environment": {
                    "gasLimit": hex(self.block_gas_limit),
                    "baseFee": hex(self.base_fee),
                },
                # Real Anvil returns an integer here (and 1 at block 0).
                "currentBlockTimestamp": 1,
            }
        if method == "eth_getBlockByNumber":
            if params != ("latest", False):
                raise AssertionError(f"unexpected eth_getBlockByNumber params: {params}")
            return {"timestamp": hex(self.timestamp)}
        if method == "anvil_getAutomine":
            return self.automine
        if method == "txpool_status":
            return self.txpool
        if method == "web3_clientVersion":
            return self.client_version
        if method == "eth_chainId":
            return hex(self.chain_id)
        if method == "eth_getTransactionCount":
            return hex(self.nonce)
        if method == "eth_getCode":
            addr = params[0].lower()
            code = self.runtime_map.get(addr, RUNTIME_CODE)
            return replay.hex_bytes(code)
        if method == "eth_getStorageAt":
            return replay.hex_bytes(bytes(12) + bytes.fromhex(ADDR_SINGLETON[2:]))
        if method == "eth_call":
            return replay.hex_bytes(self.safe_threshold)
        if method == "evm_snapshot":
            self._snapshot_seq += 1
            self.snapshots.append(self._snapshot_seq)
            self.active_snapshot = self._snapshot_seq
            return hex(self._snapshot_seq)
        if method == "evm_revert":
            snap_id = int(params[0], 16)
            self.reverts.append(snap_id)
            if self.active_snapshot == snap_id:
                self.active_snapshot = None
            return self.revert_ok
        if method == "anvil_setNextBlockBaseFeePerGas":
            self.next_base_fees.append(int(params[0], 16))
            return None
        if method == "evm_setNextBlockTimestamp":
            return None
        if method == "eth_signTransaction":
            tx = params[0]
            raw = replay.model_signed_tx(tx)
            if self.sign_tamper_fn is not None:
                raw = self.sign_tamper_fn(raw, tx)
            self._last_tx = tx
            return replay.hex_bytes(raw)
        if method == "eth_sendRawTransaction":
            if self.send_raises:
                raise replay.RPCError(method)
            tx = self._last_tx
            gas = int(tx["gas"], 16)
            data = replay.hex_data(tx["data"])
            self.sent_gas_limits.append(gas)
            self._tx_seq += 1
            tx_hash = "0x" + f"{self._tx_seq:064x}"
            passed = bool(self.pass_fn(data, gas))
            if self.threshold_by_target is not None:
                selector = data[:4]
                if selector in self.threshold_by_target:
                    passed = gas >= self.threshold_by_target[selector]
            self._tx_state[tx_hash] = {"tx": tx, "data": data, "gas": gas, "passed": passed}
            return tx_hash
        if method == "eth_getTransactionReceipt":
            tx_hash = params[0]
            entry = self._tx_state[tx_hash]
            if self.receipt_override_fn is not None:
                return self.receipt_override_fn(tx_hash, entry)
            data = entry["data"]
            gas = entry["gas"]
            passed = entry["passed"]
            floor = replay.eip7623_accounting(data, 0)["floor_gas"]
            if self.gas_used_fn is not None:
                used = self.gas_used_fn(data, gas, passed, floor)
            else:
                used = min(gas, max(floor, floor + 12_345)) if passed else gas
            logs = []
            if data[:4] == replay.SELECTORS["safe"]:
                if self.safe_log_override is not None:
                    logs = self.safe_log_override
                elif passed:
                    logs = [{
                        "address": entry["tx"]["to"],
                        "topics": [replay.SAFE_SUCCESS, replay.hex_bytes(SAFE_HASH)],
                    }]
            return {
                "transactionHash": tx_hash,
                "gasUsed": hex(used),
                "status": self.receipt_status,
                "logs": logs,
            }
        if method == "debug_traceTransaction":
            tx_hash = params[0]
            entry = self._tx_state[tx_hash]
            passed = entry["passed"]
            if self.trace_output is not None:
                output = self.trace_output
            elif entry["data"][:4] == replay.SELECTORS["signer"]:
                output = replay.MAGIC_WORD if passed else b"\x00" * 32
            else:
                output = replay.TRUE_WORD if passed else b"\x00" * 32
            trace = {"type": "CALL", "output": replay.hex_bytes(output)}
            if self.trace_error is not None:
                trace["error"] = self.trace_error
            return trace
        if method == "anvil_dropTransaction":
            return None
        raise AssertionError(f"unexpected RPC method: {method}")


class AccountingAndEip150Tests(unittest.TestCase):
    def test_zero_nonzero_and_mixed_calldata(self):
        self.assertEqual(
            replay.eip7623_accounting(b"", 0),
            {
                "zero_bytes": 0,
                "nonzero_bytes": 0,
                "eip7623_tokens": 0,
                "standard_calldata_gas": 0,
                "floor_gas": 21_000,
                "charged_gas": 21_000,
            },
        )
        zeros = replay.eip7623_accounting(b"\x00" * 100, 0)
        self.assertEqual(zeros["zero_bytes"], 100)
        self.assertEqual(zeros["nonzero_bytes"], 0)
        self.assertEqual(zeros["eip7623_tokens"], 100)
        self.assertEqual(zeros["standard_calldata_gas"], 400)
        self.assertEqual(zeros["floor_gas"], 22_000)

        nonzeros = replay.eip7623_accounting(b"\xff" * 100, 0)
        self.assertEqual(nonzeros["eip7623_tokens"], 400)
        self.assertEqual(nonzeros["standard_calldata_gas"], 1_600)
        self.assertEqual(nonzeros["floor_gas"], 25_000)

        mixed = replay.eip7623_accounting(b"\x00" * 30 + b"\xab" * 70, 500)
        tokens = 30 + 4 * 70
        self.assertEqual(mixed["zero_bytes"], 30)
        self.assertEqual(mixed["nonzero_bytes"], 70)
        self.assertEqual(mixed["eip7623_tokens"], tokens)
        self.assertEqual(mixed["standard_calldata_gas"], 4 * tokens)
        self.assertEqual(mixed["floor_gas"], 21_000 + 10 * tokens)
        self.assertEqual(mixed["charged_gas"], 21_000 + 10 * tokens)

    def test_floor_binding_vs_execution_binding_crossover(self):
        data = b"\x00" * 25 + b"\xfe" * 75
        tokens = 25 + 4 * 75
        floor = 21_000 + 10 * tokens
        crossover = 6 * tokens  # 21_000 + 4*tokens + 6*tokens == floor
        at_floor = replay.eip7623_accounting(data, crossover - 1)
        at_cross = replay.eip7623_accounting(data, crossover)
        above_floor = replay.eip7623_accounting(data, crossover + 1)
        self.assertEqual(at_floor["charged_gas"], floor)
        self.assertEqual(at_cross["charged_gas"], floor)
        self.assertEqual(above_floor["charged_gas"], floor + 1)

    def test_parity_with_calc_128bit_envelope(self):
        for size in (0, 64, 1_024, 103_492, 123_033, 128_225, replay.TX_LIMIT):
            ref = envelope.calldata_gas(size)
            got = replay.eip7623_accounting(b"\xff" * size, 0)
            self.assertEqual(got["standard_calldata_gas"], ref["standard"])
            self.assertEqual(got["floor_gas"], ref["eip7623_floor"])
            self.assertEqual(got["charged_gas"], ref["eip7623_floor"])

    def test_rejects_invalid_execution_gas(self):
        for bad in (-1, True, False, 1.5, "100", None):
            with self.assertRaises(ValueError):
                replay.eip7623_accounting(b"\x01", bad)

    def test_eip150_required_gas_inverts_63_64_rule(self):
        self.assertEqual(replay.eip150_required_gas(0, 4), 0)
        for child in (1, 62, 63, 64, 65, 127, 14_138_612):
            for hops in (0, 1, 2, 4):
                parent = replay.eip150_required_gas(child, hops)
                forwarded = parent
                for _ in range(hops):
                    forwarded -= forwarded // 64
                self.assertGreaterEqual(forwarded, child)
                if parent > 0:
                    prev = parent - 1
                    for _ in range(hops):
                        prev -= prev // 64
                    self.assertLess(prev, child)
        with self.assertRaises(ValueError):
            replay.eip150_required_gas(-1, 1)
        with self.assertRaises(ValueError):
            replay.eip150_required_gas(100, -1)


class BinarySearchTests(unittest.TestCase):
    def test_exact_threshold_convergence(self):
        for low, high, threshold in (
            (1, 1, 1),
            (10, 100, 10),
            (10, 100, 11),
            (10, 100, 57),
            (10, 100, 100),
            (1_000_000, 16_777_216, 15_123_457),
        ):
            self.assertEqual(
                replay.find_min_passing_gas_limit(lambda g, t=threshold: g >= t, low, high),
                threshold,
            )

    def test_never_passes_returns_none(self):
        probed = []

        def probe(limit: int) -> bool:
            probed.append(limit)
            return False

        self.assertIsNone(replay.find_min_passing_gas_limit(probe, 10, 50))
        self.assertEqual(probed, [50, 10])

        single_probed = []
        self.assertIsNone(
            replay.find_min_passing_gas_limit(lambda g: (single_probed.append(g) or False), 25, 25)
        )
        self.assertEqual(single_probed, [25])

    def test_non_monotone_predicate_raises(self):
        with self.assertRaisesRegex(ValueError, "non-monotone"):
            replay.find_min_passing_gas_limit(lambda g: g < 50, 10, 100)

        # Contradiction on the repeated boundary verification call.
        seen_pass = set()

        def flaky(limit: int) -> bool:
            if limit == 50 and limit in seen_pass:
                return False
            passed = limit >= 50
            if passed:
                seen_pass.add(limit)
            return passed

        with self.assertRaisesRegex(ValueError, "non-monotone"):
            replay.find_min_passing_gas_limit(flaky, 10, 100)

    def test_invalid_bounds_and_non_bool_probe_raise(self):
        with self.assertRaises(ValueError):
            replay.find_min_passing_gas_limit(lambda _: True, 0, 10)
        with self.assertRaises(ValueError):
            replay.find_min_passing_gas_limit(lambda _: True, 20, 10)
        for bad_return in (1, 0, None, "true"):
            with self.assertRaisesRegex(ValueError, "boolean"):
                replay.find_min_passing_gas_limit(lambda _, r=bad_return: r, 1, 10)


class LoopbackRpcTests(unittest.TestCase):
    def test_accepts_loopback_hosts(self):
        cases = [
            ("http://127.0.0.1:8545", ("http", "127.0.0.1", 8545)),
            ("http://127.0.0.1", ("http", "127.0.0.1", 80)),
            ("https://127.0.0.1:9545/", ("https", "127.0.0.1", 9545)),
            ("HTTP://LOCALHOST:8545/", ("http", "127.0.0.1", 8545)),
            ("https://localhost", ("https", "127.0.0.1", 443)),
            ("http://[::1]:8545", ("http", "::1", 8545)),
            ("http://[0:0:0:0:0:0:0:1]:8545/", ("http", "::1", 8545)),
        ]
        for url, expected in cases:
            self.assertEqual(replay.validate_rpc_url(url), expected, url)

    def test_rejects_remote_userinfo_keyed_and_non_http_urls(self):
        bad_urls = [
            "",
            "http://example.com:8545",
            "https://mainnet.infura.io/v3/deadbeef",
            "http://192.168.1.10:8545",
            "http://0.0.0.0:8545",
            "http://user:pass@127.0.0.1:8545",
            "http://user@localhost:8545",
            "http://127.0.0.1:8545/v2/secretkey",
            "http://127.0.0.1:8545?api_key=secret",
            "http://127.0.0.1:8545#frag",
            "ws://127.0.0.1:8545",
            "wss://localhost:8545",
            "file:///etc/passwd",
            "http://127.0.0.1:0",
            "http://127.0.0.1:65536",
            "http://[::2]:8545",
            "http://[2001:db8::1]:8545",
            "http://[::ffff:127.0.0.1]:8545",
            " http://127.0.0.1:8545",
            "http://127.0.0.1:8545\n",
        ]
        for url in bad_urls:
            with self.assertRaises(ValueError, msg=url):
                replay.validate_rpc_url(url)

    def test_local_rpc_request_validation_and_redaction(self):
        behavior = {"mode": "ok"}
        recorded: list[tuple[str, int, str, str, dict, dict]] = []

        class FakeResponse:
            def __init__(self, status: int, body: bytes):
                self.status = status
                self._buf = io.BytesIO(body)

            def read(self, n: int = -1) -> bytes:
                return self._buf.read(n)

        class FakeConnection:
            def __init__(self, host: str, port: int, timeout: int = 60):
                self.host = host
                self.port = port
                self.timeout = timeout
                self.closed = False
                self._req = None

            def request(self, http_method: str, path: str, body: str, headers: dict):
                self._req = json.loads(body)
                recorded.append((self.host, self.port, http_method, path, self._req, headers))

            def getresponse(self):
                mode = behavior["mode"]
                if mode == "http_500":
                    return FakeResponse(500, b"")
                if mode == "rpc_error":
                    payload = {"jsonrpc": "2.0", "id": self._req["id"],
                               "error": {"code": -32000, "message": "secret-internal-detail"}}
                elif mode == "bad_id":
                    payload = {"jsonrpc": "2.0", "id": 99, "result": "0x1"}
                elif mode == "missing_result":
                    payload = {"jsonrpc": "2.0", "id": self._req["id"]}
                elif mode == "oversized":
                    return FakeResponse(200, b"x" * (replay.MAX_RPC_RESPONSE + 10))
                else:
                    payload = {"jsonrpc": "2.0", "id": self._req["id"], "result": "0x7a69"}
                return FakeResponse(200, json.dumps(payload).encode("utf-8"))

            def close(self):
                self.closed = True

        with mock.patch("http.client.HTTPConnection", FakeConnection):
            rpc = replay.LocalRPC("http://localhost:8545")
            self.assertEqual(rpc("eth_chainId"), "0x7a69")
            self.assertEqual(recorded[0][0], "127.0.0.1")
            self.assertEqual(recorded[0][1], 8545)
            self.assertEqual(recorded[0][2], "POST")
            self.assertEqual(recorded[0][3], "/")
            self.assertEqual(recorded[0][4]["method"], "eth_chainId")
            self.assertEqual(recorded[0][5]["Content-Type"], "application/json")

            behavior["mode"] = "rpc_error"
            with self.assertRaises(replay.RPCError) as ctx:
                rpc("eth_sendRawTransaction", "0x02")
            self.assertNotIn("secret-internal-detail", str(ctx.exception))
            self.assertIn("eth_sendRawTransaction", str(ctx.exception))

            for mode in ("http_500", "bad_id", "missing_result", "oversized"):
                behavior["mode"] = mode
                with self.assertRaises(ValueError, msg=mode):
                    rpc("eth_chainId")

    def test_validate_signed_tx_accepts_valid_and_rejects_mutations(self):
        fixture = make_fixture(path="direct")
        tx = replay.transaction(fixture, 1_000_000)
        raw = replay.model_signed_tx(tx)
        replay.validate_signed_tx(raw, tx)

        # Parity 0x80 and single-byte r, s are accepted.
        fields = replay.type2_fields(tx)
        alt_sig = bytes([0x80, 0x01, 0x02])
        alt_raw = b"\x02" + replay.rlp_prefix(len(fields) + len(alt_sig), 192) + fields + alt_sig
        replay.validate_signed_tx(alt_raw, tx)

        # Mutated gas limit rejected.
        with self.assertRaises(ValueError):
            replay.validate_signed_tx(raw, {**tx, "gas": hex(1_000_001)})
        # Trailing byte rejected.
        with self.assertRaises(ValueError):
            replay.validate_signed_tx(raw + b"\x00", tx)
        # Non-canonical leading zero in r limb rejected.
        bad_sig = bytes([0x01, 0x82, 0x00, 0x01, 0x02])
        bad_raw = b"\x02" + replay.rlp_prefix(len(fields) + len(bad_sig), 192) + fields + bad_sig
        with self.assertRaises(ValueError):
            replay.validate_signed_tx(bad_raw, tx)


class FixtureAndColdReplayTests(unittest.TestCase):
    def test_extract_proof_and_fixture_validation_all_paths(self):
        for path in replay.PATHS:
            fixture = make_fixture(fork="osaka", capacity=64, path=path, variant="retuned")
            self.assertEqual(fixture.path, path)
            self.assertEqual(len(fixture.wire), 600)
            if path == "safe":
                self.assertEqual(fixture.safe_owner, bytes.fromhex(ADDR_OWNER[2:]))
            else:
                self.assertIsNone(fixture.safe_owner)

        # Bad selector.
        with self.assertRaises(ValueError):
            replay.extract_proof("direct", b"\x00\x00\x00\x00" + bytes(128))
        # Unexpected extra field.
        with self.assertRaises(ValueError):
            replay.Fixture.from_document(make_fixture_doc(extra_field=1))
        # Uppercase runtime SHA-256 rejected.
        with self.assertRaises(ValueError):
            replay.Fixture.from_document(make_fixture_doc(runtime_sha256=RUNTIME_SHA.upper()))
        # Wire tag mismatch (legacy tag on retuned fixture).
        doc = make_fixture_doc(variant="retuned")
        legacy_wire = make_wire(64, "legacy", "direct")
        doc["calldata"] = replay.hex_bytes(encode_calldata("direct", legacy_wire))
        with self.assertRaises(ValueError):
            replay.Fixture.from_document(doc)
        # Wrong signer address inside Safe preimage.
        bad_safe = make_fixture_doc(path="safe")
        wrong_wire = make_wire(64, "retuned", "safe", target=ADDR_TO)
        bad_safe["calldata"] = replay.hex_bytes(encode_calldata("safe", wrong_wire, target=ADDR_OWNER))
        with self.assertRaises(ValueError):
            replay.Fixture.from_document(bad_safe)
        # Mismatched ERC-1271 hash in signer calldata.
        signer_wire = make_wire(64, "retuned", "signer")
        signer_cd = bytearray(encode_calldata("signer", signer_wire))
        signer_cd[4] ^= 0xFF
        with self.assertRaises(ValueError):
            replay.extract_proof("signer", bytes(signer_cd))

    def test_anvil_state_inspect_checks(self):
        good = MockAnvilRPC(fork="osaka", timestamp=1_798_126_049)
        state = replay.AnvilState.inspect(good, "osaka")
        self.assertEqual(state.chain_id, 31337)
        self.assertEqual(state.timestamp, 1_798_126_049)
        self.assertEqual(state.version, "1.2.3")

        bad_cases = [
            {"fork": "prague"},
            {"fork_config": {"forkUrl": "http://127.0.0.1:9999"}},
            {"network": "mainnet"},
            {"automine": False},
            {"txpool": {"pending": "0x1", "queued": "0x0"}},
            {"client_version": "geth/v1.15.0"},
        ]
        for kwargs in bad_cases:
            with self.assertRaises(ValueError, msg=str(kwargs)):
                replay.AnvilState.inspect(MockAnvilRPC(**kwargs), "osaka")

    def test_verify_runtimes_direct_and_safe(self):
        direct = make_fixture(path="direct")
        replay.verify_runtimes(MockAnvilRPC(), direct)
        with self.assertRaises(ValueError):
            replay.verify_runtimes(MockAnvilRPC(runtime_map={ADDR_TO: b"\x00"}), direct)

        safe = make_fixture(path="safe")
        safe_runtimes = {
            ADDR_TO: SAFE_PROXY_CODE,
            ADDR_SINGLETON: SAFE_SINGLETON_CODE,
            ADDR_OWNER: RUNTIME_CODE,
        }
        replay.verify_runtimes(MockAnvilRPC(runtime_map=safe_runtimes), safe)
        with self.assertRaisesRegex(ValueError, "Safe proxy"):
            replay.verify_runtimes(
                MockAnvilRPC(runtime_map={**safe_runtimes, ADDR_TO: b"\x01"}), safe
            )
        with self.assertRaisesRegex(ValueError, "Safe singleton"):
            replay.verify_runtimes(
                MockAnvilRPC(runtime_map={**safe_runtimes, ADDR_SINGLETON: b"\x01"}), safe
            )
        with self.assertRaisesRegex(ValueError, "threshold one"):
            replay.verify_runtimes(
                MockAnvilRPC(runtime_map=safe_runtimes, safe_threshold=replay.word(2)), safe
            )
        zero_hash_safe = make_fixture(path="safe", safe_hash=bytes(32))
        with self.assertRaisesRegex(ValueError, "signed Safe transaction hash"):
            replay.verify_runtimes(MockAnvilRPC(runtime_map=safe_runtimes), zero_hash_safe)

    def test_cold_trial_snapshots_and_reverts_on_every_outcome(self):
        state = make_anvil_state()
        fixture = make_fixture(path="direct")
        tx = replay.transaction(fixture, 1_000_000, state, MockAnvilRPC())
        floor = replay.eip7623_accounting(fixture.calldata, 0)["floor_gas"]

        cases = [
            ("pass", {}, floor + 50_000, "pass"),
            ("below_floor", {}, floor - 1, "below_calldata_floor"),
            ("over_block", {}, state.block_gas_limit + 1, "inclusion_refused"),
            ("send_rpc_error", {"send_raises": True}, floor + 50_000, "inclusion_refused"),
            ("status_zero", {"receipt_status": "0x0"}, floor + 50_000, "execution_failed"),
            ("trace_error", {"trace_error": "out of gas"}, floor + 50_000, "execution_failed"),
        ]
        for label, rpc_kwargs, gas, expected_status in cases:
            rpc = MockAnvilRPC(**rpc_kwargs)
            trial = replay.cold_trial(rpc, fixture, tx, state, gas, floor)
            self.assertEqual(trial.status, expected_status, label)
            self.assertEqual(len(rpc.snapshots), 1, label)
            self.assertEqual(rpc.reverts, rpc.snapshots, label)
            self.assertEqual(rpc.next_base_fees, [state.base_fee], label)

        # Even if receipt validation raises, snapshot revert still runs.
        bad_rpc = MockAnvilRPC(gas_used_fn=lambda data, gas, passed, fl: fl - 1)
        with self.assertRaisesRegex(ValueError, "EIP-7623"):
            replay.cold_trial(bad_rpc, fixture, tx, state, floor + 50_000, floor)
        self.assertEqual(bad_rpc.reverts, bad_rpc.snapshots)
        self.assertEqual(bad_rpc.next_base_fees, [state.base_fee])

    def test_replay_row_converges_and_distinguishes_floor_priced_execution(self):
        state = make_anvil_state(block_gas_limit=30_000_000)
        fixture = make_fixture(fork="osaka", capacity=64, path="direct")
        floor = replay.eip7623_accounting(fixture.calldata, 0)["floor_gas"]
        threshold = floor + 100_000

        rpc = MockAnvilRPC(
            fork="osaka",
            block_gas_limit=30_000_000,
            pass_fn=lambda data, gas: gas >= threshold,
            gas_used_fn=lambda data, gas, passed, fl: fl + 50_000 if passed else gas,
        )
        row = replay.replay_row(rpc, fixture, state, replay.OSAKA_CAP)
        self.assertEqual(row["status"], "pass")
        self.assertTrue(row["fits_128kib"])
        self.assertTrue(row["fits_gas_limit"])
        self.assertIsNone(row["safe_feasible"])
        self.assertEqual(row["min_passing_gas_limit"], threshold)
        self.assertEqual(row["headroom_gas"], replay.OSAKA_CAP - threshold)
        self.assertIsNone(row["deficit_gas"])
        self.assertEqual(row["charged_gas"], floor + 50_000)
        self.assertEqual(row["execution_gas"], floor + 50_000 - replay.BASE_GAS - row["standard_calldata_gas"])
        # Cold-state snapshot/revert executed before every single trial.
        self.assertEqual(rpc.snapshots, rpc.reverts)
        self.assertEqual(len(rpc.snapshots), len(rpc.sent_gas_limits))
        self.assertGreater(len(rpc.snapshots), 2)

        # Floor-priced receipt leaves execution_gas unproven (None).
        floor_rpc = MockAnvilRPC(
            fork="osaka",
            block_gas_limit=30_000_000,
            pass_fn=lambda data, gas: gas >= threshold,
            gas_used_fn=lambda data, gas, passed, fl: fl,
        )
        floor_row = replay.replay_row(floor_rpc, fixture, state, replay.OSAKA_CAP)
        self.assertEqual(floor_row["charged_gas"], floor)
        self.assertIsNone(floor_row["execution_gas"])

    def test_replay_row_oog_below_cap_and_above_cap_deficit(self):
        state = make_anvil_state(fork="osaka", block_gas_limit=30_000_000)
        fixture = make_fixture(fork="osaka", capacity=128, path="direct")
        above_cap = replay.OSAKA_CAP + 450_000

        rpc = MockAnvilRPC(
            fork="osaka",
            block_gas_limit=30_000_000,
            pass_fn=lambda data, gas: gas >= above_cap,
            receipt_status="0x1",
        )
        row = replay.replay_row(rpc, fixture, state, replay.OSAKA_CAP)
        self.assertEqual(row["status"], "execution_failed")
        self.assertTrue(row["fits_128kib"])
        self.assertFalse(row["fits_gas_limit"])
        self.assertEqual(row["min_passing_gas_limit"], above_cap)
        self.assertEqual(row["deficit_gas"], 450_000)
        self.assertIsNone(row["headroom_gas"])
        self.assertEqual(rpc.snapshots, rpc.reverts)
        self.assertEqual(len(rpc.snapshots), len(rpc.sent_gas_limits))

        # When nothing passes up to block_gas_limit, deficit stays unproven.
        never_rpc = MockAnvilRPC(
            fork="osaka",
            block_gas_limit=30_000_000,
            pass_fn=lambda data, gas: False,
        )
        never_row = replay.replay_row(never_rpc, fixture, state, replay.OSAKA_CAP)
        self.assertFalse(never_row["fits_gas_limit"])
        self.assertEqual(never_row["min_passing_gas_limit"], "unproven")
        self.assertEqual(never_row["deficit_gas"], "unproven")

    def test_replay_row_non_monotone_raises(self):
        state = make_anvil_state(fork="osaka", block_gas_limit=30_000_000)
        fixture = make_fixture(fork="osaka", capacity=64, path="direct")
        threshold = replay.OSAKA_CAP + 500_000
        seen_pass = set()

        def flip(_data, gas: int) -> bool:
            if gas == threshold and gas in seen_pass:
                return False
            passed = gas >= threshold
            if passed:
                seen_pass.add(gas)
            return passed

        rpc = MockAnvilRPC(fork="osaka", block_gas_limit=30_000_000, pass_fn=flip)
        with self.assertRaisesRegex(ValueError, "non-monotone"):
            replay.replay_row(rpc, fixture, state, replay.OSAKA_CAP)

    def test_oversized_and_inclusion_refusal_distinguished_from_oog(self):
        state = make_anvil_state(fork="osaka", block_gas_limit=30_000_000)
        oversized = make_fixture(fork="osaka", capacity=128, path="direct", wire_len=replay.TX_LIMIT + 100)
        rpc_over = MockAnvilRPC(fork="osaka", block_gas_limit=30_000_000)
        row_over = replay.replay_row(rpc_over, oversized, state, replay.OSAKA_CAP)
        self.assertEqual(row_over["status"], "over_128kib_txpool")
        self.assertFalse(row_over["fits_128kib"])
        self.assertTrue(row_over["over_128kib_txpool"])
        self.assertIsNone(row_over["fits_gas_limit"])
        self.assertIsNone(row_over["safe_feasible"])
        self.assertEqual(row_over["min_passing_gas_limit"], "unproven")
        self.assertEqual(rpc_over.sent_gas_limits, [])
        self.assertEqual(rpc_over.snapshots, rpc_over.reverts)

        # RPC send refusal is reported separately from size refusal and OOG.
        normal = make_fixture(fork="osaka", capacity=64, path="direct")
        rpc_refuse = MockAnvilRPC(fork="osaka", block_gas_limit=30_000_000, send_raises=True)
        row_refuse = replay.replay_row(rpc_refuse, normal, state, replay.OSAKA_CAP)
        self.assertEqual(row_refuse["status"], "inclusion_refused")
        self.assertTrue(row_refuse["fits_128kib"])
        self.assertFalse(row_refuse["over_128kib_txpool"])
        self.assertIsNone(row_refuse["fits_gas_limit"])
        self.assertEqual(row_refuse["min_passing_gas_limit"], "unproven")

    def test_safe_succeeded_requires_exact_proxy_and_signed_hash(self):
        safe = make_fixture(path="safe")
        self.assertTrue(replay.safe_succeeded(safe, {
            "logs": [{"address": ADDR_TO.upper(), "topics": [replay.SAFE_SUCCESS, replay.hex_bytes(SAFE_HASH)]}]
        }))
        self.assertFalse(replay.safe_succeeded(safe, {
            "logs": [{"address": ADDR_OWNER, "topics": [replay.SAFE_SUCCESS, replay.hex_bytes(SAFE_HASH)]}]
        }))
        self.assertFalse(replay.safe_succeeded(safe, {
            "logs": [{"address": ADDR_TO, "topics": [replay.SAFE_SUCCESS, "0x" + "00" * 32]}]
        }))


class PathIndependenceAndPlanOnlyTests(unittest.TestCase):
    def test_safe_failure_never_flips_direct_adapter_or_signer(self):
        safe_runtimes = {
            ADDR_TO: SAFE_PROXY_CODE,
            ADDR_SINGLETON: SAFE_SINGLETON_CODE,
            ADDR_OWNER: RUNTIME_CODE,
        }
        thresholds = {
            replay.SELECTORS["direct"]: 15_000_000,
            replay.SELECTORS["adapter"]: 15_100_000,
            replay.SELECTORS["signer"]: 15_200_000,
            replay.SELECTORS["safe"]: 18_500_000,
        }
        state = make_anvil_state(fork="osaka", block_gas_limit=30_000_000)

        results = {}
        for path in replay.PATHS:
            fixture = make_fixture(fork="osaka", capacity=64, path=path)
            runtime_map = safe_runtimes if path == "safe" else {ADDR_TO: RUNTIME_CODE}
            rpc = MockAnvilRPC(
                fork="osaka",
                block_gas_limit=30_000_000,
                runtime_map=runtime_map,
                threshold_by_target=thresholds,
            )
            results[path] = replay.replay_row(rpc, fixture, state, replay.OSAKA_CAP)

        for path in ("direct", "adapter", "signer"):
            self.assertEqual(results[path]["status"], "pass")
            self.assertTrue(results[path]["fits_gas_limit"])
            self.assertIsNone(results[path]["safe_feasible"])
        self.assertEqual(results["safe"]["status"], "execution_failed")
        self.assertFalse(results["safe"]["fits_gas_limit"])
        self.assertFalse(results["safe"]["safe_feasible"])
        self.assertEqual(results["safe"]["deficit_gas"], 18_500_000 - replay.OSAKA_CAP)

        # Direct pass with Safe absent never marks Safe feasible in Markdown.
        report = {
            "mode": "live",
            "fork": "osaka",
            "gas_limit": replay.OSAKA_CAP,
            "effective_gas_limit": replay.OSAKA_CAP,
            "python_version": "3.13.0",
            "anvil_version": "1.2.3",
            "synthetic_fixtures": False,
            "results": [results[p] for p in replay.PATHS],
        }
        md = replay.markdown(report)
        self.assertIn("| 64 | retuned | direct |", md)
        self.assertIn("| — | pass |", md)
        self.assertIn("| no | no | execution_failed |", md)

    def test_plan_only_marks_live_feasibility_unproven(self):
        stdout = io.StringIO()
        with contextlib.redirect_stdout(stdout):
            rc = replay.main([
                "--plan-only", "--fork", "osaka",
                "--capacities", "16", "64", "128",
                "--path", "direct", "adapter", "signer", "safe",
                "--format", "json",
            ])
        self.assertEqual(rc, 0)
        report = json.loads(stdout.getvalue())
        self.assertEqual(report["mode"], "plan-only")
        self.assertTrue(report["synthetic_fixtures"])
        self.assertEqual(len(report["results"]), 12)
        for row in report["results"]:
            self.assertTrue(row["fits_128kib"])
            self.assertEqual(row["status"], "planned")
            self.assertIsNone(row["fits_gas_limit"])
            self.assertIsNone(row["safe_feasible"])
            self.assertIsNone(row["execution_gas"])
            self.assertIsNone(row["charged_gas"])
            self.assertIsNone(row["headroom_gas"])
            self.assertIsNone(row["deficit_gas"])
            self.assertEqual(row["min_passing_gas_limit"], "unproven")
            self.assertIsInstance(row["modeled_min_passing_gas_limit"], int)

        md_out = io.StringIO()
        with contextlib.redirect_stdout(md_out):
            rc = replay.main([
                "--offline-dry-run", "--fork", "prague",
                "--capacities", "64", "--path", "direct", "safe",
                "--format", "markdown",
            ])
        self.assertEqual(rc, 0)
        md = md_out.getvalue()
        self.assertIn("Live feasibility is unproven for every path.", md)
        self.assertIn("Four-hop floor gas", md)
        self.assertIn("| — | planned |", md)
        self.assertIn("| unproven | planned |", md)

    def test_plan_row_over_128kib_sets_refusal_status(self):
        oversized = make_fixture(fork="osaka", capacity=128, path="direct", wire_len=replay.TX_LIMIT + 10)
        row = replay.plan_row(oversized, replay.OSAKA_CAP)
        self.assertEqual(row["status"], "over_128kib_txpool")
        self.assertFalse(row["fits_128kib"])
        self.assertTrue(row["over_128kib_txpool"])
        self.assertIsNone(row["fits_gas_limit"])
        self.assertIsNone(row["modeled_min_passing_gas_limit"])
        self.assertEqual(row["modeled_deficit_gas"], "unproven")

    def test_osaka_headroom_uses_effective_cap_when_requested_gas_exceeds_cap(self):
        requested = 30_000_000
        # Plan-only: Osaka effective_gas_limit caps at 16,777,216.
        osaka_fixture = replay.modeled_fixture("osaka", 64, "direct")
        osaka_plan = replay.plan_row(osaka_fixture, requested)
        self.assertEqual(osaka_plan["effective_gas_limit"], replay.OSAKA_CAP)
        self.assertEqual(
            osaka_plan["modeled_headroom_gas"],
            replay.OSAKA_CAP - osaka_plan["modeled_min_passing_gas_limit"],
        )
        # Prague does not cap at OSAKA_CAP and still measures against requested gas_limit.
        prague_fixture = replay.modeled_fixture("prague", 64, "direct")
        prague_plan = replay.plan_row(prague_fixture, requested)
        self.assertEqual(prague_plan["effective_gas_limit"], requested)
        self.assertEqual(
            prague_plan["modeled_headroom_gas"],
            requested - prague_plan["modeled_min_passing_gas_limit"],
        )
        # Live replay: headroom on Osaka must be measured against OSAKA_CAP (0 at exact cap).
        state = make_anvil_state(fork="osaka", block_gas_limit=requested)
        live_fixture = make_fixture(fork="osaka", capacity=64, path="direct")
        rpc = MockAnvilRPC(
            fork="osaka",
            block_gas_limit=requested,
            pass_fn=lambda _data, gas: gas >= replay.OSAKA_CAP,
        )
        live_row = replay.replay_row(rpc, live_fixture, state, requested)
        self.assertEqual(live_row["effective_gas_limit"], replay.OSAKA_CAP)
        self.assertTrue(live_row["fits_gas_limit"])
        self.assertEqual(live_row["min_passing_gas_limit"], replay.OSAKA_CAP)
        self.assertEqual(live_row["headroom_gas"], 0)


class CliAndConfinementTests(unittest.TestCase):
    def test_cli_parses_defaults_and_repeatable_flags(self):
        args = replay.parse_args([])
        self.assertEqual(args.fork, "osaka")
        self.assertEqual(args.capacities, [64, 128])
        self.assertEqual(args.path, ["direct"])
        self.assertEqual(args.gas_limit, replay.OSAKA_CAP)
        self.assertFalse(args.plan_only)
        self.assertEqual(args.format, "json")

        args2 = replay.parse_args([
            "--fork", "prague",
            "--capacities", "16", "--capacities", "128",
            "--path", "direct", "--path", "safe",
            "--gas-limit", "30000000",
            "--plan-only", "--format", "markdown",
        ])
        self.assertEqual(args2.fork, "prague")
        self.assertEqual(args2.capacities, [16, 128])
        self.assertEqual(args2.path, ["direct", "safe"])
        self.assertEqual(args2.gas_limit, 30_000_000)
        self.assertTrue(args2.plan_only)
        self.assertEqual(args2.format, "markdown")

    def test_cli_rejects_invalid_and_duplicate_args(self):
        bad_argvs = [
            ["--fork", "cancun"],
            ["--capacities", "32"],
            ["--capacities", "64", "64"],
            ["--capacities", "64", "--capacities", "64"],
            ["--path", "unknown"],
            ["--path", "direct", "direct"],
            ["--path", "safe", "--path", "safe"],
            ["--gas-limit", "0"],
            ["--gas-limit", str(replay.MAX_GAS_LIMIT + 1)],
            ["--format", "yaml"],
            ["--plan", ],  # abbreviations disabled
        ]
        for argv in bad_argvs:
            stderr = io.StringIO()
            with contextlib.redirect_stderr(stderr), self.assertRaises(SystemExit) as ctx:
                replay.parse_args(argv)
            self.assertEqual(ctx.exception.code, 2, argv)
            self.assertIn("invalid replay arguments", stderr.getvalue())

        # Invalid RPC URL is rejected even in --plan-only.
        stderr = io.StringIO()
        with contextlib.redirect_stderr(stderr):
            rc = replay.main(["--plan-only", "--rpc-url", "https://remote.invalid:8545?token=abc"])
        self.assertEqual(rc, 2)
        self.assertNotIn("abc", stderr.getvalue())

    def test_path_confinement_and_symlink_escape_rejection(self):
        with tempfile.TemporaryDirectory() as outer, tempfile.TemporaryDirectory() as fake_root:
            root = Path(fake_root).resolve()
            fixtures_dir = root / "fixtures"
            fixtures_dir.mkdir()
            secret = Path(outer) / "outside.json"
            secret.write_text(json.dumps(make_fixture_doc()), encoding="utf-8")

            with mock.patch.object(replay, "ROOT", root):
                # Reject paths outside ROOT and any dot-prefixed hidden files or directories.
                for bad in (
                    Path(outer) / "outside.json",
                    root / ".." / "escape.json",
                    root / ".env",
                    root / ".env.local",
                    root / ".git" / "config",
                    root / ".github" / "workflows" / "ci.yml",
                    root / ".aws" / "credentials",
                    root / ".hidden" / "secret.json",
                ):
                    with self.assertRaises(ValueError, msg=str(bad)):
                        replay.repo_path(bad)

                # Hidden fixture JSON file inside an allowed directory is rejected.
                hidden_file = fixtures_dir / ".hidden.json"
                hidden_file.write_text(json.dumps(make_fixture_doc()), encoding="utf-8")
                with self.assertRaisesRegex(ValueError, "invalid input filename"):
                    replay.load_fixtures(fixtures_dir, "osaka", [64], ["direct"])
                hidden_file.unlink()

                # Symlinked directory pointing outside ROOT rejected.
                sym_dir = root / "sym-fixtures"
                sym_dir.symlink_to(outer)
                with self.assertRaises(OSError):
                    replay.load_fixtures(sym_dir, "osaka", [64], ["direct"])

                # Symlinked fixture JSON inside allowed dir rejected.
                sym_file = fixtures_dir / "link.json"
                sym_file.symlink_to(secret)
                with self.assertRaisesRegex(ValueError, "regular file"):
                    replay.load_fixtures(fixtures_dir, "osaka", [64], ["direct"])
                sym_file.unlink()

                # Hardlinked fixture JSON rejected.
                target_file = fixtures_dir / "orig.json"
                target_file.write_text(json.dumps(make_fixture_doc()), encoding="utf-8")
                hardlink = fixtures_dir / "dup.json"
                os.link(target_file, hardlink)
                with self.assertRaises(ValueError):
                    replay.load_fixtures(fixtures_dir, "osaka", [64], ["direct"])
                hardlink.unlink()
                target_file.unlink()

                # Symlinked output file rejected by main().
                out_link = root / "report.json"
                out_link.symlink_to(Path(outer) / "target.json")
                stderr = io.StringIO()
                with contextlib.redirect_stderr(stderr):
                    rc = replay.main(["--plan-only", "--out", str(out_link)])
                self.assertEqual(rc, 2)
                out_link.unlink()

                # Valid atomic write succeeds inside confined ROOT with mode 0o600.
                out_file = root / "report.json"
                rc = replay.main(["--plan-only", "--capacities", "64", "--out", str(out_file)])
                self.assertEqual(rc, 0)
                data = json.loads(out_file.read_text(encoding="utf-8"))
                self.assertEqual(data["mode"], "plan-only")
                self.assertEqual(out_file.stat().st_mode & 0o777, 0o600)

    def test_load_fixtures_duplicate_keys_duplicate_fixture_and_missing(self):
        with tempfile.TemporaryDirectory() as fake_root:
            root = Path(fake_root).resolve()
            fixtures_dir = root / "fixtures"
            fixtures_dir.mkdir()
            with mock.patch.object(replay, "ROOT", root):
                # Missing required fixture.
                with self.assertRaisesRegex(ValueError, "missing replay fixture"):
                    replay.load_fixtures(fixtures_dir, "osaka", [64], ["direct"])

                # Duplicate JSON field rejected.
                raw = json.dumps(make_fixture_doc())[:-1] + ', "fork": "osaka"}'
                bad_json = fixtures_dir / "dup_key.json"
                bad_json.write_text(raw, encoding="utf-8")
                with self.assertRaisesRegex(ValueError, "duplicate fixture JSON fields"):
                    replay.load_fixtures(fixtures_dir, "osaka", [64], ["direct"])
                bad_json.unlink()

                # Duplicate fixture identity across two files rejected.
                doc = json.dumps(make_fixture_doc())
                (fixtures_dir / "a.json").write_text(doc, encoding="utf-8")
                (fixtures_dir / "b.json").write_text(doc, encoding="utf-8")
                with self.assertRaisesRegex(ValueError, "duplicate replay fixture"):
                    replay.load_fixtures(fixtures_dir, "osaka", [64], ["direct"])

    def test_main_live_end_to_end_via_mock_http_transport(self):
        fixture_doc = make_fixture_doc(fork="osaka", capacity=64, path="direct")
        floor = replay.eip7623_accounting(replay.hex_data(fixture_doc["calldata"]), 0)["floor_gas"]
        threshold = floor + 20_000
        mock_rpc = MockAnvilRPC(
            fork="osaka",
            block_gas_limit=30_000_000,
            pass_fn=lambda data, gas: gas >= threshold,
        )

        class FakeConnection:
            def __init__(self, host: str, port: int, timeout: int = 60):
                self._body = b""

            def request(self, http_method: str, path: str, body: str, headers: dict):
                req = json.loads(body)
                result = mock_rpc(req["method"], *req.get("params", []))
                self._body = json.dumps({"jsonrpc": "2.0", "id": req["id"], "result": result}).encode("utf-8")

            def getresponse(self):
                class Response:
                    status = 200

                    def __init__(self, data: bytes):
                        self._data = io.BytesIO(data)

                    def read(self, n: int = -1) -> bytes:
                        return self._data.read(n)

                return Response(self._body)

            def close(self):
                return

        with tempfile.TemporaryDirectory() as fake_root:
            root = Path(fake_root).resolve()
            fixtures_dir = root / "fixtures"
            fixtures_dir.mkdir()
            (fixtures_dir / "direct.json").write_text(json.dumps(fixture_doc), encoding="utf-8")
            out_file = root / "live.json"
            with (
                mock.patch.object(replay, "ROOT", root),
                mock.patch("http.client.HTTPConnection", FakeConnection),
            ):
                rc = replay.main([
                    "--fork", "osaka",
                    "--capacities", "64",
                    "--path", "direct",
                    "--rpc-url", "http://127.0.0.1:8545",
                    "--fixtures-dir", str(fixtures_dir),
                    "--out", str(out_file),
                    "--format", "json",
                ])
            self.assertEqual(rc, 0)
            report = json.loads(out_file.read_text(encoding="utf-8"))
            self.assertEqual(report["mode"], "live")
            self.assertEqual(report["anvil_version"], "1.2.3")
            self.assertFalse(report["synthetic_fixtures"])
            row = report["results"][0]
            self.assertEqual(row["status"], "pass")
            self.assertTrue(row["fits_gas_limit"])
            self.assertEqual(row["min_passing_gas_limit"], threshold)
            self.assertEqual(mock_rpc.snapshots, mock_rpc.reverts)


if __name__ == "__main__":
    unittest.main()
