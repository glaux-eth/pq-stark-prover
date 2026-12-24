#!/usr/bin/env python3
"""Replay Compact128 transactions on a dedicated, unforked Anvil with automining.

With --plan-only and no fixtures, use synthetic ABI calldata at the documented
execute wire bounds, C16 execution costs as model inputs, and representative RLP
fields. A plan provides modeled gas thresholds and makes no execution claims.

--fixtures-dir contains one JSON file per fork, variant, path and draw. Each
object has fork (prague/osaka), capacity, variant (legacy, folds-only, retuned,
optimized), path, from, to, calldata (0x-prefixed full ABI bytes), and
runtime_sha256 (deployed verifier, adapter or signer code, hex without 0x).
For Safe it pins the contract owner. The Safe and its singleton must match the
vendored 1.5.0 runtimes. Supply an execute proof for the actual Safe transaction
and a single Safe contract signature with a 16-byte validity window. Optional
value and nonce are hex quantities (value defaults to zero, nonce to the state
nonce). Optional maxPriorityFeePerGas and maxFeePerGas override local defaults.
Optional execution_gas supplies an execution input for fixture-based plans.

Deploy and initialize the contracts before running this harness. Use a funded
Anvil signer and leave the node idle during replay. Use a large local block gas
limit to measure deficits. An Osaka node enforcing EIP-7825 can establish
capped feasibility, but may refuse diagnostic transactions above the cap.
"""

from __future__ import annotations

import argparse
import hashlib
import http.client
import ipaddress
import json
import os
import re
import secrets
import stat
import sys
import time
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
SAFE_BIN = Path("quorum/vectors/quorum/safe-1.5.0")
DEFAULT_FIXTURES = Path("quorum/target/compact128-v2-replay")
CAPACITIES = (16, 64, 128)
FORKS = ("prague", "osaka")
PATHS = ("direct", "adapter", "signer", "safe")
VARIANTS = ("legacy", "folds-only", "retuned", "optimized")
OSAKA_CAP = 16_777_216
MAX_GAS_LIMIT = 60_000_000
TX_LIMIT = 131_072
MAX_INPUT = 4 * TX_LIMIT
MAX_RPC_RESPONSE = 16 * 1024 * 1024
BASE_GAS = 21_000
WIRE_BOUNDS = {16: 128_225, 64: 123_033, 128: 123_033}
C16_EXECUTION = dict(zip(PATHS, (14_138_612, 14_199_264, 14_257_346, 14_840_733)))
HOPS = dict(zip(PATHS, (0, 1, 2, 4)))
SELECTORS = dict(zip(PATHS, map(bytes.fromhex, ("2722faee", "cf61b5e4", "1626ba7e", "6a761202"))))
TRUE_WORD = bytes(31) + b"\x01"
MAGIC_WORD = SELECTORS["signer"] + bytes(28)
SAFE_SUCCESS = "0x442e715f626346e8c54381002da614f62bee8d27386535b2521ec8540898556e"
SAFE_HASH_OFFSET = 113 + 11 * 32
RPC_URL = re.compile(r"(https?)://(localhost|127\.0\.0\.1|\[[0-9a-f:]+\])(?::([0-9]{1,5}))?/?",
                     re.ASCII | re.IGNORECASE)


def eip7623_accounting(calldata: bytes, exec_gas: int) -> dict:
    if type(exec_gas) is not int or exec_gas < 0:
        raise ValueError("execution gas must be a nonnegative integer")
    zero = calldata.count(0)
    nonzero = len(calldata) - zero
    tokens = 4 * nonzero + zero
    floor = BASE_GAS + 10 * tokens
    return {
        "zero_bytes": zero,
        "nonzero_bytes": nonzero,
        "eip7623_tokens": tokens,
        "standard_calldata_gas": 4 * tokens,
        "floor_gas": floor,
        "charged_gas": max(BASE_GAS + 4 * tokens + exec_gas, floor),
    }


def eip150_required_gas(child_gas: int, hops: int = 4) -> int:
    """Invert x - x // 64 per hop, before parent execution and call overhead."""
    if child_gas < 0 or hops < 0:
        raise ValueError("EIP-150 inputs must be nonnegative")
    for _ in range(hops):
        if child_gas:
            child_gas += (child_gas - 1) // 63
    return child_gas


def find_min_passing_gas_limit(probe_fn, low: int, high: int) -> int | None:
    """Search inclusive bounds for a monotone boolean predicate.

    Contradictions among sampled limits or repeated trials raise ValueError.
    The adjacent failure/pass establishes the boundary under monotonicity.
    """
    if not 0 < low <= high:
        raise ValueError("invalid gas search bounds")
    initial_low = low
    largest_failure = low - 1
    smallest_pass = high + 1

    def check(limit: int) -> bool:
        nonlocal largest_failure, smallest_pass
        passed = probe_fn(limit)
        if type(passed) is not bool:
            raise ValueError("a gas probe must return a boolean")
        if passed:
            smallest_pass = min(smallest_pass, limit)
        else:
            largest_failure = max(largest_failure, limit)
        if largest_failure >= smallest_pass:
            raise ValueError("non-monotone gas probe results")
        return passed

    if not check(high):
        if low != high:
            check(low)
        return None
    while low < high:
        mid = (low + high) // 2
        if check(mid):
            high = mid
        else:
            low = mid + 1
    check(low)
    if low > initial_low:
        check(low - 1)
    return low


def rlp_prefix(length: int, base: int) -> bytes:
    if length <= 55:
        return bytes([base + length])
    encoded = length.to_bytes((length.bit_length() + 7) // 8, "big")
    return bytes([base + 55 + len(encoded)]) + encoded


def rlp_item(value: bytes | int) -> bytes:
    if isinstance(value, int):
        value = value.to_bytes((value.bit_length() + 7) // 8, "big")
    if len(value) == 1 and value[0] < 128:
        return value
    return rlp_prefix(len(value), 128) + value


def rlp_list(payload: bytes) -> bytes:
    return rlp_prefix(len(payload), 192) + payload


def type2_fields(tx: dict) -> bytes:
    fields = [quantity(tx[key]) for key in ("chainId", "nonce", "maxPriorityFeePerGas", "maxFeePerGas", "gas")]
    fields.extend((hex_data(tx["to"], 20), quantity(tx["value"]), hex_data(tx["data"])))
    return b"".join(map(rlp_item, fields)) + rlp_list(b"")


def model_signed_tx(tx: dict) -> bytes:
    signature = rlp_item(1) + rlp_item(b"\x7f" * 32) * 2
    return b"\x02" + rlp_list(type2_fields(tx) + signature)


def validate_signed_tx(raw: bytes, tx: dict) -> None:
    """Check that the node signed the requested empty-access-list type 2 call."""
    fields = type2_fields(tx)
    # Parity occupies one byte. Each r or s occupies 1 to 33 bytes.
    for signature_size in range(3, 68):
        prefix = b"\x02" + rlp_prefix(len(fields) + signature_size, 192)
        if len(raw) != len(prefix) + len(fields) + signature_size or not raw.startswith(prefix + fields):
            continue
        signature = raw[len(prefix) + len(fields):]
        if signature[0] not in (0x01, 0x80):
            break
        offset = 1
        for _ in range(2):
            marker = signature[offset] if offset < signature_size else 0
            if 1 <= marker < 128:
                offset += 1
            elif 129 <= marker <= 160:
                end = offset + 1 + marker - 128
                limb = signature[offset + 1:end]
                if end > signature_size or not limb[0] or rlp_item(limb) != signature[offset:end]:
                    break
                offset = end
            else:
                break
        else:
            if offset == signature_size:
                return
        break
    raise ValueError("RPC returned an unexpected signed type 2 transaction")


def hex_data(value, length: int | None = None) -> bytes:
    if not isinstance(value, str) or re.fullmatch(r"0x(?:[\da-fA-F]{2})*", value, re.ASCII) is None:
        raise ValueError("expected 0x-prefixed hex bytes")
    result = bytes.fromhex(value[2:])
    if length is not None and len(result) != length:
        raise ValueError("hex field has the wrong length")
    return result


def quantity(value) -> int:
    if not isinstance(value, str) or re.fullmatch(r"0x(?:0|[1-9a-fA-F][0-9a-fA-F]{0,63})", value) is None:
        raise ValueError("expected an RPC hex quantity")
    return int(value, 16)


def hex_bytes(value: bytes) -> str:
    return "0x" + value.hex()


def validate_rpc_url(value: str) -> tuple[str, str, int]:
    match = RPC_URL.fullmatch(value)
    if match is None:
        raise ValueError("RPC URL must be a plain loopback HTTP(S) endpoint")
    scheme, host, port_text = match.groups()
    scheme = scheme.lower()
    port = int(port_text) if port_text else {"http": 80, "https": 443}[scheme]
    if not 0 < port <= 65535:
        raise ValueError("RPC URL has an invalid port")
    if host.startswith("["):
        try:
            address = ipaddress.ip_address(host[1:-1])
        except ValueError:
            raise ValueError("RPC host must be loopback") from None
        if not isinstance(address, ipaddress.IPv6Address) or not address.is_loopback:
            raise ValueError("RPC host must be loopback")
        return scheme, str(address), port
    # Resolve localhost without DNS or proxy settings.
    return scheme, "127.0.0.1", port


class RPCError(Exception):
    """A JSON-RPC error response with a redacted diagnostic."""

    def __init__(self, method: str):
        super().__init__(f"Anvil rejected {method}")


class LocalRPC:
    def __init__(self, url: str):
        self.scheme, self.host, self.port = validate_rpc_url(url)

    def __call__(self, method: str, *params):
        connection_cls = http.client.HTTPConnection if self.scheme == "http" else http.client.HTTPSConnection
        connection = connection_cls(self.host, self.port, timeout=60)
        try:
            body = json.dumps({"jsonrpc": "2.0", "id": 1, "method": method, "params": params})
            connection.request("POST", "/", body, {"Content-Type": "application/json"})
            response = connection.getresponse()
            if response.status != 200:
                raise ValueError(f"unexpected HTTP response for {method}")
            payload = response.read(MAX_RPC_RESPONSE + 1)
            if len(payload) > MAX_RPC_RESPONSE:
                raise ValueError(f"RPC response exceeds the size limit for {method}")
            reply = json.loads(payload)
        except (OSError, http.client.HTTPException, ValueError) as error:
            raise ValueError(f"loopback RPC request failed for {method}") from error
        finally:
            connection.close()
        if not isinstance(reply, dict) or reply.get("jsonrpc") != "2.0" or reply.get("id") != 1:
            raise ValueError(f"invalid RPC response for {method}")
        if "error" in reply:
            raise RPCError(method)
        if "result" not in reply:
            raise ValueError(f"missing RPC result for {method}")
        return reply["result"]


def repo_path(path: Path) -> Path:
    path = path.absolute()
    if not path.is_relative_to(ROOT) or any(part.startswith(".") for part in path.relative_to(ROOT).parts):
        raise ValueError("path must stay inside the repository and avoid protected files")
    return path


@contextmanager
def open_directory(path: Path):
    relative = repo_path(path).relative_to(ROOT)
    flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
    fd = os.open(ROOT, flags)
    try:
        for part in relative.parts:
            child = os.open(part, flags, dir_fd=fd)
            os.close(fd)
            fd = child
        yield fd
    finally:
        os.close(fd)


def check_regular(directory: int, name: str) -> None:
    info = os.stat(name, dir_fd=directory, follow_symlinks=False)
    if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
        raise ValueError("expected a regular file without aliases")


def read_file(directory: int, name: str) -> bytes:
    if Path(name).name != name or name.startswith("."):
        raise ValueError("invalid input filename")
    check_regular(directory, name)
    flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK
    with os.fdopen(os.open(name, flags, dir_fd=directory), "rb") as source:
        info = os.fstat(source.fileno())
        if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
            raise ValueError("expected a regular file without aliases")
        data = source.read(MAX_INPUT + 1)
    if len(data) > MAX_INPUT:
        raise ValueError("fixture exceeds the size limit")
    return data


def write_report(path: Path, report: str) -> None:
    with open_directory(path.parent) as directory:
        try:
            check_regular(directory, path.name)
        except FileNotFoundError:
            pass
        temp = ".replay-" + secrets.token_hex(8)
        flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW
        fd = os.open(temp, flags, 0o600, dir_fd=directory)
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as output:
                output.write(report)
            os.replace(temp, path.name, src_dir_fd=directory, dst_dir_fd=directory)
        finally:
            try:
                os.unlink(temp, dir_fd=directory)
            except FileNotFoundError:
                pass


def word(number: int) -> bytes:
    return number.to_bytes(32, "big")


def abi_bytes(data: bytes) -> bytes:
    return word(len(data)) + data + bytes(-len(data) % 32)


def read_abi_bytes(body: bytes, offset: int) -> tuple[bytes, int]:
    if offset + 32 > len(body):
        raise ValueError("invalid dynamic calldata offset")
    length = int.from_bytes(body[offset:offset + 32], "big")
    end = offset + 32 + length
    padded = end + (-length % 32)
    if padded > len(body) or any(body[end:padded]):
        raise ValueError("invalid dynamic calldata length or padding")
    return body[offset + 32:end], padded


def extract_proof(path: str, calldata: bytes) -> tuple[bytes, bytes | None]:
    selector = SELECTORS[path]
    head_words = {"direct": 3, "adapter": 4, "signer": 2, "safe": 10}[path]
    head = head_words * 32
    body = calldata[4:]
    if not calldata.startswith(selector) or len(body) < head:
        raise ValueError("calldata selector or ABI head does not match the replay path")
    if path == "safe":
        if body[64:96] != word(head):
            raise ValueError("invalid Safe target data offset")
        _, head = read_abi_bytes(body, head)
    if body[(head_words - 1) * 32:head_words * 32] != word(head):
        raise ValueError("invalid proof calldata offset")
    payload, end = read_abi_bytes(body, head)
    if end != len(body):
        raise ValueError("unexpected calldata after proof")

    owner = None
    if path == "safe":
        if (len(payload) < 113 or payload[:12] != bytes(12)
                or payload[32:65] != word(65) + b"\0" or payload[65:97] != word(len(payload) - 97)):
            raise ValueError("Safe calldata must contain one canonical contract signature")
        owner, payload = payload[12:32], payload[97:]
    if path in ("signer", "safe"):
        window, proof = payload[:16], payload[16:]
        start = SAFE_HASH_OFFSET + 32
        if (len(proof) < 561 or word(int.from_bytes(window[:8], "big")) != proof[start:start + 32]
                or word(int.from_bytes(window[8:], "big")) != proof[start + 32:start + 64]):
            raise ValueError("signature window does not match the signed execute preimage")
        if path == "signer" and body[:32] != proof[SAFE_HASH_OFFSET:SAFE_HASH_OFFSET + 32]:
            raise ValueError("ERC-1271 hash does not match the signed execute preimage")
        return proof, owner
    if payload[80:112] != body[(head_words - 2) * 32:(head_words - 1) * 32]:
        raise ValueError("ABI policy does not match the proof")
    return payload, owner


@dataclass(frozen=True)
class Fixture:
    fork: str
    capacity: int
    path: str
    variant: str
    wire: bytes
    calldata: bytes
    tx: dict
    execution_gas: int
    runtime_sha256: str | None = None
    safe_owner: bytes | None = None

    @classmethod
    def from_document(cls, row: dict) -> Fixture:
        required = {"fork", "capacity", "path", "variant", "from", "to", "calldata", "runtime_sha256"}
        optional_tx = {"value", "nonce", "maxPriorityFeePerGas", "maxFeePerGas"}
        if not isinstance(row, dict) or not required <= row.keys() <= required | optional_tx | {"execution_gas"}:
            raise ValueError("unexpected or missing fixture fields")
        fork, capacity, path, variant = (row[key] for key in ("fork", "capacity", "path", "variant"))
        if fork not in FORKS or type(capacity) is not int or capacity not in CAPACITIES:
            raise ValueError("invalid fixture fork or capacity")
        if path not in PATHS or variant not in VARIANTS:
            raise ValueError("invalid fixture path or variant")
        pin = row["runtime_sha256"]
        if not isinstance(pin, str) or re.fullmatch(r"[a-f0-9]{64}", pin) is None:
            raise ValueError("expected a lowercase runtime SHA-256 digest")
        sender, target = (hex_bytes(hex_data(row[key], 20)) for key in ("from", "to"))
        tx = {field: hex(quantity(row[field])) for field in optional_tx & row.keys()}
        tx.update({"from": sender, "to": target, "data": row["calldata"]})
        calldata = hex_data(row["calldata"])
        wire, owner = extract_proof(path, calldata)
        tags = (0x90, 0x91, 0x92) if variant == "legacy" else (0xb0, 0xb1, 0xb2)
        expected_tags = tags[:1] if path in ("signer", "safe") else tags
        if len(wire) < 113 or wire[83] != capacity or wire[112] not in expected_tags:
            raise ValueError("proof capacity or wire tag does not match fixture")
        if path in ("signer", "safe"):
            signer = hex_data(target, 20) if owner is None else owner
            address_word = bytes(12) + signer
            if wire[177:209] != address_word or wire[369:401] != address_word:
                raise ValueError("signer address does not match the signed execute preimage")
        execution = row.get("execution_gas", C16_EXECUTION[path])
        if type(execution) is not int or not 0 <= execution <= MAX_GAS_LIMIT:
            raise ValueError("invalid fixture execution gas")
        return cls(fork, capacity, path, variant, wire, calldata, tx, execution, pin, owner)


def modeled_fixture(fork: str, capacity: int, path: str) -> Fixture:
    # C16 uses the legacy execute bound. C64 and C128 use the K320 V2 bound.
    size = WIRE_BOUNDS[capacity]
    wire = b"\xff" * size
    hash_word = b"\xff" * 32
    policy = b"\x01\x00\x07" + bytes([capacity]) + word(0)[4:]
    window = b"\x00" * 8 + b"\xff" * 8
    if path == "direct":
        body = hash_word + policy + word(96) + abi_bytes(wire)
    elif path == "adapter":
        body = hash_word * 2 + policy + word(128) + abi_bytes(wire)
    elif path == "signer":
        body = hash_word + word(64) + abi_bytes(window + wire)
    else:
        raw_signature = window + wire
        signature = word(0xAA) + word(65) + b"\0" + word(len(raw_signature)) + raw_signature
        body = word(0xBB) + word(1) + word(320) + bytes(6 * 32) + word(384)
        body += abi_bytes(b"quorum") + abi_bytes(signature)
    calldata = SELECTORS[path] + body
    tx = {"to": hex_bytes(b"\xff" * 20), "data": hex_bytes(calldata)}
    variant = "legacy" if capacity == 16 else "retuned"
    return Fixture(fork, capacity, path, variant, wire, calldata, tx, C16_EXECUTION[path])


def distinct_object(pairs: list) -> dict:
    result = dict(pairs)
    if len(result) != len(pairs):
        raise ValueError("duplicate fixture JSON fields")
    return result


def load_fixtures(directory: Path, fork: str, capacities: list, paths: list) -> list[Fixture]:
    with open_directory(directory) as fd:
        fixtures = []
        seen = set()
        for name in sorted(os.listdir(fd)):
            if not name.endswith(".json"):
                continue
            row = json.loads(read_file(fd, name), object_pairs_hook=distinct_object)
            fixture = Fixture.from_document(row)
            if fixture.fork != fork or fixture.capacity not in capacities or fixture.path not in paths:
                continue
            identity = (fixture.capacity, fixture.path, fixture.variant, hashlib.sha256(fixture.calldata).digest())
            if identity in seen:
                raise ValueError("duplicate replay fixture")
            seen.add(identity)
            fixtures.append(fixture)
    for capacity in capacities:
        for path in paths:
            if not any(item.capacity == capacity and item.path == path for item in fixtures):
                raise ValueError(f"missing replay fixture for {fork}, C{capacity}, {path}")
    return fixtures


@dataclass(frozen=True)
class AnvilState:
    chain_id: int
    block_gas_limit: int
    base_fee: int
    timestamp: int
    version: str

    @classmethod
    def inspect(cls, rpc, fork: str) -> AnvilState:
        info = rpc("anvil_nodeInfo")
        if not isinstance(info, dict) or str(info.get("hardFork", "")).lower() != fork:
            raise ValueError("Anvil hard fork does not match --fork")
        config = info.get("forkConfig")
        if not isinstance(config, dict) or any(value is not None for value in config.values()):
            raise ValueError("live replay requires an unforked Anvil")
        if info.get("network") is not None or rpc("anvil_getAutomine") is not True:
            raise ValueError("live replay requires Ethereum Anvil with automining")
        pool = rpc("txpool_status")
        if any(quantity(pool[key]) for key in ("pending", "queued")):
            raise ValueError("live replay requires an empty transaction pool")
        version = rpc("web3_clientVersion")
        match = re.match(r"anvil/(?:v)?([0-9]+\.[0-9]+\.[0-9]+)\b", str(version), re.IGNORECASE)
        if match is None:
            raise ValueError("live replay requires Anvil")
        latest = rpc("eth_getBlockByNumber", "latest", False)
        if not isinstance(latest, dict) or "timestamp" not in latest:
            raise ValueError("live replay requires a latest block header")
        environment = info["environment"]
        return cls(quantity(rpc("eth_chainId")), quantity(environment["gasLimit"]),
                   quantity(environment["baseFee"]), quantity(latest["timestamp"]), match[1])


def verify_runtimes(rpc, fixture: Fixture) -> None:
    target = fixture.tx["to"]
    if fixture.safe_owner is not None:
        if fixture.wire[SAFE_HASH_OFFSET:SAFE_HASH_OFFSET + 32] == bytes(32):
            raise ValueError("missing signed Safe transaction hash")
        proxy_code = hex_data(rpc("eth_getCode", target, "latest"))
        with open_directory(ROOT / SAFE_BIN) as directory:
            if proxy_code != read_file(directory, "SafeProxy.bin"):
                raise ValueError("Safe proxy does not match the vendored 1.5.0 runtime")
            slot = hex_data(rpc("eth_getStorageAt", target, "0x0", "latest"), 32)
            singleton = hex_bytes(slot[-20:])
            if hex_data(rpc("eth_getCode", singleton, "latest")) != read_file(directory, "Safe.bin"):
                raise ValueError("Safe singleton does not match the vendored 1.5.0 runtime")
        # getThreshold() must be one for the fixture's single contract signature.
        threshold = rpc("eth_call", {"to": target, "data": "0xe75235b8"}, "latest")
        if hex_data(threshold, 32) != TRUE_WORD:
            raise ValueError("Safe fixture requires threshold one")
        target = hex_bytes(fixture.safe_owner)
    code = hex_data(rpc("eth_getCode", target, "latest"))
    if not code or hashlib.sha256(code).hexdigest() != fixture.runtime_sha256:
        raise ValueError("deployed runtime does not match the fixture digest")


def transaction(fixture: Fixture, gas: int, state: AnvilState | None = None, rpc=None) -> dict:
    tx = {
        "type": "0x2",
        "chainId": hex(state.chain_id) if state else "0x1",
        "nonce": "0x1",
        "maxPriorityFeePerGas": hex(1_000_000_000),
        "maxFeePerGas": hex(2_000_000_000),
        "value": "0x0",
        **fixture.tx,
        "accessList": [],
        "gas": hex(gas),
    }
    if state:
        nonce = hex(quantity(rpc("eth_getTransactionCount", tx["from"], "latest")))
        if "nonce" in fixture.tx and tx["nonce"] != nonce:
            raise ValueError("fixture nonce does not match the local account state")
        tx["nonce"] = nonce
        if "maxFeePerGas" not in fixture.tx:
            tx["maxFeePerGas"] = hex(2 * state.base_fee + quantity(tx["maxPriorityFeePerGas"]))
    return tx


class InclusionRefusal(Exception):
    """A signed transaction could not reach execution at this limit."""


@dataclass(frozen=True)
class Trial:
    status: str
    signed_tx_bytes: int
    charged_gas: int | None = None


def safe_succeeded(fixture: Fixture, receipt: dict) -> bool:
    # The pinned 1.5.0 runtime emits this indexed hash after the target call
    # succeeds. Requiring the signed hash excludes benchmark digest remapping.
    signed_hash = hex_bytes(fixture.wire[SAFE_HASH_OFFSET:SAFE_HASH_OFFSET + 32])
    return any(
        entry["address"].lower() == fixture.tx["to"]
        and entry["topics"] == [SAFE_SUCCESS, signed_hash]
        for entry in receipt["logs"]
    )


def cold_trial(rpc, fixture: Fixture, tx: dict, state: AnvilState, gas: int, floor: int) -> Trial:
    snapshot = rpc("evm_snapshot")
    quantity(snapshot)
    try:
        request = {**tx, "gas": hex(gas)}
        raw_hex = rpc("eth_signTransaction", request)
        raw = hex_data(raw_hex)
        validate_signed_tx(raw, request)
        size = len(raw)
        if size > TX_LIMIT:
            return Trial("over_128kib_txpool", size)
        if gas < floor:
            return Trial("below_calldata_floor", size)
        if gas > state.block_gas_limit:
            return Trial("inclusion_refused", size)
        rpc("evm_setNextBlockTimestamp", state.timestamp + 1)
        try:
            tx_hash = hex_bytes(hex_data(rpc("eth_sendRawTransaction", raw_hex), 32))
        except RPCError:
            return Trial("inclusion_refused", size)
        deadline = time.monotonic() + 10
        receipt = rpc("eth_getTransactionReceipt", tx_hash)
        while receipt is None and time.monotonic() < deadline:
            time.sleep(0.05)
            receipt = rpc("eth_getTransactionReceipt", tx_hash)
        if receipt is None:
            rpc("anvil_dropTransaction", tx_hash)
            return Trial("inclusion_refused", size)
        if not isinstance(receipt, dict) or receipt.get("transactionHash") != tx_hash:
            raise ValueError("invalid Anvil receipt")
        charged = quantity(receipt.get("gasUsed"))
        if not floor <= charged <= gas:
            raise ValueError("receipt gas is inconsistent with EIP-7623 or the transaction limit")
        if receipt.get("status") == "0x0":
            return Trial("execution_failed", size, charged)
        if receipt.get("status") != "0x1":
            raise ValueError("invalid Anvil receipt status")
        if fixture.path == "safe":
            passed = safe_succeeded(fixture, receipt)
        else:
            trace = rpc("debug_traceTransaction", tx_hash,
                        {"tracer": "callTracer", "tracerConfig": {"onlyTopCall": True}})
            if not isinstance(trace, dict) or "type" not in trace:
                raise ValueError("Anvil did not return a top-level call trace")
            expected = MAGIC_WORD if fixture.path == "signer" else TRUE_WORD
            passed = not trace.get("error") and hex_data(trace.get("output", "0x")) == expected
        return Trial("pass" if passed else "execution_failed", size, charged)
    finally:
        if rpc("evm_revert", snapshot) is not True:
            raise ValueError("Anvil failed to restore the cold-state snapshot")
        # Anvil's snapshots restore the block and accounts. Restore the fee
        # manager's separate next-block base fee for the following trial.
        rpc("anvil_setNextBlockBaseFeePerGas", hex(state.base_fee))


def effective_cap(fork: str, gas_limit: int) -> int:
    return min(gas_limit, OSAKA_CAP) if fork == "osaka" else gas_limit


def report_row(fixture: Fixture, size: int, gas_limit: int) -> dict:
    accounting = eip7623_accounting(fixture.calldata, 0)
    return {
        **accounting,
        "capacity": fixture.capacity,
        "path": fixture.path,
        "variant": fixture.variant,
        "wire_bytes": len(fixture.wire),
        "calldata_bytes": len(fixture.calldata),
        "wire_sha256": hashlib.sha256(fixture.wire).hexdigest(),
        "calldata_sha256": hashlib.sha256(fixture.calldata).hexdigest(),
        "runtime_sha256": fixture.runtime_sha256,
        "signed_tx_bytes": size,
        "fits_128kib": size <= TX_LIMIT,
        "over_128kib_txpool": size > TX_LIMIT,
        "effective_gas_limit": effective_cap(fixture.fork, gas_limit),
        "fits_gas_limit": None,
        "safe_feasible": None,
        "execution_gas": None,
        "charged_gas": None,
        "min_passing_gas_limit": "unproven",
        "headroom_gas": None,
        "deficit_gas": None,
    }


def plan_row(fixture: Fixture, gas_limit: int) -> dict:
    cap = effective_cap(fixture.fork, gas_limit)
    size = len(model_signed_tx(transaction(fixture, cap)))
    row = report_row(fixture, size, gas_limit)
    execution = fixture.execution_gas
    intrinsic = BASE_GAS + row["standard_calldata_gas"]
    required = max(row["floor_gas"], intrinsic + eip150_required_gas(execution, HOPS[fixture.path]))
    minimum = None
    if row["fits_128kib"]:
        minimum = find_min_passing_gas_limit(lambda gas: gas >= required, 1, MAX_GAS_LIMIT)
    row.update(
        status="planned" if row["fits_128kib"] else "over_128kib_txpool",
        modeled_execution_gas=execution,
        modeled_charged_gas=eip7623_accounting(fixture.calldata, execution)["charged_gas"],
        eip150_four_hop_floor_gas=max(row["floor_gas"], intrinsic + eip150_required_gas(execution)),
        modeled_min_passing_gas_limit=minimum,
        modeled_headroom_gas=cap - minimum if minimum is not None and minimum <= cap else None,
        modeled_deficit_gas=max(0, minimum - cap) if minimum is not None else "unproven",
    )
    return row


def replay_row(rpc, fixture: Fixture, state: AnvilState, gas_limit: int) -> dict:
    verify_runtimes(rpc, fixture)
    cap = effective_cap(fixture.fork, gas_limit)
    tx = transaction(fixture, cap, state, rpc)
    floor = eip7623_accounting(fixture.calldata, 0)["floor_gas"]
    at_cap = cold_trial(rpc, fixture, tx, state, cap, floor)
    row = report_row(fixture, at_cap.signed_tx_bytes, gas_limit)
    row["status"] = at_cap.status
    if at_cap.status in ("over_128kib_txpool", "inclusion_refused"):
        return row
    fits = at_cap.status == "pass"
    row["fits_gas_limit"] = fits
    if fixture.path == "safe":
        row["safe_feasible"] = fits

    passing = None
    observations = {cap: fits}

    def probe(limit: int) -> bool:
        nonlocal passing
        trial = cold_trial(rpc, fixture, tx, state, limit, floor)
        if trial.status in ("over_128kib_txpool", "inclusion_refused"):
            raise InclusionRefusal(trial.status)
        succeeded = trial.status == "pass"
        if any(previous != succeeded and (limit <= seen if succeeded else limit >= seen)
               for seen, previous in observations.items()):
            raise ValueError("non-monotone gas probe results")
        observations[limit] = succeeded
        if succeeded and (passing is None or limit <= passing[0]):
            passing = limit, trial
        return succeeded

    upper = min(state.block_gas_limit, MAX_GAS_LIMIT)
    legal_upper = effective_cap(fixture.fork, upper)
    search_bounds = (cap,) if fits else (legal_upper, upper) if legal_upper != upper else (upper,)
    minimum = None
    for high in search_bounds:
        if high < floor or (not fits and high <= cap):
            continue
        try:
            minimum = find_min_passing_gas_limit(probe, floor, high)
        except InclusionRefusal as error:
            row["search_refusal"] = str(error)
            break
        if minimum is not None:
            break

    measured = at_cap
    if minimum is not None:
        measured = passing[1]
        row["min_passing_signed_tx_bytes"] = measured.signed_tx_bytes
        row["min_passing_gas_limit"] = minimum
        if fits:
            row["headroom_gas"] = cap - minimum
    if not fits:
        row["deficit_gas"] = minimum - cap if minimum is not None else "unproven"
    row["charged_gas"] = measured.charged_gas
    if measured.charged_gas is not None and measured.charged_gas > floor:
        row["execution_gas"] = measured.charged_gas - BASE_GAS - row["standard_calldata_gas"]
    # A floor-priced receipt does not identify net EVM execution gas.
    return row


class ReplayParser(argparse.ArgumentParser):
    def error(self, message):
        # argparse diagnostics may quote arbitrary values from the command line.
        self.exit(2, "error: invalid replay arguments. See --help.\n")


def parse_args(argv=None):
    parser = ReplayParser(description=__doc__.split("\n\n")[0], allow_abbrev=False)
    parser.add_argument("--fork", choices=FORKS, default="osaka")
    parser.add_argument("--capacities", type=int, nargs="+", action="extend", choices=CAPACITIES,
                        help="proof capacities; repeatable")
    parser.add_argument("--path", nargs="+", action="extend", choices=PATHS,
                        help="transaction paths; repeatable")
    parser.add_argument("--gas-limit", type=int, default=OSAKA_CAP, metavar="GAS",
                        help="requested gas limit, 1 to 60000000 (default 16777216)")
    parser.add_argument("--plan-only", "--offline-dry-run", action="store_true",
                        help="account for calldata and model replay without making RPC calls")
    parser.add_argument("--rpc-url", help="loopback Anvil URL (default http://127.0.0.1:8545 for live replay)")
    parser.add_argument("--fixtures-dir", type=Path, help="repository-local directory of replay JSON fixtures")
    parser.add_argument("--out", type=Path, help="repository-local report file (default stdout)")
    parser.add_argument("--format", choices=("json", "markdown"), default="json")
    args = parser.parse_args(argv)
    args.capacities = args.capacities or [64, 128]
    args.path = args.path or ["direct"]
    if not 0 < args.gas_limit <= MAX_GAS_LIMIT:
        parser.error("gas limit outside supported range")
    if len(args.capacities) != len(set(args.capacities)) or len(args.path) != len(set(args.path)):
        parser.error("duplicate capacity or path")
    return args


def markdown(report: dict) -> str:
    modeled = report["mode"] == "plan-only"
    columns = [
        ("Capacity", "capacity"), ("Variant", "variant"), ("Path", "path"), ("Wire B", "wire_bytes"),
        ("Calldata B", "calldata_bytes"), ("Signed B", "signed_tx_bytes"), ("Zero B", "zero_bytes"),
        ("Nonzero B", "nonzero_bytes"), ("Tokens", "eip7623_tokens"), ("Floor gas", "floor_gas"),
    ]
    prefix = "modeled_" if modeled else ""
    columns.extend([
        ("Execution gas", prefix + "execution_gas"), ("Charged gas", prefix + "charged_gas"),
        ("Minimum gas limit", prefix + "min_passing_gas_limit"),
        ("Headroom gas", prefix + "headroom_gas"), ("Deficit gas", prefix + "deficit_gas"),
    ])
    if modeled:
        columns.append(("Four-hop floor gas", "eip150_four_hop_floor_gas"))
    columns.extend([
        ("Fits 128 KiB", "fits_128kib"), ("Fits gas limit", "fits_gas_limit"),
        ("Safe feasible", "safe_feasible"), ("Status", "status"),
    ])
    lines = [
        f"# Compact128 replay on {report['fork'].title()}",
        "",
        (f"Requested gas limit {report['gas_limit']:,}. Effective gas limit {report['effective_gas_limit']:,}. "
         f"Python {report['python_version']}."),
        "",
    ]
    if modeled:
        lines.extend([("Offline plan. Gas thresholds and signed transaction sizes are modeled. "
                       "Live feasibility is unproven for every path."), ""])
    else:
        lines.extend([(f"Anvil {report['anvil_version']}. Signed bytes describe the capped probe. "
                       "Gas usage describes the minimum passing trial when available. "
                       "Execution gas is unproven when the receipt is floor-priced."), ""])
    lines += ["| " + " | ".join(label for label, _ in columns) + " |",
              "| " + " | ".join("---" for _ in columns) + " |"]
    for row in report["results"]:
        cells = []
        for _, name in columns:
            value = row.get(name)
            if name == "safe_feasible" and row["path"] != "safe":
                cells.append("—")
            elif type(value) is int:
                cells.append(f"{value:,}")
            elif type(value) is bool:
                cells.append("yes" if value else "no")
            else:
                cells.append("unproven" if value is None else str(value))
        lines.append("| " + " | ".join(cells) + " |")
    if not report["synthetic_fixtures"]:
        lines.extend(["", "| Capacity | Variant | Path | Wire SHA-256 | Calldata SHA-256 | Runtime SHA-256 |",
                      "| --- | --- | --- | --- | --- | --- |"])
        for row in report["results"]:
            lines.append("| {capacity} | {variant} | {path} | {wire_sha256} | {calldata_sha256} | "
                         "{runtime_sha256} |".format(**row))
    return "\n".join(lines) + "\n"


def main(argv=None) -> int:
    args = parse_args(argv)
    try:
        if args.rpc_url is not None:
            validate_rpc_url(args.rpc_url)
        out = repo_path(args.out) if args.out is not None else None
        if out is not None:
            with open_directory(out.parent) as directory:
                try:
                    check_regular(directory, out.name)
                except FileNotFoundError:
                    pass
        synthetic = args.plan_only and args.fixtures_dir is None
        if synthetic:
            fixtures = [modeled_fixture(args.fork, c, p) for c in args.capacities for p in args.path]
        else:
            directory = args.fixtures_dir if args.fixtures_dir is not None else ROOT / DEFAULT_FIXTURES
            fixtures = load_fixtures(directory, args.fork, args.capacities, args.path)
        report = {
            "mode": "plan-only" if args.plan_only else "live",
            "fork": args.fork,
            "gas_limit": args.gas_limit,
            "effective_gas_limit": effective_cap(args.fork, args.gas_limit),
            "python_version": ".".join(map(str, sys.version_info[:3])),
            "signed_tx_size_limit": TX_LIMIT,
            "synthetic_fixtures": synthetic,
        }
        if args.plan_only:
            report["results"] = [plan_row(item, args.gas_limit) for item in fixtures]
        else:
            rpc = LocalRPC(args.rpc_url or "http://127.0.0.1:8545")
            state = AnvilState.inspect(rpc, args.fork)
            report["anvil_version"] = state.version
            report["results"] = [replay_row(rpc, item, state, args.gas_limit) for item in fixtures]
        output = markdown(report) if args.format == "markdown" else json.dumps(report, indent=2, sort_keys=True) + "\n"
        if out is None:
            sys.stdout.write(output)
        else:
            write_report(out, output)
    except (OSError, KeyError, TypeError, UnicodeError, json.JSONDecodeError):
        print("error: unable to read replay inputs, validate the RPC response, or write the report", file=sys.stderr)
        return 2
    except (RPCError, ValueError) as error:
        print(f"error: {error}", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
