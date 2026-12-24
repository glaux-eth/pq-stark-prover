#!/usr/bin/env python3
"""Plan and collect a v1 testnet verifier campaign.

Repeat --manifest for native deployer manifests, or supply a flat
glaux-v1-testnet-deployments index with a codeHash on each deployment.
Each *.json in --fixtures describes one call with scheme, regime (matrix ID),
contract_name, calldata_hex, fixture_mode, distinctKeys, successCheck and
exec_gas (measured or bounded net execution gas). Optional refund_gas
reserves gas before refunds. Optional chainId overrides a shared fixture
for that chain. Merge fixtures also require signers (>=256).

Use --rpc-env NAME once per selected network, identified by eth_chainId.
Live execute also requires --key-env NAME and a dedicated funded sender.
Keep the same journal when restarting. Dry runs use a separate default
journal and mark simulated records as synthetic via the repeated_witness mode.
check-receipts --out writes the verified summary consumed by the capacity benchmark.

    run_v1_testnet_campaign.py preflight --manifest deployments.json --fixtures calls --dry-run
    run_v1_testnet_campaign.py execute --manifest deployments.json --fixtures calls \\
        --chain 11155111 --rpc-env SEPOLIA_RPC_URL --key-env GLAUX_TESTNET_PK --journal campaign.jsonl
    run_v1_testnet_campaign.py check-receipts --input receipts.json --out verified-receipts.json
"""

from __future__ import annotations

import argparse
import base64
import fcntl
import hashlib
import http.client
import json
import os
import pty
import re
import select
import shutil
import stat
import subprocess
import sys
import tempfile
import termios
import time
import unicodedata
import urllib.error
import urllib.parse
import urllib.request
from contextlib import contextmanager, suppress
from dataclasses import dataclass
from pathlib import Path

import v1_testnet_matrix as matrix
import verify_v1_testnet_receipts as verifier

ROOT = Path(__file__).absolute().parents[2]
sys.path.append(str(ROOT / "scripts"))
import deploy_v1_testnet_verifiers as deploy

ARB = verifier.ARBITRUM_SEPOLIA
OP_STACK = {verifier.BASE_SEPOLIA, verifier.OP_SEPOLIA}
PLAN_KIND = "glaux-v1-testnet-campaign-plan"
JOURNAL_KIND = "glaux-v1-testnet-campaign-journal"
HEX_SECRET = re.compile(r"(?:0x)?[0-9a-f]{64}", re.IGNORECASE)
ENV_REF = re.compile(r"[A-Za-z_][A-Za-z0-9_]{0,127}")
MAX_U64 = (1 << 64) - 1
MAX_FEE = (1 << 128) - 1
MAX_WORD = (1 << 256) - 1
ARB_NODE = "0x" + "0" * 38 + "c8"
ARB_ESTIMATE = matrix.selector("gasEstimateComponents(address,bool,bytes)")
TX_SIGNATURE_BYTES = 65
SUPPORTED_REGIMES_BY_SCHEME = {
    scheme: tuple(
        regime for regime, count in matrix.REGIMES.items()
        if scheme in {"slh-dsa-sha2-128s", "falcon-512"}
        or count is None or count <= matrix.L2_MAX_SIGNERS
    )
    for scheme in matrix.SCHEMES
}
KEYED_RPC_DOMAINS = ("g.alchemy.com", "infura.io", "quiknode.pro", "rpc.ankr.com")


def env_path(name: str) -> bool:
    return name.casefold().startswith(".env")


def safe_path(path: Path, *, directory: bool = False, new: bool = False) -> Path:
    if ".." in path.parts or any(env_path(part) for part in path.parts):
        raise ValueError("path traversal and environment paths are forbidden")
    path = path.absolute()
    for parent in reversed(path.parents):
        if not stat.S_ISDIR(parent.lstat().st_mode):
            raise ValueError("parent paths must be real directories without symlinks")
    try:
        info = path.lstat()
    except FileNotFoundError:
        if new:
            return path
        raise
    valid = stat.S_ISDIR(info.st_mode) if directory else (
        stat.S_ISREG(info.st_mode) and info.st_nlink == 1
    )
    if not valid:
        raise ValueError("expected a regular path without symlinks or file aliases")
    return path


def no_environment_files(root: Path, recursive: bool) -> None:
    def failed(error):
        raise error

    for _, dirs, files in os.walk(root, onerror=failed, followlinks=False):
        if any(map(env_path, dirs + files)):
            raise ValueError("environment files or directories are forbidden in campaign paths")
        if not recursive:
            break
        if ".git" in dirs:
            dirs.remove(".git")


def read_document(path: Path) -> object:
    return verifier.read_json(safe_path(path))


def encoded_json(document: object) -> str:
    return json.dumps(document, sort_keys=True, separators=(",", ":"), allow_nan=False)


def sync_directory(path: Path) -> None:
    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def write_document(path: Path, document: dict) -> None:
    safe_path(path, new=True)
    payload = (json.dumps(document, indent=2, sort_keys=True, allow_nan=False) + "\n").encode()
    if len(payload) > verifier.MAX_FILE_BYTES:
        raise ValueError("output exceeds the receipt reader's file size limit")
    temp = None
    try:
        with tempfile.NamedTemporaryFile(dir=path.parent, prefix=".campaign-", delete=False) as out:
            temp = Path(out.name)
            out.write(payload)
            out.flush()
            os.fsync(out.fileno())
        os.replace(temp, path)
        sync_directory(path.parent)
    finally:
        if temp is not None:
            temp.unlink(missing_ok=True)


@dataclass(frozen=True)
class Deployment:
    address: str
    code_hash: str | None
    size: int | None
    block: str = "latest"


def load_manifest(document: object, result: dict, *, require_hash: bool = True) -> None:
    verifier.reject_secrets(document, "manifest")
    if type(document) is not dict:
        raise ValueError("deployment manifest must be an object")
    block = "latest"
    if "contracts" in document:
        matrix.check_fields(
            document,
            {"schema_version", "chain_id", "contracts"},
            {"kind", "block_number", "network", "rpc_urls"},
            "deployer manifest",
        )
        if document.get("kind", verifier.DEPLOYMENT_KIND) != verifier.DEPLOYMENT_KIND:
            raise ValueError("invalid deployment manifest kind")
        chain = deploy.validate_manifest(document)
        matrix.choice(chain, matrix.NETWORKS, "deployer manifest: chain_id")
        if "network" in document and document["network"] != matrix.NETWORKS[chain][0]:
            raise ValueError(f"deployer manifest: network must match chain_id {chain}")
        urls = document.get("rpc_urls", [])
        if type(urls) is not list:
            raise ValueError("deployer manifest: rpc_urls must be a list")
        for url in urls:
            verifier.check_rpc_url(url, "deployer manifest: rpc_urls")
        if "block_number" in document:
            block = hex(document["block_number"])
        names = deploy.manifest_role_names()
        entries = []
        for idx, row in enumerate(document["contracts"]):
            what = f"contract {idx}"
            matrix.check_fields(
                row,
                {"role", "address", "codehash", "depends_on"},
                {"runtime_size_bytes", "contract_name", "rpc_url"},
                what,
            )
            cname = names[row["role"]]
            if "contract_name" in row:
                explicit = verifier.contract_name(row["contract_name"], what)
                if explicit not in {row["role"], cname}:
                    raise ValueError(f"{what}: contract_name disagrees with canonical role")
                cname = explicit
            base = {
                "address": row["address"],
                "codeHash": row["codehash"],
                "codeBytes": row.get("runtime_size_bytes"),
                **({"rpc_url": row["rpc_url"]} if "rpc_url" in row else {}),
            }
            entries.append({"chainId": chain, "contract_name": row["role"], **base})
            if cname and cname != row["role"]:
                entries.append({"chainId": chain, "contract_name": cname, **base})
    else:
        entries = verifier.check_document(
            document, verifier.DEPLOYMENT_KIND, "deployments", "manifest"
        )
    for index, item in enumerate(entries):
        row = verifier.canonical_fields(item, f"deployment {index}")
        if "codehash" in row:
            if "codeHash" in row:
                raise ValueError("deployment declares two code hashes")
            row["codeHash"] = row.pop("codehash")
        matrix.check_fields(
            row, {"chainId", "contract_name", "address"},
            {"codeHash", "codeBytes", "rpc_url"}, f"deployment {index}",
        )
        identity = {k: v for k, v in row.items() if k not in {"codeHash", "codeBytes"}}
        addresses = verifier.load_deployments({"schema_version": 1, "deployments": [identity]})
        slot, address = next(iter(addresses.items()))
        if slot in result:
            raise ValueError("duplicate deployment for chain and contract")
        digest = None
        if require_hash or "codeHash" in row:
            digest = matrix.hex_string(row.get("codeHash"), 32, "deployment codeHash").lower()
            if bytes.fromhex(digest[2:]) in (deploy.ZERO_CODEHASH, deploy.EMPTY_CODEHASH):
                raise ValueError("deployment codeHash must identify nonempty code")
        if row.get("codeBytes") is not None:
            deploy.check_runtime_size(row["codeBytes"], "deployment")
        result[slot] = Deployment(address, digest, row.get("codeBytes"), block)


@dataclass(frozen=True)
class Item:
    row: dict
    deployment: Deployment
    floor: int
    gas_cap: int
    gas_estimate: int
    wire_bound: int
    max_fee: int
    priority_fee: int

    @property
    def chain(self) -> int:
        return self.row["chainId"]

    @property
    def label(self) -> str:
        return "{chainId}/{scheme}/{regime}/{signers}".format(**self.row)

    def call(self, sender: str | None) -> dict:
        call = {"to": self.row["to"], "data": self.row["calldata_hex"], "value": "0x0"}
        if sender is not None:
            call["from"] = sender
        return call


def type2_fields(row: dict, nonce: int, gas: int, max_fee: int, priority_fee: int) -> list:
    return [
        row["chainId"], nonce, priority_fee, max_fee, gas,
        bytes.fromhex(row["to"][2:]), 0, bytes.fromhex(row["calldata_hex"][2:]), [],
    ]


def type2(fields: list) -> bytes:
    return b"\x02" + matrix.rlp_encode(fields)


def parse_fixture(document: object) -> tuple[dict, int]:
    verifier.reject_secrets(document, "fixture")
    row = verifier.canonical_fields(document, "fixture")
    matrix.check_fields(
        row, {"scheme", "regime", "contract_name", "calldata_hex", "fixture_mode",
              "distinctKeys", "successCheck", "exec_gas"},
        {"chainId", "signers", "refund_gas"}, "fixture",
    )
    scheme = row["scheme"]
    if isinstance(scheme, str):
        row["scheme"] = verifier.scheme_aliases().get(scheme, scheme)
    matrix.choice(row["scheme"], matrix.SCHEMES, "fixture scheme")
    regime = matrix.choice(row["regime"], matrix.REGIMES, "fixture regime")
    fixed = matrix.REGIMES[regime]
    signers = matrix.integer(row.setdefault("signers", fixed), "fixture signers", 1)
    if (fixed is not None and signers != fixed) or (fixed is None and signers < matrix.MERGE_MIN):
        raise ValueError("fixture signer count disagrees with its regime")
    if "chainId" in row:
        matrix.choice(row["chainId"], matrix.NETWORKS, "fixture chain")
    verifier.contract_name(row["contract_name"], "fixture")
    matrix.choice(row["fixture_mode"], matrix.FIXTURE_MODES, "fixture mode")
    matrix.check_distinct(row["fixture_mode"], row["distinctKeys"], None, "fixture")
    mode = matrix.choice(row["successCheck"], matrix.CHECK_RESULTS, "fixture successCheck")
    data = matrix.rpc_bytes(row["calldata_hex"], "calldata")
    if len(data) < 4:
        raise ValueError("fixture calldata must include a selector")
    selector = "0x" + data[:4].hex()
    matrix.check_success_check(selector, mode, "fixture")
    matrix.check_policy(row["scheme"], selector, data, regime, signers, "fixture")
    execution = matrix.integer(row.pop("exec_gas"), "fixture execution gas", 1)
    refund = matrix.integer(row.pop("refund_gas", 0), "fixture refund gas")
    row.update(calldata_hex="0x" + data.hex(), selector=selector, **matrix.calldata_metrics(data))
    return row, execution + refund


def signed_rlp_bound(row: dict, chain: int, cap: int, max_fee: int, priority: int) -> int:
    # Arbitrum's signed gas limit includes poster gas. Use its full uint64 width.
    fields = type2_fields(row, MAX_U64, MAX_U64 if chain == ARB else cap, max_fee, priority)
    return len(type2([*fields, 1, MAX_WORD, MAX_WORD]))


def make_item(row: dict, execution: int, deployment: Deployment, chain: int,
              max_fee: int, priority: int, *, allow_over_128kib_builder: bool = False) -> Item:
    row = {**row, "chainId": chain, "to": deployment.address, "codeHash": deployment.code_hash}
    intrinsic = matrix.BASE_GAS + 4 * row["calldataTokens"]
    cap = verifier.ARBITRUM_L2_TX_GAS_CAP if chain == ARB else verifier.OSAKA_TX_GAS_CAP
    floor = intrinsic if chain == ARB else row["eip7623FloorGas"]
    gas = max(floor, intrinsic + execution)
    wire = signed_rlp_bound(row, chain, cap, max_fee, priority)
    if gas > cap:
        raise ValueError(f"fixture gas exceeds the transaction cap on chain {chain}")
    verifier.submission_metadata(wire, row["regime"], allow_over_128kib_builder)
    return Item(row, deployment, floor, cap, gas, wire, max_fee, priority)


def build_plan(fixtures: Path, deployments: dict, chains: list[int], fees: tuple, *,
               regimes=None, chain_fees=None, exclusions=None,
               allow_over_128kib_builder: bool = False) -> list[Item]:
    if isinstance(regimes, str):
        regimes = regimes.split(",")
    selected = set(matrix.REGIMES if regimes is None else regimes)
    if not selected or selected - matrix.REGIMES.keys():
        raise ValueError("select known campaign regimes")
    shared, overrides = {}, {}
    for path in sorted(fixtures.iterdir()):
        if path.is_symlink():
            raise ValueError("fixture paths must not be symlinks")
        if path.suffix != ".json":
            continue
        row, gas = parse_fixture(read_document(path))
        slot = (row["scheme"], row["regime"], row["signers"])
        chain = row.get("chainId")
        index, key = (shared, slot) if chain is None else (overrides, (chain, *slot))
        if key in index:
            raise ValueError("duplicate fixture for the same campaign slot")
        index[key] = (row, gas)
    slots = set(shared) | {key[1:] for key in overrides}
    items = []
    for chain in chains:
        max_fee, priority = (chain_fees or {}).get(chain, fees[:2])
        coverage = set()
        for slot in sorted(slots):
            fixture = overrides.get((chain, *slot), shared.get(slot))
            if fixture is None:
                continue
            row, gas = fixture
            scheme, regime, signers = slot
            if regime not in selected:
                if exclusions is not None and regime in matrix.STARK:
                    cap = verifier.OSAKA_TX_GAS_CAP
                    # The target always occupies 20 bytes in a type 2 transfer.
                    envelope = {**row, "chainId": chain, "to": "0x" + "00" * 20}
                    size = signed_rlp_bound(envelope, chain, cap, max_fee, priority)
                    if size > matrix.GOSSIP_LIMIT:
                        exclusions.append({
                            "chain_id": chain, "scheme": scheme, "regime": regime,
                            "signers": signers, "signed_rlp_upper_bytes": size,
                            **verifier.submission_metadata(size, regime, True),
                        })
                continue
            if row["contract_name"] in {
                *deploy.OPTIONAL_SLH_VERIFIERS, *deploy.OPTIONAL_SLH_VERIFIERS.values()
            } and not (scheme == "slh-dsa-sha2-128s" and regime in matrix.STARK
                       and matrix.REGIMES[regime] is not None
                       and row["selector"] == matrix.QUORUM_PROOF_SELECTOR):
                raise ValueError("optional SLH-DSA verifier requires SLH-DSA STARK proof calldata")
            deployment = deployments.get((chain, row["contract_name"]))
            if deployment is None:
                raise ValueError(f"fixture contract is missing from deployments on chain {chain}")
            items.append(make_item(row, gas, deployment, chain, max_fee, priority,
                                   allow_over_128kib_builder=allow_over_128kib_builder))
            coverage.add(slot[:2])
        for scheme, supported in SUPPORTED_REGIMES_BY_SCHEME.items():
            for regime in supported:
                if regime in selected and (scheme, regime) not in coverage:
                    raise ValueError(f"missing fixture for {chain}/{scheme}/{regime}")
    if not items:
        raise ValueError("campaign has no transactions")
    if len(items) > matrix.MAX_ROWS:
        raise ValueError("campaign exceeds the receipt reader's record limit")
    if exclusions is not None and len(exclusions) > matrix.MAX_ROWS:
        raise ValueError("campaign exceeds the oversized fixture exclusion limit")
    return items


def eth(wei: int) -> str:
    whole, fractional = divmod(wei, 10**18)
    return f"{whole}.{fractional:018d}"


def blob_allowance(wire_bytes: int, blob_wei: int) -> int:
    # One blob gas per packed byte, allowing for the field element packing overhead.
    return ((wire_bytes * 32 + 30) // 31) * blob_wei


def plan_document(items: list[Item], fees: tuple) -> dict:
    max_fee, priority, blob = fees
    rows = []
    for item in items:
        l1 = blob_allowance(item.wire_bound, blob) if item.chain != matrix.SEPOLIA else 0
        budget = item.gas_estimate * item.max_fee + l1
        regime = item.row["regime"]
        mode = regime if regime in matrix.DIRECT else (
            "merge_tree" if matrix.REGIMES[regime] is None else "stark_l2"
        )
        rows.append({
            **item.row, "mode": mode, "estimated_worst_case_execution_tx_gas": item.gas_estimate,
            "gas_floor": item.floor, "gas_floor_rule": "arbos_intrinsic" if item.chain == ARB else "eip7623",
            "execution_tx_gas_cap": item.gas_cap, "signed_rlp_upper_bytes": item.wire_bound,
            "l1_blob_allowance_wei": l1, "estimated_budget_wei": budget,
            "estimated_budget_eth": eth(budget),
            "deployment_block": item.deployment.block, "deployment_code_bytes": item.deployment.size,
            **verifier.submission_metadata(item.wire_bound, regime, True),
        })
    total = sum(row["estimated_budget_wei"] for row in rows)
    return {
        "schema_version": 1, "kind": PLAN_KIND, "max_fee_wei_per_gas": max_fee,
        "priority_fee_wei_per_gas": priority, "l1_blob_wei_per_gas": blob,
        "budget_basis": "Fixture gas bound plus an uncompressed packed-blob allowance on L2. "
                        "Chain pricing, compression and operator fees can change the total.",
        "estimated_budget_wei": total, "estimated_budget_eth": eth(total), "transactions": rows,
    }


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None


class RpcError(ValueError):
    def __init__(self, method: str, error: dict):
        self.code = error["code"]
        message = error.get("message")
        self.reverted = self.code == 3 or (
            isinstance(message, str) and message.lower().startswith("execution reverted")
        )
        super().__init__(f"RPC {method} returned an error")


def rpc_url(value: str, *, allow_keyed: bool = False) -> str:
    # Allow public endpoint routes. Provider project IDs can also be short or escaped.
    routes = {"", "/", "/rpc", "/sepolia", "/eth_sepolia", "/ethereum/sepolia"}
    try:
        if not re.fullmatch(r"[!-~]+", value) or any(char in value for char in "\\#"):
            raise ValueError
        parsed = urllib.parse.urlsplit(value)
        host = parsed.hostname or ""
        if (
            re.fullmatch(r"https?://[0-9A-Za-z.:[\]-]+(?:/[a-z_/]*)?", value)
            and verifier.url_is_safe(value) and parsed.path in routes
            and not any(re.fullmatch(r"[a-fA-F0-9]{16,}|sk-[a-zA-Z0-9-]+", label)
                        for label in host.split("."))
        ):
            return value
        if (
            allow_keyed and parsed.scheme == "https" and parsed.port in (None, 443)
            and any(host == domain or host.endswith("." + domain) for domain in KEYED_RPC_DOMAINS)
            and re.fullmatch(r"[a-z0-9-]+(?:\.[a-z0-9-]+)*", host)
        ):
            return value
    except ValueError:
        pass
    raise ValueError("RPC environment must contain a permitted HTTP(S) endpoint without credentials by default")


def environment_value(reference: str) -> str:
    if not ENV_REF.fullmatch(reference) or HEX_SECRET.fullmatch(reference):
        raise ValueError("credentials and RPC endpoints must be supplied by environment reference")
    value = os.environ.get(reference)
    if not value:
        raise ValueError("a required environment variable is unset")
    return value


class Rpc:
    def __init__(self, url: str):
        parsed = urllib.parse.urlsplit(url)
        # Keep credentials at the HTTP boundary and discard all transport diagnostics.
        self.headers = {"Content-Type": "application/json"}
        if parsed.username is not None:
            credentials = f"{urllib.parse.unquote(parsed.username)}:{urllib.parse.unquote(parsed.password or '')}"
            self.headers["Authorization"] = "Basic " + base64.b64encode(credentials.encode()).decode("ascii")
        self.url = parsed._replace(netloc=parsed.netloc.rsplit("@", 1)[-1]).geturl()
        self.opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), NoRedirect())

    def call(self, method: str, *params: object) -> object:
        data = encoded_json({"jsonrpc": "2.0", "id": 1, "method": method, "params": params})
        try:
            request = urllib.request.Request(
                self.url, data.encode(), self.headers, method="POST"
            )
            with self.opener.open(request, timeout=30) as response:
                body = response.read(matrix.MAX_RPC_BYTES + 1)
            if len(body) > matrix.MAX_RPC_BYTES:
                raise ValueError("oversized response")
            reply = json.loads(
                body, object_pairs_hook=matrix.unique_fields, parse_constant=matrix.reject_constant,
                parse_float=matrix.finite_float,
            )
        except urllib.error.URLError as exc:
            if isinstance(exc, urllib.error.HTTPError) or callable(getattr(exc, "close", None)):
                with suppress(Exception):
                    exc.close()
            raise ValueError(f"RPC {method} returned an unreadable response") from None
        except (OSError, ValueError, http.client.HTTPException, RecursionError):
            raise ValueError(f"RPC {method} returned an unreadable response") from None
        if (
            type(reply) is not dict or reply.get("jsonrpc") != "2.0"
            or type(reply.get("id")) is not int or reply["id"] != 1
            or ("result" in reply) == ("error" in reply)
        ):
            raise ValueError(f"RPC {method} returned an invalid response")
        if "error" in reply:
            error = reply["error"]
            if type(error) is not dict or type(error.get("code")) is not int:
                raise ValueError(f"RPC {method} returned an invalid error")
            raise RpcError(method, error)
        return reply["result"]


def connect(references: list[str], chains: list[int], *, allow_keyed: bool = False) -> dict[int, Rpc]:
    if len(references) != len(chains):
        raise ValueError("supply one --rpc-env per selected chain")
    urls = [rpc_url(environment_value(reference), allow_keyed=allow_keyed) for reference in references]
    clients = {}
    for url in urls:
        client = Rpc(url)
        chain = matrix.quantity(client.call("eth_chainId"), "chainId")
        if chain not in chains or chain in clients:
            raise ValueError("RPC serves an unexpected or duplicate chain")
        clients[chain] = client
    return clients


def check_code(client: Rpc, deployment: Deployment, block: str) -> int:
    code = matrix.rpc_bytes(client.call("eth_getCode", deployment.address, block), "runtime code")
    deploy.check_runtime_code(code, "deployment")
    if deployment.size is not None and deployment.size != len(code):
        raise ValueError("on-chain runtime size differs from the deployment manifest")
    if transaction_hash(code) != deployment.code_hash:
        raise ValueError("on-chain codeHash differs from the deployment manifest")
    return len(code)


def check_result(client: Rpc, item: Item, call: dict, block: str) -> None:
    expected = matrix.CHECK_RESULTS[item.row["successCheck"]]
    result = matrix.rpc_bytes(client.call("eth_call", call, block), "verifier return data")
    if expected is None:
        return
    if result != expected:
        raise ValueError("verifier call did not return success")
    data = bytes.fromhex(call["data"][2:])
    changed = matrix.mutate_calldata(data, item.row["selector"])
    if changed is None:
        raise ValueError("fixture cannot be checked with mutated verifier input")
    try:
        invalid = client.call("eth_call", {**call, "data": "0x" + changed.hex()}, block)
    except RpcError as exc:
        if not exc.reverted:
            raise
    else:
        if matrix.rpc_bytes(invalid, "mutated verifier return data") == expected:
            raise ValueError("verifier also accepted mutated input")


def gas_estimate(client: Rpc, item: Item, sender: str | None) -> tuple[int, int]:
    call = item.call(sender)
    l1 = 0
    if item.chain == ARB:
        data = bytes.fromhex(call["data"][2:])
        abi = (
            bytes(12) + bytes.fromhex(call["to"][2:]) + bytes(32)
            + (96).to_bytes(32, "big") + len(data).to_bytes(32, "big")
            + data + bytes(-len(data) % 32)
        )
        response = client.call(
            "eth_call", {**call, "to": ARB_NODE, "data": ARB_ESTIMATE + abi.hex()}, "pending"
        )
        words = matrix.rpc_bytes(response, "Arbitrum gasEstimateComponents", 128)
        estimate = int.from_bytes(words[:32], "big")
        l1 = int.from_bytes(words[32:64], "big")
    else:
        estimate = matrix.quantity(client.call("eth_estimateGas", call, "pending"), "gas estimate")
    execution = estimate - l1
    if execution < item.floor or execution > item.gas_cap or estimate > MAX_U64:
        raise ValueError(f"RPC gas estimate violates the floor or cap on chain {item.chain}")
    limit = max(execution, item.gas_estimate) + l1
    if limit > MAX_U64:
        raise ValueError("gas limit exceeds the type 2 envelope")
    check_result(client, item, {**call, "gas": hex(limit)}, "pending")
    return limit, l1


def cast_path() -> str:
    cast = shutil.which("cast")
    if not cast or not shutil.which("forge"):
        raise ValueError("live mode requires cast and forge on PATH")
    return cast


class CastSigner:
    """Use Foundry's hidden wallet prompt on a private terminal."""

    def __init__(self, cast: str, reference: str):
        self.cast = cast
        self.reference = reference

    def wallet(self, *arguments: str) -> str:
        secret = environment_value(self.reference)
        if not HEX_SECRET.fullmatch(secret):
            raise ValueError("signing environment variable must contain a 32-byte hex value")
        # A controlling terminal is required by Cast's hidden prompt. The helper replaces
        # itself with Cast, so the value is delivered only over the terminal descriptor.
        helper = (
            "import fcntl, os, sys, termios; "
            "fcntl.ioctl(0, termios.TIOCSCTTY, 0); os.execv(sys.argv[1], sys.argv[1:])"
        )
        master, slave = pty.openpty()
        try:
            settings = termios.tcgetattr(slave)
            settings[3] &= ~termios.ECHO
            termios.tcsetattr(slave, termios.TCSANOW, settings)
            with subprocess.Popen(
                [sys.executable, "-c", helper, self.cast, "wallet", *arguments],
                stdin=slave, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                start_new_session=True, cwd=ROOT, env={"PATH": os.defpath, "NO_COLOR": "1"},
            ) as process:
                deadline = time.monotonic() + 10
                prompt = b""
                expected = b"enter private key:"
                try:
                    while expected not in prompt.lower() and len(prompt) < 1024:
                        ready, _, _ = select.select([master], [], [], max(0, deadline - time.monotonic()))
                        chunk = os.read(master, 1024) if ready else b""
                        if not chunk:
                            raise ValueError("Cast did not open its hidden signing prompt")
                        prompt += chunk
                    if expected not in prompt.lower():
                        raise ValueError("Cast returned an invalid signing prompt")
                    line = (secret.lower().removeprefix("0x") + "\n").encode("ascii")
                    if os.write(master, line) != len(line):
                        raise ValueError("Cast did not receive its signing input")
                    output, _ = process.communicate(timeout=10)
                finally:
                    if process.poll() is None:
                        process.kill()
                if process.returncode:
                    raise ValueError("Cast wallet operation failed")
                return output.decode("ascii").strip()
        except (OSError, UnicodeError, subprocess.SubprocessError):
            raise ValueError("Cast wallet operation failed") from None
        finally:
            os.close(slave)
            os.close(master)

    def address(self) -> str:
        return verifier.normalize_address(
            self.wallet("address", "--interactive"), "signer address"
        )

    def sign(self, fields: list) -> bytes:
        digest = transaction_hash(type2(fields))
        value = self.wallet("sign", "--no-hash", "--interactive", digest)
        return matrix.rpc_bytes(value, "Cast signature", TX_SIGNATURE_BYTES)


def transaction_hash(data: bytes) -> str:
    return "0x" + matrix.keccak256(data).hex()


@dataclass(frozen=True)
class Prepared:
    nonce: int
    limit: int
    l1: int
    signature: bytes

    def wire(self, item: Item) -> bytes:
        gas = self.limit - self.l1
        if (
            not 0 <= self.nonce <= MAX_U64 or not 0 <= self.l1 <= self.limit <= MAX_U64
            or (item.chain != ARB and self.l1)
            or not item.gas_estimate <= gas <= item.gas_cap
        ):
            raise ValueError("journal transaction violates the planned nonce or gas limits")
        r = int.from_bytes(self.signature[:32], "big")
        s = int.from_bytes(self.signature[32:64], "big")
        parity = self.signature[-1]
        if parity in (27, 28):
            parity -= 27
        if len(self.signature) != TX_SIGNATURE_BYTES or parity not in (0, 1) or not r or not s:
            raise ValueError("invalid type 2 signature")
        fields = type2_fields(item.row, self.nonce, self.limit, item.max_fee, item.priority_fee)
        wire = type2([*fields, parity, r, s])
        if len(wire) > item.wire_bound:
            raise ValueError("signed RLP exceeds its size bound")
        return wire


def receipt_bundle(rows: list, exclusions: list | None = None, scope: str = "all") -> dict:
    bundle = {"schema_version": 1, "kind": verifier.BUNDLE_KIND, "receipts": rows}
    if exclusions is not None:
        bundle[verifier.EXCLUSIONS] = exclusions
    if scope != "all":
        bundle["scope"] = scope
    return bundle


def receipt_row(item: Item, wanted: str, gas: int, block: int, wire: bytes, **extra) -> dict:
    return {
        **item.row, "txHash": wanted, "blockNumber": block, "status": 1, "gasUsed": gas,
        "txType": 2, "rlpBytes": len(wire), "exceeds128KiB": len(wire) > matrix.GOSSIP_LIMIT,
        **verifier.submission_metadata(len(wire), item.row["regime"], True), **extra,
    }


def collect_receipt(client: Rpc, item: Item, wire: bytes, wanted: str, sender: str,
                    limit: int, receipt: object) -> dict:
    if type(receipt) is not dict or matrix.quantity(receipt.get("status"), "status") != 1:
        raise ValueError("missing or reverted receipt (status must be 1)")
    if matrix.hex_string(receipt.get("transactionHash"), 32, "receipt hash").lower() != wanted:
        raise ValueError("receipt transaction hash differs from the signed transaction")
    tx = client.call("eth_getTransactionByHash", wanted)
    if type(tx) is not dict or matrix.hex_string(tx.get("hash"), 32, "transaction hash").lower() != wanted:
        raise ValueError("transaction query did not return the signed transaction")
    if matrix.signed_transaction(tx) != wire:
        raise ValueError("transaction fields disagree with the signed transaction")
    try:
        raw = client.call("eth_getRawTransactionByHash", wanted)
    except RpcError as exc:
        if exc.code not in (-32601, -32004):
            raise
        raw = None
    if raw is not None and matrix.rpc_bytes(raw, "raw transaction") != wire:
        raise ValueError("raw transaction disagrees with the signed RLP")
    block = matrix.quantity(receipt.get("blockNumber"), "receipt block number")
    tag = hex(block)
    block_hash = matrix.hex_string(receipt.get("blockHash"), 32, "receipt block hash").lower()
    if (
        matrix.quantity(tx.get("blockNumber"), "transaction block number") != block
        or matrix.hex_string(tx.get("blockHash"), 32, "transaction block hash").lower() != block_hash
        or verifier.normalize_address(tx.get("from"), "transaction sender") != sender
        or verifier.normalize_address(receipt.get("to"), "receipt target") != item.row["to"]
    ):
        raise ValueError("transaction sender, target or block disagrees with the receipt")
    gas = matrix.quantity(receipt.get("gasUsed"), "receipt gas used")
    if gas > limit:
        raise ValueError("receipt gas used exceeds the signed gas limit")
    fields = {}
    if item.chain != matrix.SEPOLIA:
        required = "gasUsedForL1" if item.chain == ARB else "l1FeeWei"
        for field, source in matrix.L2_FIELDS.items():
            if receipt.get(source) is not None or field == required:
                fields[field] = matrix.quantity(receipt.get(source), source)
    size = check_code(client, item.deployment, tag)
    check_result(client, item, {**item.call(sender), "gas": hex(limit)}, tag)
    canonical = client.call("eth_getBlockByNumber", tag, False)
    if (
        type(canonical) is not dict
        or matrix.hex_string(canonical.get("hash"), 32, "canonical block hash").lower() != block_hash
    ):
        raise ValueError("receipt block is no longer canonical")
    return receipt_row(item, wanted, gas, block, wire, codeBytes=size, **fields)


def broadcast_or_resume(client: Rpc, wire: bytes, wanted: str, timeout: int) -> object:
    receipt = client.call("eth_getTransactionReceipt", wanted)
    if receipt is not None:
        return receipt
    pending = client.call("eth_getTransactionByHash", wanted)
    if pending is None:
        try:
            accepted = client.call("eth_sendRawTransaction", "0x" + wire.hex())
        except RpcError:
            # The RPC may have accepted the send before reporting an error.
            receipt = client.call("eth_getTransactionReceipt", wanted)
            if receipt is not None:
                return receipt
            if client.call("eth_getTransactionByHash", wanted) is None:
                raise
        else:
            if matrix.hex_string(accepted, 32, "broadcast transaction hash").lower() != wanted:
                raise ValueError("broadcast returned an unexpected transaction hash")
    deadline = time.monotonic() + timeout
    while True:
        receipt = client.call("eth_getTransactionReceipt", wanted)
        if receipt is not None:
            return receipt
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise ValueError("receipt still pending; resume with the same journal")
        time.sleep(min(2, remaining))


class Journal:
    """An exclusive JSONL log with one durable prepare/confirmation pair per item."""

    def __init__(self, stream, header: dict, size: int, record_limit: int):
        self.stream = stream
        self.entries = []
        while True:
            offset = stream.tell()
            line = stream.readline(record_limit + 1)
            if not line:
                break
            complete = line.endswith(b"\n")
            if not complete and not self.entries and not encoded_json(header).encode().startswith(line):
                raise ValueError("journal belongs to a different campaign or is not a journal")
            if len(line) > record_limit:
                raise ValueError("journal exceeds its record limit")
            if not complete:
                # Only a final unterminated record can be a torn append.
                stream.truncate(offset)
                stream.seek(offset)
                os.fsync(stream.fileno())
                break
            if len(self.entries) > 2 * size:
                raise ValueError("journal exceeds its record limit")
            try:
                entry = json.loads(
                    line, object_pairs_hook=matrix.unique_fields, parse_constant=matrix.reject_constant,
                    parse_float=matrix.finite_float,
                )
            except (ValueError, RecursionError):
                raise ValueError("journal has an invalid complete record") from None
            if not self.entries and (
                type(entry) is not dict
                or entry.keys() != header.keys()
                or any(
                    type(entry[key]) is not type(expected) or entry[key] != expected
                    for key, expected in header.items()
                )
            ):
                raise ValueError("journal belongs to a different campaign, mode or sender")
            self.entries.append(entry)
        if not self.entries:
            self.append(header)
        self.entries = self.entries[1:]

    def append(self, event: dict) -> None:
        self.stream.write(encoded_json(event).encode() + b"\n")
        self.stream.flush()
        os.fsync(self.stream.fileno())


@contextmanager
def locked_journal(path: Path, header: dict, items: list[Item]):
    safe_path(path, new=True)
    fd = os.open(path, os.O_CREAT | os.O_RDWR | os.O_APPEND | os.O_NOFOLLOW | os.O_NONBLOCK, 0o600)
    with os.fdopen(fd, "r+b") as stream:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or info.st_mode & 0o077:
            raise ValueError("journal must be a private regular file (mode 0600)")
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            raise ValueError("another campaign process holds the journal") from None
        sync_directory(path.parent)
        # A receipt is hex calldata plus a fixed-size envelope. Size the reader
        # from the pinned plan so builder receipts can be resumed as well.
        record_limit = max(len(item.row["calldata_hex"]) for item in items) + 8192
        yield Journal(stream, header, len(items), record_limit)


def simulation(item: Item, ordinal: int, blob_fee: int) -> Prepared:
    # Deterministic placeholder signature, used exclusively by the offline simulator.
    signature = (MAX_WORD - ordinal).to_bytes(32, "big") + (MAX_WORD // 3).to_bytes(32, "big") + b"\x01"
    l1 = (blob_allowance(item.wire_bound, blob_fee) + item.max_fee - 1) // item.max_fee if item.chain == ARB else 0
    return Prepared(ordinal, item.gas_estimate + l1, l1, signature)


def simulated_receipt(item: Item, entry: Prepared, wire: bytes, wanted: str, blob_fee: int) -> dict:
    extra = {"fixture_mode": "repeated_witness", "distinctKeys": False}
    if item.chain == ARB:
        extra["gasUsedForL1"] = entry.l1
    elif item.chain in OP_STACK:
        extra["l1FeeWei"] = blob_allowance(len(wire), blob_fee)
    return receipt_row(item, wanted, entry.limit, entry.nonce + 1, wire, **extra)


def validate_campaign_receipt(row: object, item: Item, wire: bytes, wanted: str,
                              limit: int, dry_run: bool, allow_builder: bool) -> None:
    verifier.normalize_record(row, 0, None, allow_over_128kib_builder=allow_builder)
    expected = {
        **item.row, "txHash": wanted, "rlpBytes": len(wire), "txType": 2,
        **verifier.submission_metadata(len(wire), item.row["regime"], allow_builder),
    }
    if dry_run:
        expected.update(fixture_mode="repeated_witness", distinctKeys=False)
    if (
        any(row.get(key) != value for key, value in expected.items()) or row["gasUsed"] > limit
        or (not dry_run and "codeBytes" not in row)
        or (item.chain == ARB and "gasUsedForL1" not in row)
        or (item.chain in OP_STACK and "l1FeeWei" not in row)
    ):
        raise ValueError("journal receipt disagrees with the campaign transaction")


def restore(journal: Journal, items: list[Item], dry_run: bool,
            allow_builder: bool) -> tuple[list, Prepared | None]:
    rows = []
    prepared = None
    for event in journal.entries:
        ordinal = len(rows)
        if ordinal >= len(items) or type(event) is not dict:
            raise ValueError("journal record is out of order")
        if prepared is None:
            matrix.check_fields(
                event, {"index", "nonce", "limit", "l1", "signature"}, set(), "journal prepare"
            )
            if type(event["index"]) is not int or event["index"] != ordinal:
                raise ValueError("journal prepare is out of order")
            prepared = Prepared(
                *(matrix.integer(event[name], "journal quantity") for name in ("nonce", "limit", "l1")),
                matrix.rpc_bytes(event["signature"], "journal signature", TX_SIGNATURE_BYTES),
            )
            wire = prepared.wire(items[ordinal])
        else:
            matrix.check_fields(event, {"index", "receipt"}, set(), "journal confirmation")
            if type(event["index"]) is not int or event["index"] != ordinal:
                raise ValueError("journal confirmation is out of order")
            row = event["receipt"]
            validate_campaign_receipt(
                row, items[ordinal], wire, transaction_hash(wire), prepared.limit, dry_run, allow_builder
            )
            rows.append(row)
            prepared = None
    return rows, prepared


def execute(items: list[Item], blob_fee: int, clients: dict, signer: CastSigner | None,
            journal_path: Path, output: Path, timeout: int, plan: dict) -> int:
    dry_run = signer is None
    allow_builder = plan.get("allow_over_128kib_builder", False)
    exclusions = plan.get(verifier.EXCLUSIONS)
    scope = plan.get("scope", "all")
    sender = None if dry_run else signer.address()
    header = {
        "kind": JOURNAL_KIND, "schema_version": 1, "dry_run": dry_run, "sender": sender,
        "plan_sha256": hashlib.sha256(encoded_json(plan).encode()).hexdigest(),
    }
    with locked_journal(journal_path, header, items) as journal:
        rows, prepared = restore(journal, items, dry_run, allow_builder)
        # Older journals can contain nonces that went backward when the RPC was stale.
        last = {}
        for event in journal.entries:
            if "nonce" in event:
                chain = items[event["index"]].chain
                last[chain] = max(last.get(chain, -1), event["nonce"])
        if output.exists():
            previous = read_document(output)
            saved = verifier.check_document(previous, verifier.BUNDLE_KIND, "receipts", "previous output")
            if (saved != rows[:len(saved)] or previous.get(verifier.EXCLUSIONS) != exclusions
                or previous.get("scope", "all") != scope):
                raise ValueError("existing receipts disagree with this journal")
        for ordinal in range(len(rows), len(items)):
            item = items[ordinal]
            if prepared is None:
                if dry_run:
                    prepared = simulation(item, ordinal, blob_fee)
                else:
                    client = clients[item.chain]
                    rpc_pending_nonce = matrix.quantity(
                        client.call("eth_getTransactionCount", sender, "pending"), "pending nonce"
                    )
                    nonce = max(rpc_pending_nonce, last.get(item.chain, -1) + 1)
                    last[item.chain] = nonce
                    limit, l1 = gas_estimate(client, item, sender)
                    signature = signer.sign(type2_fields(item.row, nonce, limit, item.max_fee, item.priority_fee))
                    prepared = Prepared(nonce, limit, l1, signature)
                wire = prepared.wire(item)
                journal.append({
                    "index": ordinal, "nonce": prepared.nonce, "limit": prepared.limit,
                    "l1": prepared.l1, "signature": "0x" + prepared.signature.hex(),
                })
            else:
                wire = prepared.wire(item)
            wanted = transaction_hash(wire)
            if dry_run:
                row = simulated_receipt(item, prepared, wire, wanted, blob_fee)
            else:
                client = clients[item.chain]
                found = broadcast_or_resume(client, wire, wanted, timeout)
                row = collect_receipt(client, item, wire, wanted, sender, prepared.limit, found)
            validate_campaign_receipt(row, item, wire, wanted, prepared.limit, dry_run, allow_builder)
            journal.append({"index": ordinal, "receipt": row})
            rows.append(row)
            prepared = None
        bundle = receipt_bundle(rows, exclusions, scope)
        verifier.verify(bundle, strict=True, allow_over_128kib_builder=allow_builder)
        write_document(output, bundle)
    return len(rows)


def summary_table(summary: dict) -> str:
    lines = ["| Scheme | Direct 1 | Direct 2 | STARK L2 | Merge tree |",
             "| --- | ---: | ---: | ---: | ---: |"]
    for scheme in matrix.SCHEMES:
        counts = [
            sum((summary[group][scheme][mode] or {}).get("receipt_count", 0)
                for group in ("schemes", "repeated_witness"))
            for mode in verifier.MODES
        ]
        lines.append("| " + " | ".join([scheme, *map(str, counts)]) + " |")
    return "\n".join(lines)


def gwei(value: str) -> int:
    if not re.fullmatch(r"[0-9]{1,30}(?:\.[0-9]{1,9})?", value):
        raise argparse.ArgumentTypeError("expected gwei with up to nine fractional digits")
    whole, _, fraction = value.partition(".")
    wei = int(whole) * 10**9 + int(fraction.ljust(9, "0"))
    if wei > MAX_FEE:
        raise argparse.ArgumentTypeError("gas price exceeds the type 2 field limit")
    return wei


def chain_gwei(value: str) -> tuple[int, int]:
    chain, _, price = value.partition("=")
    if chain not in {str(chain_id) for chain_id in matrix.NETWORKS}:
        raise argparse.ArgumentTypeError("expected a testnet CHAIN_ID=GWEI")
    wei = gwei(price)
    if wei == 0:
        raise argparse.ArgumentTypeError("per-chain max gas fee must be positive")
    return int(chain), wei


def regime_list(value: str) -> tuple[str, ...]:
    regimes = tuple(value.split(","))
    if len(set(regimes)) != len(regimes) or set(regimes) - matrix.REGIMES.keys():
        raise argparse.ArgumentTypeError("expected a comma-separated list of known regimes")
    return regimes


class Parser(argparse.ArgumentParser):
    def error(self, message):
        # argparse's default diagnostics interpolate arbitrary command-line values.
        self.exit(2, "error: invalid campaign arguments; see --help\n")


def arguments(argv: list) -> argparse.Namespace:
    if any("://" in arg or HEX_SECRET.fullmatch(arg.split("=", 1)[-1]) for arg in argv):
        raise ValueError("raw RPC URLs and credentials are forbidden on the command line")
    parser = Parser(description=__doc__, allow_abbrev=False,
                    formatter_class=argparse.RawDescriptionHelpFormatter)
    commands = parser.add_subparsers(dest="command", required=True, parser_class=Parser)
    for name in ("plan", "preflight", "execute"):
        command = commands.add_parser(name, allow_abbrev=False)
        command.add_argument("--manifest", type=Path, action="append", required=True)
        command.add_argument("--fixtures", "--fixture-dir", type=Path, required=True)
        command.add_argument("--chain", type=int, choices=matrix.NETWORKS, action="append")
        command.add_argument("--max-fee-gwei", type=gwei, default="10")
        command.add_argument("--chain-max-fee-gwei", type=chain_gwei, action="append", default=[],
                             metavar="CHAIN_ID=GWEI")
        command.add_argument("--priority-fee-gwei", type=gwei)
        command.add_argument("--l1-blob-gwei", type=gwei, default="1")
        verifier.add_submission_options(command)
        command.add_argument("--regimes", type=regime_list, metavar="REGIME[,REGIME...]")
        if name != "preflight":
            command.add_argument("--out", type=Path)
        if name != "plan":
            command.add_argument("--dry-run", action="store_true")
            command.add_argument("--rpc-env", action="append", default=[])
            command.add_argument("--allow-keyed-rpc", action="store_true",
                                 help="allow HTTPS keyed RPC endpoints via environment reference")
        if name == "execute":
            command.add_argument("--key-env")
            command.add_argument("--journal", type=Path)
            command.add_argument("--receipt-timeout", type=int, default=120)
    check = commands.add_parser("check-receipts", allow_abbrev=False)
    check.add_argument("--input", "--receipts", type=Path, required=True)
    check.add_argument("--manifest", type=Path, action="append", default=[])
    check.add_argument("--out", type=Path)
    verifier.add_submission_options(check)
    return parser.parse_args(argv)


def output_path(path: Path, inputs: list, fixtures: Path | None = None,
                kind: str | None = None) -> Path:
    def path_key(candidate: Path) -> Path:
        return Path(unicodedata.normalize("NFC", str(candidate)).casefold())

    path = safe_path(path, new=True)
    canonical = path_key(path)
    if any(canonical == path_key(source) for source in inputs) or (
        fixtures is not None and canonical.is_relative_to(path_key(fixtures))
    ):
        raise ValueError("output must be distinct from campaign inputs")
    no_environment_files(path.parent, recursive=False)
    if kind is not None and path.exists():
        existing = read_document(path)
        if type(existing) is not dict or existing.get("kind") != kind:
            raise ValueError("output path would replace a different kind of file")
    return path


def run(args: argparse.Namespace) -> None:
    no_environment_files(ROOT, recursive=True)
    manifests = [safe_path(path) for path in args.manifest]
    deployments = {}
    configured = set()
    for path in manifests:
        no_environment_files(path.parent, recursive=False)
        entries = {}
        load_manifest(read_document(path), entries, require_hash=args.command != "check-receipts")
        chains = {chain for chain, _ in entries}
        if configured & chains:
            raise ValueError("duplicate chain in deployment manifests")
        configured.update(chains)
        deployments.update(entries)

    allow_builder = args.allow_over_128kib_builder

    if args.command == "check-receipts":
        source = safe_path(args.input)
        no_environment_files(source.parent, recursive=False)
        dep_map = None
        if manifests:
            dep_map = verifier.DeploymentMap()
            for slot, row in deployments.items():
                dep_map[slot] = row.address
                if row.code_hash is not None:
                    dep_map.codehashes[slot] = row.code_hash
        report = verifier.verify(read_document(source), dep_map, strict=True, scope=args.scope,
                                 allow_over_128kib_builder=allow_builder)
        if args.out:
            out = output_path(args.out, [source, *manifests], kind=verifier.SUMMARY_KIND)
            write_document(out, report)
        print(summary_table(report))
        return

    fixtures = safe_path(args.fixtures, directory=True)
    no_environment_files(fixtures, recursive=True)
    chains = sorted(args.chain if args.chain else configured)
    if not chains or len(set(chains)) != len(chains) or set(chains) - configured:
        raise ValueError("selected chains must be unique and configured in the manifest")
    overrides = dict(args.chain_max_fee_gwei)
    if len(overrides) != len(args.chain_max_fee_gwei) or overrides.keys() - set(chains):
        raise ValueError("per-chain max fees must name unique selected chains")
    max_fee = args.max_fee_gwei
    priority = args.priority_fee_gwei
    default_priority = min(100_000_000, max_fee // 10) if priority is None else priority
    fees = max_fee, default_priority, args.l1_blob_gwei
    chain_fees = {
        chain: (price, min(100_000_000, price // 10) if priority is None else priority)
        for chain, price in overrides.items()
    }
    if not max_fee or any(
        tip > price for price, tip in (chain_fees.get(chain, fees[:2]) for chain in chains)
    ):
        raise ValueError("max gas fee must be positive and cover the priority fee")
    regimes = args.regimes
    if args.scope == "direct-only":
        if regimes is not None and set(regimes) != set(matrix.DIRECT):
            raise ValueError("direct-only scope requires both Direct regimes")
        regimes = matrix.DIRECT
    exclusions = [] if regimes is not None else None
    items = build_plan(fixtures, deployments, chains, fees, regimes=regimes,
                       chain_fees=chain_fees, exclusions=exclusions,
                       allow_over_128kib_builder=allow_builder)
    if sum(len(item.row["calldata_hex"]) + 1536 for item in items) > verifier.MAX_FILE_BYTES:
        raise ValueError("planned receipt bundle exceeds the receipt reader's size limit")
    plan = plan_document(items, fees)
    if regimes is not None and set(regimes) == set(matrix.DIRECT):
        plan["scope"] = "direct-only"
    if exclusions is not None:
        plan[verifier.EXCLUSIONS] = exclusions
    if allow_builder:
        plan["allow_over_128kib_builder"] = True
    if chain_fees:
        plan["fees_by_chain"] = {
            str(chain): {
                "max_fee_wei_per_gas": price, "priority_fee_wei_per_gas": tip,
            }
            for chain, (price, tip) in (
                (chain, chain_fees.get(chain, fees[:2])) for chain in chains
            )
        }
    if args.command == "plan":
        if args.out:
            write_document(output_path(args.out, manifests, fixtures, PLAN_KIND), plan)
        else:
            print(json.dumps(plan, indent=2, sort_keys=True))
        return

    refs = [*args.rpc_env]
    key_reference = getattr(args, "key_env", None)
    if key_reference is not None:
        refs.append(key_reference)
    if any(not ENV_REF.fullmatch(ref) or HEX_SECRET.fullmatch(ref) for ref in refs):
        raise ValueError("credentials and RPC endpoints must be supplied by environment reference")
    signer = None
    if args.command == "execute":
        prefix = "dry-run-" if args.dry_run else ""
        out = output_path(
            args.out or Path(prefix + "receipts.json"), manifests, fixtures, verifier.BUNDLE_KIND
        )
        journal = output_path(
            args.journal or Path(prefix + "campaign.jsonl"), [*manifests, out], fixtures
        )
        if not 1 <= args.receipt_timeout <= 3600:
            raise ValueError("receipt timeout must be between 1 and 3600 seconds")
        if not args.dry_run:
            if not key_reference:
                raise ValueError("live execution requires --key-env")
            signer = CastSigner(cast_path(), key_reference)
    clients = {}
    if not args.dry_run:
        if args.command == "preflight":
            cast_path()
        clients = connect(args.rpc_env, chains, allow_keyed=args.allow_keyed_rpc)
        checked_targets = set()
        for (chain, _), deployment in sorted(deployments.items()):
            if chain in clients:
                target_key = (chain, deployment.address, deployment.code_hash, deployment.block)
                if target_key in checked_targets:
                    continue
                checked_targets.add(target_key)
                if deployment.block != "latest":
                    check_code(clients[chain], deployment, deployment.block)
                check_code(clients[chain], deployment, "latest")
    if args.command == "preflight":
        if not args.dry_run:
            for item in items:
                gas_estimate(clients[item.chain], item, None)
        print(f"Preflight passed for {len(items)} transactions across {len(chains)} chains.")
        for row in exclusions or ():
            print(f"Excluded {row['chain_id']}/{row['scheme']}/{row['regime']}/{row['signers']} "
                  f"({row['signed_rlp_upper_bytes']} signed RLP bytes upper bound) "
                  f"{row['submission_channel']}")
        for item in items:
            if item.wire_bound > matrix.GOSSIP_LIMIT:
                print(f"{item.label} ({item.wire_bound} signed RLP bytes upper bound) "
                      f"{verifier.BUILDER_CHANNEL}")
        return
    count = execute(items, fees[2], clients, signer, journal, out, args.receipt_timeout, plan)
    mode = "Simulated" if args.dry_run else "Collected"
    print(f"{mode} {count} receipts.")


def main(argv=None) -> int:
    try:
        run(arguments(sys.argv[1:] if argv is None else argv))
    except (OSError, KeyError, TypeError, RecursionError, OverflowError):
        print("error: campaign input, filesystem or process operation failed", file=sys.stderr)
        return 2
    except ValueError as exc:
        message = re.sub(r"\S*://\S*", "[redacted]", str(exc))
        message = HEX_SECRET.sub("[redacted]", message)
        print("error: " + " ".join(message[:300].split()), file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
