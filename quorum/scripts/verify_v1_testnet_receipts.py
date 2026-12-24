#!/usr/bin/env python3
"""Check and normalize a v1.0.0 testnet receipt bundle, offline and fail-closed.

Scheme IDs, regimes, networks and calldata pricing come from v1_testnet_matrix.py.
This tool opens no network connection. It cannot show that a receipt exists on a
chain, or that a view verifier returned true (`v1_testnet_matrix.py collect` checks
both). A passing bundle is internally consistent, nothing more.

Every record must state its successCheck. The matrix rules apply: a known view
verifier needs returns_true, isValidSignature needs erc1271, and reverts_on_failure
is accepted only for the allowlisted reverting entry points. The policy word in
the calldata is decoded by scheme and must match the regime's signer count.
"""

from __future__ import annotations

import importlib.util
import json
import math
import re
import sys
import urllib.parse
from pathlib import Path

import v1_testnet_matrix as matrix

SCHEMA_VERSION = 1
BUNDLE_KIND = "glaux-v1-testnet-receipts"
DEPLOYMENT_KIND = "glaux-v1-testnet-deployments"
SUMMARY_KIND = "glaux-v1-testnet-receipt-summary"
ARBITRUM_SEPOLIA = 421_614
BASE_SEPOLIA = 84_532
OP_SEPOLIA = 11_155_420
OSAKA_TX_GAS_CAP = 1 << 24  # EIP-7825: 16,777,216 (Sepolia, Base Sepolia, OP Sepolia)
ARBITRUM_L2_TX_GAS_CAP = 32_000_000  # ArbOS 51 L2 execution cap (excludes gasUsedForL1)
MAX_RUNTIME_BYTES = 24_576  # EIP-170 deployed runtime bytecode cap
ZERO_CODEHASH = "0x" + "00" * 32
EMPTY_CODEHASH = "0x" + matrix.keccak256(b"").hex()
EIP7623_CHAINS = frozenset({matrix.SEPOLIA, BASE_SEPOLIA, OP_SEPOLIA})
EIP7825_CHAINS = frozenset({matrix.SEPOLIA, BASE_SEPOLIA, OP_SEPOLIA})
# Larger than the matrix limit because every record carries its raw calldata.
MAX_FILE_BYTES = 64 * 1024 * 1024
MODES = ("direct_1sig", "direct_2sig", "stark_l2", "merge_tree")
SCOPES = ("all", "direct-only")
BUILDER_CHANNEL = "L2_SEQUENCER_OR_PRIVATE_BUILDER_ONLY"
SUBMISSION_FIELDS = {"submission_channel", "over_128kib_mempool_cap"}
EXCLUSIONS = "excluded_over_128kib"
SECRET_PATH_PREFIXES = frozenset({"v1", "v2", "v3", "key", "apikey", "api-key", "token"})

FIELD_ALIASES = {
    "scheme_id": "scheme",
    "chain_id": "chainId",
    "tx_hash": "txHash",
    "block_number": "blockNumber",
    "gas_used": "gasUsed",
    "distinct_keys": "distinctKeys",
    "success_check": "successCheck",
    "calldataHex": "calldata_hex",
    "contractName": "contract_name",
    "rpcUrl": "rpc_url",
    "calldata_bytes": "calldataBytes",
    "zero_bytes": "zeroBytes",
    "nonzero_bytes": "nonzeroBytes",
    "calldata_tokens": "calldataTokens",
    "eip7623_floor_gas": "eip7623FloorGas",
    "rlp_bytes": "rlpBytes",
    "l1_fee_wei": "l1FeeWei",
    "l1_gas_used": "l1GasUsed",
    "gas_used_for_l1": "gasUsedForL1",
}
REQUIRED_FIELDS = {
    "scheme",
    "regime",
    "chainId",
    "txHash",
    "blockNumber",
    "status",
    "gasUsed",
    "to",
    "calldata_hex",
    "fixture_mode",
    "distinctKeys",
    "successCheck",
}
# A matrix manifest row plus calldata_hex is a valid record.
OPTIONAL_FIELDS = (
    matrix.ROW_FIELDS | set(matrix.L2_FIELDS) | {"proverCommand", "contract_name", "rpc_url"}
    | SUBMISSION_FIELDS
) - REQUIRED_FIELDS

# Bounded scheme prefix avoids quadratic backtracking; callers pre-check "://".
URL = re.compile(r"[A-Za-z0-9+.-]{0,32}://[^\s\"'<>`]*")
# Providers put API keys in the URL path. A segment this long is treated as one.
SECRET_SEGMENT = 16


def scheme_aliases() -> dict[str, str]:
    """Accepted input aliases that always resolve to the active matrix.SCHEMES IDs."""
    aliases = {"lean-sphincs-160": "leansphincs-160"}
    # Bridge pre-PR-#96 matrix.SCHEMES ("lean-xmss-poseidon") to "lean-xmss-poseidon2".
    # Once matrix.SCHEMES uses "lean-xmss-poseidon2", the legacy spelling is rejected.
    if "lean-xmss-poseidon2" not in matrix.SCHEMES and "lean-xmss-poseidon" in matrix.SCHEMES:
        aliases["lean-xmss-poseidon2"] = "lean-xmss-poseidon"
    return aliases


def finite_float(token: str) -> float:
    value = float(token)
    if not math.isfinite(value):
        raise ValueError("non-finite number")
    return value


def url_is_safe(url: str) -> bool:
    """True only for a URL with no userinfo, query, fragment or key-like path."""
    if not url.isprintable():
        return False
    try:
        parts = urllib.parse.urlsplit(url)
        _ = parts.port  # raises ValueError on a malformed port
    except ValueError:
        return False
    if not parts.hostname or any(mark in url for mark in "@?#"):
        return False
    segments = [segment for segment in parts.path.split("/") if segment]
    if any(len(segment) >= SECRET_SEGMENT for segment in segments):
        return False
    return not any(segment.lower() in SECRET_PATH_PREFIXES for segment in segments[:-1])


def reject_secrets(document: object, what: str) -> None:
    """Scan every key and string. The message never echoes the offending value."""
    stack = [document]
    while stack:
        item = stack.pop()
        if isinstance(item, dict):
            stack.extend(item.keys())
            stack.extend(item.values())
        elif isinstance(item, list):
            stack.extend(item)
        elif (
            isinstance(item, str)
            and "://" in item
            and not all(map(url_is_safe, URL.findall(item)))
        ):
            raise ValueError(
                f"{what} holds a URL with credentials or an API key; remove it and rotate the key"
            )


def check_rpc_url(value: object, what: str) -> None:
    if (
        not isinstance(value, str)
        or not re.fullmatch(r"(?:https?|wss?)://\S+", value, re.IGNORECASE)
        or not url_is_safe(value)
    ):
        raise ValueError(f"{what} must be an http(s) or ws(s) URL without credentials or API key")


def read_json(path: Path) -> object:
    if path.name.startswith(".env") or path.resolve().name.startswith(".env"):
        raise ValueError("refusing to read an environment file")
    if not path.is_file():
        raise ValueError(f"not a regular file: {path.name}")
    with path.open("rb") as stream:
        data = stream.read(MAX_FILE_BYTES + 1)
    if len(data) > MAX_FILE_BYTES:
        raise ValueError(f"{path.name} exceeds {MAX_FILE_BYTES} bytes")
    try:
        return json.loads(
            data.decode("utf-8"),
            object_pairs_hook=matrix.unique_fields,
            parse_constant=matrix.reject_constant,
            parse_float=finite_float,
        )
    except (ValueError, RecursionError):
        raise ValueError(f"invalid JSON or duplicate field in {path.name}") from None


def canonical_fields(item: object, what: str) -> dict:
    if type(item) is not dict:
        raise ValueError(f"{what} must be an object")
    record = {}
    for name, value in item.items():
        target = FIELD_ALIASES.get(name, name)
        if target in record:
            raise ValueError(f"{what}: {target} is given twice under two names")
        record[target] = value
    return record


def check_document(document: object, kind: str, field: str, what: str) -> list:
    """Check a bundle or deployment manifest header and return its item list."""
    reject_secrets(document, what)
    optional = {"kind", "rpc_urls"}
    if kind == BUNDLE_KIND:
        optional.update((EXCLUSIONS, "scope"))
    matrix.check_fields(document, {"schema_version", field}, optional, what)
    version = document["schema_version"]
    if type(version) is not int or version != SCHEMA_VERSION:
        raise ValueError(f"{what}: schema_version must be {SCHEMA_VERSION}")
    if document.get("kind", kind) != kind:
        raise ValueError(f"{what}: kind must be {kind}")
    urls = document.get("rpc_urls", [])
    if type(urls) is not list:
        raise ValueError(f"{what}: rpc_urls must be a list")
    for url in urls:
        check_rpc_url(url, f"{what}: rpc_urls")
    items = document[field]
    if type(items) is not list or len(items) > matrix.MAX_ROWS:
        raise ValueError(f"{what}: {field} must be a list of at most {matrix.MAX_ROWS} items")
    return items


def _nonempty_printable(value: object, what: str) -> str:
    if (
        not isinstance(value, str)
        or not value.strip()
        or value != value.strip()
        or not value.isprintable()
    ):
        raise ValueError(f"{what} must be a non-empty printable string")
    return value


def contract_name(value: object, what: str) -> str:
    return _nonempty_printable(value, f"{what}: contract_name")


def normalize_codehash(value: object, what: str) -> str:
    """Validate a 32-byte non-empty runtime codehash."""
    digest = matrix.hex_string(value, 32, what).lower()
    if digest in (ZERO_CODEHASH, EMPTY_CODEHASH):
        raise ValueError(f"{what} must represent nonempty bytecode")
    return digest


class DeploymentMap(dict):
    """Map (chain_id, contract_name_or_role) -> lowercase address with optional codehashes."""

    def __init__(self) -> None:
        super().__init__()
        self.codehashes: dict[tuple[int, str], str] = {}


def normalize_address(value: object, what: str) -> str:
    """Validate a non-zero 20-byte address, enforcing EIP-55 when mixed-case."""
    raw = matrix.hex_string(value, 20, what)
    body = raw[2:]
    lower = body.lower()
    if lower == "0" * 40:
        raise ValueError(f"{what} must not be the zero address")
    if body != lower and body != body.upper():
        digest = matrix.keccak256(lower.encode("ascii")).hex()
        expected = "".join(
            ch.upper() if int(digest[i], 16) >= 8 else ch for i, ch in enumerate(lower)
        )
        if body != expected:
            raise ValueError(f"{what} has an invalid EIP-55 checksum")
    return "0x" + lower


def _canonical_role_names() -> dict[str, str]:
    """Return canonical role -> Solidity contract_name mappings without mutating sys.path."""
    mod = sys.modules.get("deploy_v1_testnet_verifiers")
    if mod is None:
        script = Path(__file__).resolve().parents[2] / "scripts" / "deploy_v1_testnet_verifiers.py"
        spec = importlib.util.spec_from_file_location("deploy_v1_testnet_verifiers", script)
        if spec is None or spec.loader is None:
            return {}
        mod = importlib.util.module_from_spec(spec)
        sys.modules["deploy_v1_testnet_verifiers"] = mod
        spec.loader.exec_module(mod)
    return mod.manifest_role_names()


def _load_verifier_manifest(document: dict) -> DeploymentMap:
    """Load a canonical scripts/deploy_v1_testnet_verifiers.py deployment manifest."""
    matrix.check_fields(
        document,
        {"schema_version", "chain_id", "contracts"},
        {"block_number", "network", "kind", "rpc_urls"},
        "manifest",
    )
    version = document["schema_version"]
    if type(version) is not int or version != SCHEMA_VERSION:
        raise ValueError(f"manifest: schema_version must be {SCHEMA_VERSION}")
    if document.get("kind", DEPLOYMENT_KIND) != DEPLOYMENT_KIND:
        raise ValueError(f"manifest: kind must be {DEPLOYMENT_KIND}")
    urls = document.get("rpc_urls", [])
    if type(urls) is not list:
        raise ValueError("manifest: rpc_urls must be a list")
    for url in urls:
        check_rpc_url(url, "manifest: rpc_urls")
    chain = matrix.choice(document["chain_id"], matrix.NETWORKS, "manifest: chain_id")
    if "block_number" in document:
        matrix.integer(document["block_number"], "manifest: block_number", 0)
    if "network" in document and document["network"] != matrix.NETWORKS[chain][0]:
        raise ValueError(f"manifest: network must match chain_id {chain}")
    entries = document["contracts"]
    if type(entries) is not list or not entries or len(entries) > matrix.MAX_ROWS:
        raise ValueError(
            f"manifest: contracts must be a non-empty list of at most {matrix.MAX_ROWS} items"
        )
    deployments = DeploymentMap()
    seen_roles: set[str] = set()
    for index, item in enumerate(entries):
        what = f"contract {index}"
        entry = matrix.check_fields(
            item,
            {"role", "address", "codehash"},
            {"depends_on", "runtime_size_bytes", "contract_name", "rpc_url"},
            what,
        )
        role = _nonempty_printable(entry["role"], f"{what}: role")
        if role in seen_roles or (chain, role) in deployments:
            raise ValueError(f"{what}: duplicate role {role}")
        address = normalize_address(entry["address"], f"{what}: address")
        codehash = normalize_codehash(entry["codehash"], f"{what}: codehash")
        if "depends_on" in entry:
            deps = entry["depends_on"]
            if type(deps) is not list:
                raise ValueError(f"{what}: depends_on must be a list")
            seen_deps: set[str] = set()
            for dep in deps:
                dep_name = _nonempty_printable(dep, f"{what}: depends_on")
                if dep_name == role or dep_name in seen_deps:
                    raise ValueError(f"{what}: invalid depends_on entry {dep_name}")
                seen_deps.add(dep_name)
        if "runtime_size_bytes" in entry:
            size = matrix.integer(
                entry["runtime_size_bytes"], f"{what}: runtime_size_bytes", 1
            )
            if size > MAX_RUNTIME_BYTES:
                raise ValueError(
                    f"{what}: runtime_size_bytes exceeds EIP-170 limit ({MAX_RUNTIME_BYTES})"
                )
        if "rpc_url" in entry:
            check_rpc_url(entry["rpc_url"], f"{what}: rpc_url")
        seen_roles.add(role)
        deployments[(chain, role)] = address
        deployments.codehashes[(chain, role)] = codehash
        if "contract_name" in entry:
            cname = contract_name(entry["contract_name"], what)
        else:
            cname = _canonical_role_names().get(role)
        if cname is not None and cname != role:
            if (chain, cname) in deployments:
                raise ValueError(f"{what}: duplicate (chain_id, contract_name)")
            deployments[(chain, cname)] = address
            deployments.codehashes[(chain, cname)] = codehash
    return deployments


def load_deployments(document: object) -> dict:
    """Map (chain_id, contract_name_or_role) to a lowercase address.

    Accepts both the `glaux-v1-testnet-deployments` schema (`deployments: [...]`)
    and the canonical `scripts/deploy_v1_testnet_verifiers.py` manifest schema
    (`schema_version`, `chain_id`, `contracts: [...]`).
    """
    if type(document) is not dict:
        raise ValueError("manifest must be an object")
    reject_secrets(document, "manifest")
    if "deployments" in document and "contracts" in document:
        raise ValueError("manifest cannot contain both deployments and contracts")
    if "contracts" in document:
        return _load_verifier_manifest(document)
    entries = check_document(document, DEPLOYMENT_KIND, "deployments", "manifest")
    deployments = DeploymentMap()
    for index, item in enumerate(entries):
        what = f"deployment {index}"
        entry = matrix.check_fields(
            canonical_fields(item, what),
            {"chainId", "contract_name", "address"},
            {"rpc_url"},
            what,
        )
        chain = matrix.choice(entry["chainId"], matrix.NETWORKS, f"{what}: chainId")
        name = contract_name(entry["contract_name"], what)
        if "rpc_url" in entry:
            check_rpc_url(entry["rpc_url"], f"{what}: rpc_url")
        if (chain, name) in deployments:
            raise ValueError(f"{what}: duplicate (chain_id, contract_name)")
        deployments[(chain, name)] = normalize_address(entry["address"], f"{what}: address")
    return deployments


def load_manifest_set(documents) -> DeploymentMap:
    """Combine deployment files while keeping each chain pinned to one manifest."""
    deployments = DeploymentMap()
    chains = set()
    for document in documents:
        entries = load_deployments(document)
        declared = {chain for chain, _ in entries}
        if chains & declared:
            raise ValueError("duplicate chain in deployment manifests")
        chains.update(declared)
        deployments.update(entries)
        deployments.codehashes.update(entries.codehashes)
    return deployments


def add_submission_options(parser) -> None:
    parser.add_argument("--scope", choices=SCOPES, default="all")
    parser.add_argument(
        "--allow-over-128kib-builder", action="store_true",
        help="permit oversized STARK or MergeTree transactions for a sequencer or private builder",
    )


def submission_metadata(size: int, regime: str, allow_builder: bool) -> dict:
    if size <= matrix.GOSSIP_LIMIT:
        return {}
    if regime not in matrix.STARK or not allow_builder:
        raise ValueError("signed RLP exceeds 128 KiB (131,072 bytes)")
    return {"over_128kib_mempool_cap": True, "submission_channel": BUILDER_CHANNEL}


def check_exclusions(bundle: dict, deployments: dict | None) -> list:
    rows = bundle.get(EXCLUSIONS, [])
    if type(rows) is not list or len(rows) > matrix.MAX_ROWS:
        raise ValueError("invalid oversized fixture exclusions")
    fields = {"chain_id", "scheme", "regime", "signers", "signed_rlp_upper_bytes",
              "submission_channel", "over_128kib_mempool_cap"}
    chains = {chain for chain, _ in deployments} if deployments is not None else matrix.NETWORKS
    unique = {}
    for row in rows:
        matrix.check_fields(row, fields, set(), "oversized fixture exclusion")
        chain = matrix.choice(row["chain_id"], chains, "exclusion chain")
        scheme = matrix.choice(row["scheme"], matrix.SCHEMES, "exclusion scheme")
        regime = matrix.choice(row["regime"], matrix.STARK, "exclusion regime")
        signers = matrix.integer(row["signers"], "exclusion signers", 1)
        count = matrix.REGIMES[regime]
        if (count is None and signers < matrix.MERGE_MIN) or (count is not None and signers != count):
            raise ValueError("exclusion signer count disagrees with its regime")
        matrix.integer(row["signed_rlp_upper_bytes"], "exclusion size", matrix.GOSSIP_LIMIT + 1)
        if row["submission_channel"] != BUILDER_CHANNEL or row["over_128kib_mempool_cap"] is not True:
            raise ValueError("invalid oversized fixture submission classification")
        slot = (chain, scheme, regime, signers)
        if slot in unique:
            raise ValueError("duplicate oversized fixture exclusion")
        unique[slot] = row
    return [unique[slot] for slot in sorted(unique)]


def check_optional(row: dict, what: str) -> None:
    """Fields that do not enter the statistics are still not allowed to be malformed."""
    if "codeHash" in row:
        matrix.hex_string(row["codeHash"], 32, f"{what}: codeHash")
    if "codeBytes" in row:
        matrix.integer(row["codeBytes"], f"{what}: codeBytes", 1)
    if "txType" in row:
        matrix.choice(row["txType"], (0, 1, 2, 4), f"{what}: txType")
    if "rpc_url" in row:
        check_rpc_url(row["rpc_url"], f"{what}: rpc_url")
    if "contract_name" in row:
        contract_name(row["contract_name"], what)
    for name in matrix.L2_FIELDS:
        if name in row:
            if row["chainId"] == matrix.SEPOLIA:
                raise ValueError(f"{what}: {name} is only valid on an L2")
            if name == "gasUsedForL1" and row["chainId"] != ARBITRUM_SEPOLIA:
                raise ValueError(f"{what}: gasUsedForL1 is only valid on Arbitrum")
            matrix.integer(row[name], f"{what}: {name}")


def normalize_record(item: object, index: int, deployments: dict | None, *,
                     allow_over_128kib_builder: bool = False) -> dict:
    what = f"receipt {index}"
    row = matrix.check_fields(
        canonical_fields(item, what), REQUIRED_FIELDS, OPTIONAL_FIELDS, what
    )
    aliases = scheme_aliases()
    declared = row["scheme"]
    scheme = aliases.get(declared, declared) if isinstance(declared, str) else declared
    matrix.choice(scheme, matrix.SCHEMES, f"{what}: scheme_id")
    regime = matrix.choice(row["regime"], matrix.REGIMES, f"{what}: regime")
    chain = matrix.choice(row["chainId"], matrix.NETWORKS, f"{what}: chain_id")
    tx_hash = matrix.hex_string(row["txHash"], 32, f"{what}: tx_hash").lower()
    matrix.integer(row["blockNumber"], f"{what}: block_number", 1)
    if type(row["status"]) is not int or row["status"] != 1:
        raise ValueError(f"{what}: status must be 1; a reverted transaction is not evidence")
    gas_used = matrix.integer(row["gasUsed"], f"{what}: gas_used", 1)
    target = normalize_address(row["to"], f"{what}: to")
    fixture = matrix.choice(row["fixture_mode"], matrix.FIXTURE_MODES, f"{what}: fixture_mode")
    matrix.check_distinct(fixture, row["distinctKeys"], row.get("proverCommand"), what)
    check_optional(row, what)

    expected = matrix.REGIMES[regime]
    signers = expected
    if "signers" in row or expected is None:
        signers = matrix.integer(row.get("signers"), f"{what}: signers", 1)
        if expected is None and signers < matrix.MERGE_MIN:
            raise ValueError(f"{what}: {regime} needs signers >= {matrix.MERGE_MIN}")
        if expected is not None and signers != expected:
            raise ValueError(f"{what}: {regime} covers exactly {expected} signatures")

    raw = row["calldata_hex"]
    if not isinstance(raw, str) or len(raw) % 2 or not re.fullmatch(r"0x[0-9a-fA-F]+", raw):
        raise ValueError(f"{what}: calldata_hex must be 0x followed by whole bytes")
    data = bytes.fromhex(raw[2:])
    metrics = matrix.calldata_metrics(data)
    for name, value in metrics.items():
        if name in row and (type(row[name]) is not int or row[name] != value):
            raise ValueError(f"{what}: declared {name} disagrees with calldata_hex")

    standard_calldata_gas = 4 * metrics["zeroBytes"] + 16 * metrics["nonzeroBytes"]
    standard_intrinsic = matrix.BASE_GAS + standard_calldata_gas
    floor = metrics["eip7623FloorGas"]
    if chain in EIP7623_CHAINS:
        if gas_used < floor:
            raise ValueError(f"{what}: gas_used {gas_used} is below the EIP-7623 floor {floor}")
    else:
        # Arbitrum omits EIP-7623 (ArbOS 40/51) and includes gasUsedForL1 in gasUsed.
        if gas_used < standard_intrinsic:
            raise ValueError(
                f"{what}: gas_used {gas_used} is below the standard intrinsic gas floor "
                f"{standard_intrinsic}"
            )
    if chain in EIP7825_CHAINS:
        if gas_used > OSAKA_TX_GAS_CAP:
            raise ValueError(f"{what}: gas_used {gas_used} exceeds the EIP-7825 transaction cap")
    elif "gasUsedForL1" in row:
        l2_gas = gas_used - row["gasUsedForL1"]
        if l2_gas < standard_intrinsic:
            raise ValueError(
                f"{what}: Arbitrum L2 execution gas {l2_gas} (gas_used - gasUsedForL1) is "
                f"below the standard intrinsic gas floor {standard_intrinsic}"
            )
        if l2_gas > ARBITRUM_L2_TX_GAS_CAP:
            raise ValueError(
                f"{what}: Arbitrum L2 execution gas {l2_gas} exceeds the "
                f"{ARBITRUM_L2_TX_GAS_CAP} ArbOS cap"
            )

    selector = "0x" + data[:4].hex() if len(data) >= 4 else "0x"
    if "selector" in row and (
        not isinstance(row["selector"], str) or row["selector"].lower() != selector
    ):
        raise ValueError(f"{what}: selector disagrees with calldata_hex")
    # successCheck is mandatory: without it nothing says how success was confirmed.
    check = matrix.choice(row["successCheck"], matrix.CHECK_RESULTS, f"{what}: successCheck")
    matrix.check_success_check(selector, check, what)
    # The policy word states the signer count, so a mislabelled regime is visible.
    matrix.check_policy(scheme, selector, data, regime, signers, what)

    wire_bytes = metrics["calldataBytes"]
    if "rlpBytes" in row:
        wire_bytes = matrix.integer(row["rlpBytes"], f"{what}: rlp_bytes", 1)
        if wire_bytes <= metrics["calldataBytes"]:
            raise ValueError(f"{what}: rlp_bytes must exceed calldata_bytes")
    over_limit = wire_bytes > matrix.GOSSIP_LIMIT
    if "exceeds128KiB" in row and (
        "rlpBytes" not in row or row["exceeds128KiB"] is not over_limit
    ):
        raise ValueError(f"{what}: exceeds128KiB needs a matching rlpBytes")
    submission = submission_metadata(wire_bytes, regime, allow_over_128kib_builder)
    if submission and "rlpBytes" not in row:
        raise ValueError(f"{what}: oversized receipts require measured signed RLP size")
    if ("over_128kib_mempool_cap" in row and row["over_128kib_mempool_cap"] is not over_limit
        or "submission_channel" in row and row["submission_channel"] != submission.get("submission_channel")
        or "submission_channel" in row and not submission
    ):
        raise ValueError(f"{what}: submission classification disagrees with signed RLP size")

    if deployments is not None:
        if "contract_name" not in row:
            raise ValueError(f"{what}: contract_name is required with --manifest")
        deployed = deployments.get((chain, row["contract_name"]))
        if deployed is None:
            raise ValueError(f"{what}: manifest has no such contract_name on chain {chain}")
        if deployed != target:
            raise ValueError(f"{what}: `to` does not match the deployed contract address")
        expected_codehash = getattr(deployments, "codehashes", {}).get(
            (chain, row["contract_name"])
        )
        if (
            expected_codehash is not None
            and "codeHash" in row
            and row["codeHash"].lower() != expected_codehash
        ):
            raise ValueError(f"{what}: `codeHash` does not match the deployed contract codehash")

    if regime in matrix.DIRECT:
        mode = regime
    else:
        mode = "merge_tree" if expected is None else "stark_l2"
    return {
        "scheme": scheme,
        "declared_scheme": declared,
        "regime": regime,
        "mode": mode,
        "signers": signers,
        "fixture_mode": fixture,
        "distinct_keys": row["distinctKeys"],
        "chain_id": chain,
        "tx_hash": tx_hash,
        "block_number": row["blockNumber"],
        "status": row["status"],
        "gas_used": gas_used,
        "calldata_bytes": metrics["calldataBytes"],
        "zero_bytes": metrics["zeroBytes"],
        "rlp_bytes": row.get("rlpBytes"),
        "code_hash": row["codeHash"].lower() if "codeHash" in row else None,
        "success_check": check,
        "l1_fee_wei": row.get("l1FeeWei"),
        "standard_calldata_gas": standard_calldata_gas,
        "eip7623_floor_gas": floor,
        "over_limit": over_limit,
        **submission,
    }


def spread(records: list, name: str) -> dict:
    ordered = sorted(record[name] for record in records)
    mid = len(ordered) // 2
    if len(ordered) % 2:
        middle = ordered[mid]
    else:
        total = ordered[mid - 1] + ordered[mid]
        middle = total // 2 if total % 2 == 0 else total / 2
    return {"min": ordered[0], "median": middle, "max": ordered[-1]}


def statistics_for(records: list) -> dict:
    gas = spread(records, "gas_used")
    osaka_headroom = (
        OSAKA_TX_GAS_CAP - gas["max"]
        if all(record["chain_id"] in EIP7825_CHAINS for record in records)
        else None
    )
    return {
        **gas,
        "calldata_bytes": spread(records, "calldata_bytes"),
        "standard_calldata_gas": spread(records, "standard_calldata_gas"),
        "eip7623_floor_gas": spread(records, "eip7623_floor_gas"),
        "osaka_headroom": osaka_headroom,
        "receipt_count": len(records),
        "over_128kib_count": sum(record["over_limit"] for record in records),
        "verified_tx_hashes": sorted(record["tx_hash"] for record in records),
    }


def by_scheme(records: list) -> dict:
    """Every scheme and mode is listed. An unmeasured slot is null.

    A mode can span several chains and signer counts, so compare `groups`, not the
    mode totals.
    """
    result = {}
    for scheme in matrix.SCHEMES:
        result[scheme] = {}
        for mode in MODES:
            mine = [r for r in records if r["scheme"] == scheme and r["mode"] == mode]
            if not mine:
                result[scheme][mode] = None
                continue
            keys = sorted({(r["chain_id"], r["signers"], r["regime"]) for r in mine})
            groups = [
                {
                    "chain_id": chain,
                    "signers": signers,
                    "regime": regime,
                    **statistics_for(
                        [
                            r
                            for r in mine
                            if (r["chain_id"], r["signers"], r["regime"])
                            == (chain, signers, regime)
                        ]
                    ),
                }
                for chain, signers, regime in keys
            ]
            result[scheme][mode] = {**statistics_for(mine), "groups": groups}
    return result


def verify(bundle: object, deployments: dict | None = None, strict: bool = False, *,
           scope: str = "all", allow_over_128kib_builder: bool = False) -> dict:
    """Return the deterministic summary, or raise ValueError on the first bad record."""
    items = check_document(bundle, BUNDLE_KIND, "receipts", "bundle")
    matrix.choice(scope, SCOPES, "receipt scope")
    declared_scope = matrix.choice(bundle.get("scope", "all"), SCOPES, "bundle scope")
    if declared_scope == "direct-only":
        scope = declared_scope
    records = [
        normalize_record(item, index, deployments, allow_over_128kib_builder=allow_over_128kib_builder)
        for index, item in enumerate(items)
    ]
    if scope == "direct-only" and any(record["regime"] not in matrix.DIRECT for record in records):
        raise ValueError("direct-only scope requires a bundle of Direct receipts")
    exclusions = check_exclusions(bundle, deployments)
    received = {(r["chain_id"], r["scheme"], r["regime"], r["signers"]) for r in records}
    if any((row["chain_id"], row["scheme"], row["regime"], row["signers"]) in received
           for row in exclusions):
        raise ValueError("oversized fixture exclusion overlaps a receipt")
    seen = set()
    for record in records:
        key = (record["chain_id"], record["tx_hash"])
        if key in seen:
            raise ValueError(f"duplicate (chain_id, tx_hash): {key[0]}, {key[1]}")
        seen.add(key)

    warnings = []
    if not records:
        warnings.append("bundle holds no receipts")
    if strict and warnings:
        raise ValueError(f"--strict rejects {len(warnings)} warning(s): {warnings[0]}")

    verified_receipts = [
        {
            "scheme": r["scheme"],
            "regime": "direct" if r["regime"] in matrix.DIRECT else "stark",
            "matrix_regime": r["regime"],
            "n": r["signers"],
            "chain_id": r["chain_id"],
            "tx_hash": r["tx_hash"],
            "block_number": r["block_number"],
            "status": r["status"],
            "gas_used": r["gas_used"],
            "calldata_bytes": r["calldata_bytes"],
            "zero_bytes": r["zero_bytes"],
            "rlp_bytes": r["rlp_bytes"],
            "code_hash": r["code_hash"],
            "success_check": r["success_check"],
            "fixture_mode": r["fixture_mode"],
            "distinct_keys": r["signers"] if r["distinct_keys"] else None,
            **submission_metadata(r["rlp_bytes"] or 0, r["regime"], allow_over_128kib_builder),
            **({"l1_fee_wei": r["l1_fee_wei"]} if r["l1_fee_wei"] is not None else {}),
        }
        for r in sorted(
            records,
            key=lambda item: (item["scheme"], item["regime"], item["chain_id"], item["tx_hash"]),
        )
    ]

    return {
        "schema_version": SCHEMA_VERSION,
        "kind": SUMMARY_KIND,
        "verification": "offline consistency check; no chain was queried",
        "strict": strict,
        **({"scope": scope} if scope != "all" else {}),
        **({EXCLUSIONS: exclusions} if EXCLUSIONS in bundle else {}),
        **({"allow_over_128kib_builder": True} if allow_over_128kib_builder else {}),
        "manifest_checked": deployments is not None,
        "osaka_tx_gas_cap": OSAKA_TX_GAS_CAP,
        "arbitrum_l2_tx_gas_cap": ARBITRUM_L2_TX_GAS_CAP,
        "receipt_count": len(records),
        "scheme_aliases": {
            r["declared_scheme"]: r["scheme"]
            for r in records
            if r["declared_scheme"] != r["scheme"]
        },
        "schemes": by_scheme([r for r in records if r["fixture_mode"] == "distinct_keys"]),
        # Never mixed with distinct-signer evidence.
        "repeated_witness": by_scheme(
            [r for r in records if r["fixture_mode"] == "repeated_witness"]
        ),
        "verified_receipts": verified_receipts,
        "warnings": warnings,
    }


def main(argv=None) -> int:
    parser = matrix.Parser(description=__doc__, allow_abbrev=False)
    parser.add_argument("--input", type=Path, required=True, help="JSON receipt bundle")
    parser.add_argument("--manifest", type=Path, action="append", default=[],
                        help="JSON deployment manifest (repeat for multiple chains)")
    add_submission_options(parser)
    parser.add_argument("--out", type=Path, required=True, help="summary JSON to write")
    parser.add_argument(
        "--strict", action="store_true", help="fail on an empty bundle or any warning"
    )
    args = parser.parse_args(argv)
    try:
        deployments = load_manifest_set(map(read_json, args.manifest)) if args.manifest else None
        report = verify(read_json(args.input), deployments, args.strict, scope=args.scope,
                        allow_over_128kib_builder=args.allow_over_128kib_builder)
        inputs = [args.input, *args.manifest, Path(__file__)]
        text = json.dumps(report, indent=2, sort_keys=True) + "\n"
        matrix.write_output(args.out, text, inputs)
    except (KeyError, TypeError, OverflowError, RecursionError) as exc:
        parser.error(f"malformed input ({type(exc).__name__})")
    except OSError as exc:
        parser.error(exc.strerror or "file operation failed")
    except ValueError as exc:
        parser.error(str(exc))
    for warning in report["warnings"]:
        print(f"warning: {warning}", file=sys.stderr)
    print(f"consistent: {report['receipt_count']} receipts")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
