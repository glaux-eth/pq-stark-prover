#!/usr/bin/env python3
"""Plan verifier deployments and check pinned runtimes without signing transactions."""

import argparse
import http.client
import json
import os
import re
import sys
import tempfile
from contextlib import suppress
from dataclasses import dataclass
from pathlib import Path
from urllib.error import HTTPError, URLError
from urllib.parse import urlsplit
from urllib.request import HTTPRedirectHandler, Request, build_opener

ROOT = Path(__file__).resolve().parents[1]
SCHEMA_VERSION = 1
MAX_RUNTIME_BYTES = 24_576
CHAINS = {
    11155111: "Ethereum Sepolia",
    421614: "Arbitrum Sepolia",
    84532: "Base Sepolia",
    11155420: "OP Sepolia",
    1: "Ethereum Mainnet",
}
SCHEMES = (
    "slh-dsa-sha2-128s",
    "leansphincs-160",
    "falcon-512",
    "ml-dsa-65",
    "calendar-shrincs",
    "lean-xmss-poseidon2",
)
DIRECT_VERIFIER = "direct-verifier"
DIRECT_ADAPTER = "direct-erc8569-adapter"
AIR = "stark-l2-air-eval"
L2_VERIFIER = "stark-l2-verifier"
L2_ADAPTER = "stark-l2-erc8569-adapter"
SCHEME_GRAPH = {
    DIRECT_VERIFIER: (),
    DIRECT_ADAPTER: (DIRECT_VERIFIER,),
    AIR: (),
    L2_VERIFIER: (AIR,),
    L2_ADAPTER: (L2_VERIFIER,),
}
MERGE_AIR = "merge-tree-l2.air-eval"
MERGE_VERIFIER = "merge-tree-l2.verifier"
OPTIONAL_SLH_VERIFIERS = {
    "fp3-quorum": "QuorumRecursiveVerifier",
    "fp4-compact128": "QuorumCompact128RecursiveVerifier",
}
MERGE_KEY = "quorum/vectors/quorum/merge-compact-c16-k320.vk"
CALENDAR_KEY = "quorum/vectors/quorum/calendar-shrincs-l2-c16.vk"
# The operator must supply a domain hash committing to the chain and host account.
CALENDAR_DOMAIN = "@calendar_shrincs_domain_hash"
CALENDAR_DIRECT_ROOT = "quorum/examples/direct-calendar-shrincs"
GOLDILOCKS = 0xFFFFFFFF00000001


@dataclass(frozen=True)
class Contract:
    role: str
    dependencies: tuple[str, ...]
    name: str | None = None
    source: str | None = None
    output_dir: str | None = None
    project_root: str = "."
    foundry_config: str | None = "quorum/foundry.toml"
    domain_hash: str | None = None
    verification_key_file: str | None = None

    @property
    def artifact(self):
        if self.output_dir is None:
            return None
        return f"{self.output_dir}/{Path(self.source).name}/{self.name}.json"


def role(scheme, component):
    return f"{scheme}.{component}"


def canonical_dag(schemes):
    slh, lean, falcon, mldsa, calendar, xmss = SCHEMES
    implementations = {
        role(slh, DIRECT_VERIFIER): (
            "GlauxSlhVerifier", "deploy-companions/slh-dsa-verifier/src/GlauxSlhVerifier.sol",
            "deploy-companions/slh-dsa-verifier/out", "deploy-companions/slh-dsa-verifier", None,
        ),
        role(lean, DIRECT_VERIFIER): (
            "LeanSphincs160Verifier",
            "deploy-companions/leansphincs-verifier/src/LeanSphincs160Verifier.sol",
            "deploy-companions/leansphincs-verifier/out", "deploy-companions/leansphincs-verifier", None,
        ),
        role(slh, DIRECT_ADAPTER): (
            "DirectSlhQuorumErc8569Verifier", "quorum/examples/DirectSlhQuorumErc8569Verifier.sol",
            "quorum/target/direct-slh-out",
        ),
        role(lean, DIRECT_ADAPTER): (
            "DirectLeanSphincsQuorumErc8569Verifier",
            "quorum/examples/DirectLeanSphincsQuorumErc8569Verifier.sol",
            "quorum/target/direct-leansphincs-out",
        ),
        role(slh, AIR): (
            "QuorumSingleL2AirEval", "quorum/contracts/src/generated/QuorumSingleL2AirEval.sol",
            "quorum/out",
        ),
        role(slh, L2_VERIFIER): (
            "QuorumSingleL2RecursiveVerifier", "quorum/contracts/src/QuorumSingleL2RecursiveVerifier.sol",
            "quorum/out",
        ),
        role(slh, L2_ADAPTER): (
            "SingleL2Erc8569Adapter", "quorum/examples/single-l2-erc8569/SingleL2Erc8569Adapter.sol",
            "quorum/out",
        ),
        role(lean, AIR): (
            "LeanSphincsL2AirEval",
            "quorum/examples/leansphincs-stark-l2/LeanSphincsL2AirEval.sol",
            "quorum/out",
        ),
        role(lean, L2_VERIFIER): (
            "LeanSphincsL2Verifier",
            "quorum/examples/leansphincs-stark-l2/LeanSphincsL2Verifier.sol",
            "quorum/out",
        ),
        role(lean, L2_ADAPTER): (
            "LeanSphincsStarkErc8569Adapter",
            "quorum/examples/leansphincs-stark-l2/LeanSphincsStarkErc8569Adapter.sol",
            "quorum/out",
        ),
        role(falcon, DIRECT_VERIFIER): (
            "DirectFalcon512Verifier",
            "quorum/examples/direct-falcon512/DirectFalcon512Verifier.sol",
            "quorum/target/direct-falcon512-out",
        ),
        role(falcon, DIRECT_ADAPTER): (
            "DirectFalcon512QuorumErc8569Verifier",
            "quorum/examples/direct-falcon512/DirectFalcon512QuorumErc8569Verifier.sol",
            "quorum/target/direct-falcon512-out",
        ),
        role(falcon, AIR): (
            "Falcon512L2AirEval",
            "quorum/examples/falcon512-stark-l2/Falcon512L2AirEval.sol",
            "quorum/target/falcon512-stark-l2-out",
        ),
        role(falcon, L2_VERIFIER): (
            "Falcon512L2Verifier",
            "quorum/examples/falcon512-stark-l2/Falcon512L2Verifier.sol",
            "quorum/target/falcon512-stark-l2-out",
        ),
        role(falcon, L2_ADAPTER): (
            "Falcon512StarkErc8569Adapter",
            "quorum/examples/falcon512-stark-l2/Falcon512StarkErc8569Adapter.sol",
            "quorum/target/falcon512-stark-l2-out",
        ),
        role(mldsa, DIRECT_VERIFIER): (
            "DirectMlDsa65Verifier",
            "quorum/examples/direct-mldsa65/DirectMlDsa65Verifier.sol",
            "quorum/target/direct-mldsa65-out",
        ),
        role(mldsa, DIRECT_ADAPTER): (
            "DirectMlDsa65QuorumErc8569Verifier",
            "quorum/examples/direct-mldsa65/DirectMlDsa65QuorumErc8569Verifier.sol",
            "quorum/target/direct-mldsa65-out",
        ),
        role(mldsa, AIR): (
            "MlDsa65L2AirEval",
            "quorum/examples/mldsa65-stark-l2/MlDsa65L2AirEval.sol",
            "quorum/out",
        ),
        role(mldsa, L2_VERIFIER): (
            "MlDsa65L2Verifier",
            "quorum/examples/mldsa65-stark-l2/MlDsa65L2Verifier.sol",
            "quorum/out",
        ),
        role(mldsa, L2_ADAPTER): (
            "MlDsa65StarkErc8569Adapter",
            "quorum/examples/mldsa65-stark-l2/MlDsa65StarkErc8569Adapter.sol",
            "quorum/out",
        ),
        # These sources sit one level above their Foundry project root.
        role(calendar, DIRECT_VERIFIER): (
            "DirectCalendarShrincsVerifier",
            "quorum/examples/DirectCalendarShrincsVerifier.sol",
            "quorum/target/direct-calendar-shrincs-out",
            CALENDAR_DIRECT_ROOT, f"{CALENDAR_DIRECT_ROOT}/foundry.toml",
        ),
        role(calendar, DIRECT_ADAPTER): (
            "DirectCalendarShrincsQuorumErc8569Verifier",
            "quorum/examples/DirectCalendarShrincsQuorumErc8569Verifier.sol",
            "quorum/target/direct-calendar-shrincs-out",
            CALENDAR_DIRECT_ROOT, f"{CALENDAR_DIRECT_ROOT}/foundry.toml",
        ),
        role(calendar, AIR): (
            "CalendarShrincsL2AirEval",
            "quorum/examples/calendar-shrincs-stark-l2/CalendarShrincsL2AirEval.sol",
            "quorum/target/calendar-shrincs-stark-l2-out",
        ),
        role(calendar, L2_VERIFIER): (
            "CalendarShrincsL2Verifier",
            "quorum/examples/calendar-shrincs-stark-l2/CalendarShrincsL2Verifier.sol",
            "quorum/target/calendar-shrincs-stark-l2-out",
            ".", "quorum/foundry.toml", CALENDAR_DOMAIN, CALENDAR_KEY,
        ),
        role(calendar, L2_ADAPTER): (
            "CalendarShrincsStarkErc8569Adapter",
            "quorum/examples/calendar-shrincs-stark-l2/CalendarShrincsStarkErc8569Adapter.sol",
            "quorum/target/calendar-shrincs-stark-l2-out",
        ),
        role(xmss, DIRECT_VERIFIER): (
            "DirectLeanXmssVerifier",
            "quorum/examples/direct-lean-xmss/DirectLeanXmssVerifier.sol",
            "quorum/target/direct-lean-xmss-out",
        ),
        role(xmss, DIRECT_ADAPTER): (
            "DirectLeanXmssQuorumErc8569Verifier",
            "quorum/examples/direct-lean-xmss/DirectLeanXmssQuorumErc8569Verifier.sol",
            "quorum/target/direct-lean-xmss-out",
        ),
        role(xmss, AIR): (
            "LeanXmssL2AirEval",
            "quorum/examples/lean-xmss-stark-l2/LeanXmssL2AirEval.sol",
            "quorum/target/lean-xmss-stark-l2-out",
        ),
        role(xmss, L2_VERIFIER): (
            "LeanXmssL2Verifier",
            "quorum/examples/lean-xmss-stark-l2/LeanXmssL2Verifier.sol",
            "quorum/target/lean-xmss-stark-l2-out",
        ),
        role(xmss, L2_ADAPTER): (
            "LeanXmssStarkErc8569Adapter",
            "quorum/examples/lean-xmss-stark-l2/LeanXmssStarkErc8569Adapter.sol",
            "quorum/target/lean-xmss-stark-l2-out",
        ),
    }
    contracts = []
    for scheme in schemes:
        for component, dependencies in SCHEME_GRAPH.items():
            contract_role = role(scheme, component)
            refs = tuple(role(scheme, dependency) for dependency in dependencies)
            spec = implementations.get(contract_role, ())
            contracts.append(Contract(contract_role, refs, *spec))
    merge_dir = "quorum/examples/merge-tree-l2"
    merge_out = "quorum/target/merge-tree-l2-out"
    contracts.extend((
        Contract(MERGE_AIR, (), "MergeTreeL2AirEval", f"{merge_dir}/MergeTreeL2AirEval.sol", merge_out),
        Contract(MERGE_VERIFIER, (MERGE_AIR,), "MergeTreeL2Verifier",
                 f"{merge_dir}/MergeTreeL2Verifier.sol", merge_out, verification_key_file=MERGE_KEY),
    ))
    return topological_order(contracts)


def topological_order(contracts):
    by_role = {}
    for contract in contracts:
        if contract.role in by_role:
            raise ValueError(f"duplicate role {contract.role}")
        by_role[contract.role] = contract

    ordered = []
    visiting = set()
    visited = set()

    def visit(contract_role):
        if contract_role in visited:
            return
        if contract_role in visiting:
            raise ValueError(f"cyclic dependency at {contract_role}")
        if contract_role not in by_role:
            raise ValueError(f"unresolved dependency {contract_role}")
        visiting.add(contract_role)
        contract = by_role[contract_role]
        for dependency in contract.dependencies:
            visit(dependency)
        visiting.remove(contract_role)
        visited.add(contract_role)
        ordered.append(contract)

    for contract_role in by_role:
        visit(contract_role)
    return ordered


# Keccak-f[1600]. Lane index is x + 5*y, with little-endian lanes.
ROUND_CONSTANTS = (
    0x0000000000000001, 0x0000000000008082, 0x800000000000808A, 0x8000000080008000,
    0x000000000000808B, 0x0000000080000001, 0x8000000080008081, 0x8000000000008009,
    0x000000000000008A, 0x0000000000000088, 0x0000000080008009, 0x000000008000000A,
    0x000000008000808B, 0x800000000000008B, 0x8000000000008089, 0x8000000000008003,
    0x8000000000008002, 0x8000000000000080, 0x000000000000800A, 0x800000008000000A,
    0x8000000080008081, 0x8000000000008080, 0x0000000080000001, 0x8000000080008008,
)
ROTATIONS = (
    0, 1, 62, 28, 27,
    36, 44, 6, 55, 20,
    3, 10, 43, 25, 39,
    41, 45, 15, 21, 8,
    18, 2, 61, 56, 14,
)
MASK64 = (1 << 64) - 1


def rotate64(value, shift):
    return ((value << shift) | (value >> (64 - shift))) & MASK64


def keccak_f1600(lanes):
    for constant in ROUND_CONSTANTS:
        # Theta mixes columns, then rho and pi rotate and move lanes.
        columns = [lanes[x] ^ lanes[x + 5] ^ lanes[x + 10] ^ lanes[x + 15] ^ lanes[x + 20]
                   for x in range(5)]
        mixed = [columns[(x - 1) % 5] ^ rotate64(columns[(x + 1) % 5], 1)
                 for x in range(5)]
        shuffled = [0] * 25
        for y in range(5):
            for x in range(5):
                lane = x + 5 * y
                shuffled[y + 5 * ((2 * x + 3 * y) % 5)] = rotate64(
                    lanes[lane] ^ mixed[x], ROTATIONS[lane]
                )
        # Chi mixes each row, then iota adds the round constant.
        for start in range(0, 25, 5):
            row = shuffled[start:start + 5]
            for x in range(5):
                lanes[start + x] = row[x] ^ ((~row[(x + 1) % 5]) & row[(x + 2) % 5])
        lanes[0] ^= constant


def keccak256(data):
    rate = 136
    padding = bytearray(rate - len(data) % rate)
    padding[0] = 0x01  # Ethereum Keccak uses the original domain suffix.
    padding[-1] |= 0x80
    padded = data + padding
    lanes = [0] * 25
    for start in range(0, len(padded), rate):
        for lane in range(rate // 8):
            offset = start + 8 * lane
            lanes[lane] ^= int.from_bytes(padded[offset:offset + 8], "little")
        keccak_f1600(lanes)
    return b"".join(lane.to_bytes(8, "little") for lane in lanes[:4])


def decode_hex(value, label, size=None):
    if not isinstance(value, str) or re.fullmatch(r"0x(?:[0-9a-fA-F]{2})*", value) is None:
        raise ValueError(f"{label} must be 0x-prefixed hex bytes")
    if size is not None and len(value) != 2 + size * 2:
        raise ValueError(f"{label} must be {size} bytes")
    return bytes.fromhex(value[2:])


def checksum_address(address):
    lower = decode_hex(address, "address", 20).hex()
    digest = keccak256(lower.encode("ascii")).hex()
    return "0x" + "".join(ch.upper() if int(nibble, 16) >= 8 else ch
                         for ch, nibble in zip(lower, digest))


def chain_name(chain_id, allow_mainnet_dry_run=False):
    if type(chain_id) is not int or chain_id not in CHAINS:
        raise ValueError("chain_id must be one of the supported Sepolia chain IDs")
    if chain_id == 1 and not allow_mainnet_dry_run:
        raise ValueError("chain_id 1 is refused without --allow-mainnet-dry-run")
    return CHAINS[chain_id]


def parse_schemes(value):
    if value == "all":
        return SCHEMES
    selected = [item.strip() for item in value.split(",")]
    if any(item not in SCHEMES for item in selected) or len(set(selected)) != len(selected):
        raise ValueError("schemes must be 'all' or a comma-separated list of distinct supported schemes")
    return tuple(scheme for scheme in SCHEMES if scheme in selected)


def json_object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate JSON object key")
        result[key] = value
    return result


def invalid_json_constant(_):
    raise ValueError("nonfinite JSON number")


def read_json(path, label):
    try:
        return json.loads(path.read_text(encoding="utf-8"), object_pairs_hook=json_object,
                          parse_constant=invalid_json_constant)
    except (OSError, ValueError, RecursionError):
        raise ValueError(f"cannot read {label} as strict JSON with unique keys") from None


def check_runtime_size(size, label):
    if type(size) is not int or size < 1:
        raise ValueError(f"{label} runtime must be nonempty")
    if size > MAX_RUNTIME_BYTES:
        raise ValueError(f"{label} runtime is {size} bytes, above the EIP-170 limit ({MAX_RUNTIME_BYTES})")


EMPTY_CODEHASH = keccak256(b"")
ZERO_CODEHASH = bytes(32)


def check_runtime_code(code, label):
    check_runtime_size(len(code), label)
    if code.startswith(b"\xef\x01"):
        raise ValueError(f"{label} runtime must not be an EIP-7702 delegation designator")


def read_artifact(root, contract):
    if contract.artifact is None or not (root / contract.artifact).is_file():
        return None
    artifact = read_json(root / contract.artifact, contract.artifact)
    if not isinstance(artifact, dict):
        raise TypeError(f"{contract.artifact} must be a JSON object")
    bytecodes = []
    for field in ("bytecode", "deployedBytecode"):
        entry = artifact.get(field)
        value = entry.get("object") if isinstance(entry, dict) else None
        code = decode_hex(value, f"{contract.role} {field}.object")
        if not code:
            raise ValueError(f"{contract.role} {field}.object is empty")
        bytecodes.append(code)
    check_runtime_code(bytecodes[1], contract.role)
    return tuple(bytecodes)


def check_verification_key(path, key):
    if path == CALENDAR_KEY:
        # Mirrors the constructor: the last three words hold canonical Goldilocks limbs.
        limbs = (int.from_bytes(key[at:at + 8], "big") for at in range(96, 192, 8))
        if len(key) != 192 or any(limb >= GOLDILOCKS for limb in limbs):
            raise ValueError("invalid Calendar-SHRINCS C16 verification key")
    elif len(key) != 187 or key[:3] != bytes((2, 24, 40)):
        raise ValueError("invalid Compact C16 K320 verification key")


def constructor_args(root, contract):
    args = [{"type": "address", "ref": ref} for ref in contract.dependencies]
    if contract.domain_hash:
        args.append({"type": "bytes32", "value": contract.domain_hash})
    if contract.verification_key_file:
        try:
            key = (root / contract.verification_key_file).read_bytes()
        except OSError:
            raise ValueError(f"cannot read verification key {contract.verification_key_file}") from None
        check_verification_key(contract.verification_key_file, key)
        args.append({"type": "bytes", "file": contract.verification_key_file, "value": "0x" + key.hex()})
    return args


def forge_create(contract, chain_id, args, *, compiled):
    # Foundry resolves the source and --out against --root, and FOUNDRY_CONFIG against the working directory.
    source = Path(os.path.relpath(contract.source, contract.project_root))
    out = Path(os.path.relpath(contract.output_dir, contract.project_root))
    argv = [
        "forge", "create", f"{source.as_posix()}:{contract.name}",
        "--root", contract.project_root, "--out", out.as_posix(),
        "--rpc-url", "@rpc_url", "--chain", str(chain_id), "--account", "@deployer_account",
    ]
    if compiled:
        argv.append("--broadcast")
    if args:
        argv.append("--constructor-args")
        argv.extend(f"@address:{arg['ref']}" if arg["type"] == "address" else arg["value"]
                    for arg in args)
    env = {"FOUNDRY_PROFILE": "default"}
    if contract.foundry_config:
        env["FOUNDRY_CONFIG"] = contract.foundry_config
    return {"argv": argv, "env": env}


def make_plan(chain_id, scheme_selection="all", *, root=ROOT, allow_mainnet_dry_run=False):
    network = chain_name(chain_id, allow_mainnet_dry_run)
    schemes = parse_schemes(scheme_selection)
    contracts = []
    for contract in canonical_dag(schemes):
        artifact = None
        if contract.source is None:
            status = "implementation_unavailable"
        elif not (root / contract.source).is_file():
            status = "source_missing"
        else:
            artifact = read_artifact(root, contract)
            status = "artifact_missing" if artifact is None else "compiled"

        # Slots without an implementation record the required ordering for a future release.
        args = constructor_args(root, contract) if contract.source else None
        deploy = None
        if chain_id != 1 and status in {"artifact_missing", "compiled"}:
            deploy = forge_create(contract, chain_id, args, compiled=status == "compiled")
        contracts.append({
            "role": contract.role,
            "contract_name": contract.name,
            "source": contract.source,
            "artifact": contract.artifact,
            "depends_on": list(contract.dependencies),
            "constructor_args": args,
            "status": status,
            "creation_size_bytes": len(artifact[0]) if artifact else None,
            "runtime_size_bytes": len(artifact[1]) if artifact else None,
            "forge_create": deploy,
            "cast_code_argv": ["cast", "code", f"@address:{contract.role}", "--rpc-url", "@rpc_url"],
        })
    return {
        "schema_version": SCHEMA_VERSION,
        "chain_id": chain_id,
        "network": network,
        "read_only": chain_id == 1,
        "schemes": list(schemes),
        "deployer_key_env": "DEPLOYER_KEY_ENV" if chain_id != 1 else None,
        "cast_chain_id_argv": ["cast", "chain-id", "--rpc-url", "@rpc_url"],
        "contracts": contracts,
    }


def write_plan(path, plan):
    # A failed write leaves the previous plan intact.
    temp_path = None
    try:
        with tempfile.NamedTemporaryFile(mode="w", encoding="utf-8", dir=path.parent,
                                         prefix=".deployment-plan-", delete=False) as temp:
            temp_path = Path(temp.name)
            json.dump(plan, temp, indent=2)
            temp.write("\n")
        temp_path.replace(path)
    finally:
        if temp_path is not None:
            temp_path.unlink(missing_ok=True)


def validate_header(document, allow_mainnet_dry_run):
    if not isinstance(document, dict):
        raise TypeError("document must be a JSON object")
    version = document.get("schema_version")
    if type(version) is not int or version != SCHEMA_VERSION:
        raise ValueError(f"schema_version must be {SCHEMA_VERSION}")
    chain_id = document.get("chain_id")
    chain_name(chain_id, allow_mainnet_dry_run)
    return chain_id


def manifest_role_names():
    return {
        **{contract.role: contract.name for contract in canonical_dag(SCHEMES) if contract.name},
        **OPTIONAL_SLH_VERIFIERS,
    }


def validate_manifest(manifest, allow_mainnet_dry_run=False):
    chain_id = validate_header(manifest, allow_mainnet_dry_run)
    entries = manifest.get("contracts")
    if not isinstance(entries, list) or not entries:
        raise ValueError("manifest contracts must be a nonempty array")
    block_number = manifest.get("block_number")
    if "block_number" in manifest and (type(block_number) is not int or block_number < 0):
        raise ValueError("block_number must be a nonnegative integer")
    canonical = {contract.role: contract for contract in canonical_dag(SCHEMES)}
    seen = set()
    for entry in entries:
        contract_role = entry.get("role") if isinstance(entry, dict) else None
        if not isinstance(contract_role, str) or (
            contract_role not in canonical and contract_role not in OPTIONAL_SLH_VERIFIERS
        ):
            raise ValueError("manifest entry has an unknown contract role")
        if contract_role in seen:
            raise ValueError(f"duplicate role {contract_role}")
        dependencies = entry.get("depends_on")
        if contract_role in canonical and dependencies != list(canonical[contract_role].dependencies):
            raise ValueError(f"{contract_role} depends_on does not match the canonical DAG")
        if not isinstance(dependencies, list) or not all(isinstance(dep, str) for dep in dependencies):
            raise ValueError(f"{contract_role} depends_on must list manifest roles")
        if len(set(dependencies)) != len(dependencies):
            raise ValueError(f"{contract_role} has duplicate dependencies")
        for dependency in dependencies:
            if dependency not in seen:
                raise ValueError(f"{contract_role} has unresolved or out-of-order dependency {dependency}")
        address = entry.get("address")
        if address != checksum_address(address) or address == "0x" + "0" * 40:
            raise ValueError(f"{contract_role} address must be nonzero and EIP-55 checksummed")
        codehash = decode_hex(entry.get("codehash"), f"{contract_role} codehash", 32)
        if codehash in {ZERO_CODEHASH, EMPTY_CODEHASH}:
            raise ValueError(f"{contract_role} codehash must represent nonempty bytecode")
        if "runtime_size_bytes" in entry:
            check_runtime_size(entry["runtime_size_bytes"], contract_role)
        seen.add(contract_role)
    return chain_id


class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, request, fp, code, message, headers, new_url):
        return None


def rpc_opener(rpc_url):
    if not isinstance(rpc_url, str) or any(ord(ch) <= 0x20 or ord(ch) == 0x7F for ch in rpc_url):
        raise ValueError("RPC URL must be an HTTP(S) URL without user info")
    try:
        parsed = urlsplit(rpc_url)
        if (parsed.scheme in {"http", "https"} and parsed.hostname
                and parsed.username is None and parsed.password is None):
            return build_opener(NoRedirect())
    except ValueError:
        pass
    raise ValueError("RPC URL must be an HTTP(S) URL without user info")


def rpc_result(opener, rpc_url, method, params):
    body = json.dumps({"jsonrpc": "2.0", "id": 1, "method": method, "params": params}).encode()
    max_response = MAX_RUNTIME_BYTES * 2 + 4096
    try:
        request = Request(rpc_url, data=body, headers={"Content-Type": "application/json"}, method="POST")
        with opener.open(request, timeout=15) as response:
            payload = response.read(max_response + 1)
        if len(payload) > max_response:
            raise ValueError("oversized RPC response")
        parsed = json.loads(payload, object_pairs_hook=json_object, parse_constant=invalid_json_constant)
    except URLError as exc:
        if isinstance(exc, HTTPError) or callable(getattr(exc, "close", None)):
            with suppress(Exception):
                exc.close()
        # Endpoint URLs and server error bodies can include sensitive information.
        raise ValueError(f"{method} returned an unreadable RPC response") from None
    except (OSError, ValueError, http.client.HTTPException, RecursionError):
        # Endpoint URLs and server error bodies can include sensitive information.
        raise ValueError(f"{method} returned an unreadable RPC response") from None
    if (not isinstance(parsed, dict) or parsed.get("jsonrpc") != "2.0"
            or type(parsed.get("id")) is not int or parsed["id"] != 1
            or "error" in parsed or "result" not in parsed):
        raise ValueError(f"{method} failed or returned an invalid RPC response")
    return parsed["result"]


def verify_manifest(manifest, rpc_url=None, *, allow_mainnet_dry_run=False):
    chain_id = validate_manifest(manifest, allow_mainnet_dry_run)
    if rpc_url is None:
        return
    opener = rpc_opener(rpc_url)
    result = rpc_result(opener, rpc_url, "eth_chainId", [])
    if not isinstance(result, str) or re.fullmatch(r"0x(?:0|[1-9a-fA-F][0-9a-fA-F]*)", result) is None:
        raise ValueError("invalid eth_chainId result")
    if int(result, 16) != chain_id:
        raise ValueError("RPC chain ID does not match the manifest")
    block = hex(manifest["block_number"]) if "block_number" in manifest else "latest"
    for entry in manifest["contracts"]:
        contract_role = entry["role"]
        result = rpc_result(opener, rpc_url, "eth_getCode", [entry["address"], block])
        code = decode_hex(result, f"{contract_role} RPC code")
        check_runtime_code(code, contract_role)
        if keccak256(code).hex() != entry["codehash"][2:].lower():
            raise ValueError(f"{contract_role} on-chain codehash mismatch")
        if entry.get("runtime_size_bytes", len(code)) != len(code):
            raise ValueError(f"{contract_role} on-chain runtime size mismatch")


def calldata_gas(data):
    return 16 * len(data) - 12 * data.count(b"\0")


def creation_gas(creation, runtime, args):
    # The dynamic bytes tail follows the ABI head, which has one word per argument.
    gas = calldata_gas(creation)
    tail = b""
    for arg in args:
        if arg["type"] == "address":
            # Pending addresses have 12 zero padding bytes and at most 20 nonzero bytes.
            gas += 12 * 4 + 20 * 16
        elif arg["type"] == "bytes32":
            # The operator supplies this hash later, so assume 32 nonzero bytes.
            gas += 32 * 16
        else:
            data = decode_hex(arg["value"], "verification key")
            gas += calldata_gas((32 * len(args) + len(tail)).to_bytes(32, "big"))
            tail += len(data).to_bytes(32, "big") + data + b"\0" * (-len(data) % 32)
    return 32_000 + 200 * len(runtime) + gas + calldata_gas(tail)


def gas_price_wei(value):
    match = re.fullmatch(r"([0-9]{1,30})(?:\.([0-9]{1,9}))?", value)
    if not match:
        raise ValueError("gas price must be nonnegative decimal gwei with up to 9 fractional places")
    return int(match[1]) * 10**9 + int((match[2] or "").ljust(9, "0"))


def estimate_budget(plan, gas_price_gwei, *, root=ROOT, allow_mainnet_dry_run=False):
    chain_id = validate_header(plan, allow_mainnet_dry_run)
    schemes = plan.get("schemes")
    if not isinstance(schemes, list) or not all(isinstance(scheme, str) for scheme in schemes):
        raise ValueError("invalid plan schemes")
    canonical_schemes = parse_schemes(",".join(schemes))
    if list(canonical_schemes) != schemes:
        raise ValueError("plan schemes must use canonical ordering")
    dag = canonical_dag(canonical_schemes)
    entries = plan.get("contracts")
    if (not isinstance(entries, list) or len(entries) != len(dag)
            or any(not isinstance(entry, dict) or entry.get("role") != contract.role
                   or entry.get("depends_on") != list(contract.dependencies)
                   or entry.get("artifact") != contract.artifact
                   for entry, contract in zip(entries, dag))):
        raise ValueError("plan contracts must match the canonical deployment order and artifact paths")

    price = gas_price_wei(gas_price_gwei)
    costs = []
    unavailable_roles = []
    missing_artifacts = []
    for contract in dag:
        if contract.artifact is None:
            unavailable_roles.append(contract.role)
            continue
        artifact = read_artifact(root, contract)
        if artifact is None:
            missing_artifacts.append(contract.role)
            continue
        args = constructor_args(root, contract)
        costs.append({"role": contract.role, "gas": creation_gas(*artifact, args)})
    total = sum(entry["gas"] for entry in costs)
    eth, fraction = divmod(total * price, 10**18)
    return {
        "chain_id": chain_id,
        "complete": not (missing_artifacts or unavailable_roles),
        "estimated_gas": total if costs else None,
        "estimated_eth": f"{eth}.{fraction:018d}" if costs else None,
        "gas_price_wei": price,
        "contracts": costs,
        "missing_artifacts": missing_artifacts,
        "unavailable_roles": unavailable_roles,
    }


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--allow-mainnet-dry-run", action="store_true", help="permit read-only chain 1 inspection")
    commands = parser.add_subparsers(dest="command", required=True)
    plan_parser = commands.add_parser("plan", help="write the ordered deployment plan")
    plan_parser.add_argument("--chain-id", type=int, required=True)
    plan_parser.add_argument("--schemes", default="all")
    plan_parser.add_argument("--out", type=Path, required=True)
    verify_parser = commands.add_parser("verify-manifest", help="validate a manifest and optionally its on-chain code")
    verify_parser.add_argument("--manifest", type=Path, required=True)
    verify_parser.add_argument("--rpc-url")
    budget_parser = commands.add_parser("estimate-budget", help="estimate deployment cost for compiled artifacts")
    budget_parser.add_argument("--plan", type=Path, required=True)
    budget_parser.add_argument("--gas-price-gwei", required=True)
    for command in (plan_parser, verify_parser, budget_parser):
        command.add_argument("--allow-mainnet-dry-run", action="store_true", default=argparse.SUPPRESS)
    args = parser.parse_args(argv)
    options = {"allow_mainnet_dry_run": args.allow_mainnet_dry_run}
    try:
        if args.command == "plan":
            plan = make_plan(args.chain_id, args.schemes, root=ROOT, **options)
            write_plan(args.out, plan)
        elif args.command == "verify-manifest":
            manifest = read_json(args.manifest, "manifest")
            verify_manifest(manifest, args.rpc_url, **options)
            mode = "schema and on-chain code" if args.rpc_url is not None else "offline schema"
            print(f"Verified {len(manifest['contracts'])} contracts on chain {manifest['chain_id']} ({mode}).")
        else:
            plan = read_json(args.plan, "plan")
            print(json.dumps(estimate_budget(plan, args.gas_price_gwei, root=ROOT, **options), indent=2))
    except (OSError, TypeError, ValueError) as error:
        print(f"error: {error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
