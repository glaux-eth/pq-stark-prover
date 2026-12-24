#!/usr/bin/env python3
"""Generate --local-build-manifest runtime pins from a local anvil replay.

Constructor immutables (SELF, dependency addresses, EXTCODEHASH pins) are part
of the deployed runtime, so a pin must come from an instantiated deployment at
the same CREATE addresses as the intended one. Run from the repository root:

  1. plan-replay writes the ordered anvil commands for a plan, sender and nonce.
  2. The operator runs them against a local anvil.
  3. collect-local reads the runtimes back and writes the pin manifest.

This tool never takes a private key, runs no subprocess, and only connects to
loopback RPC URLs. A loopback URL that forwards to a remote node is not
detected, so point it at a fresh, unforked anvil.
"""

import argparse
import json
import os
import re
import shlex
import stat
import sys
import tempfile
from pathlib import Path
from urllib.parse import urlsplit
from urllib.request import ProxyHandler, build_opener

if __package__:
    from . import deploy_v1_testnet_verifiers as deploy
else:
    import deploy_v1_testnet_verifiers as deploy

ROOT = deploy.ROOT
DEFAULT_RPC_URL = "http://127.0.0.1:8545"
# localhost is rewritten so that name resolution cannot redirect the request.
LOOPBACK_HOSTS = {"127.0.0.1": "127.0.0.1", "localhost": "127.0.0.1", "::1": "[::1]"}
MAX_NONCE = 2**64 - 1  # EIP-2681
MAX_INPUT_BYTES = 4 * 1024 * 1024
DEPLOYABLE = ("compiled", "artifact_missing")
REPLAY_BALANCE = hex(1000 * 10**18)


def require(condition, message):
    if not condition:
        raise ValueError(message)


def rlp_string(data):
    """RLP-encode a byte string shorter than 56 bytes."""
    if len(data) == 1 and data[0] < 0x80:
        return data
    return bytes((0x80 + len(data),)) + data


def create_address(sender, nonce):
    """Return the checksummed CREATE address for sender at nonce."""
    raw = deploy.decode_hex(sender, "sender", 20)
    require(type(nonce) is int and 0 <= nonce < MAX_NONCE, "nonce must be an integer in the EIP-2681 range")
    payload = rlp_string(raw) + rlp_string(nonce.to_bytes((nonce.bit_length() + 7) // 8, "big"))
    digest = deploy.keccak256(bytes((0xC0 + len(payload),)) + payload)
    return deploy.checksum_address("0x" + digest[12:].hex())


def check_sender(value):
    raw = deploy.decode_hex(value, "sender", 20)
    require(any(raw), "sender must not be the zero address")
    checksummed = deploy.checksum_address(value)
    require(value[2:] in (value[2:].lower(), value[2:].upper()) or value == checksummed,
            "sender has an invalid EIP-55 checksum")
    return checksummed


def loopback_url(value):
    """Return a normalized loopback HTTP URL or fail. The input is never echoed."""
    message = "RPC URL must be plain http:// on 127.0.0.1, localhost or [::1]"
    require(isinstance(value, str) and value.isascii() and "\\" not in value
            and not any(ord(ch) <= 0x20 or ord(ch) == 0x7F for ch in value), message)
    try:
        parsed = urlsplit(value)
        host, port = parsed.hostname, parsed.port
    except ValueError:
        raise ValueError(message) from None
    require(parsed.scheme == "http" and parsed.username is None and parsed.password is None
            and host in LOOPBACK_HOSTS and port != 0 and parsed.path in ("", "/")
            and "?" not in value and "#" not in value, message)
    return f"http://{LOOPBACK_HOSTS[host]}" + ("" if port is None else f":{port}")


def loopback_opener():
    # An environment proxy would carry a loopback request to another machine.
    return build_opener(ProxyHandler({}), deploy.NoRedirect())


def load_plan(plan, root):
    """Check a deployment plan against this tree and return (chain_id, rows)."""
    chain_id = deploy.validate_header(plan, False)
    schemes = plan.get("schemes")
    require(isinstance(schemes, list) and all(isinstance(item, str) for item in schemes),
            "invalid plan schemes")
    require(list(deploy.parse_schemes(",".join(schemes))) == schemes,
            "plan schemes must use canonical ordering")
    dag = deploy.canonical_dag(tuple(schemes))
    entries = plan.get("contracts")
    require(isinstance(entries, list) and len(entries) == len(dag)
            and all(isinstance(entry, dict) and entry.get("role") == contract.role
                    and entry.get("depends_on") == list(contract.dependencies)
                    and entry.get("contract_name") == contract.name
                    and entry.get("source") == contract.source
                    for entry, contract in zip(entries, dag)),
            "plan contracts must match the canonical deployment order, names and sources")
    unavailable = [contract.role for entry, contract in zip(entries, dag)
                   if contract.source is None or entry.get("status") not in DEPLOYABLE
                   or not (root / contract.source).is_file()]
    require(not unavailable,
            "plan has roles that cannot be built locally (stage their sources and regenerate the plan): "
            + ", ".join(unavailable))

    rows = []
    for entry, contract in zip(entries, dag):
        args = deploy.constructor_args(root, contract)
        require(entry.get("constructor_args") == args,
                f"{contract.role} constructor_args do not match this tree")
        size = None
        if entry["status"] == "compiled":
            size = entry.get("runtime_size_bytes")
            deploy.check_runtime_size(size, contract.role)
        rows.append((contract, args, size))
    return chain_id, rows


def predict(rows, sender, start_nonce):
    """Map each planned role to its CREATE address, one nonce per deployment."""
    return {contract.role: create_address(sender, start_nonce + offset)
            for offset, (contract, _, _) in enumerate(rows)}


def plan_replay(plan, sender, start_nonce, rpc_url=DEFAULT_RPC_URL, *, domain_hash=None, root=ROOT):
    url = loopback_url(rpc_url)
    sender = check_sender(sender)
    require(type(start_nonce) is int and start_nonce >= 0, "start nonce must be a nonnegative integer")
    chain_id, rows = load_plan(plan, root)
    needs_domain = any(contract.domain_hash for contract, _, _ in rows)
    if needs_domain:
        require(domain_hash is not None, "this plan requires --calendar-domain-hash (use the live value)")
        deploy.decode_hex(domain_hash, "calendar domain hash", 32)
    else:
        require(domain_hash is None, "this plan takes no --calendar-domain-hash")

    addresses = predict(rows, sender, start_nonce)
    substitutions = {"@rpc_url": url, **{f"@address:{role}": address for role, address in addresses.items()}}
    if needs_domain:
        substitutions[deploy.CALENDAR_DOMAIN] = domain_hash

    steps = []
    for offset, (contract, args, _) in enumerate(rows):
        # Commands are rebuilt from the canonical DAG; argv stored in the plan is never used.
        command = deploy.forge_create(contract, chain_id, args, compiled=True)
        argv = command["argv"]
        account = argv.index("--account")
        argv[account:account + 2] = ["--unlocked", "--from", sender]
        argv = [substitutions.get(arg, arg) for arg in argv]
        require(not any(arg.startswith("@") for arg in argv), f"{contract.role} has an unresolved placeholder")
        nonce = start_nonce + offset
        steps.append({
            "role": contract.role,
            "nonce": nonce,
            "address": addresses[contract.role],
            "argv": argv,
            "env": command["env"],
            "cast_compute_address_argv": ["cast", "compute-address", sender, "--nonce", str(nonce)],
        })

    parsed = urlsplit(url)
    rpc = ["--rpc-url", url]
    return {
        "schema_version": deploy.SCHEMA_VERSION,
        "mode": "plan-replay",
        "chain_id": chain_id,
        "sender": sender,
        "start_nonce": start_nonce,
        "anvil_argv": ["anvil", "--chain-id", str(chain_id), "--host", parsed.hostname,
                       "--port", str(parsed.port or 80)],
        "chain_id_argv": ["cast", "chain-id", *rpc],
        "setup": [
            ["cast", "rpc", "anvil_impersonateAccount", sender, *rpc],
            ["cast", "rpc", "anvil_setBalance", sender, REPLAY_BALANCE, *rpc],
            ["cast", "rpc", "anvil_setNonce", sender, hex(start_nonce), *rpc],
        ],
        "steps": steps,
    }


def render_shell(replay):
    lines = [
        "#!/bin/sh",
        "# Run from the repository root while this is running in another terminal:",
        "#   " + shlex.join(replay["anvil_argv"]),
        "set -eu",
        f'test "$({shlex.join(replay["chain_id_argv"])})" = {replay["chain_id"]}',
    ]
    lines.extend(shlex.join(argv) for argv in replay["setup"])
    for step in replay["steps"]:
        env = [f"{key}={value}" for key, value in step["env"].items()]
        lines.append(f"# {step['role']} -> {step['address']}")
        lines.append(shlex.join(["env", *env, *step["argv"]]))
    return "\n".join(lines) + "\n"


def rpc_quantity(opener, url, method):
    result = deploy.rpc_result(opener, url, method, [])
    require(isinstance(result, str) and re.fullmatch(r"0x(?:0|[1-9a-fA-F][0-9a-fA-F]*)", result),
            f"invalid {method} result")
    return int(result, 16)


def collect_local(plan, sender, start_nonce, rpc_url=DEFAULT_RPC_URL, *, root=ROOT):
    url = loopback_url(rpc_url)
    sender = check_sender(sender)
    require(type(start_nonce) is int and start_nonce >= 0, "start nonce must be a nonnegative integer")
    chain_id, rows = load_plan(plan, root)
    addresses = predict(rows, sender, start_nonce)

    opener = loopback_opener()
    require(rpc_quantity(opener, url, "eth_chainId") == chain_id,
            "local RPC chain ID does not match the plan (start anvil with --chain-id)")
    block_number = rpc_quantity(opener, url, "eth_blockNumber")
    contracts = []
    for contract, _, expected_size in rows:
        address = addresses[contract.role]
        result = deploy.rpc_result(opener, url, "eth_getCode", [address, hex(block_number)])
        code = deploy.decode_hex(result, f"{contract.role} RPC code")
        deploy.check_runtime_code(code, contract.role)
        # Immutables never change the runtime length, so a difference means another build or contract.
        require(expected_size is None or len(code) == expected_size,
                f"{contract.role} runtime size differs from the compiled artifact in the plan")
        contracts.append({
            "role": contract.role,
            "contract_name": contract.name,
            "address": address,
            "codehash": "0x" + deploy.keccak256(code).hex(),
            "depends_on": list(contract.dependencies),
            "runtime_size_bytes": len(code),
        })
    manifest = {
        "schema_version": deploy.SCHEMA_VERSION,
        "chain_id": chain_id,
        "block_number": block_number,
        "contracts": contracts,
    }
    deploy.validate_manifest(manifest)
    return manifest


def check_against_live(live, chain_id, rows):
    """Compare local rows with a saved live manifest. No network access."""
    require(deploy.validate_manifest(live) == chain_id, "live manifest chain ID does not match the plan")
    observed = {entry["role"]: entry for entry in live["contracts"]}
    local = {row["role"]: row for row in rows}
    problems = [f"{role}: missing from the live manifest" for role in local if role not in observed]
    problems.extend(f"{role}: not in the plan" for role in observed if role not in local)
    for role, row in local.items():
        other = observed.get(role)
        if other is None:
            continue
        if other["address"] != row["address"]:
            problems.append(f"{role}: address differs (check --sender and --start-nonce)")
        elif "codehash" in row and other["codehash"].lower() != row["codehash"]:
            problems.append(f"{role}: runtime codehash differs")
        elif "runtime_size_bytes" in row and other.get(
                "runtime_size_bytes", row["runtime_size_bytes"]) != row["runtime_size_bytes"]:
            problems.append(f"{role}: runtime size differs")
    require(not problems, "live manifest mismatch:\n  " + "\n  ".join(problems))


def safe_path(value, label):
    """Return an absolute path with no '..', .env component or symlink."""
    text = os.fspath(value)
    require(text and "\0" not in text and not text.endswith("/") and ".." not in text.split("/"),
            f"unsafe {label} path")
    path = Path(os.path.abspath(text))
    require(not any(part.lower().startswith(".env") for part in path.parts),
            f"{label} path must not name an environment file")
    current = Path(path.anchor)
    for part in path.parts[1:]:
        current /= part
        try:
            info = os.lstat(current)
        except FileNotFoundError:
            break
        # macOS ships root-owned links such as /tmp and /var directly under /.
        system_link = current.parent == Path(path.anchor) and info.st_uid == 0
        require(not stat.S_ISLNK(info.st_mode) or system_link, f"{label} path must not contain a symlink")
    return path


def read_input(value, label):
    path = safe_path(value, label)
    # O_NONBLOCK keeps a FIFO from blocking before the file type is checked.
    descriptor = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    try:
        # Checked on the descriptor first: fdopen raises its own error for a directory.
        info = os.fstat(descriptor)
        require(stat.S_ISREG(info.st_mode) and info.st_nlink == 1, f"{label} must be a regular unlinked file")
        with os.fdopen(descriptor, "rb", closefd=False) as stream:
            raw = stream.read(MAX_INPUT_BYTES + 1)
    finally:
        os.close(descriptor)
    require(len(raw) <= MAX_INPUT_BYTES, f"{label} exceeds the size limit")
    try:
        document = json.loads(raw.decode("utf-8"), object_pairs_hook=deploy.json_object,
                              parse_constant=deploy.invalid_json_constant)
    except (ValueError, RecursionError):
        raise ValueError(f"cannot read {label} as strict JSON with unique keys") from None
    return document, path


def write_output(value, payload, *, force=False, inputs=()):
    path = safe_path(value, "output")
    if os.path.lexists(path):
        require(not any(os.path.samefile(path, source) for source in inputs),
                "output must not replace an input")
        require(force, "output already exists (pass --force to replace it)")
        require(stat.S_ISREG(os.lstat(path).st_mode), "output must be a regular file")
    temp_path = None
    try:
        with tempfile.NamedTemporaryFile(mode="w", encoding="utf-8", dir=path.parent,
                                         prefix=".local-pins-", delete=False) as temp:
            temp_path = Path(temp.name)
            temp.write(payload)
        temp_path.chmod(0o644)
        if force:
            temp_path.replace(path)
        else:
            # Unlike rename, link fails if the target appeared in the meantime.
            os.link(temp_path, path)
    finally:
        if temp_path is not None:
            temp_path.unlink(missing_ok=True)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    commands = parser.add_subparsers(dest="command", required=True)
    replay_parser = commands.add_parser("plan-replay", allow_abbrev=False,
                                        help="write the ordered local anvil deployment commands")
    collect_parser = commands.add_parser("collect-local", allow_abbrev=False,
                                         help="read local anvil runtimes into a pin manifest")
    for command in (replay_parser, collect_parser):
        command.add_argument("--plan", required=True, help="plan JSON from deploy_v1_testnet_verifiers.py")
        command.add_argument("--sender", required=True, help="public address of the intended deployer")
        command.add_argument("--start-nonce", type=int, required=True, help="deployer nonce of the first role")
        command.add_argument("--rpc-url", default=DEFAULT_RPC_URL, help="loopback anvil URL")
        command.add_argument("--check-against-live", metavar="MANIFEST", help="saved live manifest to compare")
        command.add_argument("--out", required=True)
        command.add_argument("--force", action="store_true", help="replace an existing output file")
    replay_parser.add_argument("--calendar-domain-hash", help="bytes32 used by the live Calendar-SHRINCS verifier")
    replay_parser.add_argument("--format", choices=("json", "sh"), default="json")
    args = parser.parse_args(argv)
    try:
        plan, plan_path = read_input(args.plan, "plan")
        inputs = [plan_path]
        live = None
        if args.check_against_live is not None:
            live, live_path = read_input(args.check_against_live, "live manifest")
            inputs.append(live_path)
        if args.command == "plan-replay":
            document = plan_replay(plan, args.sender, args.start_nonce, args.rpc_url,
                                   domain_hash=args.calendar_domain_hash, root=ROOT)
            rows = document["steps"]
        else:
            document = collect_local(plan, args.sender, args.start_nonce, args.rpc_url, root=ROOT)
            rows = document["contracts"]
        if live is not None:
            check_against_live(live, document["chain_id"], rows)
        if args.command == "plan-replay" and args.format == "sh":
            payload = render_shell(document)
        else:
            payload = json.dumps(document, indent=2) + "\n"
        write_output(args.out, payload, force=args.force, inputs=inputs)
    except (OSError, TypeError, ValueError) as error:
        print(f"error: {error}", file=sys.stderr)
        return 1
    print(f"Wrote {len(rows)} contracts on chain {document['chain_id']} ({args.command}).")
    return 0


if __name__ == "__main__":
    sys.exit(main())
