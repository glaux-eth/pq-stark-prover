#!/usr/bin/env python3
"""Check an address's testnet funding against v1 deployment and verification budgets."""

import argparse
import base64
import http.client
import json
import os
import re
import stat
import sys
from contextlib import suppress
from decimal import Decimal
from ipaddress import IPv6Address, ip_address
from pathlib import Path
from urllib.error import HTTPError, URLError
from urllib.parse import unquote_to_bytes, urlsplit
from urllib.request import ProxyHandler, Request, build_opener

import deploy_v1_testnet_verifiers as deploy

CHAINS = {chain: name for chain, name in deploy.CHAINS.items() if chain != 1}
SCOPES = ("deploy-only", "direct-only", "full")
WEI_PER_ETH = 10**18
MAX_INITCODE_BYTES = 49_152
MAX_RPC_BYTES = 16_384
MAX_FILE_BYTES = 16 * 1024 * 1024
MAX_UINT256 = 2**256 - 1
INTRINSIC_GAS = 21_000
CREATE_GAS = 32_000
L1_HEADROOM_NOTE = (
    "On rollups the multiplier's extra wei is shared headroom for L1 data fees and other fee "
    "variation. L1 data fees are unpriced."
)

# Runtime sizes from docs/pq-signature-comparison.md sections 2 and 3.
# The unlisted SLH direct adapter uses the EIP-170 limit. Rows follow SCHEME_GRAPH order.
RUNTIME_BYTES = dict(zip(deploy.SCHEMES, (
    (2_058, deploy.MAX_RUNTIME_BYTES, 15_466, 17_083, 2_291),
    (5_692, 3_421, 17_564, 13_756, 1_204),
    (9_419, 3_546, 15_466, 16_026, 2_187),
    (12_860, 3_598, 17_878, 15_652, 1_204),
    (4_168, 3_955, 17_805, 14_314, 1_254),
    (5_358, 3_470, 14_271, 18_476, 1_690),
)))


def verification_tx_gas(execution, calldata_bytes):
    """Price all bytes as nonzero for fixtures with only execution gas reported."""
    return INTRINSIC_GAS + max(execution + 16 * calldata_bytes, 40 * calldata_bytes)


# One ERC-8569 transaction per documented direct k=1 and k=2 fixture, including
# both Calendar modes. Calendar and XMSS use the documented rounded execution figures.
DIRECT_TX_GAS = dict(zip(deploy.SCHEMES, (
    (1_014_645, 1_928_602),
    (310_440, 592_040),
    (884_988, 1_789_082),
    (6_183_972, 12_280_566),
    (verification_tx_gas(114_000, 2_756), verification_tx_gas(218_000, 5_284),
     verification_tx_gas(223_000, 7_332), verification_tx_gas(437_000, 14_436)),
    (verification_tx_gas(7_470_000, 3_012), verification_tx_gas(14_970_000, 5_828)),
)))
# One C16 ERC-8569 fixture per scheme, plus one shared Compact Merge Tree C16
# verification. SLH's C16 total is from quorum/examples/single-l2-erc8569/README.md.
L2_TX_GAS = dict(zip(deploy.SCHEMES, (
    8_449_227, 10_042_734, 8_460_000, 10_145_548, 10_088_374, 14_081_224,
)))
MERGE_TX_GAS = 12_010_089


class CheckError(ValueError):
    """A CLI error whose message is safe to show to the operator."""


class ArgumentParser(argparse.ArgumentParser):
    def error(self, message):
        # argparse's default diagnostics echo invalid values and unrecognized arguments.
        super().error("invalid arguments (see --help)")


def public_address(value):
    if not re.fullmatch(r"0x[0-9a-fA-F]{40}", value):
        raise CheckError("--address must be a public 0x-prefixed 20-byte EVM address")
    body = value[2:]
    lower = body.lower()
    if lower == "0" * 40:
        raise CheckError("--address must be a nonzero 20-byte EVM address")
    if body != lower and body != body.upper() and value != deploy.checksum_address(value):
        raise CheckError("--address has an invalid EIP-55 checksum")
    return "0x" + lower


def supported_chain(value):
    if value == "1":
        raise CheckError("Ethereum Mainnet is refused")
    if value not in {str(chain) for chain in CHAINS}:
        raise CheckError("chain must be a supported Sepolia chain ID")
    return int(value)


def chain_values(items, option):
    values = {}
    for item in items:
        chain, separator, value = item.partition("=")
        if not separator or not value:
            raise CheckError(f"{option} needs CHAIN_ID=VALUE")
        chain = supported_chain(chain)
        if chain in values:
            raise CheckError(f"duplicate {option} for chain {chain}")
        values[chain] = value
    return values


def scaled_wei(value, places, label):
    match = re.fullmatch(rf"([0-9]{{1,78}})(?:\.([0-9]{{1,{places}}}))?", value)
    if match:
        wei = int(match[1]) * 10**places + int((match[2] or "").ljust(places, "0"))
        if wei <= MAX_UINT256:
            return wei
    raise CheckError(f"{label} must be a nonnegative decimal with at most "
                     f"{places} fractional digits and fit in uint256 wei")


def safety_multiplier(value):
    if len(value) <= 100 and re.fullmatch(r"[+-]?(?:[0-9]+\.?[0-9]*|\.[0-9]+)(?:[eE][+-]?[0-9]+)?", value):
        try:
            multiplier = Decimal(value)
        except ArithmeticError:
            pass
        else:
            if 1 <= multiplier <= 10:
                return multiplier
    raise CheckError("safety multiplier must be finite and between 1.0 and 10.0")


def read_regular(path, limit, label):
    """Open each component without following links, including during concurrent replacement."""
    if any(part == ".." or part.lower().startswith(".env") for part in path.parts):
        raise CheckError(f"unsafe {label} path")
    directory = None
    try:
        dir_flags = getattr(os, "O_SEARCH", getattr(os, "O_PATH", os.O_RDONLY)) | os.O_DIRECTORY | os.O_NOFOLLOW
        directory = os.open(path.anchor or ".", dir_flags)
        parts = path.parts[1:] if path.anchor else path.parts
        if not parts:
            raise CheckError(f"{label} must be a regular file")
        for part in parts[:-1]:
            child = os.open(part, dir_flags, dir_fd=directory)
            os.close(directory)
            directory = child
        fd = os.open(parts[-1], os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=directory)
        try:
            if not stat.S_ISREG(os.fstat(fd).st_mode):
                raise CheckError(f"{label} must be a regular file")
            with os.fdopen(fd, "rb", closefd=False) as stream:
                data = stream.read(limit + 1)
        finally:
            os.close(fd)
    except CheckError:
        raise
    except (OSError, ValueError):
        raise CheckError(f"cannot safely read {label}") from None
    finally:
        if directory is not None:
            os.close(directory)
    if len(data) > limit:
        raise CheckError(f"{label} exceeds the size limit")
    return data


def strict_json(data):
    return json.loads(data, object_pairs_hook=deploy.json_object,
                      parse_constant=deploy.invalid_json_constant)


def load_plan(path, chains):
    data = read_regular(path, MAX_FILE_BYTES, "deployment plan")
    try:
        plan = strict_json(data)
        chain = deploy.validate_header(plan, allow_mainnet_dry_run=False)
        schemes = plan.get("schemes")
        if not isinstance(schemes, list) or list(deploy.parse_schemes(",".join(schemes))) != schemes:
            raise ValueError
        dag = deploy.canonical_dag(schemes)
        entries = plan.get("contracts")
        if (not isinstance(entries, list) or len(entries) != len(dag)
                or any(not isinstance(entry, dict) or entry.get("role") != contract.role
                       or entry.get("depends_on") != list(contract.dependencies)
                       or entry.get("artifact") != contract.artifact
                       for entry, contract in zip(entries, dag))):
            raise ValueError
    except (TypeError, ValueError, RecursionError):
        raise CheckError("invalid testnet deployment plan or noncanonical DAG") from None
    if chain not in chains:
        raise CheckError("deployment plan chain must be among the requested testnets")
    return chain, schemes, dag


def creation_tx_gas(static_gas, calldata_gas, initcode_bytes):
    """Add transaction base, initcode metering and the EIP-7623 floor."""
    metering = 2 * ((initcode_bytes + 31) // 32)
    return INTRINSIC_GAS + max(static_gas + metering, 10 * (calldata_gas // 4))


def artifact_deployment_gas(contract):
    label = f"{contract.role} artifact"
    if contract.artifact is None:
        raise CheckError(f"missing canonical artifact for {contract.role}")
    data = read_regular(deploy.ROOT / contract.artifact, MAX_FILE_BYTES, label)
    try:
        artifact = strict_json(data)
        creation = deploy.decode_hex(artifact["bytecode"]["object"], "creation bytecode")
        runtime = deploy.decode_hex(artifact["deployedBytecode"]["object"], "runtime bytecode")
        deploy.check_runtime_code(runtime, "deployed bytecode")
        if not creation:
            raise ValueError
        args = [{"type": "address"} for _ in contract.dependencies]
        if contract.domain_hash:
            args.append({"type": "bytes32"})
        initcode_bytes = len(creation) + 32 * len(args)
        if contract.verification_key_file:
            key = read_regular(deploy.ROOT / contract.verification_key_file, 192, "verification key")
            deploy.check_verification_key(contract.verification_key_file, key)
            args.append({"type": "bytes", "value": "0x" + key.hex()})
            initcode_bytes += 64 + ((len(key) + 31) // 32) * 32
        if initcode_bytes > MAX_INITCODE_BYTES:
            raise ValueError
        static_gas = deploy.creation_gas(creation, runtime, args)
    except CheckError:
        raise
    except (KeyError, TypeError, ValueError, RecursionError):
        raise CheckError(f"invalid {label} or constructor inputs") from None
    calldata_gas = static_gas - CREATE_GAS - 200 * len(runtime)
    return creation_tx_gas(static_gas, calldata_gas, initcode_bytes)


def modeled_deployment_gas(contract):
    if contract.role == deploy.MERGE_AIR:
        runtime_bytes = 15_794
    elif contract.role == deploy.MERGE_VERIFIER:
        runtime_bytes = 14_784
    else:
        scheme, component = contract.role.split(".")
        runtime_bytes = RUNTIME_BYTES[scheme][tuple(deploy.SCHEME_GRAPH).index(component)]
    # Without creation artifacts, price the initcode limit as all nonzero.
    calldata_gas = 16 * MAX_INITCODE_BYTES
    return creation_tx_gas(CREATE_GAS + 200 * runtime_bytes + calldata_gas,
                           calldata_gas, MAX_INITCODE_BYTES)


def gas_budget(scope, schemes, dag, deployment_gas):
    contracts = dag
    if scope == "direct-only":
        direct_roles = {deploy.role(scheme, component) for scheme in schemes
                        for component in (deploy.DIRECT_VERIFIER, deploy.DIRECT_ADAPTER)}
        contracts = [contract for contract in dag if contract.role in direct_roles]
    creation = sum(deployment_gas(contract) for contract in contracts)
    verification = 0
    if scope != "deploy-only":
        verification = sum(sum(DIRECT_TX_GAS[scheme]) for scheme in schemes)
    if scope == "full":
        verification += sum(L2_TX_GAS[scheme] for scheme in schemes) + MERGE_TX_GAS
    return creation, verification


def is_loopback(hostname):
    if hostname == "localhost":
        return True
    try:
        address = ip_address(hostname)
    except ValueError:
        return False
    if isinstance(address, IPv6Address):
        address = address.ipv4_mapped or address
    return address.is_loopback


def rpc_endpoint(env_name, allow_keyed):
    if (not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]{0,127}", env_name)
            or re.fullmatch(r"[0-9a-fA-F]{64}", env_name)
            or re.search(r"PRIVATE_?KEY|DEPLOYER_?KEY|MNEMONIC|PASSWORD|SECRET|API_?KEY|TOKEN|SEED",
                         env_name, re.IGNORECASE)):
        raise CheckError("--rpc-env needs an RPC URL environment variable name")
    url = os.environ.get(env_name, "")
    if not url:
        raise CheckError("RPC URL environment variable is unset or empty")
    if not re.fullmatch(r"[!-~]{1,2048}", url) or "\\" in url or "#" in url:
        raise CheckError("invalid HTTP(S) RPC URL")
    try:
        parts = urlsplit(url)
        if parts.netloc.count("@") > 1:
            raise ValueError
        authority = parts.netloc.rsplit("@", 1)[-1]
        if (parts.scheme not in {"http", "https"} or not parts.hostname
                or not re.fullmatch(r"(?:[a-zA-Z0-9._-]+|\[[0-9a-fA-F:.]+\])(?::[0-9]+)?", authority)
                or parts.port == 0):
            raise ValueError
    except ValueError:
        raise CheckError("invalid HTTP(S) RPC URL") from None
    keyed_host = any(
        re.fullmatch(r"[0-9a-fA-F]{16,}|sk-[0-9a-zA-Z-]+", label)
        for label in parts.hostname.split(".")
    )
    is_keyed = "@" in parts.netloc or "?" in url or parts.path not in ("", "/") or keyed_host
    if is_keyed and not allow_keyed:
        raise CheckError("RPC URL contains credentials, a keyed host, a query, or a non-root path. "
                         "Use --allow-keyed-rpc to opt in.")
    if is_keyed and parts.scheme != "https" and not is_loopback(parts.hostname):
        raise CheckError("remote keyed RPC URLs require HTTPS")
    headers = {"Content-Type": "application/json", "Accept": "application/json"}
    if parts.username is not None:
        username = unquote_to_bytes(parts.username)
        password = unquote_to_bytes(parts.password or "")
        if not username or b":" in username or any(c < 32 or c == 127 for c in username + password):
            raise CheckError("invalid RPC URL credentials")
        credentials = base64.b64encode(username + b":" + password).decode("ascii")
        headers["Authorization"] = f"Basic {credentials}"
    return parts._replace(netloc=authority).geturl(), headers


def rpc_quantity(opener, endpoint, chain, method, params):
    url, headers = endpoint
    payload = {"jsonrpc": "2.0", "id": 1, "method": method, "params": params}
    try:
        request = Request(url, json.dumps(payload).encode("ascii"), headers, method="POST")
        with opener.open(request, timeout=15) as response:
            if response.status != 200:
                raise ValueError
            body = response.read(MAX_RPC_BYTES + 1)
        if len(body) > MAX_RPC_BYTES:
            raise ValueError
        answer = strict_json(body)
        if (not isinstance(answer, dict) or answer.get("jsonrpc") != "2.0"
                or type(answer.get("id")) is not int or answer["id"] != 1 or "error" in answer):
            raise ValueError
        result = answer.get("result")
        if not isinstance(result, str) or not re.fullmatch(r"0x(?:0|[1-9a-fA-F][0-9a-fA-F]{0,63})", result):
            raise ValueError
        return int(result, 16)
    except URLError as error:
        if isinstance(error, HTTPError) or callable(getattr(error, "close", None)):
            with suppress(Exception):
                error.close()
    except (OSError, http.client.HTTPException, ValueError, RecursionError):
        pass
    raise CheckError(f"chain {chain}: {method} failed or returned an invalid RPC response") from None


def live_values(endpoints, address):
    opener = build_opener(ProxyHandler({}), deploy.NoRedirect())
    values = {}
    for chain, endpoint in endpoints.items():
        remote = rpc_quantity(opener, endpoint, chain, "eth_chainId", [])
        if remote == 1:
            raise CheckError(f"chain {chain}: RPC points to Ethereum Mainnet, which is refused")
        if remote != chain:
            raise CheckError(f"chain {chain}: RPC eth_chainId does not match the requested testnet")
        balance = rpc_quantity(opener, endpoint, chain, "eth_getBalance", [address, "latest"])
        gas_price = rpc_quantity(opener, endpoint, chain, "eth_gasPrice", [])
        if gas_price == 0:
            raise CheckError(f"chain {chain}: eth_gasPrice returned zero")
        values[chain] = gas_price, balance
    return values


def eth_text(wei):
    whole, fractional = divmod(wei, WEI_PER_ETH)
    return f"{whole}.{fractional:018d}"


def chain_report(chain, budget, gas_price, balance, multiplier, from_plan):
    deployment, verification = budget
    total = deployment + verification
    base = total * gas_price
    numerator, denominator = multiplier.as_integer_ratio()
    required = (base * numerator + denominator - 1) // denominator
    deficit = max(0, required - balance)
    l1_headroom = None if chain == 11155111 else required - base
    return {
        "chain_id": chain,
        "network": CHAINS[chain],
        "deployment_gas_source": "plan-artifacts" if from_plan else "runtime-size-model",
        "deployment_gas": deployment,
        "verification_gas": verification,
        "total_gas": total,
        "gas_price_wei": gas_price,
        "required_wei": required,
        "required_eth": eth_text(required),
        "balance_wei": balance,
        "balance_eth": eth_text(balance),
        "deficit_wei": deficit,
        "deficit_eth": eth_text(deficit),
        "l1_data_fee_headroom_wei": l1_headroom,
        "l1_data_fee_headroom_eth": None if l1_headroom is None else eth_text(l1_headroom),
        "status": "INSUFFICIENT_FUNDS" if deficit else "READY",
    }


def render_markdown(report):
    lines = [
        f"# Testnet funding preflight for {report['address']}",
        "",
        f"Scope {report['scope']} · {report['mode']} · multiplier {report['safety_multiplier']}×",
        "",
        (
            "| Network | Chain ID | Deployment gas source | Deploy gas | Verify gas | Total gas | "
            "Price (wei/gas) | Required ETH | Balance ETH | Deficit ETH | L1 data-fee headroom (ETH) | Status |"
        ),
        "| --- | ---: | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | --- |",
    ]
    for row in report["chains"]:
        cells = [row[key] for key in (
            "network", "chain_id", "deployment_gas_source", "deployment_gas", "verification_gas",
            "total_gas", "gas_price_wei", "required_eth", "balance_eth", "deficit_eth",
        )]
        cells.extend((row["l1_data_fee_headroom_eth"] or "—", row["status"]))
        lines.append("| " + " | ".join(map(str, cells)) + " |")
    if report["l1_data_fee_note"]:
        lines.extend(("", report["l1_data_fee_note"]))
    return "\n".join(lines)


def run(args):
    address = public_address(args.address)
    chains = sorted(supported_chain(value) for value in args.chain)
    if len(set(chains)) != len(chains):
        raise CheckError("duplicate --chain")
    multiplier = safety_multiplier(args.safety_multiplier)
    env_names = chain_values(args.rpc_env, "--rpc-env")
    prices = chain_values(args.offline_gas_gwei, "--offline-gas-gwei")
    balances = chain_values(args.offline_balance_eth, "--offline-balance-eth")
    if env_names:
        if prices or balances or env_names.keys() != set(chains):
            raise CheckError("live mode needs one --rpc-env per requested chain and no offline values")
    elif prices.keys() != set(chains) or balances.keys() != set(chains):
        raise CheckError("offline mode needs one gas price and balance per requested chain")

    default_budget = gas_budget(args.scope, deploy.SCHEMES, deploy.canonical_dag(deploy.SCHEMES),
                                modeled_deployment_gas)
    budgets = dict.fromkeys(chains, default_budget)
    plan_chain = None
    if args.plan is not None:
        plan_chain, schemes, dag = load_plan(args.plan, chains)
        budgets[plan_chain] = gas_budget(args.scope, schemes, dag, artifact_deployment_gas)

    if env_names:
        endpoints = {chain: rpc_endpoint(env_names[chain], args.allow_keyed_rpc) for chain in chains}
        values = live_values(endpoints, address)
    else:
        values = {chain: (scaled_wei(prices[chain], 9, "offline gas price in gwei"),
                          scaled_wei(balances[chain], 18, "offline balance in ETH")) for chain in chains}
    rows = [chain_report(chain, budgets[chain], *values[chain], multiplier, chain == plan_chain)
            for chain in chains]
    return {
        "address": address,
        "mode": "live" if env_names else "offline",
        "scope": args.scope,
        "safety_multiplier": format(multiplier, "f"),
        "chains": rows,
        "l1_data_fee_note": L1_HEADROOM_NOTE if any(chain != 11155111 for chain in chains) else None,
    }


def main(argv=None):
    parser = ArgumentParser(prog="check_v1_testnet_funding.py", description=__doc__, allow_abbrev=False)
    parser.add_argument("--address", required=True, help="public 0x-prefixed 20-byte EVM address")
    parser.add_argument("--chain", action="append", required=True, metavar="CHAIN_ID")
    parser.add_argument("--scope", choices=SCOPES, default="direct-only",
                        help="full DAG deploys, direct deploys and checks (default), or both with STARK checks")
    parser.add_argument("--safety-multiplier", default="2.0", metavar="NUMBER",
                        help="budget multiplier from 1.0 to 10.0 (default 2.0)")
    parser.add_argument("--plan", type=Path, help="deployment plan JSON for one requested chain")
    parser.add_argument("--rpc-env", action="append", default=[], metavar="CHAIN_ID=ENV_VAR")
    parser.add_argument("--offline-gas-gwei", action="append", default=[], metavar="CHAIN_ID=GWEI")
    parser.add_argument("--offline-balance-eth", action="append", default=[], metavar="CHAIN_ID=ETH")
    parser.add_argument("--allow-keyed-rpc", action="store_true",
                        help="permit RPC URL userinfo, queries and non-root paths")
    parser.add_argument("--format", choices=("markdown", "json"), default="markdown")
    args = parser.parse_args(argv)
    try:
        report = run(args)
    except CheckError as error:
        print(f"error: {error}", file=sys.stderr)
        return 2
    print(json.dumps(report, indent=2) if args.format == "json" else render_markdown(report))
    return 3 if any(row["deficit_wei"] for row in report["chains"]) else 0


if __name__ == "__main__":
    sys.exit(main())
