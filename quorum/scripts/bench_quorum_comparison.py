#!/usr/bin/env python3
"""Compare raw signatures and blinded quorum proofs offline.

Run without arguments for Markdown on stdout. Supply measured execution gas
excluding intrinsic and calldata gas. The controller measurement already
includes verification. Neither measurement is inferred from the other.
"""

from __future__ import annotations

import argparse
import json
import os
import stat
import tempfile
import unicodedata
from contextlib import ExitStack
from dataclasses import asdict, dataclass
from pathlib import Path

# Blinded C=16 fixture in quorum/README.md. Controller gas includes verification.
WIRE_BYTES = 103_993
VERIFY_GAS = 3_110_749
EXECUTE_BYTES = 104_388
EXECUTE_GAS = 3_224_648
LEAN_SPHINCS = {
    "scheme_id": "0x02",
    "public_key_bytes": 40,
    "signing_hash_bytes": 40,
    "draft": "https://github.com/ethereum/EIPs/pull/12932",
}

BASE_GAS = 21_000
GAS_CAP = 1 << 24
GOSSIP_LIMIT = 128 * 1024
MAX_INPUT = (1 << 31) - 1
MAX_PROFILE_BYTES = 65_536
MAX_PROFILES = 256

PRESETS = {
    (3, 5): "Small personal or team multisig",
    (8, 11): "Base-style council",
    (9, 12): "Arbitrum-style council",
    (10, 13): "Optimism-style council",
    (16, 21): "Large protocol council",
    (20, 32): "Raw SLH-DSA exceeds both limits with default inputs",
    (64, 128): "Large committee",
    (100, 100): "Unanimous Safe multisig observed on Arbitrum",
}

# Encoded field widths from TransactionCost.envelope in
# contracts/test/E2EAggregatorEntryPointV2.t.sol, excluding data and prefixes.
# chain, nonce, priority fee, fee cap, gas limit, to, value, access list, y, r, s
FIXED_FIELDS = sum((1, 1, 5, 5, 5, 21, 1, 1, 1, 33, 33))
ENVELOPE = (
    "Signed Type 2 transaction with chain ID 1, nonce 0, priority fee 1 gwei, "
    "fee cap 2 gwei, gas limit 16,777,216, a 20-byte recipient, zero value, "
    "an empty access list and two 32-byte signature scalars."
)


@dataclass(frozen=True)
class Regime:
    label: str
    calldata_bytes: int
    execution_gas: int | None
    per_signer: bool = True


RAW = {
    "slh": Regime("SLH-DSA-SHA2-128s (GlauxSlhVerifier)", 7_856, 856_821),
    "lean1": Regime(
        "leanSPHINCS (SCHEME_ID = 0x02, 160-bit, EIPs#12932, draft, non-NIST)", 6_772, 91_330
    ),
}


def rlp_prefix_size(length: int) -> int:
    """Length prefix for a list or a byte string requiring a prefix."""
    return 1 if length <= 55 else 1 + (length.bit_length() + 7) // 8


def rlp_tx_bytes(calldata_bytes: int, *, single_zero: bool = False) -> int:
    """Count the type byte, list prefix, fields and encoded calldata.

    For a single byte assume 0xff (worst case). A byte below 0x80 would
    instead encode itself. No allocation proportional to calldata is needed.
    """
    prefix = 0 if calldata_bytes == 1 and single_zero else rlp_prefix_size(calldata_bytes)
    payload = FIXED_FIELDS + prefix + calldata_bytes
    return 1 + rlp_prefix_size(payload) + payload


def transaction(calldata_bytes: int, execution_gas: int | None, *, zero_bytes: int = 0) -> dict:
    """Price a call with a known byte mix. Report unknown execution as null."""
    if type(calldata_bytes) is not int or calldata_bytes <= 0:
        raise ValueError("calldata size must be a positive integer")
    if type(zero_bytes) is not int or not 0 <= zero_bytes <= calldata_bytes:
        raise ValueError("invalid zero byte count")
    if execution_gas is not None and (type(execution_gas) is not int or execution_gas <= 0):
        raise ValueError("execution gas must be a positive integer or omitted")
    tokens = zero_bytes + 4 * (calldata_bytes - zero_bytes)
    standard = 4 * tokens
    floor = BASE_GAS + 10 * tokens
    total = None if execution_gas is None else max(BASE_GAS + standard + execution_gas, floor)
    size = rlp_tx_bytes(calldata_bytes, single_zero=zero_bytes == 1)
    # A floor above the cap rules out the transaction even without a measurement.
    fits = None if total is None else total <= GAS_CAP
    if floor > GAS_CAP:
        fits = False
    return {
        "calldata_bytes": calldata_bytes,
        "rlp_overhead_bytes": size - calldata_bytes,
        "rlp_tx_bytes": size,
        "fits_128kib": size <= GOSSIP_LIMIT,
        "standard_calldata_gas": standard,
        "eip7623_floor_gas": floor,
        "execution_gas": execution_gas,
        "total_gas": total,
        "fits_eip7825": fits,
    }


def break_even(slh: Regime, quorum: dict[str, Regime]) -> dict:
    """Find strict crossovers over all positive t, independent of the presets."""
    # Both gas branches have the same intercept and scale linearly in t.
    slh_total = transaction(slh.calldata_bytes, slh.execution_gas)["total_gas"]

    def first_over_gas(limit: int | None) -> int | None:
        if slh_total is None or limit is None:
            return None
        return (limit - BASE_GAS) // (slh_total - BASE_GAS) + 1

    gas_fail = first_over_gas(GAS_CAP)
    # RLP overhead changes at length boundaries. Search the monotone size.
    lo, hi = 1, GOSSIP_LIMIT // slh.calldata_bytes + 1
    while lo < hi:
        mid = (lo + hi) // 2
        if rlp_tx_bytes(mid * slh.calldata_bytes) <= GOSSIP_LIMIT:
            lo = mid + 1
        else:
            hi = mid
    result = {
        "slh_first_over_128kib": lo,
        "slh_first_over_eip7825": gas_fail,
        "slh_first_over_either": None if gas_fail is None else min(lo, gas_fail),
    }
    for name, regime in quorum.items():
        total = transaction(regime.calldata_bytes, regime.execution_gas)["total_gas"]
        result[name] = {
            "calldata_t": regime.calldata_bytes // slh.calldata_bytes + 1,
            "total_gas_t": first_over_gas(total),
        }
    return result


def build_report(args: argparse.Namespace, profiles: list[tuple[int, int]]) -> dict:
    regimes = {
        name: Regime(
            default.label,
            getattr(args, name + "_sig_bytes"),
            getattr(args, name + "_gas"),
        )
        for name, default in RAW.items()
    }
    quorum = {
        "quorum_verify": Regime(
            "Zero-DKG STARK Quorum (wire proof)",
            args.quorum_proof_bytes,
            args.quorum_verify_gas,
            False,
        ),
        "quorum_execute": Regime(
            "Zero-DKG STARK Quorum (controller.execute)",
            args.quorum_calldata_bytes,
            args.quorum_execute_gas,
            False,
        ),
    }
    regimes.update(quorum)
    rows = []
    for t, n in profiles:
        for name, regime in regimes.items():
            count = t if regime.per_signer else 1
            gas = None if regime.execution_gas is None else count * regime.execution_gas
            rows.append(
                {
                    "t": t,
                    "n": n,
                    "regime": name,
                    **transaction(count * regime.calldata_bytes, gas),
                }
            )
    return {
        "schema_version": 1,
        "assumptions": {
            "envelope": ENVELOPE,
            "quorum_profile": "blinded",
            "lean_sphincs": LEAN_SPHINCS,
            "gossip_limit_bytes": GOSSIP_LIMIT,
            "eip7825_gas_cap": GAS_CAP,
            "base_gas": BASE_GAS,
            "all_nonzero": True,
            "standard_gas_per_nonzero_byte": 16,
            "floor_gas_per_nonzero_byte": 40,
        },
        "regimes": {name: asdict(regime) for name, regime in regimes.items()},
        "break_even": break_even(regimes["slh"], quorum),
        "rows": rows,
    }


def display(value: int | bool | None) -> str:
    if value is None:
        return "pending"
    if isinstance(value, bool):
        return "yes" if value else "no"
    return f"{value:,}"


def markdown(report: dict) -> str:
    limits = report["break_even"]
    lines = [
        "# Quorum transaction comparison",
        "",
        (
            "Each raw transaction carries one signature per signer. The v0.5.1 blinded "
            "Zero-DKG STARK estimate uses the C=16 fixture size at every threshold. "
            "The wire estimate excludes ABI overhead. The controller calldata already "
            "includes the proof, and its execution gas includes verification."
        ),
        "",
        "## Inputs",
        "",
        "| Regime | Unit | Calldata (B) | Execution gas |",
        "| --- | --- | ---: | ---: |",
    ]
    for key in (*RAW, "quorum_verify", "quorum_execute"):
        regime = report["regimes"][key]
        unit = "signature" if regime["per_signer"] else "transaction"
        lines.append(
            f"| {regime['label']} | {unit} | {regime['calldata_bytes']:,} "
            f"| {display(regime['execution_gas'])} |"
        )
    lines.extend(
        [
            "",
            (
                "The default SLH-DSA execution cost comes from the fips205-evm-bench / "
                "slh-dsa-verifier baseline. The [leanSPHINCS draft]"
                f"({LEAN_SPHINCS['draft']}) uses a 40 B public key and 40 B signing hash. "
                "Raw calldata counts only signatures."
            ),
            "",
            "## Break-even against raw SLH-DSA",
            "",
            (
                "Each threshold is the first signer count with strictly lower cost, "
                "even if a transaction exceeds a limit."
            ),
            "",
            "| Quorum call | Less calldata (t*) | Less total gas (t*) |",
            "| --- | ---: | ---: |",
        ]
    )
    for name, label in (
        ("quorum_verify", "Wire proof"),
        ("quorum_execute", "controller.execute"),
    ):
        lines.append(
            f"| {label} | {display(limits[name]['calldata_t'])} "
            f"| {display(limits[name]['total_gas_t'])} |"
        )
    lines.extend(
        [
            "",
            (
                f"Raw SLH-DSA first exceeds 128 KiB at **{limits['slh_first_over_128kib']}** signers "
                f"and the EIP-7825 gas cap at **{limits['slh_first_over_eip7825']}** signers. "
                f"The first failure of either limit occurs at **{limits['slh_first_over_either']}**."
            ),
            "",
            "## Transaction estimates",
            "",
            ENVELOPE + " The 128 KiB gossip check includes both RLP length prefixes "
            "and the type byte (131,072 bytes maximum).",
            "",
            (
                "All calldata bytes are nonzero in this worst case. Standard calldata costs "
                "4 gas per zero byte and 16 gas per nonzero byte. The "
                "[EIP-7623](https://eips.ethereum.org/EIPS/eip-7623) floor is "
                "21,000 plus 10 per zero byte and 40 per nonzero byte. Total gas is the larger "
                "of that floor and 21,000 plus standard calldata and execution gas. "
                "The [EIP-7825](https://eips.ethereum.org/EIPS/eip-7825) check "
                "compares this estimate with 16,777,216 gas."
            ),
        ]
    )
    names = {
        "slh": "SLH-DSA",
        "lean1": "leanSPHINCS 0x02",
        "quorum_verify": "Wire proof",
        "quorum_execute": "controller.execute",
    }
    for row in report["rows"]:
        if row["regime"] == "slh":
            t, n = row["t"], row["n"]
            lines.extend(
                [
                    "",
                    f"### {t}-of-{n} — {PRESETS.get((t, n), 'Custom quorum')}",
                    "",
                    (
                        "| Regime | Calldata (B) | RLP tx (B) | Fits 128 KiB | Standard calldata gas "
                        "| EIP-7623 floor | Execution gas | Total gas | Fits EIP-7825 |"
                    ),
                    "| --- | ---: | ---: | --- | ---: | ---: | ---: | ---: | --- |",
                ]
            )
        fields = (
            "calldata_bytes",
            "rlp_tx_bytes",
            "fits_128kib",
            "standard_calldata_gas",
            "eip7623_floor_gas",
            "execution_gas",
            "total_gas",
            "fits_eip7825",
        )
        values = " | ".join(display(row[field]) for field in fields)
        lines.append(f"| {names[row['regime']]} | {values} |")
    return "\n".join(lines) + "\n"


def positive_int(text: str) -> int:
    if text.isascii() and text.isdecimal() and len(text) <= 10:
        value = int(text)
        if 1 <= value <= MAX_INPUT:
            return value
    raise argparse.ArgumentTypeError(f"expected a decimal integer from 1 to {MAX_INPUT}")


def unique_fields(pairs: list) -> dict:
    item = dict(pairs)
    if len(pairs) != len(item):
        raise ValueError("duplicate JSON field")
    return item


def read_profiles(path: Path | None) -> list[tuple[int, int]]:
    if path is None:
        return list(PRESETS)
    if not path.is_file() or path.is_symlink():
        raise ValueError("profiles must come from a regular file")
    with path.open("rb") as stream:
        data = stream.read(MAX_PROFILE_BYTES + 1)
    if len(data) > MAX_PROFILE_BYTES:
        raise ValueError("profile file exceeds 64 KiB")
    try:
        items = json.loads(data.decode("utf-8"), object_pairs_hook=unique_fields)
    except (ValueError, RecursionError) as exc:
        raise ValueError("invalid profile JSON") from exc
    if not isinstance(items, list) or not 1 <= len(items) <= MAX_PROFILES:
        raise ValueError(f"expected a list of 1 to {MAX_PROFILES} profiles")
    profiles = []
    for item in items:
        if not isinstance(item, dict) or item.keys() != {"t", "n"}:
            raise ValueError("each profile requires exactly t and n")
        t, n = item["t"], item["n"]
        if type(t) is not int or type(n) is not int or not 1 <= t <= n <= MAX_INPUT:
            raise ValueError(f"profiles require integers with 1 <= t <= n <= {MAX_INPUT}")
        if (t, n) in profiles:
            raise ValueError("duplicate profile")
        profiles.append((t, n))
    return profiles


def path_key(path: Path) -> tuple[int, int, str]:
    # Also catch aliases for new files on case-insensitive macOS volumes.
    parent = path.parent.stat()
    return (
        parent.st_dev,
        parent.st_ino,
        unicodedata.normalize("NFD", path.name).casefold(),
    )


def write_reports(outputs: list[tuple[Path, str]], profiles_path: Path | None) -> None:
    """Validate all paths and stage all files before replacing any destination."""
    script = Path(__file__).resolve()
    protected = [script, script.with_name("test_" + script.name)]
    if profiles_path is not None:
        protected.append(profiles_path)
    used = {path_key(path) for path in protected}
    used_files = set()
    for path in protected:
        try:
            info = path.stat()
        except FileNotFoundError:
            continue
        used_files.add((info.st_dev, info.st_ino))

    destinations = []
    for path, content in outputs:
        if not path.name or path.name == ".." or path.is_symlink():
            raise ValueError("invalid output path or symlinked file")
        # Resolve only the parent (e.g. macOS /tmp), never follow the leaf.
        path = path.parent.resolve(strict=True) / path.name
        key = path_key(path)
        if key in used:
            raise ValueError("output paths must be distinct from each other, scripts and input")
        used.add(key)
        try:
            info = path.lstat()
        except FileNotFoundError:
            pass
        else:
            if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
                raise ValueError("output must be a regular file without links")
            identity = (info.st_dev, info.st_ino)
            if identity in used_files:
                raise ValueError("output paths must be distinct from each other, scripts and input")
            used_files.add(identity)
        destinations.append((path, content))

    with ExitStack() as cleanup:
        staged = []
        for path, content in destinations:
            with tempfile.NamedTemporaryFile(
                mode="w", encoding="utf-8", newline="\n", dir=path.parent, delete=False
            ) as stream:
                temp = Path(stream.name)
                cleanup.callback(temp.unlink, missing_ok=True)
                stream.write(content)
            staged.append((temp, path))
        for temp, path in staged:
            os.replace(temp, path)


class Parser(argparse.ArgumentParser):
    def error(self, message):
        # Bound diagnostics even for enormous or malformed command lines.
        summary = " ".join(message[:240].split())
        self.exit(2, f"{self.prog}: error: {summary}\n")


def main(argv=None) -> int:
    parser = Parser(
        description=__doc__,
        allow_abbrev=False,
        formatter_class=argparse.ArgumentDefaultsHelpFormatter,
        epilog=f"Numeric inputs must be decimal integers from 1 to {MAX_INPUT}.",
    )
    parser.add_argument(
        "--profiles-json",
        type=Path,
        metavar="PATH",
        help='replace presets with a JSON list such as [{"t": 3, "n": 5}]',
    )
    for name, regime in RAW.items():
        parser.add_argument(
            f"--{name}-sig-bytes",
            type=positive_int,
            default=regime.calldata_bytes,
            help=f"bytes per {regime.label} signature",
        )
        parser.add_argument(
            f"--{name}-gas",
            type=positive_int,
            default=regime.execution_gas,
            help=f"execution gas per {regime.label} signature",
        )
    parser.add_argument(
        "--quorum-proof-bytes",
        type=positive_int,
        default=WIRE_BYTES,
        help="blinded quorum wire proof size",
    )
    parser.add_argument(
        "--quorum-calldata-bytes",
        type=positive_int,
        default=EXECUTE_BYTES,
        help="complete controller.execute calldata size including proof",
    )
    parser.add_argument(
        "--quorum-verify-gas",
        type=positive_int,
        default=VERIFY_GAS,
        help="measured proof verification gas",
    )
    parser.add_argument(
        "--quorum-execute-gas",
        type=positive_int,
        default=EXECUTE_GAS,
        help="measured controller execution gas including verification",
    )
    parser.add_argument(
        "--json-out",
        type=Path,
        metavar="PATH",
        help="write JSON with null for pending values",
    )
    parser.add_argument("--md-out", type=Path, metavar="PATH", help="write Markdown")
    args = parser.parse_args(argv)
    if args.quorum_calldata_bytes < args.quorum_proof_bytes:
        parser.error("controller calldata cannot be smaller than its proof")
    try:
        report = build_report(args, read_profiles(args.profiles_json))
        outputs = []
        if args.json_out:
            outputs.append((args.json_out, json.dumps(report, indent=2, sort_keys=True) + "\n"))
        if args.md_out:
            outputs.append((args.md_out, markdown(report)))
        if outputs:
            write_reports(outputs, args.profiles_json)
        else:
            print(markdown(report), end="")
    except (OSError, ValueError) as exc:
        parser.error(str(exc))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
