"""Check standalone example builds for fork parity, EIP-170 size and the absence of CLZ."""

import argparse
import sys
from collections.abc import Iterator
from pathlib import Path

from check_runtime import ADAPTER_SOURCE, CALL_OPS, EXAMPLE_CONTRACTS, NEVER, STORAGE, artifacts, code, instructions

# Pin concrete contracts by source and name. The delegated-owner, direct-slh and
# direct-leansphincs directories contain only tests, and GoldilocksExt4.sol and
# Fp4Compact128Erc8569Adapter.sol also emit library stubs.
EXAMPLES = {
    "delegated-owner": EXAMPLE_CONTRACTS,
    "safe-9of12": {
        "Safe9of12QuorumSigner": "Safe9of12QuorumSigner.sol",
        "ZeroDkgQuorumVerifierAdapter": ADAPTER_SOURCE,
    },
    "calendar-shrincs-stark-l2": {
        "CalendarShrincsL2AirEval": "CalendarShrincsL2AirEval.sol",
        "CalendarShrincsL2Fri": "CalendarShrincsL2Fri.sol",
        "CalendarShrincsL2Verifier": "CalendarShrincsL2Verifier.sol",
        "CalendarShrincsStarkErc8569Adapter": "CalendarShrincsStarkErc8569Adapter.sol",
    },
    "fp4-bench": {"GoldilocksExt4Bench": "GoldilocksExt4.sol"},
    "fp4-erc8569": {
        "Fp4Compact128Erc8569Adapter": "Fp4Compact128Erc8569Adapter.sol",
        "SafeFp4Compact128Signer": "SafeFp4Compact128Signer.sol",
    },
    "direct-slh": {"DirectSlhQuorumErc8569Verifier": "DirectSlhQuorumErc8569Verifier.sol"},
    "direct-leansphincs": {
        "DirectLeanSphincsQuorumErc8569Verifier": "DirectLeanSphincsQuorumErc8569Verifier.sol",
    },
    "merge-tree-l2": {
        "MergeTreeL2Verifier": "MergeTreeL2Verifier.sol",
        "MergeTreeL2AirEval": "MergeTreeL2AirEval.sol",
    },
}
EIP170_LIMIT = 24_576
CLZ = 0x1E


def opcodes(runtime: bytes) -> Iterator[tuple[int, int]]:
    """Walk every byte as code, skipping only PUSH1..PUSH32 immediates."""
    pc = 0
    while pc < len(runtime):
        op = runtime[pc]
        yield pc, op
        pc += 1 + (op - 0x5F if 0x60 <= op <= 0x7F else 0)


def executable(name: str, artifact: dict, runtime: bytes) -> Iterator[tuple[int, int]]:
    """Prefer the compiler source map, which stops before data. Otherwise scan all bytes."""
    source_map = artifact["deployedBytecode"].get("sourceMap")
    if not source_map:
        yield from opcodes(runtime)
        return
    for pc, op, _ in instructions(name, runtime, source_map):
        yield pc, op


def check_merge_runtime(name: str, artifact: dict, runtime: bytes, fork: str, source: Path) -> None:
    """The verifier may only dispatch to the pinned evaluator. Neither contract uses storage."""
    settings = artifact["metadata"]["settings"]
    if settings.get("viaIR", False) is not False or settings["evmVersion"] != fork:
        raise ValueError(f"{name}: wrong compiler settings for {fork}")
    calls = []
    for pc, op, location in instructions(name, runtime, artifact["deployedBytecode"]["sourceMap"]):
        if op in STORAGE | NEVER:
            raise ValueError(f"{name}: forbidden opcode {op:#x} at {pc}")
        if op in CALL_OPS:
            start, length = map(int, location[:2])
            expression = b"".join(source.read_bytes()[start:start + length].split())
            if (op != 0xFA or int(location[2]) != artifact["id"]
                    or not expression.startswith(b"MergeTreeL2AirEval(AIR).evaluate(")):
                raise ValueError(f"{name}: unexpected call at {pc}")
            calls.append(pc)
    if len(calls) != int(name == "MergeTreeL2Verifier"):
        raise ValueError(f"{name}: wrong number of helper calls")


def check_example(prague_out: Path, osaka_out: Path, example_dir: Path) -> int:
    """Return the number of non-test runtimes checked in one example build pair."""
    for directory in (prague_out, osaka_out):
        if not directory.is_dir():
            raise ValueError(f"{directory}: missing build directory")
    prague = artifacts(prague_out)
    osaka = artifacts(osaka_out)
    if missing := sorted(prague.keys() ^ osaka.keys()):
        raise ValueError(f"{missing[0]}: artifact present in only one fork")
    sources = {path.name for path in example_dir.glob("*.sol") if path.is_file()}
    if not sources:
        raise ValueError(f"{example_dir}: no example sources found")
    expected = {source for source in sources if not source.endswith(".t.sol")}
    required = {
        Path(source) / f"{name}.json" for name, source in EXAMPLES.get(example_dir.name, {}).items()
    }
    if not expected and not required:
        raise ValueError(f"{example_dir}: no expected example runtimes")
    checked = 0
    for path, artifact in sorted(prague.items()):
        if path.parent.name.endswith(".t.sol"):
            continue
        runtime = code(artifact)
        if runtime != code(osaka[path]):
            raise ValueError(f"{path}: Prague and Osaka runtimes differ")
        if not runtime:
            # Interfaces and abstract contracts have no runtime.
            continue
        if len(runtime) > EIP170_LIMIT:
            raise ValueError(f"{path}: {len(runtime)} bytes exceeds EIP-170 limit of {EIP170_LIMIT}")
        for built in (artifact, osaka[path]):
            for pc, op in executable(path.stem, built, runtime):
                if op == CLZ:
                    raise ValueError(f"{path}: CLZ opcode at {pc}")
        if example_dir.name == "merge-tree-l2" and path in required:
            for fork, built in [("prague", artifact), ("osaka", osaka[path])]:
                check_merge_runtime(path.stem, built, runtime, fork, example_dir / path.parent.name)
            print(f"{path.stem}: {len(runtime)} B, 0 storage, 0 MODEXP")
        expected.discard(path.parent.name)
        required.discard(path)
        checked += 1
    if checked == 0:
        raise ValueError(f"{prague_out}: no non-test runtime artifacts checked")
    if required:
        raise ValueError(f"{prague_out}: no runtime artifact for {min(required)}")
    if expected:
        raise ValueError(f"{prague_out}: no runtime artifact for {', '.join(sorted(expected))}")
    return checked


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--target", type=Path, default=Path("quorum/target"))
    parser.add_argument("--examples-dir", type=Path, default=Path("quorum/examples"))
    parser.add_argument("examples", nargs="*", default=list(EXAMPLES))
    args = parser.parse_args(argv)
    try:
        for name in args.examples:
            count = check_example(
                args.target / f"{name}-out", args.target / f"{name}-out-osaka", args.examples_dir / name,
            )
            print(f"{name}: {count} identical runtimes <= {EIP170_LIMIT} B, 0 CLZ")
    except (OSError, ValueError, KeyError, TypeError, AttributeError) as error:
        print(f"example runtime check failed: {error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
