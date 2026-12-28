"""Check standalone example builds for fork parity, EIP-170 size and the absence of CLZ."""

import argparse
import sys
from collections.abc import Iterator
from pathlib import Path

from check_runtime import (
    ADAPTER_SOURCE,
    CALL_OPS,
    EXAMPLE_CONTRACTS,
    NEVER,
    STORAGE,
    artifacts,
    call_site,
    code,
    instructions,
)

FALCON = "falcon512-stark-l2"

# Pin concrete contracts by source and name. The delegated-owner, direct-slh,
# direct-leansphincs and direct-calendar-shrincs directories contain only tests,
# and GoldilocksExt4.sol and Fp4Compact128Erc8569Adapter.sol also emit library stubs.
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
        "Fp4Compact128V2Erc8569Adapter": "Fp4Compact128V2Erc8569Adapter.sol",
        "SafeFp4Compact128V2Signer": "SafeFp4Compact128V2Signer.sol",
    },
    "direct-slh": {"DirectSlhQuorumErc8569Verifier": "DirectSlhQuorumErc8569Verifier.sol"},
    "direct-leansphincs": {
        "DirectLeanSphincsQuorumErc8569Verifier": "DirectLeanSphincsQuorumErc8569Verifier.sol",
    },
    "merge-tree-l2": {
        "MergeTreeL2Verifier": "MergeTreeL2Verifier.sol",
        "MergeTreeL2AirEval": "MergeTreeL2AirEval.sol",
    },
    "direct-mldsa65": {
        "DirectMlDsa65Verifier": "DirectMlDsa65Verifier.sol",
        "DirectMlDsa65QuorumErc8569Verifier": "DirectMlDsa65QuorumErc8569Verifier.sol",
    },
    "direct-falcon512": {
        "DirectFalcon512Verifier": "DirectFalcon512Verifier.sol",
        "DirectFalcon512QuorumErc8569Verifier": "DirectFalcon512QuorumErc8569Verifier.sol",
    },
    "direct-calendar-shrincs": {
        "DirectCalendarShrincsVerifier": "DirectCalendarShrincsVerifier.sol",
        "DirectCalendarShrincsQuorumErc8569Verifier": "DirectCalendarShrincsQuorumErc8569Verifier.sol",
    },
    FALCON: {
        "Falcon512L2Verifier": "Falcon512L2Verifier.sol",
        "Falcon512L2AirEval": "Falcon512L2AirEval.sol",
        "Falcon512StarkErc8569Adapter": "Falcon512StarkErc8569Adapter.sol",
    },
    "lean-xmss-stark-l2": {
        "LeanXmssL2AirEval": "LeanXmssL2AirEval.sol",
        "LeanXmssL2Verifier": "LeanXmssL2Verifier.sol",
        "LeanXmssStarkErc8569Adapter": "LeanXmssStarkErc8569Adapter.sol",
    },
    "direct-lean-xmss": {
        "DirectLeanXmssVerifier": "DirectLeanXmssVerifier.sol",
        "DirectLeanXmssQuorumErc8569Verifier": "DirectLeanXmssQuorumErc8569Verifier.sol",
    },
}
EIP170_LIMIT = 24_576
CLZ = 0x1E
ADAPTER_STATIC = (
    ADAPTER_SOURCE,
    "staticcall(gas(), target, add(input, 32), mload(input), 0, 32)",
)
FP4_STATIC = (
    "Fp4Compact128Erc8569Adapter.sol",
    "staticcall(gas(), target, add(input, 32), mload(input), 0, 32)",
)
# Pinned runtime STATICCALL expressions per hardened example contract.
HARDENED_CALLS: dict[str, dict[str, tuple[str, str]]] = {
    "fp4-erc8569": {
        "Fp4Compact128Erc8569Adapter": FP4_STATIC,
        "SafeFp4Compact128Signer": FP4_STATIC,
        "Fp4Compact128V2Erc8569Adapter": FP4_STATIC,
        "SafeFp4Compact128V2Signer": FP4_STATIC,
    },
    "calendar-shrincs-stark-l2": {
        "CalendarShrincsL2Verifier": (
            "CalendarShrincsL2Verifier.sol",
            "AIR.evaluate(p[Fri.OOD:Fri.FRI], r.z, r.gamma, r.beta, r.publicEval, r.alpha, childKey)",
        ),
        "CalendarShrincsStarkErc8569Adapter": ADAPTER_STATIC,
    },
    "lean-xmss-stark-l2": {
        "LeanXmssL2Verifier": (
            "LeanXmssL2Verifier.sol",
            "staticcall(gas(), target, add(input, 32), mload(input), 0, 32)",
        ),
        "LeanXmssStarkErc8569Adapter": (
            "LeanXmssStarkErc8569Adapter.sol",
            "staticcall(gas(), target, add(input, 32), mload(input), 0, 32)",
        ),
    },
    "direct-mldsa65": {
        "DirectMlDsa65QuorumErc8569Verifier": ADAPTER_STATIC,
    },
    "direct-falcon512": {
        "DirectFalcon512QuorumErc8569Verifier": ADAPTER_STATIC,
    },
    "direct-calendar-shrincs": {
        "DirectCalendarShrincsQuorumErc8569Verifier": (
            "DirectCalendarShrincsQuorumErc8569Verifier.sol",
            "staticcall(gas(), target, add(input, 32), mload(input), 0, 32)",
        ),
    },
    "direct-slh": {
        "DirectSlhQuorumErc8569Verifier": ADAPTER_STATIC,
    },
    "direct-leansphincs": {
        "DirectLeanSphincsQuorumErc8569Verifier": ADAPTER_STATIC,
    },
    "direct-lean-xmss": {
        "DirectLeanXmssQuorumErc8569Verifier": ADAPTER_STATIC,
    },
}


def _resolve_example_source(example_dir: Path, target_path: str) -> Path | None:
    examples_root = example_dir.parent
    repo_root = examples_root.parent.parent
    rel = Path(target_path)
    source = (
        examples_root.joinpath(*rel.parts[2:])
        if rel.parts[:2] == ("quorum", "examples")
        else repo_root / rel
    )
    candidates = [
        source,
        example_dir / rel.name,
        examples_root / rel.name,
        examples_root / "fp4-erc8569" / rel.name,
    ]
    for candidate in candidates:
        if candidate.is_file():
            return candidate
    return None


def example_paths(example_dir: Path, build: dict[Path, dict]) -> dict[str, Path]:
    """Map Foundry source IDs to example source files on disk."""
    mapping: dict[str, Path] = {}
    for rel, built in build.items():
        if "id" not in built:
            continue
        source: Path | None = None
        settings = built.get("metadata", {}).get("settings")
        target = settings.get("compilationTarget") if isinstance(settings, dict) else None
        if isinstance(target, dict) and target:
            source = _resolve_example_source(example_dir, next(iter(target)))
        if source is None:
            source = _resolve_example_source(example_dir, rel.parent.name)
        if source is not None:
            mapping[str(built["id"])] = source
    return mapping


def check_compiler_settings(name: str, artifact: dict, fork: str) -> None:
    settings = artifact.get("metadata", {}).get("settings")
    if settings is None:
        raise ValueError(f"{name}: missing compiler settings metadata")
    if not isinstance(settings, dict):
        raise TypeError(f"{name}: invalid compiler settings metadata")
    if settings.get("viaIR", False) is not False or settings.get("evmVersion") != fork:
        raise ValueError(f"{name}: wrong compiler settings for {fork}")


def check_hardened_runtime(
    example_name: str, name: str, artifact: dict, runtime: bytes, fork: str, paths: dict[str, Path],
    *, example_source: bool = True,
) -> None:
    """Check compiler settings and opcodes, with storage and call rules for example sources."""
    check_compiler_settings(name, artifact, fork)
    mapping = artifact["deployedBytecode"].get("sourceMap")
    if not mapping:
        raise ValueError(f"{name}: missing source map")
    expected = HARDENED_CALLS[example_name].get(name) if example_source else None
    calls = 0
    for pc, op, location in instructions(name, runtime, mapping):
        if example_source and op in STORAGE:
            raise ValueError(f"{name}: storage opcode 0x{op:02x} at {pc}")
        if op in NEVER:
            raise ValueError(f"{name}: forbidden opcode 0x{op:02x} at {pc}")
        if example_source and op in CALL_OPS:
            if op != 0xFA or expected is None:
                raise ValueError(f"{name}: unexpected call 0x{op:02x} at {pc}")
            site = call_site(name, pc, op, location, paths)
            if (site.path.name, site.expression) != expected:
                raise ValueError(f"{name}: unexpected STATICCALL at {pc}")
            calls += 1
    if expected is not None and calls != 1:
        raise ValueError(f"{name}: expected 1 pinned STATICCALL, found {calls}")


def check_falcon_runtime(name: str, artifact: dict, runtime: bytes, fork: str, paths: dict[str, Path]) -> None:
    """Only the pinned evaluator and verifier dispatches can issue a call."""
    check_compiler_settings(name, artifact, fork)
    expected = None
    if name == "Falcon512L2Verifier":
        expected = ("Falcon512L2Verifier.sol",
                    "AIR.evaluate(p[OOD:OOD_END], m, r.c.z, r.gamma, r.beta, r.publicEval, r.c.alpha)")
    elif name in {"Falcon512StarkErc8569Adapter", "Fp4Compact128Erc8569Adapter"}:
        expected = ("Fp4Compact128Erc8569Adapter.sol",
                    "staticcall(gas(), target, add(input, 32), mload(input), 0, 32)")
    mapping = artifact["deployedBytecode"].get("sourceMap")
    if not mapping:
        raise ValueError(f"{name}: missing source map")
    for pc, op, location in instructions(name, runtime, mapping):
        if op in STORAGE:
            raise ValueError(f"{name}: storage opcode at {pc}")
        if op in NEVER:
            raise ValueError(f"{name}: forbidden opcode 0x{op:02x} at {pc}")
        if op in CALL_OPS:
            if op != 0xFA or expected is None:
                raise ValueError(f"{name}: unexpected call at {pc}")
            site = call_site(name, pc, op, location, paths)
            if (site.path.name, site.expression) != expected:
                raise ValueError(f"{name}: unexpected STATICCALL at {pc}")
            expected = None
    if expected is not None:
        raise ValueError(f"{name}: missing pinned STATICCALL")


def falcon_paths(example_dir: Path, build: dict[Path, dict]) -> dict[str, Path]:
    sources = [example_dir / "Falcon512L2Verifier.sol",
               example_dir.parent / "fp4-erc8569" / "Fp4Compact128Erc8569Adapter.sol"]
    return {str(build[Path(source.name) / f"{source.stem}.json"]["id"]): source for source in sources}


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
    if example_dir.name == FALCON:
        paths = [falcon_paths(example_dir, build) for build in (prague, osaka)]
    elif example_dir.name in HARDENED_CALLS:
        paths = [example_paths(example_dir, build) for build in (prague, osaka)]
    sources = {path.name for path in example_dir.glob("*.sol") if path.is_file()}
    if not sources and not any(path.is_file() for path in (example_dir / "test").glob("*.t.sol")):
        raise ValueError(f"{example_dir}: no example sources found")
    expected = {source for source in sources if not source.endswith(".t.sol")}
    contracts = EXAMPLES.get(example_dir.name, {})
    required = {Path(source) / f"{name}.json" for name, source in contracts.items()}
    # Foundry also emits imported contracts and other sources from the project profile.
    # The quorum runtime checker enforces the controller and verifier policies for those sources.
    hardened_sources = expected | set(contracts.values())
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
        for i, (fork, built) in enumerate((("prague", artifact), ("osaka", osaka[path]))):
            if example_dir.name == FALCON:
                check_falcon_runtime(path.stem, built, runtime, fork, paths[i])
            elif example_dir.name in HARDENED_CALLS:
                check_hardened_runtime(
                    example_dir.name, path.stem, built, runtime, fork, paths[i],
                    example_source=path.parent.name in hardened_sources,
                )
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
            if name == FALCON:
                extra = ", viaIR=false, 0 MODEXP, 0 storage"
            elif name in HARDENED_CALLS:
                extra = ", viaIR=false, 0 storage and pinned calls in example sources"
            else:
                extra = ""
            print(f"{name}: {count} identical runtimes <= {EIP170_LIMIT} B, 0 CLZ{extra}")
    except (OSError, ValueError, KeyError, TypeError, AttributeError) as error:
        print(f"example runtime check failed: {error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
