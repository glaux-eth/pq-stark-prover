"""Check quorum runtime parity, compiler settings, and opcode policies."""

import argparse
import json
import os
import re
import sys
from collections.abc import Iterator
from os.path import abspath
from pathlib import Path
from typing import NamedTuple

VERIFIERS = {
    "QuorumRecursiveVerifier", "QuorumTranscriptAndFri", "QuorumWrapBinding",
    "QuorumWrapAirEval", "QuorumRecAirEval", "QuorumFoldEval",
}
FP4_VERIFIERS = {name.replace("Quorum", "QuorumFp4") for name in VERIFIERS}
FP4_VERIFIERS.add("QuorumFp4WindowEval")
SINGLE_RECURSIVE = "QuorumSingleL2RecursiveVerifier"
SINGLE_TARGETS = {"IQuorumSingleL2AirEval": ("SINGLE_AIR", "evaluate")}
VERIFIERS.update({SINGLE_RECURSIVE, "QuorumSingleL2AirEval"})
COMPACT_RECURSIVE = "QuorumCompact128RecursiveVerifier"
V2_RECURSIVE = "QuorumCompact128V2RecursiveVerifier"
VERIFIERS.update({V2_RECURSIVE, "QuorumCompact128V2TranscriptAndFri"})
VERIFIERS |= FP4_VERIFIERS | {COMPACT_RECURSIVE, "QuorumCompact128TranscriptAndFri"}
# Only these remapped dependencies may produce library stubs.
REMAPPED_LIBS = {
    "Cubic": "lib", "GoldilocksExt2": "lib", "GoldilocksExt3": "lib", "K384": "lib",
    "K384Multiproof": "lib", "OuterFri": "lib", "RecursiveAir": "lib",
    "P2SpxRecursivePrecomputed": "generated",
}
V2_LIBS = {
    "QuorumCompact128V2Wire", "QuorumCompact128V2Fri",
    "QuorumCompact128V2Precomputed", "QuorumCompact128V2Runtime",
}
NO_CALL_LIBS = {*V2_LIBS, "QuorumWire", "QuorumSaltedFri", "QuorumPrecomputed", "QuorumRuntime", *REMAPPED_LIBS}
NO_CALL_LIBS.update({
    "QuorumFp4Wire", "QuorumFp4SaltedFri", "QuorumFp4Precomputed", "QuorumFp4Runtime",
    "QuorumSingleL2Wire", "QuorumSingleL2Fri",
    "QuorumCompact128Wire", "QuorumCompact128Fri",
    "QuorumFp4Air", "QuorumFp4Field", "QuorumFp4K384",
})
CONTROLLER = "ZeroDkgQuorumController"
RECURSIVE = "QuorumRecursiveVerifier"
FP4_RECURSIVE = "QuorumFp4RecursiveVerifier"
QUARTIC_RECURSIVES = {FP4_RECURSIVE, COMPACT_RECURSIVE, V2_RECURSIVE}
RECURSIVES = {SINGLE_RECURSIVE, RECURSIVE, *QUARTIC_RECURSIVES}
DISPATCH_TARGETS = {
    "IQuorumTranscriptAndFri": ("TRANSCRIPT", "run"),
    "IQuorumRecAirEval": ("REC", "evaluate"),
    "IQuorumFoldEval": ("FOLD", "evaluate"),
    "IQuorumWrapBinding": ("WRAP_BINDING", "evaluate"),
    "IQuorumWrapAirEval": ("WRAP_AIR", "evaluate"),
}
FP4_TARGETS = {interface.replace("IQuorum", "IQuorumFp4"): target for interface, target in DISPATCH_TARGETS.items()}
FP4_TARGETS["IQuorumFp4WindowEval"] = ("WINDOW_EVAL", "evaluate")
# Solidity maps a call instruction to the whole call expression, so these are prefixes.
DISPATCH = {f"{interface}({target}).{method}(" for interface, (target, method) in DISPATCH_TARGETS.items()}
CTRL_STATIC = "staticcall(gas(), verifier, add(input, 32), mload(input), 0, 32)"
CTRL_CALL = "call(requestedGas, target, value, add(data, 32), mload(data), 0, 0)"
ADAPTER_SOURCE = "ZeroDkgQuorumVerifierAdapter.sol"
LEAN_ADAPTER = "LeanSphincsStarkErc8569Adapter"
LEAN_AIR_FILE = "LeanSphincsL2AirEval.sol"
LEAN_EXAMPLES = {
    LEAN_ADAPTER: f"{LEAN_ADAPTER}.sol",
    "LeanSphincsL2Verifier": "LeanSphincsL2Verifier.sol",
    "LeanSphincsL2AirEval": LEAN_AIR_FILE,
    "LeanSphincsL2" + "Key": LEAN_AIR_FILE,
}
MLDSA_ADAPTER = "MlDsa65StarkErc8569Adapter"
MLDSA_AIR_SOURCE = "MlDsa65L2AirEval.sol"
MLDSA_EXAMPLES = {
    MLDSA_ADAPTER: f"{MLDSA_ADAPTER}.sol",
    "MlDsa65L2Verifier": "MlDsa65L2Verifier.sol",
    "MlDsa65L2AirEval": MLDSA_AIR_SOURCE,
    "MlDsa65L2Key": MLDSA_AIR_SOURCE,
}
SIGNER_SOURCE = "SafeQuorumErc1271Signer.sol"
SINGLE_EXAMPLE = "single-l2-erc8569"
SINGLE_WRAPPERS = {
    "SingleL2Erc8569Adapter": (b"PROOF_VERIFIER", b"VERIFIER_CODE_HASH"),
    "SafeSingleL2Signer": (b"QUORUM_VERIFIER", b"QUORUM_VERIFIER_CODE_HASH"),
}
SINGLE_TEST = "SafeSingleL2.t.sol"
SINGLE_HARNESS = {
    "ISafe", "SingleL2Vm", "SafeRuntime", "SingleL2Base", "SingleL2WireProbe",
    "SingleL2FixtureSigner", "SafeSingleL2Test", "SingleL2GuardsTest", "SingleL2DeploymentTest",
}
EXAMPLE_CONTRACTS = {
    "ZeroDkgQuorumVerifierAdapter": ADAPTER_SOURCE,
    "SafeQuorumErc1271Signer": SIGNER_SOURCE,
    "ZeroDkgSafeTxSigner": SIGNER_SOURCE,
    "ZeroDkgErc1271DigestSigner": SIGNER_SOURCE,
}
SIGNER_PARENTS = {
    b"ZeroDkgErc1271DigestSigner": b"ZeroDkgSafeTxSigner",
    b"ZeroDkgSafeTxSigner": b"SafeQuorumErc1271Signer",
}
EXAMPLE_INTERFACES = {
    "IQuorumVerifier": "IQuorumVerifier.sol", "IERC165": "IQuorumVerifier.sol", "IERC1271": SIGNER_SOURCE,
    "CodePrefixVm": "CodePrefixFixtures.sol",
}
EXAMPLE_STATIC = "staticcall(gas(), target, add(input, 32), mload(input), 0, 32)"
# Pin the complete library, including the codehash guard and the assembly target.
VERIFIER_CALL = b" ".join(b"""
    library VerifierCall {
        error InvalidVerifier();
        function pin(address target) internal view returns (bytes32) {
            bool invalidCode;
            assembly ("memory-safe") {
                extcodecopy(target, 0, 0, 1)
                invalidCode := or(iszero(extcodesize(target)), eq(byte(0, mload(0)), 0xef))
            }
            if (invalidCode) revert InvalidVerifier();
            return target.codehash;
        }
        function check(address target, bytes32 codeHash, bytes memory input) internal view returns (bool valid) {
            if (target.codehash != codeHash) return false;
            assembly ("memory-safe") {
                let success := staticcall(gas(), target, add(input, 32), mload(input), 0, 32)
                valid := and(and(success, eq(returndatasize(), 32)), eq(mload(0), 1))
            }
        }
    }
""".split())
EXAMPLE_CHECK = re.compile(
    rb"(?<![\w$])VerifierCall\s*\.\s*check\s*\(\s*address\s*\(\s*(?P<verifier>verifier)\s*\)\s*,"
    rb"\s*(?P<verifierCodeHash>verifierCodeHash)\s*,\s*input\s*\)"
)
# solc 0.8.30 emits this reverting stub for the inlined internal library.
VERIFIER_CALL_STUB = bytes.fromhex("73" + "00" * 20 + "301460806040525f5ffd")
STORAGE = {0x54, 0x55, 0x5C, 0x5D}
NEVER = {0x1E, 0xF0, 0xF2, 0xF4, 0xF5, 0xFF}
CALL_OPS = {0xF1, 0xF2, 0xF4, 0xFA}
STORAGE_FREE = VERIFIERS | NO_CALL_LIBS
CALL_FREE = STORAGE_FREE - RECURSIVES
# Comments and string literals may hold delimiters and identifiers that are not code.
MASKED = re.compile(rb"""//[^\r\n]*|/\*.*?\*/|"(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*'""", re.DOTALL)
# A member call, a call with options, or a call on a parenthesized or indexed callee.
NESTED_CALL = re.compile(rb"\.\s*[a-zA-Z_$][\w$]*\s*[({]|[)\]]\s*[({]")
FUNCTION = re.compile(rb"\bfunction\s+(_callTarget|execute|cancelNonce|rotateRoster)\s*(?=\()")
FUNCTION_TYPE = re.compile(rb"(?<![\w$])function\s*\(")
HEADER_TOKEN = re.compile(rb"[a-zA-Z_$][\w$]*|[();{.]")
CALL_TARGET = re.compile(rb"(?<![\w$])_callTarget(?![\w$])")
IDENTIFIER = rb"[a-zA-Z_$][\w$]*"
IDENTIFIER_PATH = IDENTIFIER + rb"(?:\s*\.\s*" + IDENTIFIER + rb")*"
YUL_POINTER_WRITE = re.compile(rb"\.\s*(?:slot|offset)(?:\s*,\s*" + IDENTIFIER_PATH + rb")*\s*:=")
REVERT_ARGS = rb"(?:\s+" + IDENTIFIER_PATH + rb")?\s*\("
SOURCE_TOKEN = re.compile(IDENTIFIER + rb"|[^\s]")
CONTRACT = re.compile(
    rb"(?<![\w$])(?P<kind>contract|interface|library)\s+(?P<name>" + IDENTIFIER + rb")(?P<header>[^{};]*)\{"
)
ASSEMBLY = re.compile(rb"(?<![\w$])assembly\s*(?:\([^()]*\)\s*)?\{")
MODIFIER = re.compile(rb"(?<![\w$])modifier\s+(nonReentrant)(?![\w$])")
LITERAL = rb"(?:true|false|0x[\da-fA-F_]+|[0-9][\d_]*)"
VALUE = rb"(?:" + LITERAL + rb"|" + IDENTIFIER + rb")"
LOCK_BODY = re.compile(
    rb"\s*(?:if\s*\((?P<rejected>[^()]*)\)\s*(?P<braced>\{\s*)?"
    rb"(?P<revert>revert)" + REVERT_ARGS + rb"[^;{}]*\)\s*;(?(braced)\s*\})"
    rb"|(?P<require>require)\s*\((?P<required>[^(),]*)(?:,[^;{}]*)?\)\s*;)\s*"
    rb"(?P<lock>" + IDENTIFIER + rb")\s*=\s*(?P<entered>" + VALUE + rb")\s*;\s*_\s*;\s*"
    rb"(?P=lock)\s*=\s*(?P<reset>" + VALUE + rb")\s*;\s*"
)


class CallSite(NamedTuple):
    """Source location of a call instruction."""

    op: int
    expression: str
    path: Path
    start: int


def artifacts(directory: Path) -> dict[Path, dict]:
    """Read Foundry artifacts keyed by path within the output directory."""
    return {
        path.relative_to(directory): json.loads(path.read_bytes())
        for path in directory.glob("**/*.sol/*.json")
    }


def code(artifact: dict) -> bytes:
    """Decode a deployed bytecode object."""
    return bytes.fromhex(artifact["deployedBytecode"]["object"].removeprefix("0x"))


def resolve_source(contracts_dir: Path, filename: str) -> Path:
    """Normalize absolute, contracts-relative, and repository-relative source paths."""
    # Find the contracts root prefix even when the caller's working directory differs.
    path = Path(filename)
    if not path.is_absolute():
        for base in contracts_dir.parents:
            prefix = contracts_dir.relative_to(base)
            if path.is_relative_to(prefix):
                return Path(abspath(base / path))
        if contracts_dir.parts[-2:] == ("quorum", "contracts") and path.is_relative_to("quorum"):
            return Path(abspath(contracts_dir.parent.parent / path))
    # Keep compiler paths distinct even if a foreign source is a symlink into src/.
    return Path(abspath(contracts_dir / path))


def build_sources(directory: Path, fork: str, contracts_dir: Path) -> tuple[dict[str, Path], dict]:
    """Check compiler settings and resolve the build's Solidity source paths."""
    builds = list((directory / "build-info").glob("*.json"))
    if len(builds) != 1:
        raise ValueError(f"{fork}: expected one full build-info file, found {len(builds)}")
    build = json.loads(builds[0].read_bytes())
    settings = build["input"]["settings"]
    optimizer = settings["optimizer"]
    metadata = settings["metadata"]
    if settings.get("viaIR", False) is not False:
        raise ValueError(f"{fork}: viaIR must be false or absent")
    if (optimizer.get("enabled") is not True or type(optimizer.get("runs")) is not int
            or optimizer["runs"] != 10000):
        raise ValueError(f"{fork}: expected optimizer enabled with 10000 runs")
    if settings.get("evmVersion") != fork:
        raise ValueError(f"{fork}: expected evmVersion {fork}")
    if metadata.get("bytecodeHash") != "none" or metadata.get("appendCBOR") is not False:
        raise ValueError(f"{fork}: expected bytecodeHash none and appendCBOR false")

    return {
        source_id: resolve_source(contracts_dir, filename)
        for source_id, filename in build["source_id_to_path"].items()
    }, build


def artifact_source(
    path: Path, artifact: dict, mapped: dict[str, Path], contracts_dir: Path,
) -> Path:
    """Resolve the source using compiler provenance and the fork's build-info."""
    origins = set()
    for metadata in (artifact, artifact.get("metadata") or {}, artifact.get("rawMetadata") or {}):
        if isinstance(metadata, str):
            metadata = json.loads(metadata)
        target = metadata.get("compilationTarget", metadata.get("settings", {}).get("compilationTarget"))
        if target is not None:
            if len(target) != 1 or next(iter(target.values())) != path.stem:
                raise ValueError(f"{path}: invalid compilationTarget")
            origins.add(resolve_source(contracts_dir, next(iter(target))))
    absolute_path = (artifact.get("ast") or {}).get("absolutePath")
    if absolute_path is not None:
        origins.add(resolve_source(contracts_dir, absolute_path))
    if path.parent.name in mapped:
        origins.add(mapped[path.parent.name])
    if not origins:
        raise ValueError(f"{path}: unclassified non-empty artifact")
    if len(origins) != 1:
        raise ValueError(f"{path}: conflicting artifact source paths")
    source = origins.pop()
    if source.name != path.parent.name:
        raise ValueError(f"{path}: artifact source name differs from {source}")
    if path.parts[0] in {"src", "test", "script"} and source != contracts_dir / path.parent:
        raise ValueError(f"{path}: artifact directory disagrees with source {source}")
    return source


def check_remapped_library(name: str, filename: str, artifact: dict, build: dict) -> None:
    """Bind the stub to this fork's compiler input, library definition and deployed output."""
    unit = build["output"]["sources"][filename]
    tree = unit["ast"]
    compiled = build["output"]["contracts"][filename][name]
    deployed = compiled["evm"]["deployedBytecode"]
    if (artifact.get("id") != unit["id"] or build["source_id_to_path"][str(unit["id"])] != filename
            or tree.get("absolutePath") != filename
            or artifact.get("abi") != [] or compiled.get("abi") != []
            or code(artifact) != code(compiled["evm"])
            or artifact["deployedBytecode"]["sourceMap"] != deployed["sourceMap"]):
        raise ValueError(f"{name}: expected an empty-ABI library stub matching build-info")

    definitions = [node for node in tree["nodes"] if node["nodeType"] == "ContractDefinition"]
    if len(definitions) != 1:
        raise ValueError(f"{name}: expected a single internal pure library")
    library = definitions[0]
    start, length, source_id = map(int, library["src"].split(":"))
    # compiler_sources also checks this input against the file on disk.
    data = mask(build["input"]["sources"][filename]["content"].encode())
    header = re.compile(rb"library\s+" + name.encode() + rb"\s*\{")
    if (library.get("contractKind") != "library" or library.get("name") != name
            or source_id != unit["id"] or start < 0 or start + length > len(data)
            or not header.match(data, start, start + length) or brace_depth(data, 0, start) != 0):
        raise ValueError(f"{name}: expected an internal pure library")
    for member in library["nodes"]:
        kind = member["nodeType"]
        if kind == "StructDefinition":
            continue
        if member.get("visibility") in {"internal", "private"}:
            if kind == "FunctionDefinition" and member.get("stateMutability") == "pure":
                continue
            if kind == "VariableDeclaration" and member.get("mutability") == "constant":
                continue
        raise ValueError(f"{name}: unexpected member in internal pure library")


def instructions(
    name: str, runtime: bytes, source_map: str, *, allow_data: bool = True,
) -> Iterator[tuple[int, int, list[str]]]:
    """Walk Solidity's compressed source map one instruction at a time."""
    pc = 0
    location = [""] * 5
    for entry in source_map.split(";"):
        for i, field in enumerate(entry.split(":")):
            if i >= len(location):
                raise ValueError(f"{name}: invalid source-map entry {entry!r}")
            if field:
                location[i] = field
        if pc >= len(runtime):
            raise ValueError(f"{name}: source map extends past runtime at {pc}")
        op = runtime[pc]
        yield pc, op, location
        pc += 1 + (op - 0x5F if 0x60 <= op <= 0x7F else 0)
    if pc != len(runtime) and (not allow_data or pc > len(runtime) or runtime[pc] != 0xFE):
        raise ValueError(f"{name}: source map does not cover runtime at {pc}")


def call_site(
    name: str, pc: int, op: int, location: list[str], sources: dict[str, Path],
) -> CallSite:
    """Extract the mapped expression using Solidity's byte offsets."""
    try:
        start, length = map(int, location[:2])
        path = sources[location[2]]
    except (ValueError, KeyError) as error:
        raise ValueError(f"{name}: unmapped call at {pc}") from error
    data = path.read_bytes()
    if start < 0 or length <= 0 or start + length > len(data):
        raise ValueError(f"{name}: invalid source range for call at {pc}")
    return CallSite(op, data[start:start + length].decode(), path, start)


def check_example(
    examples: Path, source: Path, name: str, runtime: bytes, artifact: dict, sources: dict[str, Path],
) -> CallSite | None:
    """Allow only the exact example source/contract pairs, including compiler stubs."""
    lean = name in LEAN_EXAMPLES
    mldsa = name in MLDSA_EXAMPLES
    single = name in SINGLE_WRAPPERS and source == examples / SINGLE_EXAMPLE / f"{name}.sol"
    if lean:
        directory = examples / "leansphincs-stark-l2"
    elif mldsa:
        directory = examples / "mldsa65-stark-l2"
    else:
        directory = examples
    if source != source.resolve() or (source.parent != directory and not single):
        raise ValueError(f"{name}: unexpected example path {source}")
    if EXAMPLE_INTERFACES.get(name) == source.name:
        if runtime:
            raise ValueError(f"{name}: example interface must have empty runtime")
        return
    if name == "VerifierCall" and source.name == ADAPTER_SOURCE:
        if runtime != VERIFIER_CALL_STUB:
            raise ValueError(f"{name}: expected reverting library stub")
        return
    expected_map = LEAN_EXAMPLES if lean else (MLDSA_EXAMPLES if mldsa else EXAMPLE_CONTRACTS)
    if not single and expected_map.get(name) != source.name:
        raise ValueError(f"{name}: unknown example contract in {source}")

    if (lean and name != LEAN_ADAPTER) or (mldsa and name != MLDSA_ADAPTER):
        stub_lib = ("LeanSphincsL2" + "Key") if lean else "MlDsa65L2Key"
        air_call = "LeanSphincsL2AirEval(AIR).evaluate(" if lean else "MlDsa65L2AirEval(AIR).evaluate("
        verifier_name = "LeanSphincsL2Verifier" if lean else "MlDsa65L2Verifier"
        if not runtime or (name == stub_lib and runtime != VERIFIER_CALL_STUB):
            raise ValueError(f"{name}: missing runtime or invalid library stub")
        calls = []
        for pc, op, location in instructions(name, runtime, artifact["deployedBytecode"]["sourceMap"]):
            if op in NEVER | STORAGE | {0xF1}:
                raise ValueError(f"{name}: forbidden opcode 0x{op:02x} at {pc}")
            if op == 0xFA:
                site = call_site(name, pc, op, location, sources)
                if site.path != source or not site.expression.startswith(air_call):
                    raise ValueError(f"{name}: unexpected helper call at {pc}")
                calls.append(site)
        if len(calls) != int(name == verifier_name):
            raise ValueError(f"{name}: wrong number of helper calls")
        return

    # All wrappers inline the same codehash-checked call from the adapter file.
    calls = []
    previous = ()
    if runtime:
        source_map = artifact["deployedBytecode"]["sourceMap"]
        for pc, op, location in instructions(name, runtime, source_map, allow_data=False):
            if op in NEVER or op in STORAGE or op == 0xF1:
                raise ValueError(f"{name}: forbidden opcode 0x{op:02x} at {pc}")
            if op == 0xFA:
                calls.append((call_site(name, pc, op, location, sources), previous))
            previous = (*previous[-1:], op)
    if len(calls) != 1:
        raise ValueError(f"{name}: expected one STATICCALL to the verifier")
    site, operands = calls[0]
    # solc 0.8.30 loads the checked target with DUP8, then GAS. Check decoded
    # instructions so a literal precompile address cannot reuse the source span.
    if operands != (0x87, 0x5A):
        raise ValueError(f"{name}: expected DUP8 GAS before verifier STATICCALL")
    adapter = examples / ADAPTER_SOURCE
    if site.path != adapter or adapter.resolve() != adapter or site.expression != EXAMPLE_STATIC:
        raise ValueError(f"{name}: STATICCALL must come from VerifierCall.check")
    return site


def check_harness_call(name: str, pc: int, site: CallSite) -> None:
    """Allow only the baseline and quorum test call expressions."""
    op, expression = site.op, site.expression
    if site.path.parts[-3:] == ("quorum", "examples", "CodePrefixFixtures.sol"):
        if op == 0xFA and expression == "CODE_PREFIX_VM.getEvmVersion()":
            return
        if op == 0xF1 and expression.startswith((
            "CODE_PREFIX_VM.setEvmVersion(", "CODE_PREFIX_VM.etch(", "CODE_PREFIX_VM.mockCall(",
        )):
            return
    if site.path.name == SINGLE_TEST and name in {"SafeSingleL2Test", "SingleL2GuardsTest"}:
        if op == 0xFA and expression.startswith((
            "adapter.supportsInterface(", "adapter.verifyQuorum(", "adapter.verifyQuorum{gas: EXECUTION_LIMIT}(",
            "adapter.PROGRAM_ID(", "adapter.SELF(", "adapter.PROOF_VERIFIER(", "adapter.VERIFIER_CODE_HASH(",
            "signer.PROGRAM_ID(", "signer.SELF(", "signer.QUORUM_VERIFIER(", "signer.QUORUM_VERIFIER_CODE_HASH(",
            "signer.ROSTER_ROOT(", "signer.POLICY_WORD(", "signer.capacity(", "signer.threshold(", "signer.epoch(",
            "signer.actionPreimage(", "signer.actionDigest(", "signer.isValidSignature(",
            "safe.VERSION(", "safe.masterCopy(", "safe.getOwners(", "safe.getThreshold(", "safe.nonce(",
            "safe.getModulesPaginated(", "safe.getTransactionHash(", "QuorumActionTarget(payable(TARGET)).calls(",
        )):
            return
        if op == 0xF1 and expression.startswith((
            "mock.mockCall(", "mock.mockCallRevert(", "vm.deal(address(safe), 1)", "this.measureSafe(",
            "safe.setup(", "address(safe).call(", "address(safe).call{gas: EXECUTION_LIMIT}(",
        )):
            return
        if op == 0xF4 and name == "SingleL2GuardsTest" and "".join(expression.split()) in {
            "address(adapter).delegatecall(abi.encodeCall(IQuorumVerifier.verifyQuorum,(f.root,f.digest,f.policy,f.proof)))",
            "address(signer).delegatecall(abi.encodeCall(IERC1271.isValidSignature,(ROOT,sig)))",
        }:
            return
    if (name == "SingleL2FixtureSigner" and site.path.name == ADAPTER_SOURCE
            and op == 0xFA and expression == EXAMPLE_STATIC):
        return
    if op == 0xF1:
        allowed = expression.startswith((
            "vm.skip(", "vm.warp(", "vm.chainId(", "vm.etch(", "vm.expectRevert(", "vm.readLine(",
            "agg.submitBatch(", "ep.handleAggregatedOps(", "this.probe(",
            # Raw submitBatch calldata keeps dirty header words for the header corpus.
            "address(agg).call(",
            "controller.execute(", "controller.cancelNonce(", "controller.rotateRoster(",
        ))
    else:
        allowed = op == 0xFA and expression.startswith((
            "ep.getUserOpHash(", "agg.validateUserOpSignature(", "MinimalSlhStarkAccount(sender).executions(",
            "this.parse(", "this.binding(", "this.malformed(", "agg.publicInputsHash(",
            "agg.hashHeader(", "agg.aggregateSignatures(", "ep.nonces(",
            "MinimalStarkAccount(ops[i].sender).executions(",
            "MockEntryPointV07(h.entryPoint).getUserOpHash(",
            "Aggregator(h.aggregator).validateUserOpSignature(", "vm.parseBytes(",
            "vm.exists(", "vm.readFile(", "vm.parseJsonBytes(", "vm.getEvmVersion(",
            "CollisionHarness(harness).check(", "verifier.AIR_EVAL(", "recursive.WRAP(",
            "recursive.REC(", "recursive.REC_HASH(", "recursive.WRAP_HASH(",
            "recursive.PROGRAM_ID(", "eval.evaluate(", "recursive.verifyProof(",
            "P2SpxBatchVerifier(v1).verifyProof(", "this.canonical(",
            "json.readFile(", "json.toString(", "json.parseJson",
            "this.inverse(", "P2SpxAirEval(AIR_EVAL).evaluate(",
            "verifier.verifyProof(", "profiler.profile(", "vm.getCode(",
            "vm.readFileBinary(", "vm.lastCallGas(",
            "SlhRecAirEval(REC).evaluate(", "SlhWrapBindingAndAir(WRAP).evaluate(",
            "RecAirEval(REC).evaluate(", "WrapBindingAndAir(WRAP).evaluate(",
            "staticcall(gas(), verifier,", "verifier.verifyQuorumProof(",
        ))
    if (name == "LeanSphincsL2VerifierTest" and site.path.name == "LeanSphincsL2Verifier.t.sol"
            and op == 0xFA and expression.startswith(("adapter.verifyQuorum(", "adapter.supportsInterface(",
                                                     "adapter.PROGRAM_ID(", "verifier.PROGRAM_ID("))):
        return
    if (
        name == "MlDsa65L2VerifierTest"
        and site.path.name == "MlDsa65L2Verifier.t.sol"
        and op == 0xFA
        and expression.startswith((
            "adapter.verifyQuorum(",
            "adapter.supportsInterface(",
            "adapter.PROGRAM_ID(",
            "adapter.verifier(",
            "adapter.verifierCodeHash(",
            "verifier.PROGRAM_ID(",
            "verifier.actionDigestFor(",
            "verifier.AIR(",
            "verifier.airCodeHash(",
        ))
    ):
        return
    # The statement harness inherits the verifier, including its pinned evaluator call.
    if op == 0xFA and (
        (name == "MlDsa65L2StatementHarness" and site.path.name == "MlDsa65L2Verifier.sol"
         and expression.startswith("MlDsa65L2AirEval(AIR).evaluate("))
        or (name == "MlDsa65L2StatementTest" and site.path.name == "MlDsa65L2Statement.t.sol"
            and expression.startswith("harness.statementWords("))
    ):
        return
    if name == "Fp4FixtureVerifier" and site.path.name == "QuorumFp4RecursiveVerifier.sol" and op == 0xFA:
        prefixes = {f"{i}({t}).{m}(" for i, (t, m) in FP4_TARGETS.items()}
        if dispatch_prefix(expression, prefixes):
            return
    if (site.path.name == "QuorumCompact128V2Verifier.t.sol" and name == "QuorumCompact128V2VerifierTest"
            and op == 0xFA and expression.startswith((
                "verifier.PROGRAM_ID(", "probe.workAndQueries(", "probe.replay(", "this.foldRow(",
            ))):
        return
    if (site.path.name == "QuorumFp4Verifier.t.sol" and op == 0xFA
            and name in {"QuorumFp4VerifierTest", "QuorumFp4EvaluatorTest"}
            and expression.startswith(("IQuorumFp4WindowEval(windows).evaluate(", "binding.evaluate("))):
        return
    if (site.path.name == "QuorumFp4Verifier.t.sol" and name == "QuorumFp4VerifierTest" and op == 0xFA
            and expression.startswith((
                "this.absorptions(", "probe.replay(", "production.verifyQuorumProof(",
                "production.PROGRAM_ID(", "verifier.PROGRAM_ID(", "this.parseCapacity(", "cubic.verifyQuorumProof(",
            ))):
        return
    if (site.path.name == "QuorumFp4Verifier.t.sol" and name == "QuorumFp4EvaluatorTest" and op == 0xFA
            and expression.startswith((
                "this.checkEvaluators(", "Fp4FixtureTranscript(fixtureTranscript).run(",
                "IQuorumFp4RecAirEval(rec).evaluate(", "IQuorumFp4FoldEval(fold).evaluate(",
            ))):
        return
    if (site.path.name == "QuorumFp4Verifier.t.sol" and name == "QuorumFp4CanonicalTest" and op == 0xFA
            and expression.startswith("this.canonicalLeaf(")):
        return
    if (site.path.name == "QuorumVerifierWire.t.sol" and name == "QuorumControllerTest" and op == 0xF1
            and expression in {
                "vm.deal(address(controller), 1)",
                'controller.execute{gas: 320_000}(a, "", "")',
                'controller.execute{gas: 550_000}(a, "", "")',
            }):
        return
    if site.path.name == "SafeQuorumErc1271Signer.t.sol" and op == 0xFA:
        if name == "SafeQuorumErc1271SignerTest" and expression.startswith((
            "signer.isValidSignature(", "other.isValidSignature(", "owner.isValidSignature(",
            "adapter.supportsInterface(", "adapter.verifyQuorum(", "broken.verifyQuorum(",
            "wireOnly.verifyQuorum(",
        )):
            return
        if name == "ZeroDkgErc1271DigestSignerTest" and expression.startswith((
            "owner.isValidSignature(", "other.isValidSignature(", "owner.actionDigest(",
            "wireOnly.verifyQuorum(",
        )):
            return
        if name == "QuorumSignerPolicyTest" and expression.startswith((
            "signer.isValidSignature(", "adapter.verifyQuorum(",
        )):
            return
        if name == "QuorumAdapterRootTest" and expression.startswith(("adapter.verifyQuorum(",)):
            return
    if (
        site.path.name == "QuorumRotationE2E.t.sol"
        and op == 0xFA
        and name == "QuorumRotationE2ETest"
        and expression.startswith((
            "controller.rosterRootHi(", "controller.rosterRootLo(",
            "controller.policyWord(", "controller.rotationNonce(",
            "controller.nonceUsed(", "adapter.verifyQuorum(",
        ))
    ):
        return
    if (
        site.path.name == "QuorumZkE2E.t.sol"
        and op == 0xFA
        and name == "QuorumZkE2ETest"
        and expression.startswith(("harness.maskOffset(", "this.evaluate("))
    ):
        return
    if (
        site.path.name == "QuorumZkE2E.t.sol"
        and op == 0xFA
        and name == "QuorumSaltedFriTest"
        and expression.startswith("this.saltedAuthenticate(")
    ):
        return
    if not allowed:
        raise ValueError(f"{name}: disallowed harness call 0x{op:02x} at {pc}: {expression}")


def mask(source: bytes) -> bytes:
    """Blank comments and strings without changing Solidity source-map byte offsets."""
    return MASKED.sub(lambda match: b" " * len(match[0]), source)


def closing_delimiter(source: bytes, start: int, opening: int, closing: int) -> int:
    """Return the matching closing delimiter in comment-masked Solidity source."""
    depth = 1
    for offset in range(start + 1, len(source)):
        if source[offset] == opening:
            depth += 1
        elif source[offset] == closing:
            depth -= 1
            if depth == 0:
                return offset
    raise ValueError(f"unclosed delimiter at source offset {start}")


def brace_depth(data: bytes, start: int, end: int) -> int:
    """Count enclosing braces over a span of masked source."""
    return data.count(b"{", start, end) - data.count(b"}", start, end)


def contract_bodies(data: bytes) -> dict[bytes, tuple[int, int]]:
    """Find the bodies of file-level contracts."""
    return {
        contract["name"]: (contract.end() - 1, closing_delimiter(data, contract.end() - 1, ord("{"), ord("}")))
        for contract in CONTRACT.finditer(data)
        if contract["kind"] == b"contract" and brace_depth(data, 0, contract.start()) == 0
    }


def members(data: bytes, body: tuple[int, int], declaration: bytes) -> list[re.Match[bytes]]:
    """Match complete state declarations directly inside a contract."""
    start, end = body
    return [
        match for match in re.compile(rb"(?<=[{};])\s*" + declaration).finditer(data, start + 1, end)
        if brace_depth(data, start + 1, match.start()) == 0
    ]


def assembly_bodies(data: bytes) -> list[tuple[int, int]]:
    """Find inline assembly bodies, including those marked memory-safe."""
    return [
        (assembly.end() - 1, closing_delimiter(data, assembly.end() - 1, ord("{"), ord("}")))
        for assembly in ASSEMBLY.finditer(data)
    ]


class Definition(NamedTuple):
    path: Path
    offset: int
    name: bytes
    kind: str


class Project:
    """Index project sources independently of which contracts produced bytecode."""

    def __init__(self, root: Path, paths: set[Path]):
        self.src = root / "src"
        self.data = {}
        self.definitions = {}
        self.imports = {}
        pending = sorted(paths, reverse=True)
        while pending:
            path = pending.pop()
            if path in self.data:
                continue
            raw = path.read_bytes()
            data = self.data[path] = mask(raw)
            for match in CONTRACT.finditer(data):
                if brace_depth(data, 0, match.start()) == 0:
                    key = path, match["name"]
                    if key in self.definitions:
                        raise ValueError(f"{path}: duplicate definition of {match['name'].decode()}")
                    self.definitions[key] = match
            # Find directives in masked code, then recover only their quoted path.
            for directive in re.finditer(rb"(?<![\w$])import\b[^;]*;", data):
                literal = next((m for m in MASKED.finditer(raw, *directive.span()) if m[0][:1] in (b'"', b"'")), None)
                if literal is None:
                    raise ValueError(f"{path}: invalid Solidity import")
                filename = literal[0][1:-1].decode()
                target = (Path(abspath(path.parent / filename)) if filename.startswith(".")
                          else resolve_source(root, filename))
                if target.suffix == ".sol" and target not in self.data and target.is_file():
                    pending.append(target)
                names = directive[0][6:-1].strip()
                self.imports.setdefault(path, []).append((target, names))

    def production(self, path: Path) -> bool:
        return path.is_relative_to(self.src) and path.resolve().is_relative_to(self.src)

    def resolve(self, path: Path, name: bytes, seen: frozenset = frozenset()) -> set[tuple[Path, bytes]]:
        """Follow plain, selective and namespace imports without treating unrelated files as visible."""
        key = path, name
        if key in seen:
            return set()
        found = {key} if key in self.definitions else set()
        for target, names in self.imports.get(path, []):
            if not names:
                found.update(self.resolve(target, name, seen | {key}))
            elif names.startswith(b"{"):
                for entry in names[1:names.index(b"}")].split(b","):
                    parts = entry.split()
                    if parts and parts[-1] == name:
                        found.update(self.resolve(target, parts[0], seen | {key}))
            else:
                parts = names.removesuffix(b"from").split()
                if not parts:
                    raise ValueError(f"{path}: invalid namespace import")
                alias = parts[-1]
                if name.startswith(alias + b"."):
                    found.update(self.resolve(target, name[len(alias) + 1:], seen | {key}))
        return found

    def definition(self, path: Path, name: bytes) -> re.Match[bytes]:
        match = self.definitions.get((path, name))
        if match is None:
            raise ValueError(f"{path}: missing contract body for {name.decode()}")
        return match

    def interface(self, path: Path, name: bytes) -> Definition:
        found = self.resolve(path, name)
        if len(found) == 1:
            origin, actual = found.pop()
            node = self.definition(origin, actual)
            if actual == name and node["kind"] == b"interface" and self.production(origin):
                return Definition(origin, node.start("name"), name, "interface")
        raise ValueError(f"{path}: expected visible interface {name.decode()} in src/")

    def hierarchy(self, source: Path) -> Iterator[tuple[Path, int, int]]:
        """Follow the controller's bases, including indirect bases with constructor arguments."""
        pending = [(source, CONTROLLER.encode())]
        seen = set()
        while pending:
            key = path, name = pending.pop()
            if key in seen:
                continue
            seen.add(key)
            node = self.definition(path, name)
            start = node.end() - 1
            yield path, start, closing_delimiter(self.data[path], start, ord("{"), ord("}"))
            header = node["header"].strip()
            if not header:
                continue
            if not re.match(rb"is\b", header):
                raise ValueError(f"{path}: unsupported inheritance header")
            rest = header[2:].strip()
            while rest:
                base = re.match(IDENTIFIER_PATH, rest)
                if base is None:
                    raise ValueError(f"{path}: invalid base contract")
                found = self.resolve(path, re.sub(rb"\s+", b"", base[0]))
                if len(found) != 1:
                    raise ValueError(f"{path}: unresolved base {base[0].decode()}")
                pending.extend(found)
                rest = rest[base.end():].strip()
                if rest.startswith(b"("):
                    rest = rest[closing_delimiter(rest, 0, ord("("), ord(")")) + 1:].strip()
                rest = rest.removeprefix(b",").strip()


def immutable(project: Project, path: Path, body: tuple[int, int], name: bytes, expected: bytes) -> re.Match[bytes]:
    """Accept an address or the exact expected interface, never a local declaration."""
    declarations = members(
        project.data[path], body,
        rb"(?P<type>address|" + expected + rb")\s+(?:(?:payable|public|private|internal)\s+)*"
        rb"immutable\s+(?:(?:public|private|internal)\s+)*"
        rb"(?P<name>" + name + rb")\s*(?:=[^;{}]*)?;",
    )
    if len(declarations) != 1:
        raise ValueError(f"{path}: {name.decode()} must be a contract-level immutable")
    return declarations[0]


def check_protected_names(project: Project, allowed: set[Definition]) -> None:
    """Reserve dispatch and builtin names across all compilation units, including Yul."""
    targets = {target.encode() for target, _ in FP4_TARGETS.values()} | {b"VERIFIER", b"WRAP_EVAL", b"SINGLE_AIR"}
    builtins = {b"require", b"revert"}
    interfaces = {item.name for item in allowed if item.kind == "interface"}
    if interfaces & (targets | builtins):
        raise ValueError("interface shadows a protected target or builtin")
    protected = targets | interfaces | builtins
    permitted = {(item.path, item.offset) for item in allowed}
    for path, data in project.data.items():
        assembly = assembly_bodies(data)
        for directive in re.finditer(rb"(?<![\w$])using\s*\{([^{}]*)\}", data):
            for entry in directive[1].split(b","):
                name = entry.strip().split(b".")[-1].strip()
                if name in protected:
                    raise ValueError(f"{path}: shadowing declaration of {name.decode()}")
        previous = b""
        for token in SOURCE_TOKEN.finditer(data):
            word, at = token[0], token.start()
            if word in protected and (path, at) not in permitted:
                # A Solidity declaration follows a type, data location, or keyword.
                # A builtin call can also follow an unbraced if/else or occur in Yul.
                builtin_call = word in builtins and previous in {b")", b"else", b"do"} and re.match(
                    REVERT_ARGS if word == b"revert" else rb"\s*\(", data[token.end():],
                )
                follows_type = previous in (b"]", b")") or (
                    re.fullmatch(IDENTIFIER, previous) and previous not in {b"return", b"delete", b"is"}
                )
                yul = any(start < at < end for start, end in assembly)
                if yul and word in builtins and re.match(rb"\s*\(", data[token.end():]):
                    builtin_call = previous != b"function"
                if (follows_type or yul) and not builtin_call:
                    raise ValueError(f"{path}: shadowing declaration of {word.decode()}")
            previous = word


def check_controller_verifier(source: Path, call: CallSite) -> int:
    """Return the immutable reference used to initialize the assembly address."""
    data = mask(source.read_bytes())
    target_offset = call.start + len(b"staticcall(gas(), ")
    start, end = contract_bodies(data)[CONTROLLER.encode()]
    assemblies = assembly_bodies(data)
    if (call.path != source or not start < call.start < end
            or not any(left < call.start < right for left, right in assemblies)
            or not data.startswith(call.expression.encode(), call.start)):
        raise ValueError(f"{CONTROLLER}: STATICCALL must be inside controller assembly")

    blocks = []
    for brace in re.finditer(rb"[{}]", data[start:call.start]):
        if brace[0] == b"{":
            blocks.append(start + brace.start())
        else:
            blocks.pop()
    if len(blocks) < 3:
        raise ValueError(f"{CONTROLLER}: missing function around STATICCALL")
    function_start = blocks[1]
    function_end = closing_delimiter(data, function_start, ord("{"), ord("}"))
    header_start = max(data.rfind(mark, start, function_start) for mark in (b";", b"}", b"{")) + 1
    alias = re.compile(rb"(?<=[{};])\s*address\s+(?P<name>verifier)\s*=\s*(?:VERIFIER|address\s*\(\s*VERIFIER\s*\))\s*;")
    bindings = {
        match.start("name"): match
        for match in alias.finditer(data, function_start + 1, call.start)
        if brace_depth(data, function_start + 1, match.start()) == 0
    }
    uses = {
        match.start()
        for match in re.compile(rb"(?<![\w$])verifier(?![\w$])").finditer(data, header_start, function_end)
        if any(left < match.start() < right for left, right in assemblies)
        or not re.match(rb"\s*\.\s*codehash\b", data[match.end():])
    }
    if (not re.match(rb"\s*function\s", data[header_start:function_start])
            or len(bindings) != 1 or uses != bindings.keys() | {target_offset}):
        raise ValueError(f"{CONTROLLER}: STATICCALL verifier must be bound to immutable VERIFIER")
    binding = next(iter(bindings.values()))
    return data.index(b"VERIFIER", binding.start(), binding.end())


class Guard(NamedTuple):
    definition: Definition
    body: re.Match[bytes]
    state: int


def lock_value(data: bytes, body: tuple[int, int], value: bytes) -> int | bool | None:
    """Resolve only literal values and literal constants in the guard's own contract."""
    if not re.fullmatch(LITERAL, value):
        constants = members(
            data, body, rb"(?:uint\d*|bool)\s+(?:(?:public|internal|private)\s+)?constant\s+"
            rb"(?:(?:public|internal|private)\s+)?" + re.escape(value) + rb"\s*=\s*(" + LITERAL + rb")\s*;",
        )
        if len(constants) != 1:
            return None
        value = constants[0][1]
    if value in (b"true", b"false"):
        return value == b"true"
    return int(value.replace(b"_", b""), 16 if value.startswith(b"0x") else 10)


def check_lock(data: bytes, modifier: re.Match[bytes], body: tuple[int, int]) -> tuple[re.Match[bytes], int] | None:
    """Recognize a straight-line storage lock with one guarded invocation."""
    header = re.compile(
        rb"\s*(?:\(\s*\)\s*)?(?:(?:virtual\b|override\b(?:\s*\([^()]*\))?)\s*)*\{",
    ).match(data, modifier.end())
    if header is None:
        return None
    end = closing_delimiter(data, header.end() - 1, ord("{"), ord("}"))
    match = LOCK_BODY.fullmatch(data, header.end(), end)
    if match is None:
        return None
    lock, entered, reset = (match[key] for key in ("lock", "entered", "reset"))
    on, off = lock_value(data, body, entered), lock_value(data, body, reset)
    if on is None or type(on) is not type(off) or on == off:
        return None
    boolean = isinstance(on, bool)
    state_type = rb"bool" if boolean else rb"uint\d*"
    states = members(
        data, body, state_type + rb"\s+(?:(?:public|internal|private|transient)\s+)*"
        rb"(?P<name>" + re.escape(lock) + rb")\s*(?:=\s*(?P<init>" + VALUE + rb")\s*)?;",
    )
    if len(states) != 1 or (states[0]["init"] and lock_value(data, body, states[0]["init"]) != off):
        return None
    if match["rejected"] is not None:
        predicate = re.sub(rb"\s+", b"", match["rejected"])
        valid = predicate in {lock + b"==" + entered, lock + b"!=" + reset} or (
            boolean and predicate == (lock if on else b"!" + lock)
        )
    else:
        predicate = re.sub(rb"\s+", b"", match["required"])
        valid = predicate in {lock + b"!=" + entered, lock + b"==" + reset} or (
            boolean and predicate == (b"!" + lock if on else lock)
        )
    return (match, states[0].start("name")) if valid else None


def check_lock_access(project: Project, guard: Guard) -> None:
    """Permit lock initialization and the two verified writes only."""
    lock = guard.body["lock"]
    word = rb"(?<![\w$])" + re.escape(lock) + rb"(?![\w$])"
    mutation = re.compile(
        rb"(?:\+\+|--|(?<![\w$])delete\b)\s*(?:\(\s*)*" + word
        + rb"|" + word + rb"\s*(?:\)\s*)*(?:\+\+|--|(?:[-+*/%&|^:]|<<|>>)?=(?!=|>)|\.\s*(?:slot|offset)\b)"
    )
    for path, source in project.data.items():
        data = source
        if path == guard.definition.path:
            start, end = guard.body.span()
            data = data[:start] + b" " * (end - start) + data[end:]
            data = data[:guard.state] + b" " * len(lock) + data[guard.state + len(lock):]
        if mutation.search(data):
            raise ValueError(f"{path}: illegal write or slot access to {lock.decode()}")
        # A tuple assignment can place the lock anywhere on the left-hand side.
        for assignment in re.finditer(rb"\)\s*=(?!=|>)", data):
            start = closing_delimiter(data[:assignment.start() + 1][::-1], 0, ord(")"), ord("("))
            if re.search(word, data[assignment.start() - start:assignment.start()]):
                raise ValueError(f"{path}: tuple assignment to {lock.decode()}")
        # Inlined helpers can overwrite the lock without naming it. Scan the entire source.
        if re.search(rb"(?<![\w$])[st]store\s*\(", source):
            raise ValueError(f"{path}: raw storage write")
        if YUL_POINTER_WRITE.search(source):
            raise ValueError(f"{path}: storage pointer reassignment")
        # Without a complete AST, a function pointer forged in assembly can hide a storage alias.
        if FUNCTION_TYPE.search(source):
            raise ValueError(f"{path}: function-type variables are not allowed")


def check_production_guards(project: Project, source: Path) -> Guard:
    """Require one verified guard in the controller's actual inheritance chain."""
    hierarchy = set(project.hierarchy(source))
    guards = []
    for path, data in project.data.items():
        if path != source and CALL_TARGET.search(data):
            raise ValueError(f"{CONTROLLER}: _callTarget referenced outside {source.name} in {path.name}")
        for modifier in MODIFIER.finditer(data):
            if not project.production(path):
                raise ValueError(f"{path}: nonReentrant outside src/")
            body = next((
                (start, end) for start, end in contract_bodies(data).values()
                if start < modifier.start() < end and brace_depth(data, start, modifier.start()) == 1
            ), None)
            checked = check_lock(data, modifier, body) if body else None
            if not checked:
                raise ValueError(f"{path.name}: nonReentrant must enforce a storage lock")
            if (path, *body) not in hierarchy:
                raise ValueError(f"{path}: missing nonReentrant in controller hierarchy or unused definition")
            definition = Definition(path, modifier.start(1), b"nonReentrant", "ModifierDefinition")
            guards.append(Guard(definition, *checked))
    if len(guards) != 1:
        raise ValueError(f"{CONTROLLER}: missing nonReentrant or multiple definitions")
    check_lock_access(project, guards[0])
    return guards[0]


def dispatch_prefix(expression: str, prefixes: set[str] = DISPATCH) -> str | None:
    """Return the dispatch prefix of a span that is exactly one call without nested calls."""
    prefix = next((item for item in prefixes if expression.startswith(item)), None)
    if prefix is None:
        return None
    data = mask(expression.encode())
    try:
        end = closing_delimiter(data, len(prefix) - 1, ord("("), ord(")"))
    except ValueError:
        return None
    # The argument list must close on the last byte and may not make another external call.
    if end != len(data) - 1 or NESTED_CALL.search(data, len(prefix), end):
        return None
    return prefix


def check_controller_guard(source: Path, call: CallSite) -> set[int]:
    """Check that the outbound call can be reached only through guarded execute bodies."""
    data = mask(source.read_bytes())
    controller = contract_bodies(data).get(CONTROLLER.encode())
    invocations = set()
    required = {b"cancelNonce", b"rotateRoster"}
    targets = []
    guarded = []
    declarations = set()
    for function in FUNCTION.finditer(data):
        # Assembly functions can reuse these names, so accept contract members only.
        if (not controller or not controller[0] < function.start() < controller[1]
                or brace_depth(data, 0, function.start()) != 1):
            raise ValueError(
                f"{CONTROLLER}: {function[1].decode()} must be declared directly in a contract body"
            )
        parameter_end = closing_delimiter(data, function.end(), ord("("), ord(")"))
        depth = 0
        header = []
        offsets = []
        for token in HEADER_TOKEN.finditer(data, parameter_end + 1):
            if token[0] == b"(":
                depth += 1
            elif token[0] == b")":
                depth -= 1
            elif depth == 0:
                if token[0] in (b";", b"{"):
                    break
                header.append(token[0])
                offsets.append(token.start())
        else:
            raise ValueError(f"{CONTROLLER}: missing function body or declaration terminator")
        # A qualified path names a different modifier.
        non_reentrant = {
            offsets[index] for index, word in enumerate(header) if word == b"nonReentrant"
            and (index == 0 or header[index - 1] != b".")
            and header[index + 1:index + 2] != [b"."]
        }
        is_target = function[1] == b"_callTarget"
        if is_target:
            visibility = {b"private", b"internal", b"public", b"external"}.intersection(header)
            if visibility not in ({b"private"}, {b"internal"}):
                raise ValueError(f"{CONTROLLER}: _callTarget must have private or internal visibility")
            declarations.add(function.start(1))
        if token[0] == b"{":
            start = token.start()
            span = (start, closing_delimiter(data, start, ord("{"), ord("}")))
            if is_target:
                targets.append(span)
            elif function[1] == b"execute":
                if non_reentrant:
                    guarded.append(span)
                    invocations.update(non_reentrant)
            else:
                if not non_reentrant:
                    raise ValueError(f"{CONTROLLER}: {function[1].decode()} requires nonReentrant")
                required.discard(function[1])
                invocations.update(non_reentrant)

    if required:
        raise ValueError(f"{CONTROLLER}: missing guarded {min(required).decode()}")

    if call.path != source or len(targets) != 1 or not targets[0][0] < call.start < targets[0][1]:
        raise ValueError(f"{CONTROLLER}: CALL must be inside _callTarget")

    invoked = False
    for use in CALL_TARGET.finditer(data):
        if use.start() in declarations:
            continue
        if not re.match(rb"\s*\(", data[use.end():]) or not any(
            start < use.start() < end for start, end in guarded
        ):
            raise ValueError(f"{CONTROLLER}: _callTarget may only be called inside nonReentrant execute")
        invoked = True
    if not invoked:
        raise ValueError(f"{CONTROLLER}: missing _callTarget call inside nonReentrant execute")
    return invocations


def solidity_paths(root: Path) -> Iterator[Path]:
    """Visit vendored dependencies too, without looping through symlinked directories."""
    seen = set()

    def fail(error: OSError) -> None:
        raise error

    for folder, directories, files in os.walk(root, followlinks=True, onerror=fail):
        resolved = Path(folder).resolve()
        if resolved in seen:
            directories.clear()
            continue
        seen.add(resolved)
        for file in files:
            if file.endswith(".sol"):
                yield Path(folder) / file


def ast_nodes(value: object) -> Iterator[dict]:
    if isinstance(value, dict):
        if "nodeType" in value:
            yield value
        for child in value.values():
            yield from ast_nodes(child)
    elif isinstance(value, list):
        for child in value:
            yield from ast_nodes(child)


def compiler_sources(
    root: Path, paths: set[Path], build: dict, artifacts: dict[Path, dict], mapped: dict[str, Path],
) -> dict[Path, dict]:
    """Collect all compiler inputs, including sources with no deployed runtime."""
    trees = {}

    def add(filename: str) -> Path:
        path = resolve_source(root, filename)
        if path.suffix == ".sol":
            paths.add(path)
        return path

    def register(path: Path, tree: dict) -> None:
        if tree.get("absolutePath") and add(tree["absolutePath"]) != path:
            raise ValueError(f"{path}: conflicting AST source paths")
        if trees.setdefault(path, tree) != tree:
            raise ValueError(f"{path}: conflicting ASTs")
        for node in ast_nodes(tree):
            if node.get("absolutePath"):
                add(node["absolutePath"])

    for section in ("input", "output"):
        for filename, unit in build.get(section, {}).get("sources", {}).items():
            path = add(filename)
            if "content" in unit and path.suffix == ".sol" and unit["content"].encode() != path.read_bytes():
                raise ValueError(f"{path}: source differs from compiler input")
            if unit.get("ast") is not None:
                register(path, unit["ast"])
    for filename, artifact in artifacts.items():
        for metadata in (artifact, artifact.get("metadata") or {}, artifact.get("rawMetadata") or {}):
            if isinstance(metadata, str):
                metadata = json.loads(metadata)
            for path in metadata.get("sources", {}):
                add(path)
            for path in metadata.get("compilationTarget", metadata.get("settings", {}).get("compilationTarget", {})):
                add(path)
        tree = artifact.get("ast")
        if tree is not None:
            register(artifact_source(filename, artifact, mapped, root), tree)
    return trees


class Ast:
    """Resolve solc IDs within a single fork, anchored to the source checks' byte offsets."""

    def __init__(self, trees: dict[Path, dict]):
        self.paths = trees.keys()
        self.by_id = {}
        self.at = {}
        assemblies = []
        for path, tree in trees.items():
            source_id = tree.get("src", "").split(":")[-1]
            for node in ast_nodes(tree):
                if node["nodeType"] == "InlineAssembly":
                    assemblies.append((path, node))
                if (source_id and "src" in node and node["nodeType"] in {
                    "Identifier", "IdentifierPath", "VariableDeclaration", "ModifierDefinition",
                    "ContractDefinition", "InterfaceDefinition", "UserDefinedTypeName",
                } and node["src"].split(":")[-1] != source_id):
                    raise ValueError(f"{path}: conflicting AST source IDs")
                if node["nodeType"] in {
                    "InterfaceDefinition", "ContractDefinition", "VariableDeclaration",
                    "ModifierDefinition", "FunctionDefinition",
                } and "id" in node:
                    if node["id"] in self.by_id:
                        raise ValueError(f"{path}: duplicate AST id {node['id']}")
                    self.by_id[node["id"]] = path, node
                if "src" in node and node["nodeType"] in {
                    "Identifier", "IdentifierPath", "UserDefinedTypeName", "RevertStatement", "FunctionCall",
                }:
                    offset = int(node["src"].split(":")[0])
                    self.at.setdefault((path, offset), []).append(node)
                if node["nodeType"] == "Identifier" and node.get("name") in {"require", "revert"}:
                    ref = node.get("referencedDeclaration")
                    # Some solc JSON encoders render builtin IDs as unsigned uint32.
                    builtin = node.get("typeDescriptions", {}).get("typeIdentifier", "")
                    if type(ref) is not int or not (
                        ref < 0 or (2**31 <= ref < 2**32 and builtin.startswith(f"t_function_{node['name']}_"))
                    ):
                        raise ValueError(f"{path}: AST {node['name']} must be a builtin")

        # A reference may point into a source indexed later in this fork.
        for path, assembly in assemblies:
            self.check_assembly(path, assembly)

    def check_assembly(self, path: Path, assembly: dict) -> None:
        """Reject function pointer reads and writes, and assignments to storage pointers."""
        for reference in assembly.get("externalReferences", []):
            ref = reference["declaration"]
            if type(ref) is not int or ref not in self.by_id:
                raise ValueError(f"{path}: unresolved AST assembly reference {ref}")
            _, declaration = self.by_id[ref]
            if declaration["nodeType"] != "VariableDeclaration":
                continue
            type_id = (declaration.get("typeDescriptions") or {}).get("typeIdentifier") or ""
            type_name = declaration.get("typeName") or {}
            if type_id.startswith("t_function_") or type_name.get("nodeType") == "FunctionTypeName":
                raise ValueError(f"{path}: AST function-type variable {ref} referenced in inline assembly")
        for node in ast_nodes(assembly.get("AST")):
            if node["nodeType"] == "YulAssignment" and any(
                target["name"].endswith((".slot", ".offset")) for target in node["variableNames"]
            ):
                raise ValueError(f"{path}: AST storage pointer reassignment in inline assembly")

    def reference(self, path: Path, offset: int, expected: Definition) -> None:
        if path not in self.paths:
            return
        name = expected.name.decode()
        nodes = self.at.get((path, offset), ())
        uses = [node for node in nodes if node["nodeType"] in {
            "Identifier", "IdentifierPath", "UserDefinedTypeName",
        } and "referencedDeclaration" in node]
        if not uses:
            raise ValueError(f"{path}:{offset}: missing AST reference to {name}")
        for use in uses:
            if expected.kind == "interface" and use["nodeType"] == "Identifier":
                # Both the outer dispatch and its inner conversion start at the same byte.
                for call in nodes:
                    if (call["nodeType"] == "FunctionCall" and call.get("expression") == use
                            and call.get("kind") != "typeConversion"):
                        raise ValueError(f"{path}: AST {name} must be a type conversion")
            ref = use["referencedDeclaration"]
            origin, node = self.by_id.get(ref, (None, {}))
            kind = node.get("nodeType")
            if kind == "InterfaceDefinition" or (kind == "ContractDefinition" and node.get("contractKind") == "interface"):
                kind = "interface"
            if (origin != expected.path or kind != expected.kind or node.get("name") != name
                    or use.get("name", name) != name or type(ref) is not int or ref < 0):
                raise ValueError(f"{path}:{offset}: invalid AST reference to {expected.kind} {name}")
            start, length, _ = map(int, node["src"].split(":"))
            if (not start <= expected.offset < start + length
                    or ("nameLocation" in node and int(node["nameLocation"].split(":")[0]) != expected.offset)):
                raise ValueError(f"{path}: AST declaration does not match {name}")
            if kind == "VariableDeclaration" and (
                node.get("mutability") != "immutable" or not node.get("stateVariable", True)
            ):
                raise ValueError(f"{path}: AST {name} must be immutable")

    def guard(self, guard: Guard) -> None:
        path = guard.definition.path
        if path not in self.paths:
            return
        if not any(origin == path and node["nodeType"] == "ModifierDefinition"
                   and node.get("name") == "nonReentrant" for origin, node in self.by_id.values()):
            raise ValueError(f"{path}: missing AST ModifierDefinition for nonReentrant")
        # Custom-error reverts have a RevertStatement in place of a builtin Identifier.
        name = "require" if guard.body["require"] else "revert"
        nodes = self.at.get((path, guard.body.start(name)), ())
        if not any((node["nodeType"] == "Identifier" and node.get("name") == name)
                   or (name == "revert" and node["nodeType"] == "RevertStatement") for node in nodes):
            raise ValueError(f"{path}: missing AST builtin {name}")


def check_instructions(
    name: str, runtime: bytes, source_map: str, sources: dict[str, Path],
    production_source: Path | None, harness: bool,
) -> list[CallSite]:
    """Enforce the opcode and call-site policies for an artifact."""
    calls = []
    for pc, op, location in instructions(name, runtime, source_map):
        if production_source is not None and op in NEVER:
            raise ValueError(f"{name}: forbidden opcode 0x{op:02x} at {pc}")
        if name in STORAGE_FREE and op in STORAGE:
            raise ValueError(f"{name}: storage opcode 0x{op:02x} at {pc}")
        if op not in CALL_OPS:
            continue
        if name in CALL_FREE or (production_source is not None and name not in {*RECURSIVES, CONTROLLER}):
            raise ValueError(f"{name}: disallowed call opcode 0x{op:02x} at {pc}")
        site = call_site(name, pc, op, location, sources)
        if harness:
            check_harness_call(name, pc, site)
        else:
            calls.append(site)

    return calls


def example_function(data: bytes, body: tuple[int, int], name: bytes) -> tuple[int, int, int]:
    """Return the header start and body delimiters of a unique direct member."""
    functions = members(data, body, rb"function\s+" + name + rb"\s*\([^;{}]*\)[^;{}]*\{")
    if len(functions) != 1:
        raise ValueError(f"expected one example function {name.decode()}")
    start = functions[0].end() - 1
    return functions[0].start(), start, closing_delimiter(data, start, ord("{"), ord("}"))


def check_example_bindings(project: Project, ast: Ast, calls: list[tuple[str, Path, CallSite]]) -> None:
    """Bind the inlined library call and the wrapper arguments for this fork."""
    if not calls:
        return
    adapter = project.src.parent.parent / "examples" / ADAPTER_SOURCE
    data = project.data[adapter]
    library = project.definition(adapter, b"VerifierCall")
    start = library.end() - 1
    end = closing_delimiter(data, start, ord("{"), ord("}"))
    # Keep string literals in the pin, but use masked, byte-aligned data for source maps.
    raw = adapter.read_bytes()[library.start():end + 1]
    stripped = MASKED.sub(lambda match: b" " if match[0].startswith(b"/") else match[0], raw)
    if b" ".join(stripped.split()) != VERIFIER_CALL:
        raise ValueError(f"{adapter}: unexpected library source for VerifierCall.check")
    _, left, right = example_function(data, (start, end), b"check")
    for name, source, site in calls:
        if not left < site.start < right or not data.startswith(EXAMPLE_STATIC.encode(), site.start):
            raise ValueError(f"{name}: STATICCALL must be inside VerifierCall.check")
        if project.resolve(source, b"VerifierCall") != {(adapter, b"VerifierCall")}:
            raise ValueError(f"{name}: expected VerifierCall.check from {ADAPTER_SOURCE}")
        check_example_wrapper(project, ast, source, name)


def check_example_wrapper(project: Project, ast: Ast, source: Path, name: str) -> None:
    """Require the wrapper's verification method to pass its own immutable fields."""
    data = project.data[source]
    owner = name.encode()
    # Follow the exact inheritance chain to the shared ERC-1271 method and immutable fields.
    while owner in SIGNER_PARENTS:
        parent = SIGNER_PARENTS[owner]
        derived = project.definition(source, owner)
        if derived["kind"] != b"contract" or derived["header"].split() != [b"is", parent]:
            raise ValueError(f"{owner.decode()}: expected to inherit {parent.decode()}")
        owner = parent
    body = contract_bodies(data)[owner]
    adapter = source.name == ADAPTER_SOURCE or name in {"SingleL2Erc8569Adapter", LEAN_ADAPTER, MLDSA_ADAPTER}
    method = b"verifyQuorum" if adapter else b"isValidSignature"
    header, start, end = example_function(data, body, method)
    # Each file has just one call, even when multiple artifacts share the signer method.
    uses = list(re.finditer(rb"(?<![\w$])VerifierCall\s*\.\s*check(?![\w$])", data))
    pattern = EXAMPLE_CHECK
    target, code_hash = b"verifier", b"verifierCodeHash"
    if name in SINGLE_WRAPPERS:
        target, code_hash = SINGLE_WRAPPERS[name]
        pattern = re.compile(
            rb"VerifierCall\s*\.\s*check\s*\(\s*(?P<verifier>" + target
            + rb")\s*,\s*(?P<verifierCodeHash>" + code_hash + rb")\s*,\s*input\s*\)"
        )
    call = pattern.match(data, uses[0].start(), end) if len(uses) == 1 else None
    if not call or call.start() <= start:
        raise ValueError(f"{name}: expected VerifierCall.check with immutable verifier arguments")

    verifier_type = b"IQuorumProofVerifier" if adapter else b"IQuorumVerifier"
    if name == MLDSA_ADAPTER:
        verifier_type = b"MlDsa65L2Verifier"
    elif name in SINGLE_WRAPPERS:
        verifier_type = b"address"
    elif name == LEAN_ADAPTER:
        verifier_type = b"LeanSphincsL2Verifier"
    for group, field, expected in (("verifier", target, verifier_type), ("verifierCodeHash", code_hash, b"bytes32")):
        member = immutable(project, source, body, field, expected)
        if field == code_hash and member["type"] != expected:
            raise ValueError(f"{name}: {field.decode()} must be bytes32")
        # Without a compiler AST, disallow even a parameter or local shadowing the field.
        offset = call.start(group)
        occurrences = [token.start() for token in SOURCE_TOKEN.finditer(data, header, end) if token[0] == field]
        if occurrences != [offset]:
            raise ValueError(f"{name}: ambiguous reference to immutable {field.decode()}")
        ast.reference(source, offset, Definition(source, member.start("name"), field, "VariableDeclaration"))


def check_dispatch(
    project: Project, ast: Ast, recursive: tuple[Path, list[CallSite]], name: str,
) -> set[Definition]:
    """Bind the mapped calls to their source declarations and, when available, solc IDs."""
    source, calls = recursive
    data = project.data[source]
    body = contract_bodies(data)[name.encode()]
    allowed = set()
    dispatch = {}
    targets = FP4_TARGETS if name in QUARTIC_RECURSIVES else DISPATCH_TARGETS
    if name == SINGLE_RECURSIVE:
        targets = SINGLE_TARGETS
    for interface, (target, method) in targets.items():
        member = immutable(project, source, body, target.encode(), interface.encode())
        helper = project.interface(source, interface.encode())
        state = Definition(source, member.start("name"), target.encode(), "VariableDeclaration")
        allowed.update((state, helper))
        if member["type"] == b"address":
            prefix = f"{interface}({target}).{method}("
            dispatch[prefix] = state, helper
        else:
            ast.reference(source, member.start("type"), helper)
            dispatch[f"{target}.{method}("] = state, None

    matched = []
    for site in calls:
        prefix = dispatch_prefix(site.expression, set(dispatch))
        if (site.op != 0xFA or site.path != source or not body[0] < site.start < body[1]
                or prefix is None or not data.startswith(prefix.encode(), site.start)):
            raise ValueError(f"{name}: call 0x{site.op:02x} is not a verifier dispatch: {site.expression}")
        matched.append(prefix)
        state, helper = dispatch[prefix]
        if helper:
            ast.reference(source, site.start, helper)
        ast.reference(source, site.start + (len(helper.name) + 1 if helper else 0), state)
    if len(matched) != len(dispatch) or set(matched) != dispatch.keys():
        count = "six" if name in QUARTIC_RECURSIVES else "five"
        if name == SINGLE_RECURSIVE:
            count = "one"
        raise ValueError(f"{name}: expected exactly {count} STATICCALLs to the verifier dispatch set")

    return allowed


def check_controller_bindings(
    project: Project, ast: Ast, controller: tuple[Path, list[CallSite]],
) -> tuple[set[Definition], set[int]]:
    allowed = set()
    source, calls = controller
    static = [site for site in calls if site.op == 0xFA]
    outbound = [site for site in calls if site.op == 0xF1]
    if len(static) != 1 or static[0].expression != CTRL_STATIC:
        raise ValueError(f"{CONTROLLER}: expected one STATICCALL with the verifier expression")
    if len(outbound) != 1 or outbound[0].expression != CTRL_CALL:
        raise ValueError(f"{CONTROLLER}: expected one CALL with the target expression")
    invocations = check_controller_guard(source, outbound[0])
    body = contract_bodies(project.data[source])[CONTROLLER.encode()]
    member = immutable(project, source, body, b"VERIFIER", IDENTIFIER)
    state = Definition(source, member.start("name"), b"VERIFIER", "VariableDeclaration")
    allowed.add(state)
    if member["type"] != b"address":
        helper = project.interface(source, member["type"])
        allowed.add(helper)
        ast.reference(source, member.start("type"), helper)
    ast.reference(source, check_controller_verifier(source, static[0]), state)
    return allowed, invocations


def check_runtime(prague_out: Path, osaka_out: Path, contracts_dir: Path) -> int:
    """Check quorum build artifacts and return the number of identical runtimes."""
    contracts_dir = contracts_dir.resolve()
    prague = artifacts(prague_out)
    osaka = artifacts(osaka_out)
    sources, prague_build = build_sources(prague_out, "prague", contracts_dir)
    osaka_sources, osaka_build = build_sources(osaka_out, "osaka", contracts_dir)
    src, test = contracts_dir / "src", contracts_dir / "test"
    examples = contracts_dir.parent / "examples"
    all_paths = {path for directory in (src, test) for path in directory.rglob("*.sol") if path.is_file()}
    for path in (*sources.values(), *osaka_sources.values()):
        if path.suffix != ".sol":
            raise ValueError(f"unexpected non-Solidity source: {path}")
        all_paths.add(path)
    by_name = {}
    for path in sorted(all_paths):
        if path.name in by_name:
            raise ValueError(f"ambiguous artifact source name: {path.name} ({by_name[path.name]}, {path})")
        by_name[path.name] = path
    prague_mapped = {path.name: path for path in sources.values()}
    osaka_mapped = {path.name: path for path in osaka_sources.values()}

    if extra := sorted(osaka.keys() - prague.keys()):
        raise ValueError(f"{extra[0]}: missing Prague artifact")
    required = VERIFIERS | V2_LIBS | {CONTROLLER}
    if (examples / "leansphincs-stark-l2").is_dir():
        required.update(LEAN_EXAMPLES)
    if (examples / "mldsa65-stark-l2").is_dir():
        required.update(MLDSA_EXAMPLES)
    present = set()
    checked = {}
    example_calls = {"prague": [], "osaka": []}
    for path, artifact in sorted(prague.items()):
        runtime = code(artifact)
        if path not in osaka:
            raise ValueError(f"{path}: missing Osaka artifact")
        if runtime != code(osaka[path]):
            raise ValueError(f"{path}: Prague and Osaka runtimes differ")
        if len(runtime) > 24576:
            raise ValueError(f"{path}: {len(runtime)} bytes exceeds EIP-170 limit of 24576")
        name = path.stem
        source = artifact_source(path, artifact, prague_mapped, contracts_dir)
        if source != artifact_source(path, osaka[path], osaka_mapped, contracts_dir):
            raise ValueError(f"{path}: Prague and Osaka artifact sources differ")
        resolved = source.resolve()
        if (contracts_dir.parts[-2:] == ("quorum", "contracts")
                and (source.is_relative_to(examples) or resolved.is_relative_to(examples))):
            for fork, built, fork_sources in (
                ("prague", artifact, sources), ("osaka", osaka[path], osaka_sources),
            ):
                if source == resolved == examples / SINGLE_EXAMPLE / SINGLE_TEST and name in SINGLE_HARNESS:
                    if runtime:
                        check_instructions(name, runtime, built["deployedBytecode"]["sourceMap"],
                                           fork_sources, None, True)
                    continue
                site = check_example(examples, source, name, runtime, built, fork_sources)
                if site is not None:
                    example_calls[fork].append((name, source, site))
            if name in LEAN_EXAMPLES or name in MLDSA_EXAMPLES:
                present.add(name)
            continue
        if not runtime:
            continue
        production = source.is_relative_to(src) and resolved.is_relative_to(src)
        harness = source.is_relative_to(test) and resolved.is_relative_to(test)
        dependency = None
        if name in REMAPPED_LIBS and contracts_dir.parts[-2:] == ("quorum", "contracts"):
            filename = f"quorum/target/solidity-deps/{REMAPPED_LIBS[name]}/{name}.sol"
            if source == resolved == contracts_dir.parent.parent / filename and len(path.parts) == 2:
                dependency = filename
        # Dependencies get production opcode checks but cannot satisfy required src/ contracts.
        production_source = source if production or dependency else None
        if production_source is None:
            if name in STORAGE_FREE | {CONTROLLER}:
                raise ValueError(f"{path}: production artifact must originate from src/")
            if not harness:
                raise ValueError(f"{path}: unclassified non-empty artifact from {source}")
        if production and name in required:
            if name in present:
                raise ValueError(f"{name}: duplicate production artifact")
            present.add(name)
        for fork, built, fork_sources, build in (
            ("prague", artifact, sources, prague_build), ("osaka", osaka[path], osaka_sources, osaka_build),
        ):
            calls = check_instructions(name, runtime, built["deployedBytecode"]["sourceMap"],
                                       fork_sources, production_source, harness)
            if dependency:
                check_remapped_library(name, dependency, built, build)
            if production and name in {*RECURSIVES, CONTROLLER}:
                checked[fork, name] = source, calls

    if missing := required - present:
        raise ValueError(f"missing non-empty production runtimes: {', '.join(sorted(missing))}")
    if ((examples / SINGLE_EXAMPLE).is_dir()
            and (missing := SINGLE_WRAPPERS.keys() - {name for name, _, _ in example_calls["prague"]})):
        raise ValueError(f"missing Single L2 example runtimes: {', '.join(sorted(missing))}")
    root = contracts_dir.parent if contracts_dir.parts[-2:] == ("quorum", "contracts") else contracts_dir
    all_paths.update(solidity_paths(root))
    trees = {
        "prague": compiler_sources(contracts_dir, all_paths, prague_build, prague, prague_mapped),
        "osaka": compiler_sources(contracts_dir, all_paths, osaka_build, osaka, osaka_mapped),
    }
    project = Project(contracts_dir, all_paths)
    invocations = []
    allowed = set()
    for fork, units in trees.items():
        ast = Ast(units)
        check_example_bindings(project, ast, example_calls[fork])
        for name in sorted(RECURSIVES):
            allowed.update(check_dispatch(project, ast, checked[fork, name], name))
        names, offsets = check_controller_bindings(project, ast, checked[fork, CONTROLLER])
        allowed.update(names)
        invocations.append((ast, offsets))
    check_protected_names(project, allowed)
    controller = checked["prague", CONTROLLER][0]
    guard = check_production_guards(project, controller)
    for ast, offsets in invocations:
        for offset in offsets:
            ast.reference(controller, offset, guard.definition)
        ast.guard(guard)
    return len(prague)


def main(argv: list[str] | None = None) -> int:
    """Run the checks and report success or the first failure."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--prague-out", type=Path, default=Path("quorum/out"))
    parser.add_argument("--osaka-out", type=Path, default=Path("quorum/out-osaka"))
    parser.add_argument("--contracts-dir", type=Path, default=Path("quorum/contracts"))
    args = parser.parse_args(argv)
    try:
        count = check_runtime(args.prague_out, args.osaka_out, args.contracts_dir)
    except (OSError, ValueError, KeyError, TypeError, AttributeError) as error:
        print(f"runtime check failed: {error}", file=sys.stderr)
        return 1
    print(f"{count} identical, 0 CLZ, 0 MODEXP, 0 storage in {len(VERIFIERS)} verifiers, 1 guarded CALL")
    return 0


if __name__ == "__main__":
    sys.exit(main())
