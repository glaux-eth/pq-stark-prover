"""Run after a clean build for each fork. Compare every deployed artifact."""
import json
from pathlib import Path


def artifacts(directory):
    root = Path(directory)
    return {
        p.relative_to(root): json.loads(p.read_bytes())["deployedBytecode"]
        for p in root.glob("*.sol/*.json")
    }


def code(artifact):
    return bytes.fromhex(artifact["object"].removeprefix("0x"))


def check_instructions(name, artifact, sources, harness):
    # One source-map entry per instruction. PUSH payloads and the data
    # after solc's INVALID delimiter may contain arbitrary byte values.
    runtime = code(artifact)
    pc = 0
    location = [""] * 5
    for entry in artifact["sourceMap"].split(";"):
        for i, field in enumerate(entry.split(":")):
            if field:
                location[i] = field
        op = runtime[pc]
        assert op != 0x1E, (name, pc, "CLZ")
        # MODEXP is a call to address 5. Opcode 0x05 itself means SDIV.
        if op in (0xF1, 0xF2, 0xF4, 0xFA):
            start, length, source = location[:3]
            data = Path(sources[source]).read_bytes()
            expression = data[int(start):int(start) + int(length)].decode()
            if harness:
                check_harness_call(name, pc, op, expression)
            elif name == "MockEntryPointV07":
                assert expression.startswith((
                    "g.aggregator.validateSignatures(", "MinimalStarkAccount(op.sender).validateUserOp(",
                    "op.sender.call(op.callData)",
                )), (name, pc, expression)
            else:
                check_static_call(name, pc, op, expression)
            if not harness:
                print(name, pc, expression)
        pc += 1 + (op - 0x5F if 0x60 <= op <= 0x7F else 0)
    assert pc == len(runtime) or runtime[pc] == 0xFE, (name, pc)


def check_harness_call(name, pc, op, expression):
    # Test-only entry points are never allowed in production artifacts.
    if op == 0xF1:
        assert expression.startswith((
            "vm.skip(", "vm.warp(", "vm.chainId(", "vm.etch(", "vm.expectRevert(", "vm.readLine(",
            "agg.submitBatch(", "ep.handleAggregatedOps(", "this.probe(",
            # Raw submitBatch calldata keeps dirty header words for the header corpus.
            "address(agg).call(",
        )), (name, pc, expression)
    elif expression.startswith((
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
    )):
        assert op == 0xFA, (name, pc, expression)
    else:
        check_static_call(name, pc, op, expression)


def check_static_call(name, pc, op, expression):
    assert op == 0xFA and expression.startswith((
        "this.inverse(", "P2SpxAirEval(AIR_EVAL).evaluate(",
        "verifier.verifyProof(", "profiler.profile(", "vm.getCode(",
        "vm.readFileBinary(", "vm.lastCallGas(",
        "SlhRecAirEval(REC).evaluate(", "SlhWrapBindingAndAir(WRAP).evaluate(",
        "RecAirEval(REC).evaluate(", "WrapBindingAndAir(WRAP).evaluate(",
        "staticcall(gas(), verifier,",
    )), (name, pc, expression)


prague = artifacts("out")
osaka = artifacts("out-osaka")
assert prague and prague.keys() == osaka.keys()
build, = Path("out/build-info").glob("*.json")
sources = json.loads(build.read_bytes())["source_id_to_path"]
pending = {"GoldilocksExt3", "K384", "Fp3Vectors", "K384Vectors",
           "V2Vectors", "ProfiledV1", "V1GasProfile",
           "P2SpxRecursiveBatchVerifier", "WrapBindingAndAir", "RecAirEval",
           "K384Multiproof", "BatchBridgeV2", "OuterFri", "RecursiveAir", "Cubic",
           "P2SpxRecursivePrecomputed", "RecursiveRuntime", "StarkBatchAggregatorV2"}
pending.update({"StarkBatchAggregatorScheme3", "MockEntryPointV07", "MinimalStarkAccount"})
pending.update({"SlhRecursiveBatchVerifier", "SlhWrapBindingAndAir", "SlhRecAirEval",
                "BatchBridgeSlh", "SlhRecursivePrecomputed", "SlhRecursiveRuntime",
                "StarkBatchAggregatorSlh", "MinimalSlhStarkAccount"})
production = {p.name for p in Path("src").rglob("*.sol")}
count = 0
for path, artifact in sorted(prague.items()):
    assert code(artifact) == code(osaka[path]), path
    size = len(code(artifact))
    assert size <= 24576, (path.stem, size)
    if size:
        harness = path.stem not in pending and path.parent.name not in production
        print(path.stem, size)
        check_instructions(path.stem, artifact, sources, harness)
        count += 1
        pending.discard(path.stem)
assert not pending, pending
print(f"{len(prague)} identical runtimes, {count} nonempty runtimes within EIP-170, "
      f"0 CLZ, {count} call-site scans, 0 MODEXP")
