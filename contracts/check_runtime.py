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


def check_instructions(name, artifact, sources):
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
            assert op == 0xFA and expression.startswith((
                "this.inverse(", "P2SpxAirEval(AIR_EVAL).evaluate(",
                "verifier.verifyProof(", "profiler.profile(", "vm.getCode(",
                "vm.readFileBinary(", "vm.lastCallGas(",
            )), (name, pc, expression)
            print(name, pc, expression)
        pc += 1 + (op - 0x5F if 0x60 <= op <= 0x7F else 0)
    assert pc == len(runtime) or runtime[pc] == 0xFE, (name, pc)


prague = artifacts("out")
osaka = artifacts("out-osaka")
assert prague and prague.keys() == osaka.keys()
build, = Path("out/build-info").glob("*.json")
sources = json.loads(build.read_bytes())["source_id_to_path"]
pending = {"GoldilocksExt3", "K384", "Fp3Vectors", "K384Vectors",
           "V2Vectors", "ProfiledV1", "V1GasProfile"}
count = len(pending)
for path, artifact in sorted(prague.items()):
    assert code(artifact) == code(osaka[path]), path
    if path.stem in pending:
        check_instructions(path.stem, artifact, sources)
        pending.remove(path.stem)
assert not pending, pending
print(f"{len(prague)} identical runtimes, {count} new runtimes checked, 0 MODEXP, 0 CLZ")
