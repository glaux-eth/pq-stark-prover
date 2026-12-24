"""Exercise the quorum runtime checker with synthetic Foundry builds."""

import contextlib
import io
import json
import re
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

import check_runtime as checker

RECURSIVE = "QuorumRecursiveVerifier"
CONTROLLER = "ZeroDkgQuorumController"
VERIFIERS = (
    RECURSIVE, "QuorumTranscriptAndFri", "QuorumWrapBinding", "QuorumWrapAirEval",
    "QuorumRecAirEval", "QuorumFoldEval",
)
FP4_VERIFIERS = tuple(name.replace("Quorum", "QuorumFp4") for name in VERIFIERS) + ("QuorumFp4WindowEval",)
COMPACT = ("QuorumCompact128RecursiveVerifier", "QuorumCompact128TranscriptAndFri")
V2 = ("QuorumCompact128V2RecursiveVerifier", "QuorumCompact128V2TranscriptAndFri")
SINGLE = ("QuorumSingleL2RecursiveVerifier", "QuorumSingleL2AirEval")
V2_LIBS = (
    "QuorumCompact128V2Fri", "QuorumCompact128V2Wire",
    "QuorumCompact128V2Precomputed", "QuorumCompact128V2Runtime",
)
LIBRARIES = (
    "QuorumSingleL2Fri", "QuorumSingleL2Wire",
    *V2_LIBS,
    "QuorumCompact128Fri", "QuorumCompact128Wire",
    "QuorumFp4Air", "QuorumFp4Field", "QuorumFp4K384", "QuorumFp4Precomputed",
    "QuorumFp4Wire", "QuorumFp4Runtime", "QuorumFp4SaltedFri",
    "QuorumPrecomputed", "QuorumRuntime", "K384", "K384Multiproof", "OuterFri",
    "RecursiveAir", "Cubic", "GoldilocksExt3", "P2SpxRecursivePrecomputed",
)
DISPATCH = (
    "IQuorumTranscriptAndFri(TRANSCRIPT).run(",
    "IQuorumRecAirEval(REC).evaluate(",
    "IQuorumFoldEval(FOLD).evaluate(",
    "IQuorumWrapBinding(WRAP_BINDING).evaluate(",
    "IQuorumWrapAirEval(WRAP_AIR).evaluate(",
)
# Solidity 0.8.28 maps each STATICCALL to the whole call expression, arguments included.
DISPATCH_CALLS = (
    "IQuorumTranscriptAndFri(TRANSCRIPT).run(sh, stmt96, m, ctx8888, l2)",
    "IQuorumRecAirEval(REC).evaluate(ctx8888, m, inner.gamma, inner.beta, inner.derived.z, expected)",
    "IQuorumFoldEval(FOLD).evaluate(ctx8888, m, uint256(l2), _publicRlc(stmt96, inner.beta))",
    "IQuorumWrapBinding(WRAP_BINDING).evaluate(ctx8888, m, p[96:2976], c.z, c.alpha, inner.derived)",
    "IQuorumWrapAirEval(WRAP_AIR).evaluate(\n            ctx8888, m, c.z, c.alpha, inner.derived.z\n        )",
)
CTRL_STATIC = "staticcall(gas(), verifier, add(input, 32), mload(input), 0, 32)"
CTRL_CALL = "call(requestedGas, target, value, add(data, 32), mload(data), 0, 0)"
ADAPTER = "ZeroDkgQuorumVerifierAdapter"
SIGNER = "SafeQuorumErc1271Signer"
SAFE_TX = "ZeroDkgSafeTxSigner"
DIGEST_SIGNER = "ZeroDkgErc1271DigestSigner"
EXAMPLE_STATIC = "staticcall(gas(), target, add(input, 32), mload(input), 0, 32)"
LEAN_DIRECTORY = "leansphincs-stark-l2"
LEAN_VERIFIER = "LeanSphincsL2Verifier"
LEAN_AIR = "LeanSphincsL2AirEval"
LEAN_VK_NAME = "LeanSphincsL2" + "Key"
LEAN_ADAPTER = "LeanSphincsStarkErc8569Adapter"
LEAN_CALL = "LeanSphincsL2AirEval(AIR).evaluate(p[OOD:FRI], r.z, r.gamma, r.beta, r.publicEval, r.alpha)"
MLDSA_DIRECTORY = "mldsa65-stark-l2"
MLDSA_VERIFIER = "MlDsa65L2Verifier"
MLDSA_AIR = "MlDsa65L2AirEval"
MLDSA_LIB = "MlDsa65L2Key"
MLDSA_ADAPTER = "MlDsa65StarkErc8569Adapter"
MLDSA_CALL = "MlDsa65L2AirEval(AIR).evaluate(p[OOD:FRI], r.z, r.gamma, r.beta, r.publicEval, r.alpha)"
OTHER_STATIC = (
    "function other(address target, bytes memory input) view returns (bool ok) "
    f"{{ assembly {{ ok := {EXAMPLE_STATIC} }} }}"
)
INTERFACES = "\n".join(f"interface {prefix.split('(')[0]} {{}}" for prefix in DISPATCH)
STATUS_LOCK = """
    uint256 private constant _NOT_ENTERED = 1;
    uint256 private constant _ENTERED = 2;
    uint256 private _status = _NOT_ENTERED;
    modifier nonReentrant() {
        if (_status == _ENTERED) revert Reentrant();
        _status = _ENTERED;
        _;
        _status = _NOT_ENTERED;
    }
"""
LOCK = """
    bool private locked;
    modifier nonReentrant() {
        if (locked) revert Reentrant();
        locked = true;
        _;
        locked = false;
    }
"""


class RuntimeChecks(unittest.TestCase):
    """Create an independent pair of output directories for each test."""

    def setUp(self) -> None:
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.contracts = self.root / "quorum" / "contracts"
        self.out = self.root / "quorum" / "out"
        self.osaka = self.root / "quorum" / "out-osaka"
        self.sources: dict[str, str] = {}
        self.solidity: dict[str, bytes] = {}
        self.ids: dict[str, int] = {}

        self.recursive(DISPATCH_CALLS)
        quartic = FP4_VERIFIERS[0]
        window = "IQuorumFp4WindowEval(WINDOW_EVAL).evaluate(ctx, m, z, d)"
        code = self.solidity[RECURSIVE].decode().replace("Quorum", "QuorumFp4")
        code = code.replace("function verify()", "address public immutable WINDOW_EVAL; function verify()")
        code = code.replace("external view {", f"external view {{ {window};")
        self.source(quartic, "interface IQuorumFp4WindowEval {}\n" + code)
        calls = (window, *(call.replace("Quorum", "QuorumFp4") for call in DISPATCH_CALLS))
        self.write_artifact(quartic, b"\xfa" * len(calls), self.locations(quartic, calls))
        for name in (COMPACT[0], V2[0]):
            body = code[code.index("contract " + quartic):].replace(quartic, name)
            self.source(name, f'import "./{quartic}.sol";\n' + body)
            self.write_artifact(name, b"\xfa" * len(calls), self.locations(name, calls))
        single_call = "IQuorumSingleL2AirEval(SINGLE_AIR).evaluate(ood, z, gamma, beta, publicEval, alpha)"
        self.source(SINGLE[0], "interface IQuorumSingleL2AirEval {}\n"
                    f"contract {SINGLE[0]} {{ address public immutable SINGLE_AIR; "
                    f"function verify() external view {{ {single_call}; }} }}")
        self.write_artifact(SINGLE[0], b"\xfa", self.locations(SINGLE[0], (single_call,)))
        for name in (*VERIFIERS[1:], *FP4_VERIFIERS[1:], COMPACT[1], V2[1], SINGLE[1], *LIBRARIES):
            self.source(name, f"contract {name} {{}}")
            self.write_artifact(name, b"\x60\x1e\x00", "0:1:0:-:0;")

        self.controller_source()
        self.controller_artifact()
        self.source("QuorumInterface", "interface QuorumInterface {}")
        self.write_artifact("QuorumInterface", b"", "")
        self.source(
            "QuorumHarness",
            "vm.warp(1); vm.getCode(\"test\"); vm.exists(\"file\"); "
            "verifier.verifyQuorumProof(proof); controller.execute(args); "
            "controller.cancelNonce(nonce); controller.rotateRoster(roster); "
            "target.call(data);",
            "test",
        )
        self.write_artifact(
            "QuorumHarness",
            bytes.fromhex("f1 fa fa fa f1 f1 f1"),
            self.locations("QuorumHarness", (
                "vm.warp(1)", 'vm.getCode("test")', 'vm.exists("file")',
                "verifier.verifyQuorumProof(proof)", "controller.execute(args)",
                "controller.cancelNonce(nonce)", "controller.rotateRoster(roster)",
            )),
        )
        for fork in ("prague", "osaka"):
            self.write_build(fork)

    @staticmethod
    def write_json(path: Path, payload: dict) -> None:
        """Write a synthetic artifact or build-info file."""
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(payload), encoding="utf-8")

    def source(self, name: str, text: str, directory: str = "src") -> None:
        """Write a Solidity fixture and register its source ID."""
        filename = f"{directory}/{name}.sol"
        source_id = self.ids.setdefault(name, len(self.ids))
        self.sources[str(source_id)] = filename
        data = text.encode("utf-8")
        path = self.contracts / filename
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(data)
        self.solidity[name] = data

    def locations(self, name: str, expressions: tuple[str, ...]) -> str:
        """Map byte-offset expressions with inherited source-map fields."""
        entries = []
        for index, expression in enumerate(expressions):
            data = expression.encode("utf-8")
            offset = self.solidity[name].index(data)
            entry = f"{offset}:{len(data)}"
            if index == 0:
                entry += f":{self.ids[name]}:-:0"
            entries.append(entry)
        return ";".join(entries)

    def artifact_path(self, name: str, fork: str, source: str | None = None) -> Path:
        """Return the Foundry artifact path for a fixture."""
        out = self.out if fork == "prague" else self.osaka
        return out / f"{source or name}.sol" / f"{name}.json"

    def write_artifact(
        self, name: str, runtime: bytes, source_map: str, fork: str | None = None, *, source: str | None = None,
    ) -> None:
        """Write a runtime in both outputs unless a fork is specified."""
        for target in (fork,) if fork else ("prague", "osaka"):
            self.write_json(self.artifact_path(name, target, source), {
                "deployedBytecode": {"object": "0x" + runtime.hex(), "sourceMap": source_map},
            })

    def write_build(
        self, fork: str, changes: dict | None = None, metadata: dict | None = None,
    ) -> None:
        """Write full Foundry build-info with optional compiler setting changes."""
        out = self.out if fork == "prague" else self.osaka
        settings = {
            "optimizer": {"enabled": True, "runs": 10000},
            "evmVersion": fork,
            "metadata": {"bytecodeHash": "none", "appendCBOR": False},
        }
        settings.update(changes or {})
        settings["metadata"].update(metadata or {})
        self.write_json(out / "build-info" / "build.json", {
            "input": {"settings": settings},
            "source_id_to_path": self.sources,
        })

    def recursive(
        self, calls: tuple[str, ...], ops: bytes | None = None, *,
        declarations: str = "", before_calls: str = "", file_scope: str = "",
        interfaces: str = INTERFACES, rec_type: str = "address", bases: str = "",
    ) -> None:
        """Write the recursive verifier with one mapped call instruction per expression."""
        body = "\n".join(f"        {call};" for call in calls)
        immutables = "\n".join(
            f"    {rec_type if target == 'REC' else 'address'} public immutable {target};"
            for target in ("TRANSCRIPT", "WRAP_BINDING", "WRAP_AIR", "REC", "FOLD")
        )
        self.source(
            RECURSIVE,
            f"// Café\n{file_scope}\n{interfaces}\ncontract {RECURSIVE}{bases} {{\n{immutables}\n{declarations}\n"
            f"    function verify() external view {{\n{before_calls}\n{body}\n    }}\n}}\n",
        )
        self.write_artifact(RECURSIVE, ops or b"\xfa" * len(calls), self.locations(RECURSIVE, calls))

    def controller_source(
        self, modifier: str = "nonReentrant", extra_function: str = "", *,
        cancel: str = "nonReentrant", rotate: str = "nonReentrant",
        outside: bool = False, target_visibility: str = "private",
        lock: str = LOCK, binding: str = "address verifier = VERIFIER;",
        static: str = CTRL_STATIC, verifier_type: str = "address",
        before_call: str = "", file_scope: str = "", bases: str = "",
    ) -> None:
        """Write controller functions with a configurable guard, target location and visibility."""
        inside_target = "" if outside else f"assembly {{ result := {CTRL_CALL} }}"
        outside_target = f"function other() private {{ assembly {{ let r := {CTRL_CALL} }} }}" if outside else ""
        self.source(CONTROLLER, f"""
            // Café
            {file_scope}
            contract {CONTROLLER}{bases} {{
                {verifier_type} public immutable VERIFIER;
                {lock}
                function execute(bytes calldata data) external {modifier} returns (bool) {{
                    // _callTarget(fake); }}
                    string memory ignored = "_callTarget(fake); }}";
                    {before_call}
                    return _callTarget /* target */ (data);
                }}
                function cancelNonce() external {cancel} {{ /* cancel */ }}
                function rotateRoster() external {rotate} {{ /* rotate */ }}
                function verify() private {{
                    {binding}
                    assembly ("memory-safe") {{ let result := {static} }}
                }}
                function _callTarget(bytes calldata data) {target_visibility} returns (bool result) {{
                    {inside_target}
                }}
                {outside_target}
                {extra_function}
            }}
        """)

    def controller_artifact(self, static: str = CTRL_STATIC) -> None:
        """Map the controller calls and include all four storage instructions."""
        self.write_artifact(
            CONTROLLER, bytes.fromhex("fa f1 54 55 5c 5d"),
            self.locations(CONTROLLER, (static, CTRL_CALL)) + ";;;;",
        )

    def run_checker(self) -> tuple[int, str, str]:
        """Capture the command's status, standard output, and standard error."""
        output = io.StringIO()
        errors = io.StringIO()
        with contextlib.redirect_stdout(output), contextlib.redirect_stderr(errors):
            status = checker.main([
                "--prague-out", str(self.out), "--osaka-out", str(self.osaka),
                "--contracts-dir", str(self.contracts),
            ])
        return status, output.getvalue(), errors.getvalue()

    def assert_rejected(self, reason: str) -> None:
        """Check that the command rejects the fixture for the expected reason."""
        status, output, errors = self.run_checker()
        self.assertEqual(status, 1, (output, errors))
        self.assertEqual(output, "")
        self.assertIn(reason, errors)

    def test_happy_path_and_default_paths(self) -> None:
        result = subprocess.run(
            [sys.executable, str(Path(checker.__file__).resolve())],
            cwd=self.root, capture_output=True, text=True, check=False,
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stderr, "")
        self.assertEqual(
            result.stdout, "46 identical, 0 CLZ, 0 MODEXP, 0 storage in 19 verifiers, 1 guarded CALL\n",
        )

    def test_prague_and_osaka_bytecode_mismatch(self) -> None:
        self.write_artifact("K384", b"\x60\x1f\x00", "0:1:0:-:0;", "osaka")
        self.assert_rejected("Prague and Osaka runtimes differ")

    def test_missing_osaka_artifact(self) -> None:
        self.artifact_path("K384", "osaka").unlink()
        self.assert_rejected("missing Osaka artifact")

    def test_missing_prague_artifact(self) -> None:
        self.artifact_path("K384", "prague").unlink()
        self.assert_rejected("K384.json: missing Prague artifact")

    def test_eip170_limit(self) -> None:
        self.write_artifact("K384", b"\x00" * 24576, ";" * 24575)
        self.assertEqual(self.run_checker()[0], 0)
        self.write_artifact("K384", b"\x00" * 24577, ";" * 24576)
        self.assert_rejected("24577 bytes exceeds EIP-170 limit")

    def test_invalid_build_info_settings_on_either_fork(self) -> None:
        for fork, other in (("prague", "osaka"), ("osaka", "prague")):
            for changes, metadata, reason in (
                ({"viaIR": True}, None, "viaIR"),
                ({"viaIR": 0}, None, "viaIR"),
                ({"evmVersion": other}, None, "evmVersion"),
                ({"optimizer": {"enabled": False, "runs": 10000}}, None, "optimizer"),
                ({"optimizer": {"enabled": True, "runs": 200}}, None, "optimizer"),
                (None, {"appendCBOR": True}, "appendCBOR"),
                (None, {"bytecodeHash": "ipfs"}, "bytecodeHash"),
            ):
                with self.subTest(fork=fork, changes=changes, metadata=metadata):
                    self.write_build(fork, changes, metadata)
                    self.assert_rejected(reason)
                    self.write_build(fork, {"viaIR": False})

    def test_missing_full_build_info(self) -> None:
        (self.osaka / "build-info" / "build.json").unlink()
        self.assert_rejected("osaka: expected one full build-info file")

    def test_forbidden_production_opcodes(self) -> None:
        for op in (0x1E, 0xF0, 0xF2, 0xF4, 0xF5, 0xFF):
            with self.subTest(op=op):
                self.write_artifact("K384", bytes([op]), "0:1:0:-:0")
                self.assert_rejected(f"forbidden opcode 0x{op:02x}")

    def test_push_payloads_and_trailing_data_are_skipped(self) -> None:
        payload = bytes.fromhex("1e f0 f1 f2 f4 f5 fa ff 54 55 5c 5d")
        runtime = b"\x60\x1e\x7f" + payload.ljust(32, b"\x00") + b"\x5f\x00\xfe" + payload
        self.write_artifact("K384", runtime, "0:1:0:-:0;;;")
        self.assertEqual(self.run_checker()[0], 0)

    def test_mapped_invalid_opcode_does_not_end_the_scan(self) -> None:
        for runtime, reason in (
            (b"\xfe\x1e", "K384: forbidden opcode 0x1e at 1"),
            (b"\x00\xfe\x54", "K384: storage opcode 0x54 at 2"),
            (b"\xfe\xfe\xfa", "K384: disallowed call opcode 0xfa at 2"),
        ):
            with self.subTest(runtime=runtime):
                self.write_artifact("K384", runtime, "0:1:0:-:0" + ";" * (len(runtime) - 1))
                self.assert_rejected(reason)

    def test_source_map_must_cover_executable_runtime(self) -> None:
        self.write_artifact("K384", b"\x00\x1e", "0:1:0:-:0")
        self.assert_rejected("source map does not cover runtime")

    def test_storage_in_verifiers_and_libraries(self) -> None:
        for name in (*VERIFIERS, *FP4_VERIFIERS, *COMPACT, *V2, *SINGLE, *LIBRARIES):
            original = [self.artifact_path(name, fork).read_bytes() for fork in ("prague", "osaka")]
            for op in (0x54, 0x55, 0x5C, 0x5D):
                with self.subTest(name=name, op=op):
                    self.write_artifact(name, bytes([op]), "0:1:0:-:0")
                    self.assert_rejected(f"{name}: storage opcode 0x{op:02x}")
            for fork, data in zip(("prague", "osaka"), original):
                self.artifact_path(name, fork).write_bytes(data)

    def test_call_in_helper_verifier_or_library(self) -> None:
        for name in (*VERIFIERS[1:], *FP4_VERIFIERS[1:], COMPACT[1], V2[1], *LIBRARIES):
            for op in (0xFA, 0xF1):
                with self.subTest(name=name, op=op):
                    self.write_artifact(name, bytes([op]), "0:1:0:-:0")
                    self.assert_rejected(f"{name}: disallowed call opcode 0x{op:02x}")
            self.write_artifact(name, b"\x00", "0:1:0:-:0")

    def test_fp4_runtime_limits_and_parity(self) -> None:
        for name in (*FP4_VERIFIERS, *COMPACT, *V2):
            original = [self.artifact_path(name, fork).read_bytes() for fork in ("prague", "osaka")]
            with self.subTest(name=name):
                self.write_artifact(name, b"\x00", "0:1:0:-:0", "osaka")
                self.assert_rejected("Prague and Osaka runtimes differ")
                self.write_artifact(name, bytes(24577), "0:1:0:-:0" + ";" * 24576)
                self.assert_rejected("24577 bytes exceeds EIP-170 limit")
                self.write_artifact(name, b"\x1e", "0:1:0:-:0")
                self.assert_rejected(f"{name}: forbidden opcode 0x1e")
            for fork, data in zip(("prague", "osaka"), original):
                self.artifact_path(name, fork).write_bytes(data)

    def test_quartic_dispatch_requires_all_six_helpers(self) -> None:
        name = FP4_VERIFIERS[0]
        calls = tuple(call.replace("Quorum", "QuorumFp4") for call in DISPATCH_CALLS)
        self.write_artifact(name, b"\xfa" * len(calls), self.locations(name, calls))
        self.assert_rejected(f"{name}: expected exactly six STATICCALLs")

    def test_v2_dispatch_requires_all_six_helpers(self) -> None:
        name = V2[0]
        calls = tuple(call.replace("Quorum", "QuorumFp4") for call in DISPATCH_CALLS)
        self.write_artifact(name, b"\xfa" * len(calls), self.locations(name, calls))
        self.assert_rejected(f"{name}: expected exactly six STATICCALLs")

    def test_recursive_verifier_accepts_full_call_expressions(self) -> None:
        self.assertEqual(checker.DISPATCH, set(DISPATCH))
        for prefix, call in zip(DISPATCH, DISPATCH_CALLS):
            with self.subTest(call=call):
                self.assertTrue(call.endswith(")"))
                self.assertEqual(checker.dispatch_prefix(call), prefix)
        status, output, errors = self.run_checker()
        self.assertEqual((status, errors), (0, ""), output)

    def test_recursive_dispatch_ignores_delimiters_in_comments_and_strings(self) -> None:
        self.recursive((
            DISPATCH[0] + 'sh, /* ) other.check( */ stmt96, ")", m)',
            *DISPATCH_CALLS[1:4],
            DISPATCH[4] + "\n            ctx8888, // ) other.check(\n            m\n        )",
        ))
        status, output, errors = self.run_checker()
        self.assertEqual((status, errors), (0, ""), output)

    def test_recursive_verifier_call_count_and_dispatch(self) -> None:
        run, rec, fold, binding, _ = DISPATCH_CALLS
        other_run = DISPATCH[0] + "other, stmt96, m, ctx8888, l2)"
        for case, calls in (
            ("missing dispatch", DISPATCH_CALLS[:-1]),
            ("no dispatch", ()),
            ("repeated STATICCALL", DISPATCH_CALLS + (run,)),
            ("extra dispatch with other arguments", DISPATCH_CALLS + (other_run,)),
            ("duplicate dispatch replacing another", (run, rec, fold, binding, other_run)),
        ):
            with self.subTest(case=case):
                # The unmapped trailing INVALID keeps the runtime non-empty without any call.
                self.recursive(calls, b"\xfa" * len(calls) + b"\xfe")
                self.assert_rejected("expected exactly five STATICCALLs to the verifier dispatch set")

    def test_recursive_verifier_rejects_calls_that_are_not_plain_dispatch(self) -> None:
        run = DISPATCH_CALLS[0]
        arguments = run[len(DISPATCH[0]):]
        for case, call in (
            ("wrong target", "IQuorumTranscriptAndFri(OTHER).run(" + arguments),
            ("wrong interface", "IQuorumTranscript(TRANSCRIPT).run(" + arguments),
            ("wrong function", "IQuorumTranscriptAndFri(TRANSCRIPT).runUnchecked(" + arguments),
            ("call options", "IQuorumTranscriptAndFri(TRANSCRIPT).run{gas: limit}(" + arguments),
            ("prefix only", DISPATCH[0]),
            ("no argument list", DISPATCH[0][:-1]),
            ("unterminated", run[:-1]),
            ("trailing expression", run + " && other.check(m)"),
            ("unbalanced", run + ")"),
            ("closing parenthesis only in a comment", DISPATCH[0] + "sh /* ) */"),
            ("nested member call", DISPATCH[0] + "sh, other.check(m))"),
            ("nested dispatch", DISPATCH[0] + DISPATCH_CALLS[1] + ")"),
            ("nested call options", DISPATCH[0] + "sh, other.check{gas: limit}(m))"),
            ("nested call on a result", DISPATCH[0] + "sh, (other.check)(m))"),
            ("nested call on an element", DISPATCH[0] + "sh, checks[0](m))"),
        ):
            with self.subTest(case=case):
                self.assertIsNone(checker.dispatch_prefix(call))
                self.recursive((call, *DISPATCH_CALLS[1:]))
                self.assert_rejected(f"{RECURSIVE}: call 0xfa is not a verifier dispatch")

    def test_recursive_verifier_rejects_other_call_opcodes_and_extra_calls(self) -> None:
        self.recursive(DISPATCH_CALLS, b"\xf1" + b"\xfa" * 4)
        self.assert_rejected(f"{RECURSIVE}: call 0xf1 is not a verifier dispatch")
        self.recursive(DISPATCH_CALLS + ("ecrecover(digest, v, r, s)",))
        self.assert_rejected(f"{RECURSIVE}: call 0xfa is not a verifier dispatch: ecrecover(")

    def test_stage3_recursive_local_dispatch_target_shadowing(self) -> None:
        self.recursive(DISPATCH_CALLS, before_calls="address TRANSCRIPT = candidate;")
        self.assert_rejected("shadowing declaration of TRANSCRIPT")

    def test_stage3_recursive_file_level_interface_shadowing(self) -> None:
        self.recursive(
            DISPATCH_CALLS,
            file_scope="function IQuorumTranscriptAndFri(address candidate) pure returns (address) {}",
        )
        self.assert_rejected("shadowing declaration of IQuorumTranscriptAndFri")

    def test_dispatch_declarations_must_be_immutable_members_of_the_named_contract(self) -> None:
        data = self.solidity[RECURSIVE].decode()
        for replacement in ("address public REC;", ""):
            with self.subTest(replacement=replacement):
                edited = data.replace("address public immutable REC;", replacement)
                self.source(RECURSIVE, "contract Other { address public immutable REC; }\n" + edited)
                self.write_artifact(RECURSIVE, b"\xfa" * 5, self.locations(RECURSIVE, DISPATCH_CALLS))
                self.assert_rejected("REC must be a contract-level immutable")

    def test_dispatch_names_are_reserved_in_solidity_and_yul_declarations(self) -> None:
        for name, changes in (
            ("FOLD", {"declarations": "function other(address FOLD) external {}"}),
            ("REC", {"file_scope": "function other(address REC) {}"}),
            ("WRAP_AIR", {"before_calls": "assembly { let x, WRAP_AIR := source() }"}),
            ("IQuorumRecAirEval", {"before_calls": "address[] memory IQuorumRecAirEval;"}),
        ):
            with self.subTest(name=name):
                self.recursive(DISPATCH_CALLS, **changes)
                self.assert_rejected(f"shadowing declaration of {name}")

    def test_stage3_controller_verifier_alias_shadowing(self) -> None:
        self.controller_source(binding="address verifier = abi.decode(payload, (address));")
        self.controller_artifact()
        self.assert_rejected("STATICCALL verifier must be bound to immutable VERIFIER")

    def test_controller_rejects_verifier_alias_rebinding(self) -> None:
        for binding in (
            "address verifier = VERIFIER; verifier = candidate;",
            "address verifier = VERIFIER; assembly { verifier := candidate }",
            "{ address verifier = VERIFIER; }",
        ):
            with self.subTest(binding=binding):
                self.controller_source(binding=binding)
                self.controller_artifact()
                self.assert_rejected("STATICCALL verifier must be bound to immutable VERIFIER")

    def test_controller_requires_a_local_address_in_assembly(self) -> None:
        direct = CTRL_STATIC.replace(", verifier,", ", VERIFIER,")
        self.controller_source(binding="", static=direct)
        self.controller_artifact(direct)
        self.assert_rejected("expected one STATICCALL")

    def test_controller_accepts_codehash_read(self) -> None:
        self.controller_source(binding="address verifier = VERIFIER; if (verifier.codehash != HASH) revert Invalid();")
        self.controller_artifact()
        self.assert_accepted()

    def assert_accepted(self) -> None:
        status, output, errors = self.run_checker()
        self.assertEqual((status, errors), (0, ""), output)

    def test_cross_file_shadowing(self) -> None:
        for directory, name, declaration in (
            ("src", "Util", "function IQuorumTranscriptAndFri(address) pure returns (IAlt) {}"),
            ("lib", "Alt", "function IQuorumTranscriptAndFri(address) pure returns (IAlt) {}"),
            ("test", "Harness", "contract Harness { address VERIFIER; }"),
            ("script", "Deploy", "error WRAP_EVAL();"),
            ("other", "Other", "using IQuorumFoldEval for uint;"),
            ("other", "Other", "using {IQuorumRecAirEval} for uint;"),
            ("lib", "Foo", "event TRANSCRIPT(address a);"),
            ("src", "Lib", "library IQuorumWrapAirEval {}"),
            ("script", "Other", "contract IQuorumFoldEval {}"),
            ("lib", "Alt", "import {Other as IQuorumRecAirEval} from './Other.sol';"),
            ("../lib", "Lib", "struct IQuorumRecAirEval { uint x; }"),
        ):
            with self.subTest(directory=directory):
                self.source(name, declaration, directory)
                self.assert_rejected("shadowing declaration")
                self.source(name, "", directory)

    def test_inherited_dispatch_shadow(self) -> None:
        self.source("Base", "contract Base { function IQuorumWrapBinding(address) internal returns (IAlt) {} }")
        self.recursive(DISPATCH_CALLS, file_scope='import "./Base.sol";', bases=" is Base")
        self.assert_rejected("shadowing declaration of IQuorumWrapBinding")

    def test_interface_must_be_in_scope_and_under_src(self) -> None:
        self.source("Helpers", INTERFACES)
        self.recursive(DISPATCH_CALLS, interfaces="")
        self.assert_rejected("interface IQuorum")
        self.recursive(DISPATCH_CALLS, interfaces='import {IQuorumRecAirEval} from "./Helpers.sol";')
        self.assert_rejected("interface IQuorum")
        self.recursive(DISPATCH_CALLS, interfaces='import "./Helpers.sol";')
        self.assert_accepted()
        self.source("Helpers", "")
        self.source("Foreign", INTERFACES, "lib")
        self.recursive(DISPATCH_CALLS, interfaces='import "../lib/Foreign.sol";')
        self.assert_rejected("interface IQuorum")

    def test_typed_immutables(self) -> None:
        calls = list(DISPATCH_CALLS)
        calls[1] = calls[1].replace("IQuorumRecAirEval(REC)", "REC")
        self.recursive(tuple(calls), rec_type="IQuorumRecAirEval")
        self.controller_source(file_scope="interface IQuorumVerifier {}", verifier_type="IQuorumVerifier",
                               binding="address verifier = address(VERIFIER);")
        self.controller_artifact()
        self.assert_accepted()
        self.recursive(tuple(calls), rec_type="IQuorumFoldEval")
        self.assert_rejected("REC must be")
        self.recursive(tuple(calls))
        self.assert_rejected("not a verifier dispatch")
        self.recursive(DISPATCH_CALLS, rec_type="IQuorumRecAirEval")
        self.assert_rejected("not a verifier dispatch")

    def test_typed_controller_requires_a_real_interface(self) -> None:
        self.controller_source(verifier_type="IQuorumVerifier", binding="address verifier = address(VERIFIER);")
        self.controller_artifact()
        self.assert_rejected("interface IQuorumVerifier")

    def ast_node(self, source: str, node_type: str, text: str, **fields: object) -> dict:
        """Use byte ranges from the fixture, including the multibyte comment."""
        start = self.solidity[source].index(text.encode())
        return {"nodeType": node_type, "src": f"{start}:{len(text.encode())}:{self.ids[source]}", **fields}

    def write_ast(self, source: str, nodes: list[dict], *, build_out: Path | None = None) -> None:
        filename = self.sources[str(self.ids[source])]
        tree = {"absolutePath": filename, "nodeType": "SourceUnit", "nodes": nodes,
                "src": f"0:{len(self.solidity[source])}:{self.ids[source]}"}
        if build_out is not None:
            path = build_out / "build-info" / "build.json"
            build = json.loads(path.read_bytes())
            build["output"] = {"sources": {filename: {"ast": tree}}}
            self.write_json(path, build)
        else:
            path = self.artifact_path(source, "prague")
            self.write_json(path, json.loads(path.read_bytes()) | {"ast": tree})

    def test_artifact_ast_dispatch_bindings(self) -> None:
        nodes = []
        for index, prefix in enumerate(DISPATCH):
            interface, rest = prefix.split("(", 1)
            target = rest.split(")")[0]
            nodes.extend((
                self.ast_node(RECURSIVE, "ContractDefinition", f"interface {interface} {{}}",
                              name=interface, id=100 + index, contractKind="interface"),
                self.ast_node(RECURSIVE, "VariableDeclaration", f"address public immutable {target}",
                              name=target, id=200 + index, stateVariable=True, mutability="immutable"),
                self.ast_node(RECURSIVE, "Identifier", prefix, name=interface, referencedDeclaration=100 + index),
                self.ast_node(RECURSIVE, "Identifier", target + ")", name=target, referencedDeclaration=200 + index),
            ))
        conversion = self.ast_node(RECURSIVE, "FunctionCall", "IQuorumTranscriptAndFri(TRANSCRIPT)",
                                   kind="typeConversion", expression=nodes[2])
        self.write_ast(RECURSIVE, [*nodes[:2], conversion, *nodes[3:]])
        self.assert_accepted()
        conversion["kind"] = "functionCall"
        self.write_ast(RECURSIVE, [*nodes[:2], conversion, *nodes[3:]])
        self.assert_rejected("must be a type conversion")
        for index, change in (
            (0, {"contractKind": "contract"}), (0, {"nodeType": "FunctionDefinition"}),
            (1, {"mutability": "mutable"}), (1, {"stateVariable": False}),
            (2, {"referencedDeclaration": 101}), (3, {"referencedDeclaration": 201}),
            (2, {"src": "0:1:0"}), (2, {"src": nodes[2]["src"].rsplit(":", 1)[0] + ":99"}),
        ):
            with self.subTest(index=index, change=change):
                edited = nodes.copy()
                edited[index] = nodes[index] | change
                self.write_ast(RECURSIVE, edited)
                self.assert_rejected("AST")

    def test_cancel_and_rotate_require_the_controller_lock(self) -> None:
        for option, name in (("cancel", "cancelNonce"), ("rotate", "rotateRoster")):
            for modifier in ("", "/* nonReentrant */", "other(nonReentrant)", "Other.nonReentrant"):
                with self.subTest(name=name, modifier=modifier):
                    self.controller_source(**{option: modifier})
                    self.controller_artifact()
                    self.assert_rejected(f"{name} requires nonReentrant")

    def test_build_info_ast_controller_bindings(self) -> None:
        self.controller_source(file_scope="interface IQuorumVerifier {}", verifier_type="IQuorumVerifier",
                               binding="address verifier = address(VERIFIER);")
        self.controller_artifact()
        nodes = [
            self.ast_node(CONTROLLER, "InterfaceDefinition", "interface IQuorumVerifier {}",
                          id=10, name="IQuorumVerifier"),
            self.ast_node(CONTROLLER, "UserDefinedTypeName", "IQuorumVerifier public", referencedDeclaration=10),
            self.ast_node(CONTROLLER, "VariableDeclaration", "IQuorumVerifier public immutable VERIFIER",
                          name="VERIFIER", id=11, mutability="immutable", stateVariable=True),
            self.ast_node(CONTROLLER, "Identifier", "VERIFIER)", name="VERIFIER", referencedDeclaration=11),
            self.ast_node(CONTROLLER, "ModifierDefinition", "modifier nonReentrant()", name="nonReentrant", id=12),
            self.ast_node(CONTROLLER, "IdentifierPath", "nonReentrant returns",
                          name="nonReentrant", referencedDeclaration=12),
            self.ast_node(CONTROLLER, "RevertStatement", "revert Reentrant()"),
            self.ast_node(CONTROLLER, "IdentifierPath", "nonReentrant { /* cancel */ }",
                          name="nonReentrant", referencedDeclaration=12),
            self.ast_node(CONTROLLER, "IdentifierPath", "nonReentrant { /* rotate */ }",
                          name="nonReentrant", referencedDeclaration=12),
        ]
        self.write_ast(CONTROLLER, nodes, build_out=self.osaka)
        self.assert_accepted()
        for index, change in (
            (1, {"referencedDeclaration": 11}), (2, {"mutability": "mutable"}),
            (3, {"referencedDeclaration": 12}), (4, {"nodeType": "FunctionDefinition"}),
            (5, {"referencedDeclaration": 99}), (6, {"nodeType": "FunctionCall"}),
            (7, {"referencedDeclaration": 99}), (8, {"referencedDeclaration": 99}),
        ):
            with self.subTest(change=change):
                edited = nodes.copy()
                edited[index] = nodes[index] | change
                self.write_ast(CONTROLLER, edited, build_out=self.osaka)
                self.assert_rejected("AST")

    def test_inherited_guard_builtin_ast(self) -> None:
        self.controller_source(file_scope='import "./Guard.sol";', bases=" is Guard", lock="")
        self.controller_artifact()
        for builtin, statement in (("require", 'require(!locked, "locked");'), ("revert", 'if (locked) revert("x");')):
            guard = LOCK.replace("if (locked) revert Reentrant();", statement)
            self.source("Guard", f"abstract contract Guard {{ {guard} }}")
            node = self.ast_node("Guard", "Identifier", builtin, name=builtin, referencedDeclaration=-18)
            declaration = self.ast_node("Guard", "ModifierDefinition", "modifier nonReentrant()",
                                        id=42, name="nonReentrant")
            self.write_ast("Guard", [declaration, node], build_out=self.osaka)
            self.assert_accepted()
            self.write_ast("Guard", [declaration, node | {"referencedDeclaration": 18}], build_out=self.osaka)
            self.assert_rejected(f"AST {builtin} must be a builtin")

    def test_inline_assembly_function_references_in_build_info(self) -> None:
        # Keep the source free of function types so only the AST can trigger rejection.
        for fork, out in (("prague", self.out), ("osaka", self.osaka)):
            for value, name, fields in (
                ("f", "f", {"typeDescriptions": {"typeIdentifier": "t_function_internal_pure$__$returns$_t_uint256_$"}}),
                ("0x1234", "g", {"typeName": {"nodeType": "FunctionTypeName"}}),
                ("0x1234", "g", {"typeDescriptions": {"typeIdentifier": "t_function_external_nonpayable$__$returns$__$"}}),
            ):
                with self.subTest(out=out, value=value, fields=fields):
                    block = f"assembly {{ g := {value} }}"
                    self.source("Util", f"function copy(uint f) returns (uint g) {{ {block} }}", "lib")
                    refs = [{"declaration": 2}]
                    if value == "f":
                        refs.append({"declaration": 1})
                    assembly = self.ast_node("Util", "InlineAssembly", block, externalReferences=refs)
                    variables = [
                        self.ast_node("Util", "VariableDeclaration", f"uint {var}", id=index, name=var,
                                      typeDescriptions={"typeIdentifier": "t_uint256"})
                        for index, var in enumerate(("f", "g"), 1)
                    ]
                    # References can precede declarations in the AST traversal.
                    self.write_ast("Util", [assembly, *variables], build_out=out)
                    self.assert_accepted()
                    variables[0 if name == "f" else 1].update(fields)
                    self.write_ast("Util", [assembly, *variables], build_out=out)
                    self.assert_rejected("AST function-type variable")
            self.write_build(fork)

    def test_assembly_declarations_are_resolved_across_sources_within_one_fork(self) -> None:
        assembly = {"nodeType": "InlineAssembly", "externalReferences": [{"declaration": 42}]}
        variable = {"nodeType": "VariableDeclaration", "id": 42, "typeDescriptions": {"typeIdentifier": "t_uint256"}}
        self.write_ast("QuorumInterface", [assembly], build_out=self.out)
        self.write_ast("QuorumRuntime", [variable], build_out=self.osaka)
        self.assert_rejected("unresolved AST assembly reference 42")
        self.write_ast("QuorumRuntime", [variable])
        self.assert_accepted()
        variable["typeDescriptions"]["typeIdentifier"] = "t_function_internal_nonpayable$__$returns$__$"
        self.write_ast("QuorumRuntime", [variable])
        self.assert_rejected("AST function-type variable 42")

    def test_inline_assembly_pointer_assignment_in_artifact_ast(self) -> None:
        target = {"nodeType": "YulIdentifier", "name": "b"}
        assignment = {
            "nodeType": "YulAssignment",
            "variableNames": [{"nodeType": "YulIdentifier", "name": "a"}, target],
            "value": {"nodeType": "YulIdentifier", "name": "f.slot"},
        }
        block = {"nodeType": "YulBlock", "statements": [assignment]}
        assembly = {"nodeType": "InlineAssembly", "externalReferences": [],
                    "AST": {"nodeType": "YulBlock", "statements": [block]}}
        self.write_ast("QuorumInterface", [assembly])
        self.assert_accepted()
        for field in ("slot", "offset"):
            with self.subTest(field=field):
                target["name"] = f"f.{field}"
                self.write_ast("QuorumInterface", [assembly])
                self.assert_rejected("AST storage pointer reassignment")

    def test_extra_sources_from_compiler_metadata_and_ast(self) -> None:
        external = self.root / "External.sol"
        external.write_text("function IQuorumFoldEval(address) pure returns (IAlt) {}", encoding="utf-8")
        path = self.artifact_path("K384", "osaka")
        artifact = json.loads(path.read_bytes())
        for extra in (
            {"metadata": {"sources": {str(external): {}}}},
            {"ast": {"nodeType": "SourceUnit", "nodes": [
                {"nodeType": "ImportDirective", "absolutePath": str(external)},
            ]}},
        ):
            self.write_json(path, artifact | extra)
            self.assert_rejected("shadowing declaration of IQuorumFoldEval")

    def test_builtin_shadowing(self) -> None:
        for declaration in (
            "function require(bool, string memory) internal pure {}",
            "function revert(string memory) internal pure {}",
            "modifier require() { _; }", "bool revert;", "function f(uint require) external {}",
            "function(bool) require;", "function(string memory) revert;",
        ):
            with self.subTest(declaration=declaration):
                self.source("Util", f"contract Util {{ {declaration} }}", "lib")
                self.assert_rejected("shadowing declaration")

    def test_qualified_custom_errors(self) -> None:
        self.controller_source(
            file_scope="library Errors { error Unauthorized(); error Reentrant(); }",
            lock=LOCK.replace("revert Reentrant()", "revert Errors.Reentrant()"),
            before_call="bool c = data.length == 0; if (c) revert Errors.Unauthorized();",
            extra_function="function check(bool c) private pure { if (c) return; else revert Errors.Unauthorized(); }",
        )
        self.controller_artifact()
        self.assert_accepted()

    def test_guard_must_be_in_the_controller_hierarchy(self) -> None:
        self.controller_source(lock="")
        self.controller_artifact()
        self.assert_rejected("missing nonReentrant")
        for directory in ("lib", "test", "script"):
            with self.subTest(directory=directory):
                self.source("G", "abstract contract G { modifier nonReentrant() { _; } }", directory)
                self.assert_rejected("outside src/")
                (self.contracts / directory / "G.sol").unlink()
        self.source("G", f"abstract contract G {{ {LOCK} }}")
        self.assert_rejected("missing nonReentrant")
        self.controller_source(file_scope='import {G} from "./G.sol";', bases=" is G", lock="")
        self.controller_artifact()
        self.assert_accepted()
        self.source("G", f"abstract contract G {{ {LOCK} function clear() internal {{ assembly {{ sstore(0, 0) }} }} }}")
        self.assert_rejected("raw storage")

    def test_lock_mutation_outside_guard(self) -> None:
        for statement in (
            "locked = false;", "delete locked;", "locked ^= true;", "++locked;", "locked--;",
            "locked += 1;", "locked -= 1;", "locked |= 1;", "locked &= 1;", "locked++;", "--locked;",
            "assembly { sstore(locked.slot, 0) }", "assembly { tstore(locked.slot, 0) }",
            "assembly { let n := locked.offset }", "(locked, x) = (false, true);",
            "assembly { sstore(0, 0) }", "assembly { tstore(0, 0) }",
        ):
            with self.subTest(statement=statement):
                self.controller_source(before_call=statement)
                self.controller_artifact()
                self.assert_rejected("storage" if "store(0" in statement else "locked")
        self.controller_source(extra_function="function unlock() external { locked = false; }")
        self.controller_artifact()
        self.assert_rejected("locked")

    def test_lock_mutation_in_other_sources(self) -> None:
        self.source("Util", 'contract Util { /* locked = false; */ string constant S = "delete locked;"; }', "lib")
        self.assert_accepted()
        self.source("Util", "contract Util { function unlock() internal { delete locked; } }", "lib")
        self.assert_rejected("locked")

    def test_raw_storage_writes_in_free_and_library_functions(self) -> None:
        for opcode in ("sstore", "tstore"):
            for helper in (
                f"function _clear() {{ assembly {{ {opcode}(0, 0) }} }}",
                f"library Util {{ function clear() internal {{ assembly {{ {opcode} /* write */ (0, 0) }} }} }}",
            ):
                with self.subTest(helper=helper):
                    self.source("Util", helper, "lib")
                    self.assert_rejected("raw storage write")

    def test_function_type_swap_without_ast(self) -> None:
        self.source("Util", """
            struct Slot0 { bool value; }
            function copy(function() internal returns (uint256) f) {
                function() internal returns (Slot0 storage) g;
                assembly { g := f }
            }
        """, "lib")
        self.assert_rejected("function-type variable")
        self.source("Util", "function forge() { function /* gap */ () external g; assembly { g := 0x1234 } }", "lib")
        self.assert_rejected("function-type variable")

    def test_storage_pointer_reassignment_in_other_sources(self) -> None:
        for field in ("slot", "offset"):
            with self.subTest(field=field):
                self.source("Util", f"""
                    struct Flag {{ bool value; }}
                    function _clear() {{
                        Flag storage f;
                        assembly {{ f.{field} := 0 }}
                        f.value = false;
                    }}
                """, "lib")
                self.assert_rejected("storage pointer")

    def test_storage_pointer_in_yul_multi_assignment(self) -> None:
        for assignment in (
            "f.slot, b := two()",
            "f.offset, b := two()",
            "a, f.slot /* pointer */, b, g . offset, $c := five()",
        ):
            with self.subTest(assignment=assignment):
                self.source("Util", f"function write() {{ assembly {{ {assignment} }} }}", "lib")
                self.assert_rejected("storage pointer reassignment")

    def test_storage_checks_ignore_comments_strings_and_unrelated_reads(self) -> None:
        self.source("Util", """
            contract Util {
                uint value;
                // sstore(0, 0) f.slot := 0 function() internal f;
                string constant S = "tstore(0, 0) f.offset := 0 function() external g;";
                function read() internal view { assembly { let n := sload(value.slot) } }
                function next() internal view { assembly { let n := add(value.slot, 1) } }
            }
        """, "lib")
        self.assert_accepted()

    def test_named_and_literal_lock_values(self) -> None:
        for guard in (
            STATUS_LOCK,
            STATUS_LOCK.replace("if (_status == _ENTERED) revert Reentrant();", "require(_status != _ENTERED);"),
            "uint private n; modifier nonReentrant { if (n == 2) revert(); n = 2; _; n = 1; }",
        ):
            self.controller_source(lock=guard)
            self.controller_artifact()
            self.assert_accepted()
        for guard in (STATUS_LOCK.replace("= 2;", "= 1;"), STATUS_LOCK.replace("= 2;", "= 0x01;"),
                      STATUS_LOCK.replace("constant ", ""), STATUS_LOCK.replace("= 2;", "= getValue();")):
            self.controller_source(lock=guard)
            self.controller_artifact()
            self.assert_rejected("nonReentrant must enforce a storage lock")

    def test_controller_rejects_mutable_or_shadowed_verifier_state(self) -> None:
        for replacement, reason in (
            ("address public VERIFIER;", "VERIFIER must be a contract-level immutable"),
            (
                "address public immutable VERIFIER; function other(address VERIFIER) external {}",
                "shadowing declaration of VERIFIER",
            ),
        ):
            with self.subTest(replacement=replacement):
                data = self.solidity[CONTROLLER].decode().replace("address public immutable VERIFIER;", replacement)
                self.source(CONTROLLER, data)
                self.controller_artifact()
                self.assert_rejected(reason)
                self.controller_source()

    def test_stage3_controller_noop_non_reentrant(self) -> None:
        self.controller_source(lock="modifier nonReentrant() { _; }")
        self.controller_artifact()
        self.assert_rejected("nonReentrant must enforce a storage lock")

    def test_non_reentrant_requires_a_checked_storage_lock_and_reset(self) -> None:
        for guard in (
            "modifier nonReentrant() { bool locked; if (locked) revert Reentrant(); locked = true; _; locked = false; }",
            LOCK.replace("if (locked)", "if (false)"),
            LOCK.replace("locked = true;", ""),
            LOCK.replace("locked = false;", "locked = true;"),
            LOCK.replace("locked = false;", ""),
        ):
            with self.subTest(guard=guard):
                self.controller_source(lock=guard)
                self.controller_artifact()
                self.assert_rejected("nonReentrant must enforce a storage lock")

    def test_non_reentrant_accepts_require_guard(self) -> None:
        self.controller_source(lock=LOCK.replace("if (locked) revert Reentrant();", 'require(!locked, "locked");'))
        self.controller_artifact()
        status, output, errors = self.run_checker()
        self.assertEqual((status, errors), (0, ""), output)

    def test_stage3_noop_non_reentrant_in_another_production_source(self) -> None:
        self.source("QuorumControllerBase", "contract QuorumControllerBase { modifier nonReentrant() { _; } }")
        self.assert_rejected("QuorumControllerBase.sol: nonReentrant must enforce a storage lock")

    def test_controller_rejects_mismatched_expressions_and_extra_calls(self) -> None:
        for runtime, expressions in (
            (b"\xfa\xf1", (CTRL_STATIC[:-1], CTRL_CALL)),
            (b"\xfa\xf1", (CTRL_STATIC, CTRL_CALL[:-1])),
            (b"\xfa\xf1\xf1", (CTRL_STATIC, CTRL_CALL, CTRL_CALL)),
            (b"\xfa\xfa\xf1", (CTRL_STATIC, CTRL_STATIC, CTRL_CALL)),
            (b"\xfa", (CTRL_STATIC,)),
            (b"\xf1", (CTRL_CALL,)),
        ):
            with self.subTest(runtime=runtime, expressions=expressions):
                self.write_artifact(CONTROLLER, runtime, self.locations(CONTROLLER, expressions))
                self.assert_rejected(f"{CONTROLLER}: expected one")

    def test_controller_call_outside_call_target(self) -> None:
        self.controller_source(outside=True)
        self.controller_artifact()
        self.assert_rejected("CALL must be inside _callTarget")

    def test_call_target_requires_private_or_internal_visibility(self) -> None:
        for visibility in ("public", "external", ""):
            with self.subTest(visibility=visibility):
                self.controller_source(target_visibility=visibility)
                self.controller_artifact()
                self.assert_rejected("_callTarget must have private or internal visibility")

    def test_call_target_accepts_internal_visibility(self) -> None:
        self.controller_source(target_visibility="internal")
        self.controller_artifact()
        status, output, errors = self.run_checker()
        self.assertEqual((status, errors), (0, ""), output)

    def test_call_target_requires_non_reentrant_execute(self) -> None:
        for modifier, extra in (
            ("", ""),
            ("/* nonReentrant */", ""),
            ("guard(nonReentrant)", ""),
            ("nonReentrant.unguarded", ""),
            ("Other.nonReentrant", ""),
            ("nonReentrant", "function other() external { _callTarget(data); }"),
            (
                "nonReentrant",
                (
                    "/* function execute() external nonReentrant { */"
                    " function other() external { _callTarget(data); } /* } */"
                ),
            ),
            (
                "nonReentrant",
                (
                    'string constant OPEN = "function execute() external nonReentrant {";'
                    ' function other() external { _callTarget(data); } string constant CLOSE = "}";'
                ),
            ),
            ("nonReentrant", "function other() external nonReentrant { _callTarget(data); }"),
            ("nonReentrant", "function other() external { callback = _callTarget; }"),
        ):
            with self.subTest(modifier=modifier, extra=extra):
                self.controller_source(modifier, extra)
                self.controller_artifact()
                self.assert_rejected("_callTarget may only be called inside nonReentrant execute")

    def test_assembly_functions_cannot_stand_in_for_execute_or_call_target(self) -> None:
        self.source(CONTROLLER, f"""
            contract {CONTROLLER} {{
                function verify() private {{ assembly {{ let result := {CTRL_STATIC} }} }}
                function bypass(bytes calldata payload) external {{
                    assembly {{
                        function execute(requestedGas, target, value, data) -> nonReentrant {{
                            nonReentrant := _callTarget(requestedGas, target, value, data)
                        }}
                        function _callTarget(requestedGas, target, value, data) -> result {{
                            result := {CTRL_CALL}
                        }}
                        pop(execute(gas(), 0, 0, payload.offset))
                    }}
                }}
            }}
        """)
        self.controller_artifact()
        self.assert_rejected(f"{CONTROLLER}: execute must be declared directly in a contract body")

    def test_call_target_is_confined_to_the_controller_source(self) -> None:
        self.source("QuorumGuardNotes", "// execute reaches _callTarget(data) once\ninterface QuorumGuardNotes {}")
        self.assertEqual(self.run_checker()[0], 0)
        self.source(
            "QuorumControllerBase",
            "abstract contract QuorumControllerBase {\n"
            "    function _callTarget(bytes calldata data) internal virtual returns (bool);\n"
            "    function bypass(bytes calldata data) external { _callTarget(data); }\n"
            "}\n",
        )
        self.assert_rejected(
            f"{CONTROLLER}: _callTarget referenced outside {CONTROLLER}.sol in QuorumControllerBase.sol"
        )

    def test_call_target_requires_an_invocation(self) -> None:
        data = self.solidity[CONTROLLER].decode().replace("return _callTarget /* target */ (data);", "return true;")
        self.source(CONTROLLER, data)
        self.controller_artifact()
        self.assert_rejected("missing _callTarget call")

    def test_no_other_production_call_path(self) -> None:
        self.source("OtherContract", "contract OtherContract { target.staticcall(data); }")
        for fork in ("prague", "osaka"):
            self.write_build(fork)
        locations = self.locations("OtherContract", ("target.staticcall(data)",))
        for op in (0xFA, 0xF1):
            with self.subTest(op=op):
                self.write_artifact("OtherContract", bytes([op]), locations)
                self.assert_rejected("OtherContract: disallowed call opcode")

    def test_harness_rejects_unlisted_calls_and_wrong_opcodes(self) -> None:
        for op, expression in (
            (0xF1, "target.call(data)"),
            (0xFA, "controller.execute(args)"),
            (0xF1, "verifier.verifyQuorumProof(proof)"),
            (0xF4, "verifier.verifyQuorumProof(proof)"),
        ):
            with self.subTest(op=op, expression=expression):
                locations = self.locations("QuorumHarness", (expression,))
                self.write_artifact("QuorumHarness", bytes([op]), locations)
                self.assert_rejected("disallowed harness call")

    def test_required_contracts_must_have_nonempty_production_runtimes(self) -> None:
        for name in (*VERIFIERS, *FP4_VERIFIERS, *COMPACT, *V2, *V2_LIBS, CONTROLLER):
            original = [self.artifact_path(name, fork).read_bytes() for fork in ("prague", "osaka")]
            with self.subTest(name=name, case="missing"):
                for fork in ("prague", "osaka"):
                    self.artifact_path(name, fork).unlink()
                self.assert_rejected(f"missing non-empty production runtimes: {name}")
            with self.subTest(name=name, case="empty"):
                self.write_artifact(name, b"", "")
                self.assert_rejected(f"missing non-empty production runtimes: {name}")
            for fork, data in zip(("prague", "osaka"), original):
                self.artifact_path(name, fork).write_bytes(data)

    def test_repository_relative_sources(self) -> None:
        relative = self.contracts.relative_to(self.root)
        self.sources = {key: str(relative / path) for key, path in self.sources.items()}
        for fork in ("prague", "osaka"):
            self.write_build(fork)
        result = subprocess.run(
            [sys.executable, str(Path(checker.__file__).resolve())],
            cwd=self.root, capture_output=True, text=True, check=False,
        )
        self.assertEqual(result.returncode, 0, result.stderr)

    def examples(self, *, edit: tuple[str, str, str] | None = None) -> str:
        """Model the shared source files and the inlined VerifierCall.check call site."""
        examples = Path(__file__).resolve().parents[1] / "examples"
        for name in ("IQuorumVerifier", ADAPTER, SIGNER):
            text = (examples / f"{name}.sol").read_text(encoding="utf-8")
            if edit and name == edit[0]:
                _, old, new = edit
                self.assertIn(old, text)
                text = text.replace(old, new, 1)
            self.source(name, text, "../examples")
            self.sources[str(self.ids[name])] = f"quorum/examples/{name}.sol"
        for fork in ("prague", "osaka"):
            self.write_build(fork)
        self.write_artifact("IQuorumVerifier", b"", "")
        self.write_artifact("IERC165", b"", "", source="IQuorumVerifier")
        self.write_artifact("IERC1271", b"", "", source=SIGNER)
        stub = bytes.fromhex("73" + "00" * 20 + "301460806040525f5ffd")
        self.write_artifact("VerifierCall", stub, "0:1:0:-:0" + ";" * 8, source=ADAPTER)
        location = self.locations(ADAPTER, (EXAMPLE_STATIC,))
        for name, source in ((ADAPTER, ADAPTER), (SIGNER, SIGNER), (SAFE_TX, SIGNER), (DIGEST_SIGNER, SIGNER)):
            self.write_artifact(name, bytes.fromhex("60205f835160208501875afa"), location + ";" * 9, source=source)
        return location

    def test_example_artifacts(self) -> None:
        self.examples()
        self.assert_accepted()

    def single_l2_examples(self) -> str:
        location = self.examples()
        folder = Path(__file__).resolve().parents[1] / "examples" / "single-l2-erc8569"
        for name in ("SingleL2Erc8569Adapter", "SafeSingleL2Signer"):
            self.source(name, (folder / f"{name}.sol").read_text(encoding="utf-8"), "../examples/single-l2-erc8569")
            self.write_artifact(name, bytes.fromhex("60205f835160208501875afa"), location + ";" * 9)
        for fork in ("prague", "osaka"):
            self.write_build(fork)
        return location

    def test_single_l2_requires_both_wrappers(self) -> None:
        self.single_l2_examples()
        self.assert_accepted()
        for fork in ("prague", "osaka"):
            self.artifact_path("SafeSingleL2Signer", fork).unlink()
        self.assert_rejected("missing Single L2 example runtimes")

    def test_single_l2_requires_pinned_arguments(self) -> None:
        self.single_l2_examples()
        for name, field in (("SingleL2Erc8569Adapter", "PROOF_VERIFIER"),
                            ("SafeSingleL2Signer", "QUORUM_VERIFIER_CODE_HASH")):
            path = self.contracts.parent / "examples" / "single-l2-erc8569" / f"{name}.sol"
            original = path.read_text(encoding="utf-8")
            path.write_text(original.replace(f"immutable {field};", f"{field};"), encoding="utf-8")
            self.assert_rejected(f"{field} must be a contract-level immutable")
            path.write_text(original, encoding="utf-8")

    def test_single_l2_rejects_extra_staticcall(self) -> None:
        location = self.single_l2_examples()
        self.write_artifact("SingleL2Erc8569Adapter", bytes.fromhex("875afa875afa"), location + ";" * 5)
        self.assert_rejected("expected one STATICCALL")

    def test_repository_sources_pin_the_compiler(self) -> None:
        # Floating pragmas let a deployment compile examples with an unchecked solc.
        quorum = Path(__file__).resolve().parents[1]
        pragma = re.compile(rb"^pragma solidity =?0\.8\.30;$", re.MULTILINE)
        paths = sorted(path for folder in ("contracts", "examples", "crates")
                       for path in (quorum / folder).rglob("*.sol"))
        self.assertTrue(paths)
        for path in paths:
            with self.subTest(path=path.relative_to(quorum)):
                data = path.read_bytes()
                self.assertEqual(len(re.findall(rb"^\s*pragma solidity\b", data, re.MULTILINE)), 1)
                self.assertRegex(data, pragma)

    def test_unknown_example_even_with_empty_runtime(self) -> None:
        self.examples()
        for runtime in (b"", b"\x00"):
            with self.subTest(runtime=runtime):
                self.write_artifact("Unexpected", runtime, "0:1:0:-:0", source=ADAPTER)
                self.assert_rejected("unknown example")

    def test_example_requires_exact_source(self) -> None:
        location = self.examples()
        self.write_artifact(SAFE_TX, b"\xfa", location, source=ADAPTER)
        self.assert_rejected("unknown example")

    def test_example_rejects_symlink_to_foreign_source(self) -> None:
        self.examples()
        source = self.root / "quorum" / "examples" / f"{SIGNER}.sol"
        foreign = self.root / source.name
        source.rename(foreign)
        source.symlink_to(foreign)
        self.assert_rejected("unexpected example path")

    def test_src_symlink_into_examples(self) -> None:
        self.examples()
        source = self.contracts / "src" / "QuorumFoldEval.sol"
        target = self.contracts.parent / "examples" / source.name
        source.rename(target)
        source.symlink_to(target)
        self.assert_rejected("unexpected example path")

    def test_symlinked_examples_directory(self) -> None:
        self.examples()
        examples = self.contracts.parent / "examples"
        target = self.root / "elsewhere"
        examples.rename(target)
        examples.symlink_to(target, target_is_directory=True)
        self.assert_rejected("unexpected example path")

    def test_example_rejects_production_names(self) -> None:
        self.examples()
        for name in (RECURSIVE, CONTROLLER):
            with self.subTest(name=name):
                self.write_artifact(name, b"\x00", "0:1:0:-:0", source=ADAPTER)
                self.assert_rejected(f"{name}: unknown example")
                for fork in ("prague", "osaka"):
                    self.artifact_path(name, fork, ADAPTER).unlink()

    def test_example_rejects_staticcall_mapped_to_signer(self) -> None:
        self.examples()
        self.source(SIGNER, self.solidity[SIGNER].decode() + OTHER_STATIC, "../examples")
        location = self.locations(SIGNER, (EXAMPLE_STATIC,))
        self.write_artifact(SIGNER, bytes.fromhex("875afa"), location + ";;")
        self.assert_rejected("VerifierCall.check")

    def test_example_rejects_identical_staticcall_outside_check(self) -> None:
        # locations() maps the first occurrence, leaving the real library intact.
        self.examples(edit=(ADAPTER, "library VerifierCall", OTHER_STATIC + "\nlibrary VerifierCall"))
        self.assert_rejected("VerifierCall.check")

    def test_example_checks_each_artifact_even_with_duplicate_names(self) -> None:
        self.examples()
        data = self.solidity[ADAPTER]
        self.source(ADAPTER, data.decode() + OTHER_STATIC, "../examples")
        offset = len(data) + OTHER_STATIC.index(EXAMPLE_STATIC)
        location = f"{offset}:{len(EXAMPLE_STATIC)}:{self.ids[ADAPTER]}:-:0;;"
        for out in (self.out, self.osaka):
            self.write_json(out / "A" / f"{SIGNER}.sol" / f"{SIGNER}.json", {
                "deployedBytecode": {"object": "0x875afa", "sourceMap": location},
            })
        self.assert_rejected("VerifierCall.check")

    def test_example_pins_verifier_check(self) -> None:
        guard = "if (target.codehash != codeHash) return false;"
        for replacement in ("", guard + " target = address(5);"):
            with self.subTest(replacement=replacement):
                self.examples(edit=(ADAPTER, guard, replacement))
                self.assert_rejected("VerifierCall.check")

    def test_example_allows_comments_and_spacing_in_verifier_check(self) -> None:
        self.examples(edit=(ADAPTER, "return false;", "return /* café } */\n    false;"))
        self.assert_accepted()

    def test_example_requires_immutable_verifier_arguments(self) -> None:
        for source in (ADAPTER, SIGNER):
            for old, new, reason in (
                ("immutable verifier;", "verifier;", "verifier must be a contract-level immutable"),
                ("immutable verifierCodeHash;", "verifierCodeHash;",
                 "verifierCodeHash must be a contract-level immutable"),
                ("bytes32 public immutable verifierCodeHash", "address public immutable verifierCodeHash",
                 "verifierCodeHash must be bytes32"),
                ("address(verifier)", "address(5)", "VerifierCall.check"),
                ("verifierCodeHash, input", "bytes32(0), input", "VerifierCall.check"),
                ("bytes memory input =", "address verifier = address(5); bytes memory input =", "verifier"),
                ("bytes memory input =", "bytes32 verifierCodeHash; bytes memory input =", "verifierCodeHash"),
            ):
                with self.subTest(source=source, replacement=new):
                    self.examples(edit=(source, old, new))
                    self.assert_rejected(reason)

    def test_example_requires_safe_tx_to_inherit_checked_signer(self) -> None:
        self.examples(edit=(SIGNER, f"is {SIGNER}", ""))
        self.assert_rejected(SAFE_TX)

    def test_example_requires_digest_signer_to_inherit_safe_tx(self) -> None:
        self.examples(edit=(SIGNER, f"is {SAFE_TX}", f"is {SIGNER}"))
        self.assert_rejected(f"{DIGEST_SIGNER}: expected to inherit {SAFE_TX}")

    def test_example_requires_signer_to_import_pinned_library(self) -> None:
        self.examples(edit=(SIGNER, f"./{ADAPTER}.sol", "./Other.sol"))
        self.assert_rejected("VerifierCall.check")

    def test_example_rejects_ast_reference_to_another_declaration(self) -> None:
        self.examples()
        nodes = [
            self.ast_node(SIGNER, "VariableDeclaration", "IQuorumVerifier public immutable verifier",
                          name="verifier", id=1, mutability="immutable", stateVariable=True),
            self.ast_node(SIGNER, "VariableDeclaration", "bytes32 public immutable verifierCodeHash",
                          name="verifierCodeHash", id=2, mutability="immutable", stateVariable=True),
            self.ast_node(SIGNER, "Identifier", "verifier)", name="verifier", referencedDeclaration=1),
            self.ast_node(SIGNER, "Identifier", "verifierCodeHash, input", name="verifierCodeHash",
                          referencedDeclaration=2),
        ]
        self.write_ast(SIGNER, nodes, build_out=self.osaka)
        self.assert_accepted()
        nodes[-1]["referencedDeclaration"] = 1
        self.write_ast(SIGNER, nodes, build_out=self.osaka)
        self.assert_rejected("AST reference")

    def test_example_interface_and_library_runtimes(self) -> None:
        location = self.examples()
        self.write_artifact("IQuorumVerifier", b"\x00", location)
        self.assert_rejected("empty runtime")
        self.write_artifact("IQuorumVerifier", b"", "")
        self.write_artifact("VerifierCall", b"\xfa", location, source=ADAPTER)
        self.assert_rejected("library stub")

    def test_example_parity_and_size(self) -> None:
        location = self.examples()
        self.write_artifact(SIGNER, b"\x00", location, "osaka")
        self.assert_rejected("Prague and Osaka runtimes differ")
        self.write_artifact(SIGNER, b"\x00" * 24577, location + ";" * 24576)
        self.assert_rejected("24577 bytes exceeds EIP-170 limit")

    def test_example_disallowed_opcodes(self) -> None:
        location = self.examples()
        for op in (0xF1, 0xF2, 0xF4, 0x55, 0x54, 0x5C, 0x5D, 0x1E, 0xF0, 0xF5, 0xFF):
            with self.subTest(op=op):
                self.write_artifact(SAFE_TX, bytes([op]), location, source=SIGNER)
                self.assert_rejected(f"{SAFE_TX}: forbidden opcode 0x{op:02x}")

    def test_example_requires_one_verifier_staticcall_on_each_fork(self) -> None:
        location = self.examples()
        for runtime, mapping in ((b"", ""), (b"\x00", location), (b"\xfa\xfa", location + ";")):
            with self.subTest(runtime=runtime):
                self.write_artifact(ADAPTER, runtime, mapping)
                self.assert_rejected("expected one STATICCALL")
        modexp = EXAMPLE_STATIC.replace("target", "5")
        self.source(ADAPTER, self.solidity[ADAPTER].decode() + f"\n// {modexp}", "../examples")
        runtime = bytes.fromhex("875afa")
        self.write_artifact(ADAPTER, runtime, location + ";;")
        self.write_artifact(ADAPTER, runtime, self.locations(ADAPTER, (modexp,)) + ";;", "osaka")
        self.assert_rejected("VerifierCall.check")

    def test_example_rejects_literal_modexp_even_with_verifier_source_map(self) -> None:
        location = self.examples()
        for runtime, mapping in (("60055afa", ";;"), ("61875afa", ";")):
            with self.subTest(runtime=runtime):
                self.write_artifact(SIGNER, bytes.fromhex(runtime), location + mapping)
                self.assert_rejected("expected DUP8 GAS")

    def test_example_rejects_unmapped_tail(self) -> None:
        location = self.examples()
        self.write_artifact(ADAPTER, bytes.fromhex("875afafe55"), location + ";;")
        self.assert_rejected("source map does not cover runtime")

    def lean_examples(self, *, edit: tuple[str, str] | None = None) -> str:
        """Add the scheme 2 example sources, optionally editing the adapter."""
        location = self.examples()
        directory = Path(__file__).resolve().parents[1] / "examples" / LEAN_DIRECTORY
        for name in (LEAN_AIR, LEAN_VERIFIER, LEAN_ADAPTER):
            text = (directory / f"{name}.sol").read_text(encoding="utf-8")
            if edit and name == LEAN_ADAPTER:
                self.assertIn(edit[0], text)
                text = text.replace(*edit, 1)
            self.source(name, text, f"../examples/{LEAN_DIRECTORY}")
            self.sources[str(self.ids[name])] = f"quorum/examples/{LEAN_DIRECTORY}/{name}.sol"
        for fork in ("prague", "osaka"):
            self.write_build(fork)
        stub = bytes.fromhex("73" + "00" * 20 + "301460806040525f5ffd")
        self.write_artifact(LEAN_VK_NAME, stub, "0:1:0:-:0" + ";" * 8, source=LEAN_AIR)
        self.write_artifact(LEAN_AIR, b"\x00", "0:1:0:-:0")
        self.write_artifact(LEAN_VERIFIER, b"\xfa", self.locations(LEAN_VERIFIER, (LEAN_CALL,)))
        self.write_artifact(LEAN_ADAPTER, bytes.fromhex("60205f835160208501875afa"), location + ";" * 9)
        return location

    def test_lean_example_artifacts(self) -> None:
        self.lean_examples()
        self.assert_accepted()

    def test_lean_example_requires_every_artifact(self) -> None:
        for name, source in ((LEAN_VK_NAME, LEAN_AIR), (LEAN_AIR, LEAN_AIR), (LEAN_VERIFIER, LEAN_VERIFIER),
                             (LEAN_ADAPTER, LEAN_ADAPTER)):
            with self.subTest(name=name):
                self.lean_examples()
                for fork in ("prague", "osaka"):
                    self.artifact_path(name, fork, source).unlink()
                self.assert_rejected(f"missing non-empty production runtimes: {name}")

    def test_lean_example_disallowed_opcodes(self) -> None:
        for name in (LEAN_AIR, LEAN_VERIFIER, LEAN_ADAPTER):
            location = self.lean_examples()
            for op in (0x1E, 0x54, 0x55, 0x5C, 0x5D, 0xF0, 0xF1, 0xF2, 0xF4, 0xF5, 0xFF):
                with self.subTest(name=name, op=op):
                    self.write_artifact(name, bytes([op]), location)
                    self.assert_rejected(f"{name}: forbidden opcode 0x{op:02x}")

    def test_lean_example_helper_calls(self) -> None:
        self.lean_examples()
        call = self.locations(LEAN_VERIFIER, (LEAN_CALL,))
        other = self.locations(LEAN_VERIFIER, ("_verifyFri(p, r)",))
        for runtime, mapping, reason in (
            (b"\x00", call, "wrong number of helper calls"),
            (b"\xfa\xfa", call + ";", "wrong number of helper calls"),
            (b"\xfa", other, "unexpected helper call"),
        ):
            with self.subTest(runtime=runtime, reason=reason):
                self.write_artifact(LEAN_VERIFIER, runtime, mapping)
                self.assert_rejected(f"{LEAN_VERIFIER}: {reason}")
        self.lean_examples()
        self.write_artifact(LEAN_AIR, b"\xfa", self.locations(LEAN_AIR, ("F.mul(z, z)",)))
        self.assert_rejected(f"{LEAN_AIR}: unexpected helper call")

    def test_lean_example_library_stub(self) -> None:
        self.lean_examples()
        self.write_artifact(LEAN_VK_NAME, b"\x00", "0:1:0:-:0", source=LEAN_AIR)
        self.assert_rejected(f"{LEAN_VK_NAME}: missing runtime or invalid library stub")

    def test_lean_adapter_requires_pinned_verifier_call(self) -> None:
        location = self.lean_examples()
        self.write_artifact(LEAN_ADAPTER, bytes.fromhex("60055afa"), location + ";;")
        self.assert_rejected("expected DUP8 GAS")
        for old, new, reason in (
            ("immutable verifier;", "verifier;", "verifier must be a contract-level immutable"),
            ("immutable verifierCodeHash;", "verifierCodeHash;", "verifierCodeHash must be a contract-level immutable"),
            ("address(verifier)", "address(5)", "VerifierCall.check"),
            ("verifierCodeHash, input", "bytes32(0), input", "VerifierCall.check"),
        ):
            with self.subTest(replacement=new):
                self.lean_examples(edit=(old, new))
                self.assert_rejected(reason)

    def mldsa_examples(self, *, edit: tuple[str, str] | None = None) -> str:
        """Add the scheme 4 ML-DSA-65 example sources, optionally editing the adapter."""
        location = self.examples()
        directory = Path(__file__).resolve().parents[1] / "examples" / MLDSA_DIRECTORY
        for name in (MLDSA_AIR, MLDSA_VERIFIER, MLDSA_ADAPTER):
            text = (directory / f"{name}.sol").read_text(encoding="utf-8")
            if edit and name == MLDSA_ADAPTER:
                self.assertIn(edit[0], text)
                text = text.replace(*edit, 1)
            self.source(name, text, f"../examples/{MLDSA_DIRECTORY}")
            self.sources[str(self.ids[name])] = f"quorum/examples/{MLDSA_DIRECTORY}/{name}.sol"
        for fork in ("prague", "osaka"):
            self.write_build(fork)
        stub = bytes.fromhex("73" + "00" * 20 + "301460806040525f5ffd")
        self.write_artifact(MLDSA_LIB, stub, "0:1:0:-:0" + ";" * 8, source=MLDSA_AIR)
        self.write_artifact(MLDSA_AIR, b"\x00", "0:1:0:-:0")
        self.write_artifact(MLDSA_VERIFIER, b"\xfa", self.locations(MLDSA_VERIFIER, (MLDSA_CALL,)))
        self.write_artifact(MLDSA_ADAPTER, bytes.fromhex("60205f835160208501875afa"), location + ";" * 9)
        return location

    def test_mldsa_example_artifacts(self) -> None:
        self.mldsa_examples()
        self.assert_accepted()

    def test_mldsa_example_requires_every_artifact(self) -> None:
        for name, source in (
            (MLDSA_LIB, MLDSA_AIR),
            (MLDSA_AIR, MLDSA_AIR),
            (MLDSA_VERIFIER, MLDSA_VERIFIER),
            (MLDSA_ADAPTER, MLDSA_ADAPTER),
        ):
            with self.subTest(name=name):
                self.mldsa_examples()
                for fork in ("prague", "osaka"):
                    self.artifact_path(name, fork, source).unlink()
                self.assert_rejected(f"missing non-empty production runtimes: {name}")

    def test_mldsa_example_disallowed_opcodes(self) -> None:
        for name in (MLDSA_AIR, MLDSA_VERIFIER, MLDSA_ADAPTER):
            location = self.mldsa_examples()
            for op in (0x1E, 0x54, 0x55, 0x5C, 0x5D, 0xF0, 0xF1, 0xF2, 0xF4, 0xF5, 0xFF):
                with self.subTest(name=name, op=op):
                    self.write_artifact(name, bytes([op]), location)
                    self.assert_rejected(f"{name}: forbidden opcode 0x{op:02x}")

    def test_mldsa_example_helper_calls(self) -> None:
        self.mldsa_examples()
        call = self.locations(MLDSA_VERIFIER, (MLDSA_CALL,))
        other = self.locations(MLDSA_VERIFIER, ("_verifyFri(p, r)",))
        for runtime, mapping, reason in (
            (b"\x00", call, "wrong number of helper calls"),
            (b"\xfa\xfa", call + ";", "wrong number of helper calls"),
            (b"\xfa", other, "unexpected helper call"),
        ):
            with self.subTest(runtime=runtime, reason=reason):
                self.write_artifact(MLDSA_VERIFIER, runtime, mapping)
                self.assert_rejected(f"{MLDSA_VERIFIER}: {reason}")
        self.mldsa_examples()
        self.write_artifact(MLDSA_AIR, b"\xfa", self.locations(MLDSA_AIR, ("F.mul(z, z)",)))
        self.assert_rejected(f"{MLDSA_AIR}: unexpected helper call")

    def test_mldsa_example_library_stub(self) -> None:
        self.mldsa_examples()
        self.write_artifact(MLDSA_LIB, b"\x00", "0:1:0:-:0", source=MLDSA_AIR)
        self.assert_rejected(f"{MLDSA_LIB}: missing runtime or invalid library stub")

    def test_mldsa_adapter_requires_pinned_verifier_call(self) -> None:
        location = self.mldsa_examples()
        self.write_artifact(MLDSA_ADAPTER, bytes.fromhex("60055afa"), location + ";;")
        self.assert_rejected("expected DUP8 GAS")
        for old, new, reason in (
            ("immutable verifier;", "verifier;", "verifier must be a contract-level immutable"),
            ("immutable verifierCodeHash;", "verifierCodeHash;", "verifierCodeHash must be a contract-level immutable"),
            ("address(verifier)", "address(5)", "VerifierCall.check"),
            ("verifierCodeHash, input", "bytes32(0), input", "VerifierCall.check"),
        ):
            with self.subTest(replacement=new):
                self.mldsa_examples(edit=(old, new))
                self.assert_rejected(reason)

    def test_mldsa_harness_staticcalls_are_scoped(self) -> None:
        source = f"{MLDSA_VERIFIER}.t"
        calls = (
            "adapter.verifyQuorum(r, a, p, w)",
            "adapter.supportsInterface(id)",
            "adapter.PROGRAM_ID()",
            "verifier.PROGRAM_ID()",
            "verifier.actionDigestFor(r, p, d, a)",
        )
        self.source(source, "; ".join(calls), "test")
        for fork in ("prague", "osaka"):
            self.write_build(fork)
        self.write_artifact(f"{MLDSA_VERIFIER}Test", b"\xfa" * len(calls), self.locations(source, calls), source=source)
        self.assert_accepted()
        self.write_artifact(f"{MLDSA_VERIFIER}Test", b"\xf1", self.locations(source, calls[:1]), source=source)
        self.assert_rejected("disallowed harness call")

    def test_mldsa_statement_harness_calls_are_scoped(self) -> None:
        self.mldsa_examples()
        source, harness = "MlDsa65L2Statement.t", "MlDsa65L2StatementHarness"
        call = "harness.statementWords(root, policy, wire)"
        self.source(source, f"{call}; other.statementWords(root);", "test")
        for fork in ("prague", "osaka"):
            self.write_build(fork)
        evaluate = self.locations(MLDSA_VERIFIER, (MLDSA_CALL,))
        other = self.locations(MLDSA_VERIFIER, ("_verifyFri(p, r)",))
        test = "MlDsa65L2StatementTest"
        self.write_artifact(harness, b"\xfa", evaluate, source=source)
        self.write_artifact(test, b"\xfa", self.locations(source, (call,)), source=source)
        self.assert_accepted()
        self.write_artifact(harness, b"\xfa", other, source=source)
        self.assert_rejected(f"{harness}: disallowed harness call")
        self.write_artifact(harness, b"\xfa", evaluate, source=source)
        self.write_artifact(test, b"\xfa", self.locations(source, ("other.statementWords(root)",)), source=source)
        self.assert_rejected(f"{test}: disallowed harness call")

    def test_safe_harness_staticcalls_are_scoped(self) -> None:
        self.check_signer_calls(f"{SIGNER}Test", (
            "signer.isValidSignature(digest, proof)", "adapter.supportsInterface(id)", "broken.verifyQuorum(args)",
            "wireOnly.verifyQuorum(args)",
        ))

    def test_digest_harness_staticcalls_are_scoped(self) -> None:
        self.check_signer_calls(f"{DIGEST_SIGNER}Test", (
            "owner.actionDigest(hash)", "owner.isValidSignature(hash, wire)", "other.isValidSignature(hash, wire)",
            "wireOnly.verifyQuorum(args)",
        ))

    def check_signer_calls(self, name: str, calls: tuple[str, ...]) -> None:
        source = f"{SIGNER}.t"
        self.source(source, "; ".join(calls), "test")
        for fork in ("prague", "osaka"):
            self.write_build(fork)
        self.write_artifact(name, b"\xfa" * len(calls), self.locations(source, calls), source=source)
        self.assert_accepted()
        self.write_artifact(name, b"\xf1", self.locations(source, calls[:1]), source=source)
        self.assert_rejected("disallowed harness call")
        self.write_artifact(name, b"\xfa", self.locations(source, calls[:1]), source=source)
        self.write_artifact("QuorumHarness", b"\xfa", self.locations(source, calls[:1]))
        self.assert_rejected("disallowed harness call")

    def remapped_library(
        self, name: str = "GoldilocksExt2", directory: str = "lib", *,
        runtime: str = "73" + "00" * 20 + "301460806040525f5ffd",
    ) -> Path:
        """Model a flat Foundry artifact and its full compiler output on both forks."""
        filename = f"quorum/target/solidity-deps/{directory}/{name}.sol"
        source = self.root / filename
        source.parent.mkdir(parents=True, exist_ok=True)
        content = f"library {name} {{ function f() internal pure {{}} }}"
        source.write_text(content, encoding="utf-8")
        source_id = self.ids.setdefault(name, len(self.ids))
        self.sources[str(source_id)] = filename
        tree = {"absolutePath": filename, "nodes": [{
            "nodeType": "ContractDefinition", "name": name, "contractKind": "library",
            "src": f"0:{len(content)}:{source_id}",
            "nodes": [{"nodeType": "FunctionDefinition", "visibility": "internal", "stateMutability": "pure"}],
        }]}
        deployed = {"object": runtime, "sourceMap": f"0:{len(content)}:{source_id}:-:0" + ";" * 8}
        for fork, out in (("prague", self.out), ("osaka", self.osaka)):
            self.write_build(fork)
            path = out / "build-info" / "build.json"
            build = json.loads(path.read_bytes())
            build["input"]["sources"] = {filename: {"content": content}}
            build["output"] = {
                "sources": {filename: {"id": source_id, "ast": tree}},
                "contracts": {filename: {name: {"abi": [], "evm": {"deployedBytecode": deployed}}}},
            }
            self.write_json(path, build)
            self.write_json(self.artifact_path(name, fork), {
                "id": source_id, "abi": [], "metadata": {"settings": {"compilationTarget": {filename: name}}},
                "deployedBytecode": deployed | {"object": "0x" + runtime},
            })
        return source

    def test_remapped_internal_library(self) -> None:
        self.remapped_library()
        self.assert_accepted()

    def test_remapped_generated_library(self) -> None:
        name = "P2SpxRecursivePrecomputed"
        (self.contracts / "src" / f"{name}.sol").unlink()
        self.remapped_library(name, "generated")
        self.assert_accepted()

    def test_remapped_library_requires_internal_pure_definition_on_both_forks(self) -> None:
        self.remapped_library()
        for out in (self.out, self.osaka):
            path = out / "build-info" / "build.json"
            original = path.read_bytes()
            for change in ({"contractKind": "contract"}, {"name": "Other"}, {"visibility": "external"},
                           {"stateMutability": "view"}, {"nodeType": "ModifierDefinition"}):
                with self.subTest(out=out, change=change):
                    build = json.loads(original)
                    library = next(iter(build["output"]["sources"].values()))["ast"]["nodes"][0]
                    target = library if "contractKind" in change or "name" in change else library["nodes"][0]
                    target.update(change)
                    self.write_json(path, build)
                    self.assert_rejected("internal pure library")
            path.write_bytes(original)

    def test_remapped_library_opcode_policy(self) -> None:
        for op, reason in (("54", "storage opcode"), ("5d", "storage opcode"), ("1e", "forbidden opcode"),
                           ("fa", "disallowed call opcode"), ("f1", "disallowed call opcode")):
            with self.subTest(op=op):
                self.remapped_library(runtime=op + "00" * 8)
                self.assert_rejected(reason)

    def test_remapped_library_requires_matching_compiler_evidence(self) -> None:
        source = self.remapped_library()
        path = self.osaka / "build-info" / "build.json"
        original = path.read_bytes()
        filename = source.relative_to(self.root).as_posix()
        for field in ("abi", "object", "sourceMap"):
            with self.subTest(field=field):
                build = json.loads(original)
                compiled = build["output"]["contracts"][filename][source.stem]
                if field == "abi":
                    compiled["abi"] = [{"type": "function"}]
                else:
                    compiled["evm"]["deployedBytecode"][field] = "00"
                self.write_json(path, build)
                self.assert_rejected("library")

    def test_remapped_library_requires_actual_library_source(self) -> None:
        source = self.remapped_library()
        fake = "contract GoldilocksExt2 { /* library GoldilocksExt2 {} */ }"
        source.write_text(fake, encoding="utf-8")
        for out in (self.out, self.osaka):
            path = out / "build-info" / "build.json"
            build = json.loads(path.read_bytes())
            build["input"]["sources"][source.relative_to(self.root).as_posix()]["content"] = fake
            self.write_json(path, build)
        self.assert_rejected("internal pure library")

    def test_remapped_library_cannot_replace_verifier_or_controller(self) -> None:
        for name in (RECURSIVE, CONTROLLER):
            with self.subTest(name=name):
                (self.contracts / "src" / f"{name}.sol").unlink()
                self.remapped_library(name)
                self.assert_rejected("production artifact must originate from src/")
                for fork in ("prague", "osaka"):
                    self.artifact_path(name, fork).unlink()

    def test_remapped_library_rejects_foreign_paths(self) -> None:
        for directory in ("lib/sub", "generated", "lib-copy", "../../contracts/lib", "../../contracts/script",
                          "../../contracts/test"):
            with self.subTest(directory=directory):
                source = self.remapped_library(directory=directory)
                self.assert_rejected("production artifact must originate from src/")
                source.unlink()

    def test_remapped_library_rejects_symlink_to_foreign_source(self) -> None:
        source = self.remapped_library()
        foreign = self.contracts / "lib" / source.name
        foreign.parent.mkdir()
        source.rename(foreign)
        source.symlink_to(foreign)
        self.assert_rejected("production artifact must originate from src/")

    def test_remapped_library_rejects_nested_artifact(self) -> None:
        (self.contracts / "src" / "K384.sol").unlink()
        self.remapped_library("K384")
        self.assert_accepted()
        for fork, out in (("prague", self.out), ("osaka", self.osaka)):
            nested = out / "x" / "K384.sol" / "K384.json"
            nested.parent.mkdir(parents=True)
            self.artifact_path("K384", fork).rename(nested)
        self.assert_rejected("x/K384.sol/K384.json: production artifact must originate from src/")

    def test_remapped_library_rejects_symlinked_parent(self) -> None:
        deps = self.remapped_library().parent.parent
        elsewhere = self.root / "elsewhere"
        deps.rename(elsewhere)
        deps.symlink_to(elsewhere, target_is_directory=True)
        self.assert_rejected("production artifact must originate from src/")

    def test_remapped_library_rejects_unlisted_library(self) -> None:
        self.remapped_library("Unlisted")
        self.assert_rejected("Unlisted.sol/Unlisted.json: unclassified non-empty artifact")

    def test_stage3_foreign_decoy_and_nested_production_artifact(self) -> None:
        name = "QuorumRecAirEval"
        decoy = self.contracts / "script" / f"{name}.sol"
        decoy.parent.mkdir()
        decoy.write_text(f"contract {name} {{}}", encoding="utf-8")
        runtime = {"deployedBytecode": {"object": "0x54", "sourceMap": "0:1:0:-:0"}}
        for directory in (self.out, self.osaka):
            self.write_json(directory / "src" / f"{name}.sol" / f"{name}.json", runtime)
        for fork in ("prague", "osaka"):
            with self.subTest(fork=fork):
                self.sources["999"] = f"script/{name}.sol"
                self.write_build(fork)
                self.assert_rejected(f"ambiguous artifact source name: {name}.sol")
                del self.sources["999"]
                self.write_build(fork)
        for fork in ("prague", "osaka"):
            self.artifact_path(name, fork).unlink()
        self.assert_rejected(f"{name}: storage opcode 0x54")

    def test_nested_artifacts_are_checked_in_both_forks(self) -> None:
        name = "QuorumRecAirEval"
        for directory, fork in ((self.out, "prague"), (self.osaka, "osaka")):
            path = self.artifact_path(name, fork)
            nested = directory / "src" / path.parent.name / path.name
            nested.parent.mkdir(parents=True)
            path.rename(nested)
            if fork == "prague":
                self.assert_rejected("missing Prague artifact")
        status, output, errors = self.run_checker()
        self.assertEqual((status, errors), (0, ""), output)

    def test_production_artifact_rejects_foreign_compiler_provenance(self) -> None:
        name = "QuorumRecAirEval"
        for fork in ("prague", "osaka"):
            path = self.artifact_path(name, fork)
            original = json.loads(path.read_bytes())
            for provenance in (
                {"metadata": {"settings": {"compilationTarget": {f"script/{name}.sol": name}}}},
                {"ast": {"absolutePath": f"test/{name}.sol"}},
            ):
                with self.subTest(fork=fork, provenance=provenance):
                    self.write_json(path, original | provenance)
                    self.assert_rejected("conflicting artifact source paths")
            self.write_json(path, original)

    def test_unclassified_nonempty_artifact_is_rejected(self) -> None:
        self.write_artifact("Unknown", b"\x00", "0:1:0:-:0")
        self.assert_rejected("unclassified non-empty artifact")


if __name__ == "__main__":
    unittest.main()
