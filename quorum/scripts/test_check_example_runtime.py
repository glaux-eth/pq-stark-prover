"""Exercise the example runtime checker with synthetic Foundry artifacts."""

import contextlib
import io
import json
import tempfile
import unittest
from pathlib import Path

import check_example_runtime as checker


def source_map(count: int) -> str:
    return ";".join(["0:1:0"] * count)


class ExampleRuntimeChecks(unittest.TestCase):
    def setUp(self) -> None:
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.target = self.root / "target"
        self.examples = self.root / "examples"
        (self.examples / "demo").mkdir(parents=True)
        (self.examples / "demo" / "Demo.sol").write_text("")
        (self.examples / "demo" / "Demo.t.sol").write_text("")

    def write(
        self,
        fork: str,
        source: str,
        name: str,
        runtime: str,
        mapping: str | None = None,
        *,
        example: str = "demo",
        metadata: dict | None = None,
        source_id: int | None = None,
    ) -> None:
        suffix = "-out" if fork == "prague" else "-out-osaka"
        path = self.target / f"{example}{suffix}" / source / f"{name}.json"
        path.parent.mkdir(parents=True, exist_ok=True)
        deployed = {"object": "0x" + runtime}
        if mapping is not None:
            deployed["sourceMap"] = mapping
        payload: dict = {"deployedBytecode": deployed}
        if metadata is not None:
            payload["metadata"] = metadata
        if source_id is not None:
            payload["id"] = source_id
        path.write_text(json.dumps(payload))

    def both(
        self,
        source: str,
        name: str,
        runtime: str,
        mapping: str | None = None,
        *,
        example: str = "demo",
        source_id: int | None = None,
        via_ir: bool | None = False,
        include_metadata: bool = False,
    ) -> None:
        for fork in ("prague", "osaka"):
            metadata = None
            if include_metadata:
                settings: dict = {"evmVersion": fork}
                if via_ir is not None:
                    settings["viaIR"] = via_ir
                metadata = {"settings": settings}
            self.write(
                fork, source, name, runtime, mapping,
                example=example, metadata=metadata, source_id=source_id,
            )

    def write_hardened(
        self,
        example: str,
        source: str,
        name: str,
        runtime: str = "00",
        *,
        mapping: str | None = None,
        source_id: int = 0,
        call_target: tuple[str, str] | None = None,
        target_dir: str | None = None,
        via_ir: bool | None = False,
        compilation_target: dict[str, str] | None = None,
    ) -> None:
        if mapping is None:
            if call_target is not None:
                filename, expression = call_target
                preferred = self.examples / (target_dir or example) / filename
                source_file = preferred if preferred.exists() else self.examples / filename
                source_file.parent.mkdir(parents=True, exist_ok=True)
                source_file.write_text(expression, encoding="utf-8")
                mapping = f"0:{len(expression)}:{source_id}"
            else:
                count = len(list(checker.opcodes(bytes.fromhex(runtime))))
                mapping = source_map(count)
        for fork in ("prague", "osaka"):
            settings: dict = {"evmVersion": fork}
            if via_ir is not None:
                settings["viaIR"] = via_ir
            if compilation_target is not None:
                settings["compilationTarget"] = compilation_target
            self.write(
                fork, source, name, runtime, mapping,
                example=example, metadata={"settings": settings}, source_id=source_id,
            )

    def check(self, example: str = "demo", out_name: str = "demo") -> int:
        return checker.check_example(
            self.target / f"{out_name}-out", self.target / f"{out_name}-out-osaka", self.examples / example
        )

    def test_counts_identical_non_test_runtimes(self):
        # PUSH1 0x1e is data, so this runtime holds no CLZ instruction.
        self.both("Demo.sol", "Demo", "601e00", source_map(2))
        self.both("Demo.sol", "IDemo", "")
        # Test contracts may differ between forks and exceed EIP-170.
        self.write("prague", "Demo.t.sol", "DemoTest", "1e" * 30_000)
        self.write("osaka", "Demo.t.sol", "DemoTest", "00")
        self.assertEqual(self.check(), 1)

    def test_rejects_clz_instruction(self):
        self.both("Demo.sol", "Demo", "5f1e00", source_map(3))
        with self.assertRaisesRegex(ValueError, "CLZ opcode at 1"):
            self.check()

    def test_falcon_disallows_storage_and_unapproved_calls(self):
        metadata = {"settings": {"evmVersion": "prague", "viaIR": False}}

        def verify(runtime, name="Falcon512L2AirEval"):
            artifact = {
                "deployedBytecode": {"sourceMap": source_map(len(list(checker.opcodes(runtime))))},
                "metadata": metadata,
            }
            checker.check_falcon_runtime(name, artifact, runtime, "prague", {"0": Path(__file__)})

        verify(bytes.fromhex("60546055605c605d60fa00"))
        for op in checker.STORAGE:
            with self.assertRaisesRegex(ValueError, "storage"):
                verify(bytes([op]))
        for op in checker.CALL_OPS:
            error = "forbidden opcode" if op in checker.NEVER else "unexpected call"
            with self.assertRaisesRegex(ValueError, error):
                verify(bytes([0x60, 5, 0x5a, op]))
        with self.assertRaisesRegex(ValueError, "missing pinned"):
            verify(b"\0", "Falcon512L2Verifier")
        with self.assertRaisesRegex(ValueError, "unexpected STATICCALL"):
            verify(b"\xfa", "Falcon512L2Verifier")

    def test_falcon_gate_rejects_forbidden_opcodes_and_wrong_compiler_settings(self):
        example = checker.FALCON
        example_dir = self.examples / example
        example_dir.mkdir()
        verifier = "Falcon512L2Verifier"
        evaluator = "Falcon512L2AirEval"
        adapter = "Falcon512StarkErc8569Adapter"
        fp4_adapter = "Fp4Compact128Erc8569Adapter"
        for name in (verifier, evaluator, adapter):
            (example_dir / f"{name}.sol").touch()
        self.write_hardened(
            example, f"{verifier}.sol", verifier, "fa", source_id=1,
            call_target=(f"{verifier}.sol",
                         "AIR.evaluate(p[OOD:OOD_END], m, r.c.z, r.gamma, r.beta, r.publicEval, r.c.alpha)"),
        )
        fp4_source = self.examples / "fp4-erc8569" / f"{fp4_adapter}.sol"
        fp4_source.parent.mkdir()
        call = "staticcall(gas(), target, add(input, 32), mload(input), 0, 32)"
        fp4_source.write_text(call)
        self.both(
            f"{adapter}.sol", adapter, "fa", f"0:{len(call)}:2",
            example=example, source_id=3, include_metadata=True,
        )
        self.both(fp4_source.name, fp4_adapter, "", example=example, source_id=2)
        self.write_hardened(example, f"{evaluator}.sol", evaluator, "60f060f560ff00")
        self.assertEqual(self.check(example, example), 3)

        for opcode, name in (("f0", "CREATE"), ("f5", "CREATE2"), ("ff", "SELFDESTRUCT")):
            with self.subTest(opcode=name), self.assertRaisesRegex(ValueError, f"forbidden opcode 0x{opcode} at 0"):
                self.write_hardened(example, f"{evaluator}.sol", evaluator, opcode)
                self.check(example, example)

        for fork, settings in (
            ("prague", {"viaIR": True, "evmVersion": "prague"}),
            ("osaka", {"viaIR": False, "evmVersion": "prague"}),
        ):
            with self.subTest(fork=fork, settings=settings):
                self.write_hardened(example, f"{evaluator}.sol", evaluator)
                self.write(
                    fork, f"{evaluator}.sol", evaluator, "00", source_map(1),
                    example=example, metadata={"settings": settings},
                )
                with self.assertRaisesRegex(ValueError, f"wrong compiler settings for {fork}"):
                    self.check(example, example)

    def test_checks_both_source_maps(self):
        self.write("prague", "Demo.sol", "Demo", "00fe1e", source_map(1))
        self.write("osaka", "Demo.sol", "Demo", "00fe1e", source_map(3))
        with self.assertRaisesRegex(ValueError, "CLZ opcode at 2"):
            self.check()

    def test_rejects_clz_after_long_push_without_source_map(self):
        self.both("Demo.sol", "Demo", "7f" + "1e" * 32 + "1e")
        with self.assertRaisesRegex(ValueError, "CLZ opcode at 33"):
            self.check()

    def test_source_map_excludes_data_after_invalid(self):
        self.both("Demo.sol", "Demo", "00fe1e", source_map(1))
        self.assertEqual(self.check(), 1)
        # Without a source map every byte counts as code.
        self.both("Demo.sol", "Demo", "00fe1e")
        with self.assertRaisesRegex(ValueError, "CLZ opcode at 2"):
            self.check()

    def test_rejects_fork_mismatch_and_missing_artifact(self):
        self.write("prague", "Demo.sol", "Demo", "00", source_map(1))
        self.write("osaka", "Demo.sol", "Demo", "5f00", source_map(2))
        with self.assertRaisesRegex(ValueError, "runtimes differ"):
            self.check()
        self.write("osaka", "Demo.sol", "Demo", "00", source_map(1))
        self.write("prague", "Demo.sol", "Extra", "00", source_map(1))
        with self.assertRaisesRegex(ValueError, "only one fork"):
            self.check()

    def test_rejects_oversized_runtime(self):
        self.both("Demo.sol", "Demo", "00" * (checker.EIP170_LIMIT + 1))
        with self.assertRaisesRegex(ValueError, "exceeds EIP-170"):
            self.check()
        self.both("Demo.sol", "Demo", "00" * checker.EIP170_LIMIT)
        self.assertEqual(self.check(), 1)

    def test_fails_closed_without_checked_artifacts(self):
        with self.assertRaisesRegex(ValueError, "missing build directory"):
            self.check()
        self.both("Demo.t.sol", "DemoTest", "00", source_map(1))
        self.both("Demo.sol", "IDemo", "")
        with self.assertRaisesRegex(ValueError, "no non-test runtime"):
            self.check()
        self.both("Shared.sol", "Shared", "00", source_map(1))
        with self.assertRaisesRegex(ValueError, "no runtime artifact for Demo.sol"):
            self.check()
        self.both("Demo.sol", "Demo", "00", source_map(1))
        self.assertEqual(self.check(), 2)

    def test_missing_or_empty_example_cannot_pass_on_shared_artifacts(self):
        self.both("Shared.sol", "Shared", "00")
        for name in ("missing", "empty"):
            if name == "empty":
                (self.examples / name).mkdir()
            with self.subTest(name=name), self.assertRaisesRegex(ValueError, "example"):
                self.check(name)

    def test_library_stub_cannot_replace_benchmark_in_both_forks(self):
        example = self.examples / "fp4-bench"
        example.mkdir()
        (example / "GoldilocksExt4.sol").touch()
        self.both("GoldilocksExt4.sol", "GoldilocksExt4", "5f5ffd")
        for runtime in (None, ""):
            if runtime is not None:
                self.both("GoldilocksExt4.sol", "GoldilocksExt4Bench", runtime)
            with self.subTest(runtime=runtime), self.assertRaisesRegex(ValueError, "GoldilocksExt4Bench"):
                self.check(example.name)
        self.both("GoldilocksExt4.sol", "GoldilocksExt4Bench", "00")
        self.assertEqual(self.check(example.name), 2)

    def test_fp4_erc8569_requires_concrete_adapter_and_signer(self):
        example = self.examples / "fp4-erc8569"
        example.mkdir()
        for source in (
            "Fp4Compact128Erc8569Adapter.sol",
            "SafeFp4Compact128Signer.sol",
            "Fp4Compact128Safe.t.sol",
            "Fp4Compact128V2Erc8569Adapter.sol",
            "SafeFp4Compact128V2Signer.sol",
            "Fp4Compact128V2Safe.t.sol",
        ):
            (example / source).touch()
        adapter_src = "quorum/examples/fp4-erc8569/Fp4Compact128Erc8569Adapter.sol"
        call_map = f"0:{len(checker.FP4_STATIC[1])}:1"
        (example / "Fp4Compact128Erc8569Adapter.sol").write_text(checker.FP4_STATIC[1], encoding="utf-8")
        # A library stub alone must not satisfy the adapter requirement.
        self.write_hardened(
            "demo",
            "Fp4Compact128Erc8569Adapter.sol",
            "Fp4VerifierCall",
            "5f5ffd",
            source_id=1,
            compilation_target={adapter_src: "Fp4VerifierCall"},
        )
        self.write_hardened(
            "demo",
            "SafeFp4Compact128Signer.sol",
            "SafeFp4Compact128Signer",
            "fa",
            mapping=call_map,
            source_id=2,
        )
        self.write_hardened(
            "demo",
            "Fp4Compact128V2Erc8569Adapter.sol",
            "Fp4Compact128V2Erc8569Adapter",
            "fa",
            mapping=call_map,
            source_id=3,
        )
        with self.assertRaisesRegex(ValueError, "Fp4Compact128Erc8569Adapter"):
            self.check(example.name)
        self.write_hardened(
            "demo",
            "Fp4Compact128Erc8569Adapter.sol",
            "Fp4Compact128Erc8569Adapter",
            "fa",
            mapping=call_map,
            source_id=1,
            compilation_target={adapter_src: "Fp4Compact128Erc8569Adapter"},
        )
        with self.assertRaisesRegex(ValueError, "SafeFp4Compact128V2Signer"):
            self.check(example.name)
        self.write_hardened(
            "demo",
            "SafeFp4Compact128V2Signer.sol",
            "SafeFp4Compact128V2Signer",
            "fa",
            mapping=call_map,
            source_id=4,
        )
        self.assertEqual(self.check(example.name), 5)

    def test_delegated_owner_requires_imported_signer(self):
        example = self.examples / "delegated-owner"
        example.mkdir()
        (example / "QuorumSigner7702.t.sol").touch()
        self.both("ZeroDkgQuorumVerifierAdapter.sol", "ZeroDkgQuorumVerifierAdapter", "00")
        self.both("Unrelated.sol", "ZeroDkgSafeTxSigner", "00")
        with self.assertRaisesRegex(ValueError, "SafeQuorumErc1271Signer.sol"):
            self.check(example.name)

    def test_direct_leansphincs_requires_imported_verifier(self):
        example = self.examples / "direct-leansphincs"
        example.mkdir()
        (example / "DirectLeanSphincsQuorum.t.sol").touch()
        self.write_hardened(
            "demo",
            "Unrelated.sol",
            "DirectLeanSphincsQuorumErc8569Verifier",
            "fa",
            source_id=1,
            call_target=checker.ADAPTER_STATIC,
            compilation_target={checker.ADAPTER_SOURCE: "VerifierCall"},
        )
        with self.assertRaisesRegex(ValueError, "DirectLeanSphincsQuorumErc8569Verifier.sol"):
            self.check(example.name)
        self.write_hardened(
            "demo",
            "DirectLeanSphincsQuorumErc8569Verifier.sol",
            "DirectLeanSphincsQuorumErc8569Verifier",
            "fa",
            source_id=1,
            call_target=checker.ADAPTER_STATIC,
            compilation_target={checker.ADAPTER_SOURCE: "VerifierCall"},
        )
        self.assertEqual(self.check(example.name), 2)

    def test_merge_dispatch_and_storage(self):
        source = self.examples / "demo" / "Demo.sol"
        source.write_text("MergeTreeL2AirEval(AIR).evaluate(args)")
        artifact = {
            "id": 0,
            "metadata": {"settings": {"evmVersion": "prague"}},
            "deployedBytecode": {"sourceMap": f"0:{source.stat().st_size}:0"},
        }

        def check(name: str, op: int) -> None:
            checker.check_merge_runtime(name, artifact, bytes([op]), "prague", source)

        check("MergeTreeL2Verifier", 0xFA)
        check("MergeTreeL2AirEval", 0)
        for opcode in (0x54, 0x55, 0x5C, 0x5D, 0xFA, 0xF1):
            with self.subTest(opcode=opcode), self.assertRaises(ValueError):
                check("MergeTreeL2AirEval", opcode)
        source.write_text("staticcall(gas(),5,0,0,0,0)")
        with self.assertRaisesRegex(ValueError, "unexpected call"):
            check("MergeTreeL2Verifier", 0xFA)

    def test_direct_mldsa65_requires_both_concrete_contracts(self):
        example = self.examples / "direct-mldsa65"
        example.mkdir()
        (example / "DirectMlDsa65Verifier.sol").touch()
        (example / "DirectMlDsa65QuorumErc8569Verifier.sol").touch()
        (example / "DirectMlDsa65Bench.t.sol").touch()
        self.both("DirectMlDsa65Verifier.sol", "IMlDsa65Verifier", "")
        self.write_hardened(
            "demo",
            "DirectMlDsa65QuorumErc8569Verifier.sol",
            "DirectMlDsa65QuorumErc8569Verifier",
            "fa",
            source_id=1,
            call_target=checker.ADAPTER_STATIC,
            compilation_target={checker.ADAPTER_SOURCE: "VerifierCall"},
        )
        with self.assertRaisesRegex(ValueError, "DirectMlDsa65Verifier"):
            self.check(example.name)
        self.write_hardened(
            "demo", "DirectMlDsa65Verifier.sol", "DirectMlDsa65Verifier", "00", source_id=2,
        )
        self.assertEqual(self.check(example.name), 2)

    def test_direct_falcon512_requires_both_concrete_contracts(self):
        example = self.examples / "direct-falcon512"
        example.mkdir()
        (example / "DirectFalcon512Verifier.sol").touch()
        (example / "DirectFalcon512QuorumErc8569Verifier.sol").touch()
        (example / "DirectFalcon512Bench.t.sol").touch()
        self.both("DirectFalcon512Verifier.sol", "IFalcon512Verifier", "")
        self.write_hardened(
            "demo",
            "DirectFalcon512QuorumErc8569Verifier.sol",
            "DirectFalcon512QuorumErc8569Verifier",
            "fa",
            source_id=1,
            call_target=checker.ADAPTER_STATIC,
            compilation_target={checker.ADAPTER_SOURCE: "VerifierCall"},
        )
        with self.assertRaisesRegex(ValueError, "DirectFalcon512Verifier"):
            self.check(example.name)
        self.write_hardened(
            "demo", "DirectFalcon512Verifier.sol", "DirectFalcon512Verifier", "00", source_id=2,
        )
        self.assertEqual(self.check(example.name), 2)

    def test_direct_lean_xmss_requires_both_concrete_contracts(self):
        example = self.examples / "direct-lean-xmss"
        example.mkdir()
        (example / "DirectLeanXmssVerifier.sol").touch()
        (example / "DirectLeanXmssQuorumErc8569Verifier.sol").touch()
        (example / "DirectLeanXmssBench.t.sol").touch()
        self.both("DirectLeanXmssVerifier.sol", "IDirectLeanXmssVerifier", "")
        self.write_hardened(
            "demo",
            "DirectLeanXmssQuorumErc8569Verifier.sol",
            "DirectLeanXmssQuorumErc8569Verifier",
            "fa",
            source_id=1,
            call_target=checker.ADAPTER_STATIC,
            compilation_target={checker.ADAPTER_SOURCE: "VerifierCall"},
        )
        with self.assertRaisesRegex(ValueError, "DirectLeanXmssVerifier"):
            self.check(example.name)
        self.write_hardened(
            "demo", "DirectLeanXmssVerifier.sol", "DirectLeanXmssVerifier", "00", source_id=2,
        )
        self.assertEqual(self.check(example.name), 2)

    def test_hardened_example_preserves_dependency_parity_and_checks_all_local_runtimes(self):
        example = self.examples / "direct-slh"
        example.mkdir()
        (example / "DirectSlhQuorum.t.sol").touch()
        adapter = "DirectSlhQuorumErc8569Verifier"
        self.write_hardened(
            "demo", f"{adapter}.sol", adapter, "fa", source_id=1,
            call_target=checker.ADAPTER_STATIC,
            compilation_target={checker.ADAPTER_SOURCE: "VerifierCall"},
        )
        controller = "ZeroDkgQuorumController"
        self.write_hardened("demo", f"{controller}.sol", controller, "54", source_id=2)
        self.assertEqual(self.check(example.name), 2)

        self.write("osaka", f"{controller}.sol", controller, "00")
        with self.assertRaisesRegex(ValueError, "ZeroDkgQuorumController.json.*runtimes differ"):
            self.check(example.name)
        self.write_hardened("demo", f"{controller}.sol", controller, "54", source_id=2)

        self.write_hardened("demo", f"{adapter}.sol", "OtherAdapter", "54", source_id=1)
        with self.assertRaisesRegex(ValueError, "OtherAdapter: storage opcode"):
            self.check(example.name)

    def test_direct_calendar_shrincs_requires_both_imported_runtimes(self):
        example = self.examples / "direct-calendar-shrincs"
        (example / "test").mkdir(parents=True)
        (example / "test" / "DirectCalendarShrincsVerifier.t.sol").touch()
        adapter = "DirectCalendarShrincsQuorumErc8569Verifier"
        verifier = "DirectCalendarShrincsVerifier"
        self.write_hardened(
            "demo",
            f"{adapter}.sol",
            adapter,
            "fa",
            call_target=checker.HARDENED_CALLS[example.name][adapter],
        )
        with self.assertRaisesRegex(ValueError, f"{verifier}.sol"):
            self.check(example.name)
        self.write_hardened("demo", f"{verifier}.sol", verifier, "00")
        self.assertEqual(self.check(example.name), 2)

    def test_lean_xmss_stark_l2_requires_all_concrete_contracts(self):
        example = self.examples / "lean-xmss-stark-l2"
        example.mkdir()
        (example / "LeanXmssL2AirEval.sol").touch()
        (example / "LeanXmssL2Verifier.sol").touch()
        (example / "LeanXmssStarkErc8569Adapter.sol").touch()
        (example / "LeanXmssL2Verifier.t.sol").touch()
        self.both("LeanXmssL2AirEval.sol", "ILeanXmssL2AirEval", "")
        self.both("LeanXmssL2Verifier.sol", "ILeanXmssL2Verifier", "")
        self.write_hardened("demo", "LeanXmssL2AirEval.sol", "LeanXmssL2AirEval", "00", source_id=0)
        self.write_hardened(
            "demo",
            "LeanXmssL2Verifier.sol",
            "LeanXmssL2Verifier",
            "fa",
            source_id=1,
            target_dir=example.name,
            call_target=checker.HARDENED_CALLS[example.name]["LeanXmssL2Verifier"],
            compilation_target={"LeanXmssL2Verifier.sol": "LeanXmssL2Verifier"},
        )
        with self.assertRaisesRegex(ValueError, "LeanXmssStarkErc8569Adapter"):
            self.check(example.name)
        self.write_hardened(
            "demo",
            "LeanXmssStarkErc8569Adapter.sol",
            "LeanXmssStarkErc8569Adapter",
            "fa",
            source_id=2,
            target_dir=example.name,
            call_target=checker.HARDENED_CALLS[example.name]["LeanXmssStarkErc8569Adapter"],
            compilation_target={"LeanXmssStarkErc8569Adapter.sol": "LeanXmssStarkErc8569Adapter"},
        )
        self.assertEqual(self.check(example.name), 3)

    def test_calendar_requires_the_evaluator_alongside_its_key_library(self):
        example = self.examples / "calendar-shrincs-stark-l2"
        example.mkdir()
        for idx, name in enumerate(
            ("CalendarShrincsL2Verifier", "CalendarShrincsL2Fri", "CalendarShrincsStarkErc8569Adapter")
        ):
            (example / f"{name}.sol").touch()
            call_target = checker.HARDENED_CALLS[example.name].get(name)
            compilation_target = {call_target[0]: name} if call_target else None
            self.write_hardened(
                "demo",
                f"{name}.sol",
                name,
                "fa" if call_target else "00",
                source_id=idx,
                target_dir=example.name,
                call_target=call_target,
                compilation_target=compilation_target,
            )
        source = "CalendarShrincsL2AirEval.sol"
        (example / source).touch()
        self.write_hardened("demo", source, "CalendarShrincsL2Key", "5f5ffd", source_id=10)
        with self.assertRaisesRegex(ValueError, "CalendarShrincsL2AirEval.json"):
            self.check(example.name)
        self.write_hardened("demo", source, "CalendarShrincsL2AirEval", "00", source_id=10)
        self.assertEqual(self.check(example.name), 5)

    def test_hardened_examples_enforce_storage_calls_and_via_ir(self):
        for example_name, calls in checker.HARDENED_CALLS.items():
            with self.subTest(example=example_name):
                example_dir = self.examples / example_name
                example_dir.mkdir(parents=True, exist_ok=True)
                target_file = self.root / "tmp-unused.sol"
                for idx, (contract_name, target) in enumerate(calls.items()):
                    filename, expression = target
                    base = example_dir if filename.startswith(("Calendar", "LeanXmss")) else self.examples
                    if filename in {"CalendarShrincsStarkErc8569Adapter.sol", "Fp4Compact128Erc8569Adapter.sol"}:
                        base = example_dir
                    if filename == checker.ADAPTER_SOURCE:
                        base = self.examples
                    target_file = base / filename
                    target_file.write_text(expression, encoding="utf-8")
                    paths = {str(idx): target_file}
                    valid = {
                        "id": idx,
                        "metadata": {"settings": {"evmVersion": "prague", "viaIR": False}},
                        "deployedBytecode": {"sourceMap": f"0:{len(expression)}:{idx}"},
                    }
                    checker.check_hardened_runtime(example_name, contract_name, valid, b"\xfa", "prague", paths)
                    for op in checker.STORAGE:
                        with self.assertRaisesRegex(ValueError, "storage opcode"):
                            checker.check_hardened_runtime(
                                example_name, contract_name, valid, bytes([op]), "prague", paths,
                            )
                    for op in (0xF1, 0xF2, 0xF4):
                        with self.assertRaisesRegex(ValueError, "forbidden opcode|unexpected call"):
                            checker.check_hardened_runtime(
                                example_name, contract_name, valid, bytes([op]), "prague", paths,
                            )
                    with self.assertRaisesRegex(ValueError, "forbidden opcode"):
                        checker.check_hardened_runtime(
                            example_name, contract_name, valid, bytes([0xF0]), "prague", paths,
                        )
                    with self.assertRaisesRegex(ValueError, "expected 1 pinned STATICCALL"):
                        checker.check_hardened_runtime(
                            example_name, contract_name, valid, b"\x00", "prague", paths,
                        )
                    via_ir_true = {
                        "id": idx,
                        "metadata": {"settings": {"evmVersion": "prague", "viaIR": True}},
                        "deployedBytecode": {"sourceMap": f"0:{len(expression)}:{idx}"},
                    }
                    with self.assertRaisesRegex(ValueError, "wrong compiler settings"):
                        checker.check_hardened_runtime(
                            example_name, contract_name, via_ir_true, b"\xfa", "prague", paths,
                        )
                    missing_meta = {"id": idx, "deployedBytecode": {"sourceMap": f"0:{len(expression)}:{idx}"}}
                    with self.assertRaisesRegex(ValueError, "missing compiler settings"):
                        checker.check_hardened_runtime(
                            example_name, contract_name, missing_meta, b"\xfa", "prague", paths,
                        )
                    wrong_expr_file = example_dir / "Wrong.sol"
                    wrong_expr_file.write_text("staticcall(gas(), 5, 0, 0, 0, 0)", encoding="utf-8")
                    wrong_map = {
                        "id": idx,
                        "metadata": {"settings": {"evmVersion": "prague"}},
                        "deployedBytecode": {"sourceMap": f"0:31:{idx}"},
                    }
                    with self.assertRaisesRegex(ValueError, "unexpected STATICCALL"):
                        checker.check_hardened_runtime(
                            example_name, contract_name, wrong_map, b"\xfa", "prague", {str(idx): wrong_expr_file},
                        )
                    # Non-pinned sibling contract must have zero calls.
                    with self.assertRaisesRegex(ValueError, "unexpected call"):
                        checker.check_hardened_runtime(
                            example_name, "NonCaller", valid, b"\xfa", "prague", paths,
                        )

    def test_example_paths_resolves_compilation_target_across_files(self):
        examples = self.root / "custom" / "examples"
        example_dir = examples / "direct-slh"
        example_dir.mkdir(parents=True)
        adapter = examples / checker.ADAPTER_SOURCE
        expression = checker.ADAPTER_STATIC[1]
        adapter.write_text(expression, encoding="utf-8")
        other_checkout = self.root / "quorum" / "examples" / checker.ADAPTER_SOURCE
        other_checkout.parent.mkdir(parents=True)
        other_checkout.touch()
        build = {
            Path(f"{checker.ADAPTER_SOURCE}/VerifierCall.json"): {
                "id": 52,
                "metadata": {
                    "settings": {
                        "compilationTarget": {f"quorum/examples/{checker.ADAPTER_SOURCE}": "VerifierCall"},
                    },
                },
            },
        }
        paths = checker.example_paths(example_dir, build)
        self.assertEqual(paths, {"52": adapter})
        adapter.unlink()
        self.assertEqual(checker.example_paths(example_dir, build), {})

    def test_main_reports_success_and_failure(self):
        self.both("Demo.sol", "Demo", "00", source_map(1))
        args = ["--target", str(self.target), "--examples-dir", str(self.examples), "demo"]
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            self.assertEqual(checker.main(args), 0)
        self.assertIn("demo: 1 identical runtimes", out.getvalue())
        self.both("Demo.sol", "Demo", "1e", source_map(1))
        err = io.StringIO()
        with contextlib.redirect_stderr(err):
            self.assertEqual(checker.main(args), 1)
        self.assertIn("CLZ", err.getvalue())

    def test_default_examples_match_workflow(self):
        workflow = Path(__file__).resolve().parents[2] / ".github" / "workflows" / "quorum.yml"
        text = workflow.read_text("utf-8")
        invocation = "python3 quorum/scripts/check_example_runtime.py " + " ".join(checker.EXAMPLES)
        before, command, _ = text.partition("run: " + invocation)
        self.assertTrue(command)
        for name in checker.EXAMPLES:
            with self.subTest(example=name):
                if name == "direct-calendar-shrincs":
                    project = workflow.parents[2] / "quorum" / "examples" / name
                    self.assertEqual(before.count(f"working-directory: quorum/examples/{name}"), 2)
                    for config, suffix in (("foundry.toml", ""), ("foundry.osaka.toml", "-osaka")):
                        self.assertIn(
                            f'out = "../../target/{name}-out{suffix}"', (project / config).read_text("utf-8")
                        )
                    continue
                self.assertIn(f"--out quorum/target/{name}-out ", before)
                self.assertIn(f"--out quorum/target/{name}-out-osaka ", before)


if __name__ == "__main__":
    unittest.main()
