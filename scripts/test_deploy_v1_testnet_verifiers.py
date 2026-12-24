import contextlib
import copy
import gc
import io
import json
import tempfile
import unittest
import urllib.error
import warnings
from pathlib import Path
from unittest.mock import patch

import deploy_v1_testnet_verifiers as deploy

SEPOLIA = 11155111
SLH = "slh-dsa-sha2-128s"
AIR = f"{SLH}.stark-l2-air-eval"
VERIFIER = f"{SLH}.stark-l2-verifier"
ADAPTER = f"{SLH}.stark-l2-erc8569-adapter"
ADDRESSES = (
    "0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed",
    "0xfB6916095ca1df60bB79Ce92cE3Ea74c37c5d359",
    "0xdbF03B407c01E7cD3CBea99509d93f8DDDC8C6FB",
)
ABC_HASH = "0x4e03657aea45a94fc7d47ba826c8d667c0d1e6e33a64a036ec44f58fa12d6c45"
RPC_URL = "https://rpc.example.invalid"


def manifest_fixture():
    return {
        "schema_version": 1,
        "chain_id": SEPOLIA,
        "contracts": [
            {"role": role, "address": address, "codehash": ABC_HASH, "depends_on": dependencies}
            for role, address, dependencies in zip((AIR, VERIFIER, ADAPTER), ADDRESSES, ([], [AIR], [VERIFIER]))
        ],
    }


class KeccakTests(unittest.TestCase):
    def test_empty(self):
        self.assertEqual(deploy.keccak256(b"").hex(),
                         "c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470")

    def test_abc(self):
        self.assertEqual("0x" + deploy.keccak256(b"abc").hex(), ABC_HASH)

    def test_quick_brown_fox(self):
        self.assertEqual(deploy.keccak256(b"The quick brown fox jumps over the lazy dog").hex(),
                         "4d741b6f1eb29cb2a9b9911c82f56fa8d73b04959d3d9d222895df6c0b28aa15")

    def test_long_committed_vector(self):
        proof = deploy.ROOT / "quorum/vectors/quorum/merge-smoke-c16-k320.bin"
        # Expected digest pinned by MergeTreeL2VerifierTest.testSmoke320.
        self.assertEqual(deploy.keccak256(proof.read_bytes()).hex(),
                         "1dba7e8bdb10998a25f7a0d2d650ccddcbc114873fe7a74fd2d979dcf171ea54")

    def test_eip55_vectors(self):
        for address in ADDRESSES + (
            "0x52908400098527886E0F7030069857D2E4169EE7",
            "0xde709f2102306220921060314715629080e2fb77",
        ):
            with self.subTest(address=address):
                self.assertEqual(deploy.checksum_address(address.lower()), address)


class PlanTests(unittest.TestCase):
    def setUp(self):
        workspace = tempfile.TemporaryDirectory(dir=deploy.ROOT)
        self.addCleanup(workspace.cleanup)
        self.root = Path(workspace.name)
        for name in (deploy.MERGE_KEY, deploy.CALENDAR_KEY):
            key = self.root / name
            key.parent.mkdir(parents=True, exist_ok=True)
            key.write_bytes((deploy.ROOT / name).read_bytes())

    def artifact(self, role, creation=b"\0\x01", runtime=b"abc"):
        contract = next(contract for contract in deploy.canonical_dag(deploy.SCHEMES) if contract.role == role)
        path = self.root / contract.artifact
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps({
            "bytecode": {"object": "0x" + creation.hex()},
            "deployedBytecode": {"object": "0x" + runtime.hex()},
        }), encoding="utf-8")
        source = self.root / contract.source
        source.parent.mkdir(parents=True, exist_ok=True)
        source.touch()
        return path

    def test_all_schemes_and_roles(self):
        plan = deploy.make_plan(SEPOLIA, root=self.root)
        expected = ("slh-dsa-sha2-128s", "leansphincs-160", "falcon-512", "ml-dsa-65",
                    "calendar-shrincs", "lean-xmss-poseidon2")
        self.assertEqual(plan["schemes"], list(expected))
        self.assertEqual(len(plan["contracts"]), 32)
        for scheme in expected:
            roles = {item["role"].split(".")[1] for item in plan["contracts"]
                     if item["role"].startswith(scheme + ".")}
            self.assertEqual(roles, {"direct-verifier", "direct-erc8569-adapter", "stark-l2-air-eval",
                                     "stark-l2-verifier", "stark-l2-erc8569-adapter"})

    def test_topological_order(self):
        canon = deploy.canonical_dag(deploy.SCHEMES)
        order = deploy.topological_order(reversed(canon))
        roles = [contract.role for contract in order]
        for contract in order:
            for dependency in contract.dependencies:
                self.assertLess(roles.index(dependency), roles.index(contract.role))
        self.assertLess(roles.index(AIR), roles.index(VERIFIER))
        self.assertLess(roles.index(VERIFIER), roles.index(ADAPTER))
        self.assertLess(roles.index(deploy.MERGE_AIR), roles.index(deploy.MERGE_VERIFIER))

    def test_topological_rejects_bad_graphs(self):
        for contracts, error in (
            ([deploy.Contract("a", ()), deploy.Contract("a", ())], "duplicate role"),
            ([deploy.Contract("a", ("missing",))], "unresolved dependency"),
            ([deploy.Contract("a", ("b",)), deploy.Contract("b", ("a",))], "cyclic dependency"),
        ):
            with self.subTest(error=error), self.assertRaisesRegex(ValueError, error):
                deploy.topological_order(contracts)

    def test_testnet_allowlist(self):
        for chain_id in (11155111, 421614, 84532, 11155420):
            with self.subTest(chain_id=chain_id):
                self.assertEqual(deploy.make_plan(chain_id, root=self.root)["chain_id"], chain_id)
        for chain_id in (0, 10, True, "11155111"):
            with self.subTest(chain_id=chain_id), self.assertRaisesRegex(ValueError, "supported Sepolia"):
                deploy.make_plan(chain_id, root=self.root)

    def test_canonical_selection_and_identical_output(self):
        first = deploy.make_plan(SEPOLIA, "falcon-512, leansphincs-160", root=self.root)
        second = deploy.make_plan(SEPOLIA, "leansphincs-160,falcon-512", root=self.root)
        self.assertEqual(first["schemes"], ["leansphincs-160", "falcon-512"])
        self.assertEqual(first, second)
        out = self.root / "plan.json"
        deploy.write_plan(out, first)
        first_bytes = out.read_bytes()
        deploy.write_plan(out, second)
        self.assertEqual(out.read_bytes(), first_bytes)
        self.assertEqual(json.loads(first_bytes), first)

    def test_invalid_scheme_selection(self):
        for value in ("", "falcon-512,", "falcon-512,falcon-512", "all,ml-dsa-65", "unknown"):
            with self.subTest(value=value), self.assertRaisesRegex(ValueError, "schemes must be"):
                deploy.make_plan(SEPOLIA, value, root=self.root)

    def test_mainnet_refused_without_flag(self):
        dest = self.root / "mainnet.json"
        with contextlib.redirect_stderr(io.StringIO()) as errors:
            result = deploy.main(["plan", "--chain-id", "1", "--out", str(dest)])
        self.assertEqual(result, 1)
        self.assertFalse(dest.exists())
        self.assertIn("chain_id 1 is refused", errors.getvalue())

    def test_mainnet_dry_run_has_no_create_commands(self):
        dest = self.root / "mainnet.json"
        result = deploy.main(["plan", "--chain-id", "1", "--out", str(dest), "--allow-mainnet-dry-run"])
        self.assertEqual(result, 0)
        plan = json.loads(dest.read_bytes())
        self.assertTrue(plan["read_only"])
        self.assertIsNone(plan["deployer_key_env"])
        self.assertTrue(all(entry["forge_create"] is None for entry in plan["contracts"]))
        self.assertNotIn("--broadcast", dest.read_text(encoding="utf-8"))

    def test_unavailable_paths_do_not_emit_commands(self):
        plan = deploy.make_plan(SEPOLIA, "lean-xmss-poseidon2", root=self.root)
        for entry in plan["contracts"]:
            self.assertEqual(entry["status"], "source_missing")
            self.assertIsNone(entry["forge_create"])
        unavailable = (deploy.Contract("demo.pending", (), "PendingVerifier"),)
        with patch.object(deploy, "canonical_dag", return_value=list(unavailable)):
            pending_plan = deploy.make_plan(SEPOLIA, "lean-xmss-poseidon2", root=self.root)
            self.assertEqual(pending_plan["contracts"][0]["status"], "implementation_unavailable")
            self.assertIsNone(pending_plan["contracts"][0]["artifact"])
            self.assertIsNone(pending_plan["contracts"][0]["forge_create"])
            budget = deploy.estimate_budget(pending_plan, "1", root=self.root)
            self.assertEqual(budget["unavailable_roles"], ["demo.pending"])
            self.assertFalse(budget["complete"])

    def test_all_v090_roles_are_active(self):
        examples = "quorum/examples"
        expected_active = {
            "leansphincs-160.stark-l2-air-eval": f"{examples}/leansphincs-stark-l2/LeanSphincsL2AirEval.sol",
            "leansphincs-160.stark-l2-verifier": f"{examples}/leansphincs-stark-l2/LeanSphincsL2Verifier.sol",
            "leansphincs-160.stark-l2-erc8569-adapter":
                f"{examples}/leansphincs-stark-l2/LeanSphincsStarkErc8569Adapter.sol",
            "falcon-512.direct-verifier": f"{examples}/direct-falcon512/DirectFalcon512Verifier.sol",
            "falcon-512.direct-erc8569-adapter":
                f"{examples}/direct-falcon512/DirectFalcon512QuorumErc8569Verifier.sol",
            "falcon-512.stark-l2-air-eval": f"{examples}/falcon512-stark-l2/Falcon512L2AirEval.sol",
            "falcon-512.stark-l2-verifier": f"{examples}/falcon512-stark-l2/Falcon512L2Verifier.sol",
            "falcon-512.stark-l2-erc8569-adapter": f"{examples}/falcon512-stark-l2/Falcon512StarkErc8569Adapter.sol",
            "ml-dsa-65.direct-verifier": f"{examples}/direct-mldsa65/DirectMlDsa65Verifier.sol",
            "ml-dsa-65.direct-erc8569-adapter":
                f"{examples}/direct-mldsa65/DirectMlDsa65QuorumErc8569Verifier.sol",
            "ml-dsa-65.stark-l2-air-eval": f"{examples}/mldsa65-stark-l2/MlDsa65L2AirEval.sol",
            "ml-dsa-65.stark-l2-verifier": f"{examples}/mldsa65-stark-l2/MlDsa65L2Verifier.sol",
            "ml-dsa-65.stark-l2-erc8569-adapter": f"{examples}/mldsa65-stark-l2/MlDsa65StarkErc8569Adapter.sol",
            "calendar-shrincs.direct-verifier": f"{examples}/DirectCalendarShrincsVerifier.sol",
            "calendar-shrincs.direct-erc8569-adapter": f"{examples}/DirectCalendarShrincsQuorumErc8569Verifier.sol",
            "calendar-shrincs.stark-l2-air-eval": f"{examples}/calendar-shrincs-stark-l2/CalendarShrincsL2AirEval.sol",
            "calendar-shrincs.stark-l2-verifier": f"{examples}/calendar-shrincs-stark-l2/CalendarShrincsL2Verifier.sol",
            "calendar-shrincs.stark-l2-erc8569-adapter":
                f"{examples}/calendar-shrincs-stark-l2/CalendarShrincsStarkErc8569Adapter.sol",
            "lean-xmss-poseidon2.direct-verifier": f"{examples}/direct-lean-xmss/DirectLeanXmssVerifier.sol",
            "lean-xmss-poseidon2.direct-erc8569-adapter":
                f"{examples}/direct-lean-xmss/DirectLeanXmssQuorumErc8569Verifier.sol",
            "lean-xmss-poseidon2.stark-l2-air-eval": f"{examples}/lean-xmss-stark-l2/LeanXmssL2AirEval.sol",
            "lean-xmss-poseidon2.stark-l2-verifier": f"{examples}/lean-xmss-stark-l2/LeanXmssL2Verifier.sol",
            "lean-xmss-poseidon2.stark-l2-erc8569-adapter":
                f"{examples}/lean-xmss-stark-l2/LeanXmssStarkErc8569Adapter.sol",
        }
        self.assertEqual(len(expected_active), 23)
        plan = deploy.make_plan(SEPOLIA, root=deploy.ROOT)
        by_role = {entry["role"]: entry for entry in plan["contracts"]}
        for contract_role, source in expected_active.items():
            with self.subTest(role=contract_role):
                entry = by_role[contract_role]
                name = Path(source).stem
                self.assertEqual((entry["source"], entry["contract_name"]), (source, name))
                self.assertRegex((deploy.ROOT / source).read_text(encoding="utf-8"), rf"(?m)^contract {name}\b")
                self.assertIn(entry["status"], {"artifact_missing", "compiled"})
                self.assertTrue(entry["artifact"].endswith(f"/{name}.sol/{name}.json"))
                self.assertIsNotNone(entry["forge_create"])
                if contract_role != "calendar-shrincs.stark-l2-verifier":
                    self.assertEqual(entry["constructor_args"],
                                     [{"type": "address", "ref": ref} for ref in entry["depends_on"]])
        self.assertEqual(
            [entry["role"] for entry in plan["contracts"] if entry["status"] == "implementation_unavailable"],
            [],
        )
        for entry in plan["contracts"]:
            if entry["source"] and not entry["source"].startswith("deploy-companions/"):
                self.assertTrue((deploy.ROOT / entry["source"]).is_file(), entry["source"])
            if command := entry["forge_create"]:
                with self.subTest(role=entry["role"]):
                    self.assertNotIn("--profile", command["argv"])
                    self.assertEqual(command["env"].get("FOUNDRY_PROFILE"), "default")

    def test_deployment_guide_contract_tables_match_the_plan(self):
        guide = deploy.ROOT / "docs/v1-testnet-deployment-guide.md"
        plan = deploy.make_plan(SEPOLIA, root=deploy.ROOT)
        documented = {}
        for line in guide.read_text(encoding="utf-8").splitlines():
            if line.startswith("| `") and ".sol`" in line:
                contract_role, name, source, *_ = line.strip("|").split("|")
                contract_role = contract_role.strip().strip("`")
                self.assertNotIn(contract_role, documented)
                documented[contract_role] = (name.strip().strip("`"), source.strip().strip("`"))
        self.assertEqual(len(documented), 32)
        for entry in plan["contracts"]:
            with self.subTest(role=entry["role"]):
                name, source = documented[entry["role"]]
                self.assertEqual(name, entry["contract_name"])
                if entry["status"] == "implementation_unavailable":
                    self.assertFalse((deploy.ROOT / source).exists())
                else:
                    self.assertEqual(source, entry["source"])

    def test_known_paths_and_shell_free_arguments(self):
        self.artifact(ADAPTER)
        plan = deploy.make_plan(84532, SLH, root=self.root)
        entries = {entry["role"]: entry for entry in plan["contracts"]}
        adapter = entries[ADAPTER]
        self.assertEqual(adapter["contract_name"], "SingleL2Erc8569Adapter")
        self.assertEqual(adapter["artifact"], "quorum/out/SingleL2Erc8569Adapter.sol/SingleL2Erc8569Adapter.json")
        self.assertEqual(adapter["constructor_args"], [{"type": "address", "ref": VERIFIER}])
        argv = adapter["forge_create"]["argv"]
        self.assertEqual(argv[:2], ["forge", "create"])
        self.assertEqual(argv[argv.index("--chain") + 1], "84532")
        self.assertEqual(argv[-2:], ["--constructor-args", f"@address:{VERIFIER}"])
        self.assertIn("--broadcast", argv)
        self.assertNotIn("--private-key", argv)
        self.assertEqual(plan["deployer_key_env"], "DEPLOYER_KEY_ENV")
        self.assertEqual(plan["cast_chain_id_argv"], ["cast", "chain-id", "--rpc-url", "@rpc_url"])
        self.assertEqual(adapter["cast_code_argv"], ["cast", "code", f"@address:{ADAPTER}", "--rpc-url", "@rpc_url"])

    def test_missing_artifact_only_offers_dry_run(self):
        path = self.artifact(AIR)
        path.unlink()
        plan = deploy.make_plan(SEPOLIA, SLH, root=self.root)
        entry = next(entry for entry in plan["contracts"] if entry["role"] == AIR)
        self.assertEqual(entry["status"], "artifact_missing")
        self.assertNotIn("--broadcast", entry["forge_create"]["argv"])
        self.assertIsNone(entry["runtime_size_bytes"])

    def test_merge_tree_constructor_has_separate_public_key(self):
        self.artifact(deploy.MERGE_VERIFIER)
        plan = deploy.make_plan(SEPOLIA, SLH, root=self.root)
        merge = plan["contracts"][-1]
        self.assertEqual(merge["role"], deploy.MERGE_VERIFIER)
        key = (self.root / deploy.MERGE_KEY).read_bytes()
        argv = merge["forge_create"]["argv"]
        self.assertEqual(argv[-2:], [f"@address:{deploy.MERGE_AIR}", "0x" + key.hex()])

    def test_calendar_l2_verifier_takes_evaluator_domain_and_key(self):
        role = "calendar-shrincs.stark-l2-verifier"
        self.artifact(role)
        plan = deploy.make_plan(SEPOLIA, "calendar-shrincs", root=self.root)
        entry = next(entry for entry in plan["contracts"] if entry["role"] == role)
        key = (self.root / deploy.CALENDAR_KEY).read_bytes()
        self.assertEqual(len(key), 192)
        self.assertEqual(entry["constructor_args"], [
            {"type": "address", "ref": "calendar-shrincs.stark-l2-air-eval"},
            {"type": "bytes32", "value": deploy.CALENDAR_DOMAIN},
            {"type": "bytes", "file": deploy.CALENDAR_KEY, "value": "0x" + key.hex()},
        ])
        self.assertEqual(entry["forge_create"]["argv"][-4:], [
            "--constructor-args", "@address:calendar-shrincs.stark-l2-air-eval", deploy.CALENDAR_DOMAIN,
            "0x" + key.hex(),
        ])
        budget = deploy.estimate_budget(plan, "1", root=self.root)
        self.assertEqual([item["role"] for item in budget["contracts"]], [role])

    def test_calendar_key_is_validated(self):
        path = self.root / deploy.CALENDAR_KEY
        key = path.read_bytes()
        for invalid in (b"", key[:-1], key + b"\0", key[:96] + b"\xff" * 8 + key[104:], key[:-8] + b"\xff" * 8):
            with self.subTest(size=len(invalid)), self.assertRaisesRegex(ValueError, "Calendar-SHRINCS"):
                path.write_bytes(invalid)
                deploy.make_plan(SEPOLIA, "calendar-shrincs", root=self.root)
        path.unlink()
        with self.assertRaisesRegex(ValueError, "cannot read verification key"):
            deploy.make_plan(SEPOLIA, "calendar-shrincs", root=self.root)

    def test_direct_calendar_uses_its_own_foundry_project(self):
        root = "quorum/examples/direct-calendar-shrincs"
        plan = deploy.make_plan(SEPOLIA, "calendar-shrincs", root=deploy.ROOT)
        for entry in plan["contracts"][:2]:
            with self.subTest(role=entry["role"]):
                command = entry["forge_create"]
                argv = command["argv"]
                name = entry["contract_name"]
                self.assertEqual(command["env"], {
                    "FOUNDRY_PROFILE": "default",
                    "FOUNDRY_CONFIG": f"{root}/foundry.toml",
                })
                self.assertTrue((deploy.ROOT / command["env"]["FOUNDRY_CONFIG"]).is_file())
                self.assertEqual(argv[2], f"../{name}.sol:{name}")
                self.assertEqual(argv[argv.index("--root") + 1], root)
                self.assertEqual(argv[argv.index("--out") + 1], "../../target/direct-calendar-shrincs-out")
                self.assertEqual(entry["artifact"],
                                 f"quorum/target/direct-calendar-shrincs-out/{name}.sol/{name}.json")
        for entry in plan["contracts"][2:5]:
            self.assertEqual(entry["forge_create"]["env"], {
                "FOUNDRY_PROFILE": "default",
                "FOUNDRY_CONFIG": "quorum/foundry.toml",
            })

    def test_companion_projects_use_their_own_config(self):
        role = f"{SLH}.direct-verifier"
        self.artifact(role)
        plan = deploy.make_plan(SEPOLIA, SLH, root=self.root)
        command = next(entry for entry in plan["contracts"] if entry["role"] == role)["forge_create"]
        self.assertEqual(command["env"], {"FOUNDRY_PROFILE": "default"})
        self.assertEqual(command["argv"][2], "src/GlauxSlhVerifier.sol:GlauxSlhVerifier")
        self.assertEqual(command["argv"][command["argv"].index("--out") + 1], "out")

    def test_oversized_runtime_rejected(self):
        self.artifact(AIR, runtime=bytes(24_577))
        with self.assertRaisesRegex(ValueError, "EIP-170"):
            deploy.make_plan(SEPOLIA, root=self.root)

    def test_eip170_applies_only_to_runtime_and_allows_boundary(self):
        self.artifact(AIR, creation=bytes(24_600), runtime=bytes(24_576))
        plan = deploy.make_plan(SEPOLIA, root=self.root)
        entry = next(entry for entry in plan["contracts"] if entry["role"] == AIR)
        self.assertEqual(entry["creation_size_bytes"], 24_600)
        self.assertEqual(entry["runtime_size_bytes"], 24_576)

    def test_malformed_artifact_rejected(self):
        path = self.artifact(AIR)
        path.write_text('{"bytecode":{"object":"0x__"},"deployedBytecode":{"object":"0x01"}}',
                        encoding="utf-8")
        with self.assertRaisesRegex(ValueError, "hex bytes"):
            deploy.make_plan(SEPOLIA, root=self.root)

    def test_non_object_artifact_rejected(self):
        path = self.artifact(AIR)
        path.write_text("[]", encoding="utf-8")
        with self.assertRaisesRegex(TypeError, "JSON object"):
            deploy.make_plan(SEPOLIA, root=self.root)

    def test_eip7702_artifact_rejected(self):
        self.artifact(AIR, runtime=b"\xef\x01\x00" + bytes(20))
        with self.assertRaisesRegex(ValueError, "EIP-7702"):
            deploy.make_plan(SEPOLIA, root=self.root)

    def test_budget_includes_initcode_and_address_calldata(self):
        self.artifact(AIR)
        self.artifact(VERIFIER)
        plan = deploy.make_plan(SEPOLIA, SLH, root=self.root)
        budget = deploy.estimate_budget(plan, "2.5", root=self.root)
        self.assertEqual(budget["contracts"], [{"role": AIR, "gas": 32_620}, {"role": VERIFIER, "gas": 32_988}])
        self.assertEqual(budget["estimated_gas"], 65_608)
        self.assertEqual(budget["estimated_eth"], "0.000164020000000000")
        self.assertFalse(budget["complete"])
        self.assertIn(ADAPTER, budget["missing_artifacts"])

    def test_budget_counts_dynamic_abi_head_length_and_padding(self):
        args = [{"type": "address", "ref": AIR}, {"type": "bytes", "value": "0x0102"}]
        # Each bytes offset/length word costs 140 gas, and its padded payload costs 152 gas.
        self.assertEqual(deploy.creation_gas(b"\0", b"\x01", args), 32_000 + 200 + 4 + 368 + 280 + 152)

    def test_budget_prices_bytes32_placeholder_as_nonzero(self):
        args = [{"type": "address", "ref": AIR}, {"type": "bytes32", "value": deploy.CALENDAR_DOMAIN},
                {"type": "bytes", "value": "0x0102"}]
        self.assertEqual(deploy.creation_gas(b"\0", b"\x01", args), 32_000 + 200 + 4 + 368 + 512 + 280 + 152)

    def test_budget_does_not_invent_cost_for_missing_artifacts(self):
        plan = deploy.make_plan(SEPOLIA, root=self.root)
        budget = deploy.estimate_budget(plan, "1", root=self.root)
        self.assertIsNone(budget["estimated_eth"])
        self.assertEqual(len(budget["unavailable_roles"]), 0)
        self.assertEqual(len(budget["missing_artifacts"]), 32)

    def test_budget_rejects_tampered_plan_paths_and_invalid_prices(self):
        plan = deploy.make_plan(SEPOLIA, root=self.root)
        for price in ("-1", "nan", "inf", "0.0000000001"):
            with self.subTest(price=price), self.assertRaisesRegex(ValueError, "gas price"):
                deploy.estimate_budget(plan, price, root=self.root)
        plan["contracts"][0]["artifact"] = "unexpected.json"
        with self.assertRaisesRegex(ValueError, "canonical deployment order"):
            deploy.estimate_budget(plan, "1", root=self.root)

    def test_budget_rejects_mainnet_by_default(self):
        plan = deploy.make_plan(1, SLH, root=self.root, allow_mainnet_dry_run=True)
        with self.assertRaisesRegex(ValueError, "chain_id 1"):
            deploy.estimate_budget(plan, "1", root=self.root)
        result = deploy.estimate_budget(plan, "1", root=self.root, allow_mainnet_dry_run=True)
        self.assertEqual(result["chain_id"], 1)

    def test_cli_manifest_and_budget(self):
        manifest_path = self.root / "manifest.json"
        manifest_path.write_text(json.dumps(manifest_fixture()), encoding="utf-8")
        plan_path = self.root / "plan.json"
        deploy.write_plan(plan_path, deploy.make_plan(SEPOLIA, SLH, root=self.root))
        with contextlib.redirect_stdout(io.StringIO()) as out:
            self.assertEqual(deploy.main(["verify-manifest", "--manifest", str(manifest_path)]), 0)
        self.assertIn("Verified 3 contracts", out.getvalue())
        with patch.object(deploy, "ROOT", self.root), contextlib.redirect_stdout(io.StringIO()) as out:
            self.assertEqual(deploy.main(["estimate-budget", "--plan", str(plan_path), "--gas-price-gwei", "2"]), 0)
        self.assertEqual(json.loads(out.getvalue())["gas_price_wei"], 2_000_000_000)

    def test_strict_json_rejects_duplicate_keys_and_nonfinite_numbers(self):
        path = self.root / "manifest.json"
        for invalid in ('{"chain_id":1,"chain_id":11155111}', '{"runtime_size_bytes":NaN}'):
            with self.subTest(invalid=invalid), self.assertRaisesRegex(ValueError, "strict JSON"):
                path.write_text(invalid, encoding="utf-8")
                deploy.read_json(path, "manifest")

    def test_cli_handles_non_object_json_cleanly(self):
        array_path = self.root / "array.json"
        array_path.write_text("[]", encoding="utf-8")
        for argv in (
            ["verify-manifest", "--manifest", str(array_path)],
            ["estimate-budget", "--plan", str(array_path), "--gas-price-gwei", "1"],
        ):
            with self.subTest(argv=argv), contextlib.redirect_stderr(io.StringIO()) as errors:
                self.assertEqual(deploy.main(argv), 1)
            self.assertIn("document must be a JSON object", errors.getvalue())


class ManifestTests(unittest.TestCase):
    def setUp(self):
        self.manifest = manifest_fixture()

    def test_offline_passes_without_rpc(self):
        with patch.object(deploy, "build_opener") as opener:
            deploy.verify_manifest(self.manifest)
        opener.assert_not_called()

    def test_bad_codehash(self):
        for codehash in (
            "0x1234",
            "0x" + "zz" * 32,
            "0x" + "00" * 33,
            "0x" + "00" * 32,
            "0xc5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470",
        ):
            with self.subTest(codehash=codehash), self.assertRaisesRegex(ValueError, "codehash"):
                self.manifest["contracts"][0]["codehash"] = codehash
                deploy.verify_manifest(self.manifest)

    def test_bad_address(self):
        for address in ("0xxyz", ADDRESSES[0].lower(), "0x" + "00" * 20):
            with self.subTest(address=address), self.assertRaisesRegex(ValueError, "address"):
                self.manifest["contracts"][0]["address"] = address
                deploy.verify_manifest(self.manifest)

    def test_missing_dependency(self):
        self.manifest["contracts"].pop(0)
        with self.assertRaisesRegex(ValueError, "unresolved or out-of-order dependency"):
            deploy.verify_manifest(self.manifest)

    def test_dependency_must_be_declared(self):
        self.manifest["contracts"][1]["depends_on"] = []
        with self.assertRaisesRegex(ValueError, "canonical DAG"):
            deploy.verify_manifest(self.manifest)

    def test_dependency_must_be_earlier(self):
        self.manifest["contracts"].reverse()
        with self.assertRaisesRegex(ValueError, "out-of-order"):
            deploy.verify_manifest(self.manifest)

    def test_duplicate_role(self):
        self.manifest["contracts"].append(copy.deepcopy(self.manifest["contracts"][0]))
        with self.assertRaisesRegex(ValueError, "duplicate role"):
            deploy.verify_manifest(self.manifest)

    def test_unknown_role(self):
        self.manifest["contracts"][0]["role"] = "wrong-role"
        with self.assertRaisesRegex(ValueError, "unknown contract role"):
            deploy.verify_manifest(self.manifest)

    def test_mainnet_manifest_requires_explicit_opt_in(self):
        self.manifest["chain_id"] = 1
        with self.assertRaisesRegex(ValueError, "chain_id 1"):
            deploy.verify_manifest(self.manifest)
        deploy.verify_manifest(self.manifest, allow_mainnet_dry_run=True)

    def test_bad_schema_fields(self):
        for field, value in (("schema_version", True), ("chain_id", "11155111"), ("contracts", []),
                             ("block_number", None), ("block_number", -1), ("block_number", True)):
            with self.subTest(field=field, value=value), self.assertRaises(ValueError):
                deploy.verify_manifest(dict(self.manifest, **{field: value}))

    def test_oversized_manifest_runtime_rejected(self):
        self.manifest["contracts"][0]["runtime_size_bytes"] = 24_577
        with self.assertRaisesRegex(ValueError, "EIP-170"):
            deploy.verify_manifest(self.manifest)

    def run_rpc(self, code, *, chain=SEPOLIA, error=None):
        calls = []

        def respond(request, timeout):
            self.assertEqual(request.get_method(), "POST")
            self.assertEqual(request.full_url, RPC_URL)
            self.assertGreater(timeout, 0)
            body = json.loads(request.data)
            calls.append((body["method"], body["params"]))
            result = hex(chain) if body["method"] == "eth_chainId" else code
            return io.BytesIO(json.dumps({"jsonrpc": "2.0", "id": body["id"], "result": result}).encode())

        with patch.object(deploy, "build_opener") as opener:
            opener.return_value.open.side_effect = respond
            if error is None:
                deploy.verify_manifest(self.manifest, RPC_URL)
            else:
                with self.assertRaisesRegex(ValueError, error):
                    deploy.verify_manifest(self.manifest, RPC_URL)
        return calls

    def test_online_matching_code_queries_read_only_at_pinned_block(self):
        self.manifest["block_number"] = 256
        self.manifest["contracts"][0]["runtime_size_bytes"] = 3
        self.assertEqual(self.run_rpc("0x616263"), [
            ("eth_chainId", []),
            *(("eth_getCode", [address, "0x100"]) for address in ADDRESSES),
        ])

    def test_online_mismatched_hash(self):
        self.assertEqual(self.run_rpc("0x616264", error="codehash mismatch")[-1],
                         ("eth_getCode", [ADDRESSES[0], "latest"]))

    def test_online_empty_and_oversized_code(self):
        self.run_rpc("0x", error="runtime must be nonempty")
        self.run_rpc("0x" + "00" * 24_577, error="EIP-170")

    def test_online_eip7702_delegation_rejected(self):
        delegation = b"\xef\x01\x00" + bytes(20)
        self.manifest["contracts"][0]["codehash"] = "0x" + deploy.keccak256(delegation).hex()
        self.run_rpc("0x" + delegation.hex(), error="EIP-7702")

    def test_rpc_url_rejects_userinfo_and_control_chars(self):
        for url in (
            "https://user@rpc.example.invalid",
            "https://:secret@rpc.example.invalid",
            "https://rpc.example.invalid/\npath",
            "ftp://rpc.example.invalid",
        ):
            with self.subTest(url=url), self.assertRaisesRegex(ValueError, "RPC URL"):
                deploy.verify_manifest(self.manifest, url)

    def test_online_wrong_chain_never_requests_code(self):
        self.assertEqual(self.run_rpc("0x616263", chain=1, error="RPC chain ID"), [("eth_chainId", [])])

    def test_online_rpc_errors_are_not_echoed(self):
        with patch.object(deploy, "build_opener") as opener:
            opener.return_value.open.return_value = io.BytesIO(
                b'{"jsonrpc":"2.0","id":1,"error":{"code":-32000,"message":"sensitive message"}}'
            )
            with self.assertRaisesRegex(ValueError, "^eth_chainId failed or returned an invalid RPC response$"):
                deploy.verify_manifest(self.manifest, RPC_URL)

    def test_online_http_error_is_closed_without_resource_warning(self):
        opened_fps = []

        def raise_http_error(*args, **kwargs):
            err = urllib.error.HTTPError(
                RPC_URL, 503, "fixture-deploy-credential", {}, io.BytesIO(b"fixture-deploy-credential")
            )
            opened_fps.append(err.fp)
            raise err

        with patch.object(deploy, "build_opener") as opener:
            opener.return_value.open.side_effect = raise_http_error
            with warnings.catch_warnings(record=True) as caught:
                warnings.simplefilter("always", ResourceWarning)
                with self.assertRaisesRegex(ValueError, "^eth_chainId returned an unreadable RPC response$"):
                    deploy.verify_manifest(self.manifest, RPC_URL)
                self.assertEqual(len(opened_fps), 1)
                self.assertTrue(opened_fps[0].closed)
                gc.collect()
        self.assertEqual(
            [str(w.message) for w in caught if issubclass(w.category, ResourceWarning)],
            [],
        )

    def test_online_http_error_close_failure_still_returns_sanitized_error(self):
        err = urllib.error.HTTPError(
            RPC_URL, 503, "fixture-deploy-close-credential", {}, io.BytesIO(b"fixture-deploy-close-credential")
        )
        orig_close = err.close
        close_called = False

        def failing_close():
            nonlocal close_called
            close_called = True
            raise OSError("close failed fixture-deploy-close-credential")

        err.close = failing_close
        try:
            with patch.object(deploy, "build_opener") as opener:
                opener.return_value.open.side_effect = err
                with self.assertRaisesRegex(ValueError, "^eth_chainId returned an unreadable RPC response$"):
                    deploy.verify_manifest(self.manifest, RPC_URL)
        finally:
            orig_close()
        self.assertTrue(close_called)


if __name__ == "__main__":
    unittest.main()
