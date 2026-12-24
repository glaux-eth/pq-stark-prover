"""Tests for the local pin generator. The only network use is a loopback mock RPC."""

import argparse
import contextlib
import copy
import io
import json
import os
import sys
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parent))

import deploy_v1_testnet_verifiers as deploy
import generate_v1_local_pins as pins
import verify_v1_publication_bundle as gate

SEPOLIA = 11155111
# Anvil's first default account. Only the public address is used.
SENDER = "0xf39Fd6e51aad88F6F4ce6aB8827279cffFb92266"
NONCE = 5
DOMAIN = "0x" + "11" * 32
CALENDAR_VERIFIER = "calendar-shrincs.stark-l2-verifier"


def make_root(root):
    """A tree with every planned source present and the real verification keys."""
    for name in (deploy.MERGE_KEY, deploy.CALENDAR_KEY):
        key = root / name
        key.parent.mkdir(parents=True, exist_ok=True)
        key.write_bytes((deploy.ROOT / name).read_bytes())
    for contract in deploy.canonical_dag(deploy.SCHEMES):
        source = root / contract.source
        source.parent.mkdir(parents=True, exist_ok=True)
        source.touch()


def add_artifact(root, role, runtime):
    contract = next(item for item in deploy.canonical_dag(deploy.SCHEMES) if item.role == role)
    path = root / contract.artifact
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps({
        "bytecode": {"object": "0x0001"},
        "deployedBytecode": {"object": "0x" + runtime.hex()},
    }), encoding="utf-8")


class MockRpc(BaseHTTPRequestHandler):
    def do_POST(self):
        request = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        state = self.server.state
        method, params = request["method"], request["params"]
        state["calls"].append((method, params))
        if state["redirect"]:
            self.send_response(302)
            self.send_header("Location", "http://192.0.2.1/")
            self.end_headers()
            return
        response = {"jsonrpc": "2.0", "id": request["id"]}
        if method == state["error_method"]:
            response["error"] = {"code": -32000, "message": "mock failure"}
        elif method == "eth_chainId":
            response["result"] = hex(state["chain_id"])
        elif method == "eth_blockNumber":
            response["result"] = hex(state["block_number"])
        else:
            response["result"] = "0x" + state["code"].get(params[0].lower(), b"").hex()
        body = json.dumps(response).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args):
        pass


class Workspace(unittest.TestCase):
    def setUp(self):
        scratch = tempfile.TemporaryDirectory()
        self.addCleanup(scratch.cleanup)
        self.root = Path(scratch.name).resolve()
        make_root(self.root)

    def plan(self, chain_id=SEPOLIA, schemes="all"):
        return deploy.make_plan(chain_id, schemes, root=self.root)

    def replay(self, plan=None, nonce=NONCE, **options):
        options.setdefault("domain_hash", DOMAIN)
        return pins.plan_replay(self.plan() if plan is None else plan, SENDER, nonce,
                                root=self.root, **options)

    def save(self, name, document):
        path = self.root / name
        path.write_text(json.dumps(document), encoding="utf-8")
        return str(path)

    def run_cli(self, *args):
        output, errors = io.StringIO(), io.StringIO()
        with patch.object(pins, "ROOT", self.root), contextlib.redirect_stdout(output), \
                contextlib.redirect_stderr(errors):
            status = pins.main(list(args))
        return status, errors.getvalue()

    def replay_cli(self, out, *extra, plan=None):
        plan = plan or self.save("plan.json", self.plan())
        return self.run_cli("plan-replay", "--plan", plan, "--sender", SENDER, "--start-nonce", str(NONCE),
                            "--calendar-domain-hash", DOMAIN, "--out", str(out), *extra)


class RpcWorkspace(Workspace):
    def setUp(self):
        super().setUp()
        self.server = ThreadingHTTPServer(("127.0.0.1", 0), MockRpc)
        self.addCleanup(self.server.server_close)
        thread = threading.Thread(target=self.server.serve_forever, kwargs={"poll_interval": 0.01},
                                  daemon=True)
        thread.start()
        self.addCleanup(self.server.shutdown)
        self.url = f"http://127.0.0.1:{self.server.server_address[1]}"
        self.roles = [contract.role for contract in deploy.canonical_dag(deploy.SCHEMES)]
        self.addresses = {role: pins.create_address(SENDER, NONCE + index)
                          for index, role in enumerate(self.roles)}
        self.state = self.server.state = {
            "chain_id": SEPOLIA, "block_number": 32, "calls": [], "redirect": False, "error_method": None,
            "code": {self.addresses[role].lower(): bytes((0x60, index, 0x00))
                     for index, role in enumerate(self.roles)},
        }

    def set_code(self, role, code):
        self.state["code"][self.addresses[role].lower()] = code

    def collect(self, plan=None):
        return pins.collect_local(self.plan() if plan is None else plan, SENDER, NONCE, self.url,
                                  root=self.root)

    def collect_cli(self, out, *extra):
        plan = self.save("plan.json", self.plan())
        return self.run_cli("collect-local", "--plan", plan, "--sender", SENDER, "--start-nonce", str(NONCE),
                            "--rpc-url", self.url, "--out", str(out), *extra)


class CreateAddressTests(unittest.TestCase):
    def test_anvil_vectors(self):
        for nonce, expected in enumerate((
            "0x5FbDB2315678afecb367f032d93F642f64180aa3",
            "0xe7f1725E7734CE288F8367e1Bb143E90bb3F0512",
            "0x9fE46736679d2D9a65F0992F2272dE9f3c7fa6e0",
        )):
            with self.subTest(nonce=nonce):
                self.assertEqual(pins.create_address(SENDER, nonce), expected)

    def test_ethereum_wiki_vectors(self):
        sender = "0x6ac7ea33f8831ea9dcc53393aaa88b25a785dbf0"
        for nonce, expected in enumerate((
            "0xcd234a471b72ba2f1ccf0a70fcaba648a5eecd8d",
            "0x343c43a37d37dff08ae8c4a11544c718abb4fcf8",
            "0xf778b86fa74e846c4f0a1fbd1335fe81c00a0c91",
            "0xfffd933a0bc612844eaf0c6fe3e5b8e9b6c1d19c",
        )):
            with self.subTest(nonce=nonce):
                self.assertEqual(pins.create_address(sender, nonce).lower(), expected)

    def test_rlp_nonce_boundaries(self):
        raw = bytes.fromhex(SENDER[2:])
        for nonce, prefix, encoded in (
            (127, 0xD6, b"\x7f"),
            (128, 0xD7, b"\x81\x80"),
            (255, 0xD7, b"\x81\xff"),
            (256, 0xD8, b"\x82\x01\x00"),
            (65_535, 0xD8, b"\x82\xff\xff"),
            (65_536, 0xD9, b"\x83\x01\x00\x00"),
            (2**24 - 1, 0xD9, b"\x83\xff\xff\xff"),
            (2**24, 0xDA, b"\x84\x01\x00\x00\x00"),
            (2**32 - 1, 0xDA, b"\x84\xff\xff\xff\xff"),
            (2**32, 0xDB, b"\x85\x01\x00\x00\x00\x00"),
            (2**64 - 2, 0xDE, b"\x88\xff\xff\xff\xff\xff\xff\xff\xfe"),
        ):
            with self.subTest(nonce=nonce):
                expected = deploy.keccak256(bytes((prefix, 0x94)) + raw + encoded)[12:].hex()
                self.assertEqual(pins.create_address(SENDER, nonce)[2:].lower(), expected)

    def test_rejects_bad_nonce(self):
        for nonce in (-1, True, "1", 1.0, 2**64 - 1):
            with self.subTest(nonce=nonce), self.assertRaisesRegex(ValueError, "nonce"):
                pins.create_address(SENDER, nonce)

    def test_rejects_bad_sender(self):
        for sender in ("0x" + "0" * 40, "0x1234", SENDER[2:], SENDER.replace("F", "f", 1)):
            with self.subTest(sender=sender), self.assertRaisesRegex(ValueError, "sender"):
                pins.check_sender(sender)
        self.assertEqual(pins.check_sender(SENDER.lower()), SENDER)
        self.assertEqual(pins.check_sender("0x" + SENDER[2:].upper()), SENDER)


class ReplayTests(Workspace):
    def test_predicts_all_32_roles_in_dag_order(self):
        steps = self.replay()["steps"]
        self.assertEqual([step["role"] for step in steps],
                         [contract.role for contract in deploy.canonical_dag(deploy.SCHEMES)])
        self.assertEqual(len(steps), 32)
        self.assertEqual([step["nonce"] for step in steps], list(range(NONCE, NONCE + 32)))
        self.assertEqual([step["address"] for step in steps],
                         [pins.create_address(SENDER, NONCE + index) for index in range(32)])
        self.assertEqual(len({step["address"] for step in steps}), 32)

    def test_dependencies_are_substituted(self):
        steps = {step["role"]: step for step in self.replay()["steps"]}
        for contract in deploy.canonical_dag(deploy.SCHEMES):
            argv = steps[contract.role]["argv"]
            self.assertFalse([arg for arg in argv if arg.startswith("@")])
            if contract.dependencies:
                start = argv.index("--constructor-args") + 1
                self.assertEqual(argv[start:start + len(contract.dependencies)],
                                 [steps[role]["address"] for role in contract.dependencies])

    def test_domain_hash_and_keys_keep_constructor_order(self):
        steps = {step["role"]: step for step in self.replay()["steps"]}
        for role, name, extra in ((CALENDAR_VERIFIER, deploy.CALENDAR_KEY, [DOMAIN]),
                                  (deploy.MERGE_VERIFIER, deploy.MERGE_KEY, [])):
            argv = steps[role]["argv"]
            key = "0x" + (self.root / name).read_bytes().hex()
            self.assertEqual(argv[argv.index("--constructor-args") + 2:], [*extra, key])

    def test_commands_use_unlocked_loopback_sender_only(self):
        for step in self.replay()["steps"]:
            argv = step["argv"]
            self.assertNotIn("--account", argv)
            self.assertNotIn("--private-key", argv)
            self.assertIn("--broadcast", argv)
            at = argv.index("--unlocked")
            self.assertEqual(argv[at:at + 3], ["--unlocked", "--from", SENDER])
            self.assertEqual(argv[argv.index("--rpc-url") + 1], pins.DEFAULT_RPC_URL)

    def test_setup_impersonates_and_sets_nonce(self):
        replay = self.replay()
        self.assertEqual([argv[2] for argv in replay["setup"]],
                         ["anvil_impersonateAccount", "anvil_setBalance", "anvil_setNonce"])
        self.assertEqual(replay["setup"][2][4], hex(NONCE))
        self.assertIn(str(SEPOLIA), replay["anvil_argv"])

    def test_output_is_deterministic(self):
        self.assertEqual(self.replay(), self.replay())
        self.assertNotEqual(self.replay()["steps"], self.replay(nonce=NONCE + 1)["steps"])

    def test_calendar_domain_is_required(self):
        with self.assertRaisesRegex(ValueError, "requires --calendar-domain-hash"):
            self.replay(domain_hash=None)
        with self.assertRaisesRegex(ValueError, "must be 32 bytes"):
            self.replay(domain_hash="0x11")

    def test_unused_calendar_domain_is_rejected(self):
        plan = self.plan(schemes="falcon-512")
        with self.assertRaisesRegex(ValueError, "takes no"):
            self.replay(plan)
        self.assertEqual(len(self.replay(plan, domain_hash=None)["steps"]), 7)

    def test_shell_script(self):
        script = pins.render_shell(self.replay())
        lines = script.splitlines()
        self.assertEqual(lines[0], "#!/bin/sh")
        self.assertIn("set -eu", lines)
        self.assertIn(f"= {SEPOLIA}", script)
        creates = [index for index, line in enumerate(lines)
                   if line.startswith("env FOUNDRY_PROFILE=default ")]
        self.assertEqual(len(creates), 32)
        nonce = next(index for index, line in enumerate(lines) if "anvil_setNonce" in line)
        self.assertLess(nonce, creates[0])
        self.assertNotIn("@", script)


class PlanValidationTests(Workspace):
    def test_missing_companion_source_fails_closed(self):
        contract = deploy.canonical_dag(deploy.SCHEMES)[0]
        (self.root / contract.source).unlink()
        with self.assertRaisesRegex(ValueError, contract.role):
            self.replay()

    def test_stale_plan_with_deployable_status_requires_source_on_disk(self):
        plan = self.plan()
        contract = deploy.canonical_dag(deploy.SCHEMES)[0]
        (self.root / contract.source).unlink()
        with self.assertRaisesRegex(ValueError, contract.role):
            self.replay(plan)

    def test_start_nonce_overflow_across_plan_is_rejected(self):
        with self.assertRaisesRegex(ValueError, "nonce"):
            self.replay(nonce=pins.MAX_NONCE - 10)

    def test_tampered_constructor_args(self):
        plan = self.plan()
        entry = next(item for item in plan["contracts"] if item["role"] == deploy.MERGE_VERIFIER)
        entry["constructor_args"][1]["value"] = "0x00"
        with self.assertRaisesRegex(ValueError, "constructor_args"):
            self.replay(plan)

    def test_reordered_or_truncated_contracts(self):
        for mutate in (lambda rows: rows.reverse(), lambda rows: rows.pop()):
            plan = self.plan()
            mutate(plan["contracts"])
            with self.assertRaisesRegex(ValueError, "canonical deployment order"):
                self.replay(plan)

    def test_commands_stored_in_the_plan_are_ignored(self):
        plan = self.plan()
        plan["contracts"][0]["forge_create"] = {"argv": ["rm", "-rf", "x"], "env": {"PATH": "x"}}
        self.assertEqual(self.replay(plan), self.replay())

    def test_mainnet_plan_is_refused(self):
        plan = deploy.make_plan(1, root=self.root, allow_mainnet_dry_run=True)
        with self.assertRaisesRegex(ValueError, "chain_id 1 is refused"):
            self.replay(plan)


class LoopbackUrlTests(Workspace):
    def test_rejects_non_loopback_urls(self):
        for url in (
            "https://ethereum-sepolia-rpc.publicnode.com", "http://10.0.0.1:8545", "http://0.0.0.0:8545",
            "http://[::2]:8545", "http://127.0.0.1.example.com:8545", "http://localhost.example.com",
            "http://user@127.0.0.1:8545", "http://127.0.0.1:8545@example.com", "https://127.0.0.1:8545",
            "ws://127.0.0.1:8545", "http://127.1:8545", "http://2130706433:8545",
            "http://127.0.0.1:8545/v2/key", "http://127.0.0.1:8545?x=1", "http://127.0.0.1:99999",
            "http://127.0.0.1:0", "http://example.com\\@127.0.0.1", " http://127.0.0.1:8545", "", None,
        ):
            with self.subTest(url=url), self.assertRaisesRegex(ValueError, "RPC URL must be"):
                pins.loopback_url(url)

    def test_normalizes_loopback_urls(self):
        for url, expected in (("http://127.0.0.1:8545", "http://127.0.0.1:8545"),
                              ("http://localhost:8545/", "http://127.0.0.1:8545"),
                              ("http://[::1]:9000", "http://[::1]:9000")):
            self.assertEqual(pins.loopback_url(url), expected)

    def test_cli_refuses_remote_rpc_before_connecting(self):
        out = self.root / "pins.json"
        with patch.object(pins, "loopback_opener", side_effect=AssertionError("connected")):
            status, errors = self.run_cli(
                "collect-local", "--plan", self.save("plan.json", self.plan()), "--sender", SENDER,
                "--start-nonce", "0", "--rpc-url", "http://10.0.0.1:8545", "--out", str(out))
        self.assertEqual(status, 1)
        self.assertIn("RPC URL must be", errors)
        self.assertFalse(out.exists())


class CollectTests(RpcWorkspace):
    def test_codehashes_and_sizes(self):
        manifest = self.collect()
        self.assertEqual(manifest["block_number"], 32)
        self.assertEqual(len(manifest["contracts"]), 32)
        for index, entry in enumerate(manifest["contracts"]):
            code = bytes((0x60, index, 0x00))
            self.assertEqual(entry["address"], self.addresses[entry["role"]])
            self.assertEqual(entry["codehash"], "0x" + deploy.keccak256(code).hex())
            self.assertEqual(entry["runtime_size_bytes"], 3)

    def test_uses_only_read_methods_at_one_block(self):
        self.collect()
        calls = self.state["calls"]
        self.assertEqual([method for method, _ in calls[:2]], ["eth_chainId", "eth_blockNumber"])
        self.assertEqual(len(calls), 34)
        for method, params in calls[2:]:
            self.assertEqual((method, params[1]), ("eth_getCode", "0x20"))

    def test_ignores_environment_proxies(self):
        proxy = "http://192.0.2.1:9"
        with patch.dict(os.environ, {"http_proxy": proxy, "HTTP_PROXY": proxy, "no_proxy": "", "NO_PROXY": ""}):
            self.assertEqual(len(self.collect()["contracts"]), 32)

    def test_refuses_redirects(self):
        self.state["redirect"] = True
        with self.assertRaisesRegex(ValueError, "unreadable RPC response"):
            self.collect()

    def test_chain_id_mismatch(self):
        self.state["chain_id"] = 31337
        with self.assertRaisesRegex(ValueError, "chain ID does not match"):
            self.collect()

    def test_rpc_error(self):
        self.state["error_method"] = "eth_getCode"
        with self.assertRaisesRegex(ValueError, "eth_getCode failed"):
            self.collect()

    def test_empty_code(self):
        self.set_code(self.roles[3], b"")
        with self.assertRaisesRegex(ValueError, "must be nonempty"):
            self.collect()

    def test_eip7702_delegation(self):
        self.set_code(self.roles[3], bytes.fromhex("ef0100") + bytes(20))
        with self.assertRaisesRegex(ValueError, "EIP-7702"):
            self.collect()

    def test_oversized_runtime(self):
        self.set_code(self.roles[3], b"\x60" * 24_577)
        with self.assertRaisesRegex(ValueError, "EIP-170"):
            self.collect()

    def test_runtime_at_the_limit(self):
        self.set_code(self.roles[3], b"\x60" * 24_576)
        self.assertEqual(self.collect()["contracts"][3]["runtime_size_bytes"], 24_576)

    def test_runtime_size_must_match_compiled_artifact(self):
        add_artifact(self.root, self.roles[0], b"\x60" * 4)
        with self.assertRaisesRegex(ValueError, "differs from the compiled artifact"):
            self.collect()
        self.set_code(self.roles[0], b"\x61" * 4)
        self.assertEqual(self.collect()["contracts"][0]["runtime_size_bytes"], 4)


class RoundTripTests(RpcWorkspace):
    def gate_statuses(self, live, local):
        self.save("live.json", live)
        self.save("pins.json", local)
        descriptor = os.open(self.root, os.O_RDONLY | os.O_DIRECTORY)
        self.addCleanup(os.close, descriptor)
        run = gate.Gate(descriptor, argparse.Namespace(manifest=["live.json"],
                                                       local_build_manifest=["pins.json"]))
        result = run.deployments()
        checks = dict(run.checks)
        for scheme in run.schemes.values():
            checks.update(scheme["checks"])
        return result, {name: check["status"] for name, check in checks.items()}

    def test_deployer_schema_accepts_pins(self):
        self.assertEqual(deploy.validate_manifest(self.collect()), SEPOLIA)

    def test_publication_gate_accepts_pins(self):
        manifest = self.collect()
        (_, targets), statuses = self.gate_statuses(copy.deepcopy(manifest), manifest)
        self.assertEqual(len(targets), 32)
        self.assertEqual(set(statuses.values()), {"PASS"})

    def test_publication_gate_rejects_drifted_live_runtime(self):
        manifest = self.collect()
        live = copy.deepcopy(manifest)
        live["contracts"][0]["codehash"] = "0x" + "ab" * 32
        _, statuses = self.gate_statuses(live, manifest)
        self.assertEqual(statuses[f"{SEPOLIA}/{self.roles[0]}"], "FAIL")

    def test_cli_output_matches_live_manifest(self):
        live = self.save("live.json", self.collect())
        out = self.root / "pins.json"
        status, errors = self.collect_cli(out, "--check-against-live", live)
        self.assertEqual(status, 0, errors)
        self.assertEqual(deploy.validate_manifest(json.loads(out.read_text())), SEPOLIA)

    def test_live_mismatch_writes_nothing(self):
        manifest = self.collect()
        for field, value, reason in (("codehash", "0x" + "ab" * 32, "codehash differs"),
                                     ("runtime_size_bytes", 4, "size differs"),
                                     ("address", SENDER, "address differs")):
            with self.subTest(field=field):
                live = copy.deepcopy(manifest)
                live["contracts"][0][field] = value
                out = self.root / "pins.json"
                status, errors = self.collect_cli(out, "--check-against-live", self.save("live.json", live))
                self.assertEqual(status, 1)
                self.assertIn(reason, errors)
                self.assertFalse(out.exists())

    def test_live_manifest_missing_a_role(self):
        live = self.collect()
        live["contracts"].pop()
        status, errors = self.collect_cli(self.root / "pins.json", "--check-against-live",
                                          self.save("live.json", live))
        self.assertEqual(status, 1)
        self.assertIn("missing from the live manifest", errors)

    def test_replay_detects_wrong_nonce_from_live_manifest(self):
        live = self.collect()
        out = self.root / "replay.json"
        status, errors = self.run_cli(
            "plan-replay", "--plan", self.save("plan.json", self.plan()), "--sender", SENDER,
            "--start-nonce", str(NONCE + 1), "--calendar-domain-hash", DOMAIN,
            "--check-against-live", self.save("live.json", live), "--out", str(out))
        self.assertEqual(status, 1)
        self.assertIn("check --sender and --start-nonce", errors)
        self.assertFalse(out.exists())


class PathSafetyTests(Workspace):
    def assert_refused(self, result, reason):
        status, errors = result
        self.assertEqual(status, 1)
        self.assertIn(reason, errors)

    def test_traversal(self):
        (self.root / "sub").mkdir()
        plan = self.save("plan.json", self.plan())
        self.assert_refused(self.replay_cli(self.root / "out.json", plan=f"{self.root}/sub/../plan.json"),
                            "unsafe plan path")
        self.assert_refused(self.replay_cli(f"{self.root}/sub/../out.json", plan=plan), "unsafe output path")
        self.assert_refused(self.replay_cli(f"{self.root}/out.json/", plan=plan), "unsafe output path")
        self.assertFalse((self.root / "out.json").exists())

    def test_env_files(self):
        plan = self.save(".env.plan", self.plan())
        self.assert_refused(self.replay_cli(self.root / "out.json", plan=plan), "environment file")
        self.assert_refused(self.replay_cli(self.root / ".env"), "environment file")
        self.assertFalse((self.root / ".env").exists())

    def test_symlink_input(self):
        self.save("plan.json", self.plan())
        (self.root / "link.json").symlink_to("plan.json")
        self.assert_refused(self.replay_cli(self.root / "out.json", plan=str(self.root / "link.json")),
                            "symlink")

    def test_symlinked_parent(self):
        (self.root / "real").mkdir()
        (self.root / "alias").symlink_to("real", target_is_directory=True)
        self.assert_refused(self.replay_cli(self.root / "alias" / "out.json"), "symlink")
        self.assertFalse((self.root / "real" / "out.json").exists())

    def test_non_regular_inputs(self):
        (self.root / "dir.json").mkdir()
        os.mkfifo(self.root / "pipe.json")
        for name in ("dir.json", "pipe.json"):
            with self.subTest(name=name):
                self.assert_refused(self.replay_cli(self.root / "out.json", plan=str(self.root / name)),
                                    "regular")

    def test_duplicate_json_keys(self):
        path = self.root / "plan.json"
        path.write_text('{"schema_version":1,"schema_version":1}', encoding="utf-8")
        self.assert_refused(self.replay_cli(self.root / "out.json", plan=str(path)), "strict JSON")

    def test_overwrite_requires_force(self):
        out = self.root / "out.json"
        out.write_text("keep", encoding="utf-8")
        self.assert_refused(self.replay_cli(out), "already exists")
        self.assertEqual(out.read_text(), "keep")
        status, errors = self.replay_cli(out, "--force")
        self.assertEqual(status, 0, errors)
        self.assertEqual(len(json.loads(out.read_text())["steps"]), 32)
        self.assertEqual(list(self.root.glob(".local-pins-*")), [])

    def test_force_does_not_follow_symlinks(self):
        victim = self.root / "victim.json"
        victim.write_text("keep", encoding="utf-8")
        (self.root / "out.json").symlink_to("victim.json")
        self.assert_refused(self.replay_cli(self.root / "out.json", "--force"), "symlink")
        self.assertEqual(victim.read_text(), "keep")

    def test_force_does_not_replace_an_input(self):
        plan = self.save("plan.json", self.plan())
        before = Path(plan).read_bytes()
        self.assert_refused(self.replay_cli(plan, "--force", plan=plan), "must not replace an input")
        self.assertEqual(Path(plan).read_bytes(), before)

    def test_shell_output(self):
        out = self.root / "replay.sh"
        status, errors = self.replay_cli(out, "--format", "sh")
        self.assertEqual(status, 0, errors)
        self.assertTrue(out.read_text().startswith("#!/bin/sh\n"))


if __name__ == "__main__":
    unittest.main()
