import contextlib
import gc
import io
import json
import os
import unittest
import warnings
from decimal import Decimal
from email.message import Message
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch
from urllib.error import HTTPError, URLError
from urllib.response import addinfourl

import check_v1_testnet_funding as funding
import deploy_v1_testnet_verifiers as deploy

SEPOLIA = 11155111
BASE = 84532
OP = 11155420
ARB = 421614
ADDRESS = "0x" + "ab" * 20
ALL_CHAINS = (SEPOLIA, BASE, OP, ARB)
EXPECTED_GAS = {
    "deploy-only": (98_366_768, 0, 98_366_768),
    "direct-only": (29_782_232, 49_160_703, 78_942_935),
    "full": (98_366_768, 122_437_899, 220_804_667),
}
RPC_ENV = "FUNDING_TEST_RPC_URL"
RPC_URL = "https://rpc.example.invalid"
KEYED_URL = "https://fixture-user:fixture-pass@rpc.example.invalid/v3/fixture-route?x=fixture-query"


def offline_args(chains=(SEPOLIA,), price="1", balance="1", output="json"):
    args = ["--address", ADDRESS, "--format", output]
    for chain in chains:
        args += ["--chain", str(chain), "--offline-gas-gwei", f"{chain}={price}",
                 "--offline-balance-eth", f"{chain}={balance}"]
    return args


def live_args(*extra):
    return ["--address", ADDRESS, "--chain", str(SEPOLIA), "--format", "json",
            "--rpc-env", f"{SEPOLIA}={RPC_ENV}", *extra]


class FundingTest(unittest.TestCase):
    def setUp(self):
        guard = patch("socket.socket.connect", side_effect=AssertionError("unexpected network connection"))
        guard.start()
        self.addCleanup(guard.stop)

    def invoke(self, args):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            try:
                code = funding.main(args)
            except SystemExit as error:
                code = error.code
        return code, out.getvalue(), err.getvalue()

    def report(self, args, expected_code=0):
        code, out, err = self.invoke(args)
        self.assertEqual(err, "")
        self.assertEqual(code, expected_code)
        return json.loads(out)

    def check_error(self, args, expected, omitted=()):
        code, out, err = self.invoke(args)
        self.assertEqual((code, out), (2, ""))
        self.assertIn(expected, err)
        for value in omitted:
            self.assertNotIn(value, err)
        return err


class OfflineTests(FundingTest):
    def test_all_chains_deploy_only(self):
        self.check_scope("deploy-only")

    def test_all_chains_direct_only(self):
        self.check_scope("direct-only")

    def test_all_chains_full(self):
        self.check_scope("full")

    def check_scope(self, scope):
        args = offline_args(ALL_CHAINS) + ["--scope", scope]
        report = self.report(args)
        self.assertEqual(report["mode"], "offline")
        self.assertEqual(report["scope"], scope)
        self.assertEqual([row["chain_id"] for row in report["chains"]], sorted(ALL_CHAINS))
        for row in report["chains"]:
            actual = tuple(row[key] for key in ("deployment_gas", "verification_gas", "total_gas"))
            self.assertEqual(actual, EXPECTED_GAS[scope])
            self.assertEqual(row["required_wei"], actual[-1] * 2 * 10**9)
            self.assertEqual(row["deployment_gas_source"], "runtime-size-model")
            self.assertEqual(row["status"], "READY")

    def test_default_scope_multiplier_and_format(self):
        args = offline_args()
        report = self.report(args)
        self.assertEqual((report["scope"], report["safety_multiplier"]), ("direct-only", "2.0"))
        code, out, err = self.invoke(args[:2] + args[4:])
        self.assertEqual((code, err), (0, ""))
        self.assertTrue(out.startswith("# Testnet funding preflight"))

    def test_offline_never_builds_rpc_transport(self):
        with patch.object(funding, "build_opener") as opener:
            self.report(offline_args())
            opener.assert_not_called()

    def test_exact_wei_values_above_binary_float_precision(self):
        row = self.report(offline_args(price="1234567890.123456789",
                                       balance="1000000000.000000000000000001"))["chains"][0]
        self.assertEqual(row["gas_price_wei"], 1_234_567_890_123_456_789)
        self.assertEqual(row["balance_wei"], 10**27 + 1)
        self.assertEqual(row["balance_eth"], "1000000000.000000000000000001")
        self.assertEqual(row["required_wei"], 2 * 78_942_935 * 1_234_567_890_123_456_789)

    def test_sub_wei_budget_rounds_up(self):
        args = offline_args(price="0.000000001") + ["--safety-multiplier", "1.00000000000000000001"]
        row = self.report(args)["chains"][0]
        self.assertEqual(row["gas_price_wei"], 1)
        self.assertEqual(row["required_wei"], 78_942_936)
        self.assertEqual(row["required_eth"], "0.000000000078942936")

    def test_exact_budget_balance_is_ready(self):
        args = offline_args(price="0.000000001", balance="0.000000000078942935")
        row = self.report(args + ["--safety-multiplier", "1"])["chains"][0]
        self.assertEqual(row["required_wei"], row["balance_wei"])
        self.assertEqual((row["status"], row["deficit_wei"]), ("READY", 0))

    def test_one_wei_deficit_on_one_chain_returns_three(self):
        args = offline_args((SEPOLIA, BASE), price="0.000000001", balance="0.000000000078942935")
        args[args.index(f"{BASE}=0.000000000078942935")] = f"{BASE}=0.000000000078942934"
        rows = self.report(args + ["--safety-multiplier", "1"], expected_code=3)["chains"]
        self.assertEqual([row["status"] for row in rows], ["INSUFFICIENT_FUNDS", "READY"])
        self.assertEqual(rows[0]["deficit_wei"], 1)
        self.assertEqual(rows[0]["deficit_eth"], "0.000000000000000001")

    def test_zero_offline_gas_price_supports_a_zero_fee_scenario(self):
        row = self.report(offline_args(price="0", balance="0"))["chains"][0]
        self.assertEqual((row["status"], row["required_wei"]), ("READY", 0))

    def test_l1_headroom_is_shared_multiplier_buffer(self):
        report = self.report(offline_args(ALL_CHAINS))
        self.assertIn("L1 data fees", report["l1_data_fee_note"])
        for row in report["chains"]:
            expected = None if row["chain_id"] == SEPOLIA else 78_942_935 * 10**9
            self.assertEqual(row["l1_data_fee_headroom_wei"], expected)

    def test_l1_headroom_at_multiplier_one(self):
        report = self.report(offline_args((BASE,)) + ["--safety-multiplier", "1.0"])
        self.assertEqual(report["chains"][0]["l1_data_fee_headroom_wei"], 0)

    def test_json_is_deterministic_under_reordering(self):
        first = self.invoke(offline_args(ALL_CHAINS))
        self.assertEqual(first, self.invoke(offline_args(tuple(reversed(ALL_CHAINS)))))

    def test_markdown_is_deterministic_and_labels_headroom(self):
        args = offline_args(ALL_CHAINS, balance="0", output="markdown")
        code, out, err = self.invoke(args)
        self.assertEqual((code, err), (3, ""))
        self.assertEqual((code, out, err), self.invoke(args))
        self.assertIn("L1 data-fee headroom (ETH)", out)
        self.assertIn("0.157885870000000000", out)
        self.assertEqual(out.count("INSUFFICIENT_FUNDS"), 4)
        self.assertLess(out.index("Base Sepolia"), out.index("Ethereum Sepolia"))

    def test_mainnet_request_refused_in_both_modes(self):
        for args in (offline_args((1,)), live_args()):
            args[args.index("--chain") + 1] = "1"
            with self.subTest(args=args):
                self.check_error(args, "Mainnet is refused")

    def test_unsupported_chain_refused(self):
        self.check_error(offline_args((8453,)), "supported Sepolia")

    def test_invalid_addresses_are_redacted(self):
        for value in ("invalid-address", ADDRESS[2:], ADDRESS[:-1], ADDRESS[:-1] + "z", ADDRESS + "\n"):
            args = offline_args()
            args[1] = value
            with self.subTest(value=value):
                self.check_error(args, "20-byte EVM address", omitted=(value,))

    def test_private_key_length_address_refused_and_redacted(self):
        args = offline_args()
        args[1] = "0x" + "0" * 64
        self.check_error(args, "20-byte EVM address", omitted=(args[1],))

    def test_unknown_flag_arguments_are_redacted(self):
        self.check_error(offline_args() + ["--unknown-option", "redacted-fixture"],
                         "invalid arguments", omitted=("redacted-fixture",))

    def test_checks_address_case_and_normalizes_output(self):
        for value in (deploy.checksum_address(ADDRESS), "0x" + "AB" * 20):
            args = offline_args()
            args[1] = value
            with self.subTest(value=value):
                self.assertEqual(self.report(args)["address"], ADDRESS)

    def test_zero_address_refused(self):
        args = offline_args()
        args[1] = "0x" + "0" * 40
        self.check_error(args, "nonzero 20-byte EVM address", omitted=(args[1],))

    def test_invalid_eip55_checksum_refused_and_redacted(self):
        valid = deploy.checksum_address(ADDRESS)
        flipped = valid[:-1] + (valid[-1].lower() if valid[-1].isupper() else valid[-1].upper())
        for value in ("0x" + "Ab" * 20, flipped):
            args = offline_args()
            args[1] = value
            with self.subTest(value=value):
                self.check_error(args, "invalid EIP-55 checksum", omitted=(value,))

    def test_invalid_safety_multipliers(self):
        for multiplier in ("nan", "inf", "0.9999999999999999999", "10.0000000000000000001",
                           "1/2", "1e9999999999999999999999999999", "1_0"):
            with self.subTest(multiplier=multiplier):
                self.check_error(offline_args() + ["--safety-multiplier", multiplier], "must be finite")

    def test_maximum_multiplier_and_exponent_form(self):
        report = self.report(offline_args() + ["--safety-multiplier", "1e1"])
        self.assertEqual(report["chains"][0]["required_wei"], 78_942_935 * 10**10)

    def test_invalid_offline_gas_price(self):
        for price in ("-1", "nan", "1e1", "1.0000000001", "9" * 78):
            with self.subTest(price=price):
                self.check_error(offline_args(price=price), "offline gas price")

    def test_invalid_offline_balance(self):
        for balance in ("-1", "Infinity", "0.0000000000000000001", "9" * 78):
            with self.subTest(balance=balance):
                self.check_error(offline_args(balance=balance), "offline balance")

    def test_duplicate_requested_chain_refused(self):
        self.check_error(offline_args() + ["--chain", str(SEPOLIA)], "duplicate --chain")

    def test_duplicate_mapping_refused(self):
        self.check_error(offline_args() + ["--offline-gas-gwei", f"{SEPOLIA}=2"], "duplicate")

    def test_missing_offline_mapping_refused(self):
        self.check_error(offline_args()[:-2], "offline mode needs one gas price and balance")

    def test_extra_offline_mapping_refused(self):
        self.check_error(offline_args() + ["--offline-gas-gwei", f"{BASE}=1"], "offline mode needs one")

    def test_mixed_live_and_offline_modes_refused(self):
        self.check_error(offline_args() + ["--rpc-env", f"{SEPOLIA}={RPC_ENV}"], "no offline values")


class PlanTests(FundingTest):
    SCHEME = "falcon-512"

    def setUp(self):
        super().setUp()
        workspace = TemporaryDirectory(dir=deploy.ROOT)
        self.addCleanup(workspace.cleanup)
        self.root = Path(workspace.name)
        self.path = self.root / "plan.json"
        self.key = self.root / deploy.MERGE_KEY
        self.key.parent.mkdir(parents=True)
        self.key.write_bytes((deploy.ROOT / deploy.MERGE_KEY).read_bytes())
        self.dag = deploy.canonical_dag((self.SCHEME,))
        root_patch = patch.object(deploy, "ROOT", self.root)
        root_patch.start()
        self.addCleanup(root_patch.stop)

    def artifact(self, contract):
        path = self.root / contract.artifact
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text('{"bytecode":{"object":"0x0001"},"deployedBytecode":{"object":"0x123456"}}',
                        encoding="utf-8")
        return path

    def write_plan(self, chain=SEPOLIA):
        plan = deploy.make_plan(chain, self.SCHEME, root=self.root, allow_mainnet_dry_run=True)
        deploy.write_plan(self.path, plan)
        return plan

    def plan_args(self, *extra, path=None, chains=(SEPOLIA,)):
        return offline_args(chains) + ["--plan", str(path if path is not None else self.path), *extra]

    def test_direct_plan_checks_selected_scheme_with_only_direct_artifacts(self):
        self.write_plan()
        for contract in self.dag[:2]:
            self.artifact(contract)
        row = self.report(self.plan_args())["chains"][0]
        self.assertEqual(row["deployment_gas_source"], "plan-artifacts")
        self.assertEqual(row["deployment_gas"], 107_614)
        self.assertEqual(row["verification_gas"], 884_988 + 1_789_082)

    def test_full_plan_reuses_deployment_estimator_and_adds_fixed_overheads(self):
        self.write_plan()
        for contract in self.dag:
            self.artifact(contract)
        planned = deploy.read_json(self.path, "plan")
        budget = deploy.estimate_budget(planned, "1", root=self.root)
        row = self.report(self.plan_args("--scope", "full"))["chains"][0]
        # Three constructors have no arguments, three have an address, and Merge has address/bytes.
        fixed_overheads = 7 * 21_000 + 3 * 2 + 3 * 4 + 20
        self.assertEqual(row["deployment_gas"], budget["estimated_gas"] + fixed_overheads)
        self.assertEqual(row["verification_gas"], 884_988 + 1_789_082 + 8_460_000 + 12_010_089)

    def test_deploy_only_plan_has_no_verification(self):
        self.write_plan()
        for contract in self.dag:
            self.artifact(contract)
        row = self.report(self.plan_args("--scope", "deploy-only"))["chains"][0]
        self.assertEqual(row["verification_gas"], 0)
        self.assertEqual(row["deployment_gas"], row["total_gas"])

    def test_plan_applies_only_to_its_chain(self):
        self.write_plan()
        for contract in self.dag[:2]:
            self.artifact(contract)
        rows = self.report(self.plan_args(chains=(SEPOLIA, OP)))["chains"]
        self.assertEqual([row["deployment_gas_source"] for row in rows], ["plan-artifacts", "runtime-size-model"])

    def test_missing_required_artifact_fails_closed(self):
        self.write_plan()
        self.check_error(self.plan_args(), "cannot safely read falcon-512.direct-verifier artifact")

    def test_unrequested_plan_chain_refused(self):
        self.write_plan(BASE)
        self.check_error(self.plan_args(), "plan chain must be among")

    def test_mainnet_plan_refused(self):
        self.write_plan(1)
        self.check_error(self.plan_args(), "invalid testnet deployment plan")

    def test_tampered_plan_artifact_path_refused_without_reading_it(self):
        plan = self.write_plan()
        plan["contracts"][0]["artifact"] = "../invalid-artifact-marker"
        deploy.write_plan(self.path, plan)
        self.check_error(self.plan_args(), "noncanonical DAG", omitted=("invalid-artifact-marker",))

    def test_duplicate_json_keys_refused(self):
        self.path.write_text('{"schema_version":1,"schema_version":1}', encoding="utf-8")
        self.check_error(self.plan_args(), "invalid testnet deployment plan")

    def test_parent_traversal_refused(self):
        self.write_plan()
        self.check_error(self.plan_args(path=self.root / "absent/../plan.json"), "unsafe deployment plan")

    def test_env_like_file_refused_before_open(self):
        with patch.object(funding.os, "open") as file_open:
            self.check_error(self.plan_args(path=self.root / ".env.json"), "unsafe deployment plan")
            file_open.assert_not_called()

    def test_env_like_directory_refused_before_open(self):
        with patch.object(funding.os, "open") as file_open:
            self.check_error(self.plan_args(path=self.root / ".ENV.example/plan.json"), "unsafe deployment plan")
            file_open.assert_not_called()

    def test_symlink_plan_refused(self):
        self.write_plan()
        link = self.root / "link.json"
        link.symlink_to(self.path)
        self.check_error(self.plan_args(path=link), "cannot safely read deployment plan", omitted=(str(link),))

    def test_symlink_parent_refused(self):
        self.write_plan()
        link = self.root / "alias"
        link.symlink_to(self.root, target_is_directory=True)
        self.check_error(self.plan_args(path=link / self.path.name), "cannot safely read deployment plan")

    def test_symlinked_artifact_refused(self):
        self.write_plan()
        artifact = self.artifact(self.dag[0])
        alternate = artifact.with_suffix(".other")
        artifact.rename(alternate)
        artifact.symlink_to(alternate)
        self.check_error(self.plan_args(), "cannot safely read falcon-512.direct-verifier artifact")

    def test_symlinked_verification_key_refused(self):
        self.write_plan()
        for contract in self.dag:
            self.artifact(contract)
        alternate = self.key.with_suffix(".other")
        self.key.rename(alternate)
        self.key.symlink_to(alternate)
        self.check_error(self.plan_args("--scope", "full"), "cannot safely read verification key")

    def test_non_regular_plan_refused(self):
        self.check_error(self.plan_args(path=self.root), "deployment plan must be a regular file")

    def test_fifo_plan_refused_without_blocking(self):
        os.mkfifo(self.path)
        self.check_error(self.plan_args(), "deployment plan must be a regular file")

    def test_plan_inside_execute_only_parent_directory_succeeds(self):
        locked = self.root / "exec-only"
        locked.mkdir()
        self.addCleanup(lambda: locked.chmod(0o700))
        plan_path = locked / "plan.json"
        plan = deploy.make_plan(SEPOLIA, self.SCHEME, root=self.root, allow_mainnet_dry_run=True)
        deploy.write_plan(plan_path, plan)
        for contract in self.dag[:2]:
            self.artifact(contract)
        locked.chmod(0o111)
        row = self.report(self.plan_args(path=plan_path))["chains"][0]
        self.assertEqual(row["deployment_gas_source"], "plan-artifacts")


class RpcTests(FundingTest):
    def setUp(self):
        super().setUp()
        self.requests = []
        self.replies = {
            "eth_chainId": hex(SEPOLIA), "eth_getBalance": hex(10**18), "eth_gasPrice": "0x1",
        }
        self.response_status = 200
        self.response_headers = Message()
        self.response_body = None
        self.transport_error = None
        self.environment = {RPC_ENV: RPC_URL}
        env_patch = patch.dict(os.environ, self.environment, clear=True)
        env_patch.start()
        self.addCleanup(env_patch.stop)
        for handler in ("HTTPHandler.http_open", "HTTPSHandler.https_open"):
            transport = patch(f"urllib.request.{handler}", side_effect=self.reply)
            transport.start()
            self.addCleanup(transport.stop)

    def reply(self, request):
        self.requests.append(request)
        if self.transport_error:
            raise self.transport_error
        method = json.loads(request.data)["method"]
        envelope = {"jsonrpc": "2.0", "id": 1, "result": self.replies[method]}
        body = self.response_body if self.response_body is not None else json.dumps(envelope).encode()
        response = addinfourl(io.BytesIO(body), self.response_headers, request.full_url, self.response_status)
        response.msg = "fixture transport response"
        return response

    def test_live_sends_only_read_only_rpc_methods_in_order(self):
        report = self.report(live_args())
        self.assertEqual(report["mode"], "live")
        self.assertEqual(report["chains"][0]["balance_wei"], 10**18)
        payloads = [json.loads(request.data) for request in self.requests]
        self.assertEqual(
            [(payload["method"], payload["params"]) for payload in payloads],
            [("eth_chainId", []), ("eth_getBalance", [ADDRESS, "latest"]), ("eth_gasPrice", [])],
        )
        self.assertTrue(all(request.get_method() == "POST" for request in self.requests))

    def test_rpc_mainnet_refused_before_other_methods(self):
        self.replies["eth_chainId"] = "0x1"
        self.check_error(live_args(), "RPC points to Ethereum Mainnet")
        self.assertEqual(len(self.requests), 1)

    def test_rpc_mismatched_chain_refused_before_other_methods(self):
        self.replies["eth_chainId"] = hex(BASE)
        self.check_error(live_args(), "does not match the requested testnet")
        self.assertEqual(len(self.requests), 1)

    def test_proxy_environment_ignored(self):
        os.environ["https_proxy"] = "http://proxy.example.invalid:9999"
        os.environ["http_proxy"] = "http://proxy.example.invalid:9999"
        self.report(live_args())
        self.assertTrue(all(not request.has_proxy() for request in self.requests))
        self.assertTrue(all(request.host == "rpc.example.invalid" for request in self.requests))

    def test_http_redirects_are_never_followed(self):
        self.response_headers["Location"] = "https://redirect.example.invalid/fixture-route"
        for status in (301, 302, 303, 307, 308):
            self.response_status = status
            self.requests.clear()
            with self.subTest(status=status):
                self.check_error(live_args(), "eth_chainId failed", omitted=("fixture-route",))
                self.assertEqual(len(self.requests), 1)

    def test_keyed_rpc_components_require_opt_in(self):
        for suffix in ("/v3/fixture-route", "?x=fixture-query", "/rpc", "/%2F"):
            with self.subTest(suffix=suffix), patch.dict(os.environ, {RPC_ENV: RPC_URL + suffix}):
                self.check_error(live_args(), "--allow-keyed-rpc", omitted=(suffix,))
        os.environ[RPC_ENV] = KEYED_URL
        self.check_error(live_args(), "--allow-keyed-rpc", omitted=("fixture-user", "fixture-pass"))
        self.assertEqual(self.requests, [])

    def test_rpc_userinfo_alone_requires_opt_in(self):
        os.environ[RPC_ENV] = "https://fixture-user:fixture-pass@rpc.example.invalid"
        self.check_error(live_args(), "--allow-keyed-rpc", omitted=("fixture-user", "fixture-pass"))
        self.assertEqual(self.requests, [])

    def test_keyed_hostname_label_requires_opt_in(self):
        for label in ("0123456789abcdef", "sk-fixture-host"):
            url = f"https://{label}.rpc.example.invalid"
            with self.subTest(label=label), patch.dict(os.environ, {RPC_ENV: url}):
                self.check_error(live_args(), "--allow-keyed-rpc", omitted=(label,))
                self.assertEqual(self.requests, [])
                report = self.report(live_args("--allow-keyed-rpc"))
                self.assertEqual(report["mode"], "live")
                self.requests.clear()

    def test_multiple_at_signs_in_rpc_authority_refused(self):
        url = "https://fixture-user@extra@rpc.example.invalid"
        with patch.dict(os.environ, {RPC_ENV: url}):
            self.check_error(live_args("--allow-keyed-rpc"), "invalid HTTP(S) RPC URL",
                             omitted=("fixture-user", "extra"))
        self.assertEqual(self.requests, [])

    def test_remote_plaintext_http_keyed_rpc_refused_but_loopback_allowed(self):
        for url in ("http://fixture-user:fixture-pass@rpc.example.invalid",
                    "http://rpc.example.invalid/v3/fixture-route",
                    "http://0123456789abcdef.rpc.example.invalid"):
            with self.subTest(url=url), patch.dict(os.environ, {RPC_ENV: url}):
                self.check_error(live_args("--allow-keyed-rpc"), "require HTTPS",
                                 omitted=("fixture-user", "fixture-pass", "fixture-route", "0123456789abcdef"))
        self.assertEqual(self.requests, [])
        with patch.dict(os.environ, {RPC_ENV: "http://127.0.0.1:8545/rpc"}):
            self.assertEqual(self.report(live_args("--allow-keyed-rpc"))["mode"], "live")

    def test_keyed_rpc_loopback_literals_are_recognized_by_address(self):
        for host in ("127.0.0.2", "[::1]", "[0:0:0:0:0:0:0:1]", "[::ffff:127.0.0.1]"):
            url = f"http://{host}:8545/rpc"
            with self.subTest(host=host), patch.dict(os.environ, {RPC_ENV: url}):
                self.requests.clear()
                self.check_error(live_args(), "--allow-keyed-rpc", omitted=(url,))
                self.assertEqual(self.requests, [])
                self.assertEqual(self.report(live_args("--allow-keyed-rpc"))["mode"], "live")
                self.assertEqual([request.full_url for request in self.requests], [url] * 3)

    def test_non_loopback_ipv6_keyed_rpc_requires_https(self):
        for host in ("[2001:db8::1]", "[::ffff:192.0.2.1]"):
            with self.subTest(host=host), patch.dict(os.environ, {RPC_ENV: f"http://{host}:8545/rpc"}):
                self.check_error(live_args("--allow-keyed-rpc"), "require HTTPS", omitted=(host,))
        with patch.dict(os.environ, {RPC_ENV: "http://::1/rpc"}):
            self.check_error(live_args("--allow-keyed-rpc"), "invalid HTTP(S) RPC URL", omitted=("::1",))
        self.assertEqual(self.requests, [])

    def test_keyed_rpc_opt_in_requests_url_but_omits_it_from_both_formats(self):
        os.environ[RPC_ENV] = KEYED_URL
        for output in ("json", "markdown"):
            args = live_args("--allow-keyed-rpc")
            args[args.index("--format") + 1] = output
            code, out, err = self.invoke(args)
            self.assertEqual((code, err), (0, ""))
            for part in ("fixture-user", "fixture-pass", "fixture-route", "fixture-query", "rpc.example.invalid"):
                self.assertNotIn(part, out)
        self.assertEqual(len(self.requests), 6)
        for request in self.requests:
            self.assertEqual(request.full_url, RPC_URL + "/v3/fixture-route?x=fixture-query")
            self.assertTrue(request.get_header("Authorization").startswith("Basic "))

    def test_transport_exception_is_redacted(self):
        os.environ[RPC_ENV] = KEYED_URL
        self.transport_error = URLError(KEYED_URL)
        self.check_error(live_args("--allow-keyed-rpc"), "eth_chainId failed",
                         omitted=("fixture-user", "fixture-pass", "fixture-query", "fixture-route"))

    def test_http_error_is_closed_and_redacted_without_resource_warning(self):
        os.environ[RPC_ENV] = KEYED_URL
        opened_fps = []

        def raise_http_error(request):
            self.requests.append(request)
            err = HTTPError(KEYED_URL, 503, "fixture-http-credential", Message(), io.BytesIO(KEYED_URL.encode()))
            opened_fps.append(err.fp)
            raise err

        with (
            patch("urllib.request.HTTPSHandler.https_open", side_effect=raise_http_error),
            warnings.catch_warnings(record=True) as caught,
        ):
            warnings.simplefilter("always", ResourceWarning)
            self.check_error(
                live_args("--allow-keyed-rpc"), "eth_chainId failed",
                omitted=("fixture-user", "fixture-pass", "fixture-query", "fixture-route",
                         "fixture-http-credential"),
            )
            self.assertEqual(len(opened_fps), 1)
            self.assertTrue(opened_fps[0].closed)
            gc.collect()
        self.assertEqual(
            [str(w.message) for w in caught if issubclass(w.category, ResourceWarning)],
            [],
        )

    def test_http_error_close_failure_still_returns_sanitized_error(self):
        os.environ[RPC_ENV] = KEYED_URL
        err = HTTPError(KEYED_URL, 503, "fixture-close-credential", Message(), io.BytesIO(KEYED_URL.encode()))
        orig_close = err.close
        close_called = False

        def failing_close():
            nonlocal close_called
            close_called = True
            raise OSError("close failed fixture-close-credential")

        err.close = failing_close

        def raise_http_error(request):
            self.requests.append(request)
            raise err

        try:
            with patch("urllib.request.HTTPSHandler.https_open", side_effect=raise_http_error):
                self.check_error(
                    live_args("--allow-keyed-rpc"), "eth_chainId failed",
                    omitted=("fixture-user", "fixture-pass", "fixture-close-credential"),
                )
        finally:
            orig_close()
        self.assertTrue(close_called)

    def test_rpc_error_body_is_redacted(self):
        os.environ[RPC_ENV] = KEYED_URL
        self.response_body = json.dumps({"jsonrpc": "2.0", "id": 1, "error": {"message": KEYED_URL}}).encode()
        self.check_error(live_args("--allow-keyed-rpc"), "eth_chainId failed",
                         omitted=("fixture-user", "fixture-pass", "fixture-query", "fixture-route"))

    def test_bad_json_rpc_quantities(self):
        for reply in ("0x00", "0x", 123, "-0x1", "0x" + "f" * 65, "0x1\n"):
            self.replies["eth_chainId"] = reply
            with self.subTest(reply=reply):
                self.check_error(live_args(), "eth_chainId failed")

    def test_bad_json_rpc_envelopes(self):
        for body in (b"[]", b"{", b'{"jsonrpc":"1.0","id":1,"result":"0x1"}',
                     b'{"jsonrpc":"2.0","id":false,"result":"0x1"}',
                     b'{"jsonrpc":"2.0","id":1,"id":1,"result":"0x1"}',
                     b'{"jsonrpc":"2.0","id":2,"result":"0x1"}'):
            self.response_body = body
            with self.subTest(body=body):
                self.check_error(live_args(), "eth_chainId failed")

    def test_rpc_body_size_limit(self):
        self.response_body = b" " * (funding.MAX_RPC_BYTES + 1)
        self.check_error(live_args(), "eth_chainId failed")

    def test_zero_live_price_fails_closed(self):
        self.replies["eth_gasPrice"] = "0x0"
        self.check_error(live_args(), "eth_gasPrice returned zero")

    def test_rpc_env_must_be_set(self):
        del os.environ[RPC_ENV]
        self.check_error(live_args(), "unset or empty", omitted=(RPC_ENV,))
        self.assertEqual(self.requests, [])

    def test_private_key_variable_name_refused_before_lookup(self):
        for bad_name in ("PRIVATE_KEY", "ab" * 32):
            args = live_args()
            args[-1] = f"{SEPOLIA}={bad_name}"
            with self.subTest(bad_name=bad_name), patch.object(
                funding.os.environ, "get", wraps=os.environ.get
            ) as lookup:
                self.check_error(args, "RPC URL environment variable name", omitted=(bad_name,))
                self.assertNotIn(bad_name, [call.args[0] for call in lookup.call_args_list])

    def test_invalid_rpc_url_is_redacted(self):
        for url in ("file:///bad-fixture", "https://rpc.example.invalid:bad-fixture",
                    RPC_URL + "#bad-fixture", RPC_URL + "/bad-fixture\n"):
            with self.subTest(url=url), patch.dict(os.environ, {RPC_ENV: url}):
                self.check_error(live_args("--allow-keyed-rpc"), "invalid HTTP(S) RPC URL",
                                 omitted=("bad-fixture",))
        self.assertEqual(self.requests, [])

    def test_missing_second_chain_rpc_refused_before_first_request(self):
        self.check_error(live_args("--chain", str(BASE)), "one --rpc-env per requested chain")
        self.assertEqual(self.requests, [])

    def test_invalid_second_chain_rpc_refused_before_first_request(self):
        self.check_error(live_args("--chain", str(BASE), "--rpc-env", f"{BASE}=UNSET_RPC_URL"),
                         "unset or empty")
        self.assertEqual(self.requests, [])


class ArithmeticTests(FundingTest):
    def test_fractional_safety_multiplier_at_large_wei(self):
        report = funding.chain_report(BASE, (1, 0), 10**30 + 1, 10**30, Decimal("1.01"), False)
        self.assertEqual(report["required_wei"], 101 * 10**28 + 2)
        self.assertEqual(report["deficit_wei"], 10**28 + 2)

    def test_creation_calldata_floor(self):
        self.assertEqual(funding.creation_tx_gas(900_000, 800_000, 50_000), 2_021_000)


if __name__ == "__main__":
    unittest.main()
