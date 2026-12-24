"""Offline tests for the v1.0.0 testnet receipt verifier. No network access."""

import io
import json
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path

import v1_testnet_matrix as matrix
import verify_v1_testnet_receipts as verifier

SEPOLIA, ARBITRUM, BASE, OP = 11_155_111, 421_614, 84_532, 11_155_420
CAP = 16_777_216
SLH = "slh-dsa-sha2-128s"
# Campaign spelling on the left, matrix ID on the right.
SCHEMES = (
    (SLH, SLH),
    ("lean-sphincs-160", "leansphincs-160"),
    ("falcon-512", "falcon-512"),
    ("calendar-shrincs", "calendar-shrincs"),
    ("ml-dsa-65", "ml-dsa-65"),
    ("lean-xmss-poseidon2", "lean-xmss-poseidon"),
)
TARGET = "0x" + "ab" * 20
OTHER = "0x" + "99" * 20
# 100 bytes: 30 zero and 70 nonzero, so 310 tokens and a 24,100 gas floor.
CALLDATA = "0xdeadbeef" + "00" * 30 + "11" * 66
FLOOR = 24_100


def receipt(n=1, regime="direct_1sig", chain=SEPOLIA, *, scheme=SLH, gas=1_004_029, **changes):
    row = {
        "scheme_id": scheme,
        "regime": regime,
        "chain_id": chain,
        "tx_hash": f"0x{n:064x}",
        "block_number": 100 + n,
        "status": 1,
        "gas_used": gas,
        "to": TARGET,
        "calldata_hex": CALLDATA,
        "fixture_mode": "distinct_keys",
        "distinct_keys": True,
    }
    row.update(changes)
    return row


def bundle(*rows, **extra):
    return {"schema_version": 1, "receipts": list(rows), **extra}


def deployment(chain=SEPOLIA, name="Verifier", address=TARGET):
    return {"chain_id": chain, "contract_name": name, "address": address}


def deployments(*entries):
    return {"schema_version": 1, "deployments": list(entries)}


def quorum_call(threshold):
    """verifyQuorum calldata whose policy word carries the given threshold."""
    policy = bytes((1, 0, 7, 16)) + bytes(4) + threshold.to_bytes(4, "big") + bytes(20)
    head = bytes.fromhex(matrix.QUORUM_SELECTOR[2:]) + b"\x11" * 32 + b"\x22" * 32
    return "0x" + (head + policy + b"\x33" * 10).hex()


class VerifyCase(unittest.TestCase):
    def reject(self, data, pattern, **options):
        with self.assertRaisesRegex(ValueError, pattern) as caught:
            verifier.verify(data, **options)
        return str(caught.exception)

    def stats(self, row, mode="direct_1sig"):
        return verifier.verify(bundle(row))["schemes"][SLH][mode]


class ValidReceiptTests(VerifyCase):
    def test_all_six_schemes_direct_and_stark_l2(self):
        rows = []
        for i, (spelled, _) in enumerate(SCHEMES):
            rows.append(receipt(2 * i + 1, scheme=spelled, gas=1_000_000 + i))
            rows.append(receipt(2 * i + 2, "stark_n16", BASE, scheme=spelled, gas=4_000_000 + i))
        report = verifier.verify(bundle(*rows), strict=True)
        self.assertEqual(set(report["schemes"]), {canonical for _, canonical in SCHEMES})
        self.assertEqual(set(report["schemes"]), set(matrix.SCHEMES))
        self.assertEqual(report["receipt_count"], 12)
        self.assertEqual(
            report["scheme_aliases"],
            {
                "lean-sphincs-160": "leansphincs-160",
                "lean-xmss-poseidon2": "lean-xmss-poseidon",
            },
        )
        for i, (_, canonical) in enumerate(SCHEMES):
            with self.subTest(scheme=canonical):
                modes = report["schemes"][canonical]
                direct = modes["direct_1sig"]
                self.assertEqual(
                    (direct["min"], direct["median"], direct["max"]), (1_000_000 + i,) * 3
                )
                self.assertEqual(direct["calldata_bytes"]["max"], 100)
                self.assertEqual(direct["standard_calldata_gas"]["max"], 1_240)
                self.assertEqual(direct["eip7623_floor_gas"]["max"], FLOOR)
                self.assertEqual(direct["osaka_headroom"], CAP - 1_000_000 - i)
                self.assertEqual(direct["receipt_count"], 1)
                self.assertEqual(direct["verified_tx_hashes"], [f"0x{2 * i + 1:064x}"])
                stark = modes["stark_l2"]
                self.assertEqual(stark["osaka_headroom"], CAP - 4_000_000 - i)
                (group,) = stark["groups"]
                self.assertEqual(
                    (group["chain_id"], group["regime"], group["signers"]), (BASE, "stark_n16", 16)
                )
                self.assertIsNone(modes["direct_2sig"])
                self.assertIsNone(modes["merge_tree"])

    def test_every_regime_and_chain_maps_to_a_mode(self):
        rows = [
            receipt(
                i + 1,
                regime,
                (SEPOLIA, ARBITRUM, BASE, OP)[i % 4],
                **({"signers": 256} if regime == "stark_merge_256plus" else {}),
            )
            for i, regime in enumerate(matrix.REGIMES)
        ]
        modes = verifier.verify(bundle(*rows))["schemes"][SLH]
        self.assertEqual(
            {name: modes[name]["receipt_count"] for name in verifier.MODES},
            {"direct_1sig": 1, "direct_2sig": 1, "stark_l2": 4, "merge_tree": 1},
        )
        self.assertEqual(len(modes["stark_l2"]["groups"]), 4)

    def test_median_over_several_receipts(self):
        for gases, expected in (
            ((400_000, 100_000, 200_000), (100_000, 200_000, 400_000)),
            ((200_000, 100_000), (100_000, 150_000, 200_000)),
            ((100_001, 100_000), (100_000, 100_000.5, 100_001)),
        ):
            with self.subTest(gases=gases):
                rows = [receipt(i + 1, gas=gas) for i, gas in enumerate(gases)]
                got = verifier.verify(bundle(*rows))["schemes"][SLH]["direct_1sig"]
                self.assertEqual((got["min"], got["median"], got["max"]), expected)
                self.assertEqual(got["receipt_count"], len(gases))

    def test_matrix_field_names_and_declared_metrics(self):
        row = {
            "scheme": "leansphincs-160",
            "regime": "direct_1sig",
            "chainId": SEPOLIA,
            "txHash": "0x" + "0" * 63 + "1",
            "blockNumber": 7,
            "status": 1,
            "gasUsed": 300_000,
            "to": TARGET,
            "calldata_hex": CALLDATA,
            "fixture_mode": "distinct_keys",
            "distinctKeys": True,
            "selector": "0xdeadbeef",
            **matrix.calldata_metrics(bytes.fromhex(CALLDATA[2:])),
        }
        report = verifier.verify(bundle(row))
        self.assertEqual(report["scheme_aliases"], {})
        self.assertEqual(report["schemes"]["leansphincs-160"]["direct_1sig"]["receipt_count"], 1)

    def test_floor_and_cap_boundaries(self):
        self.assertEqual(self.stats(receipt(gas=FLOOR))["min"], FLOOR)
        self.assertEqual(self.stats(receipt(gas=CAP))["osaka_headroom"], 0)

    def test_repeated_witness_is_separated(self):
        repeated = receipt(
            2, "stark_n64", gas=7_000_000, fixture_mode="repeated_witness", distinct_keys=False
        )
        report = verifier.verify(bundle(receipt(1), repeated))
        self.assertIsNone(report["schemes"][SLH]["stark_l2"])
        self.assertEqual(report["repeated_witness"][SLH]["stark_l2"]["max"], 7_000_000)

    def test_summary_does_not_depend_on_input_order(self):
        rows = [receipt(1), receipt(2, gas=2_000_000), receipt(3, "stark_n2", OP)]
        first = verifier.verify(bundle(*rows))
        second = verifier.verify(bundle(*rows[::-1]))
        self.assertEqual(
            json.dumps(first, sort_keys=True), json.dumps(second, sort_keys=True)
        )


class RejectionTests(VerifyCase):
    def test_bad_values_fail_closed(self):
        for changes, pattern in (
            ({"status": 0}, "status must be 1"),
            ({"status": "0x1"}, "status must be 1"),
            ({"status": True}, "status must be 1"),
            ({"gas_used": FLOOR - 1}, "below the EIP-7623 floor"),
            ({"gas_used": CAP + 1}, "EIP-7825"),
            ({"gas_used": True}, "gas_used"),
            ({"gas_used": "0x5208"}, "gas_used"),
            ({"block_number": 0}, "block_number"),
            ({"chain_id": 1}, "chain_id"),
            ({"chain_id": str(SEPOLIA)}, "chain_id"),
            ({"tx_hash": "1" * 64}, "tx_hash"),
            ({"tx_hash": "0x" + "1" * 63}, "tx_hash"),
            ({"tx_hash": "0x" + "1" * 65}, "tx_hash"),
            ({"tx_hash": "0x" + "g" * 64}, "tx_hash"),
            ({"tx_hash": None}, "tx_hash"),
            ({"to": "0x12"}, "to must be"),
            ({"calldata_hex": "0x"}, "calldata_hex"),
            ({"calldata_hex": "0x123"}, "calldata_hex"),
            ({"calldata_hex": "deadbeef"}, "calldata_hex"),
            ({"calldata_bytes": 99}, "disagrees with calldata_hex"),
            ({"eip7623_floor_gas": 21_000}, "disagrees with calldata_hex"),
            ({"selector": "0x00000000"}, "selector disagrees"),
            ({"regime": "stark_l2"}, "regime"),
            ({"signers": 2}, "exactly 1"),
            ({"distinct_keys": False}, "repeated_witness"),
            ({"chainId": SEPOLIA}, "given twice"),
            ({"private_key": "x"}, "unknown fields"),
            ({"l1FeeWei": 1}, "only valid on an L2"),
            ({"rlp_bytes": 100}, "must exceed calldata_bytes"),
        ):
            with self.subTest(changes=changes):
                row = receipt()
                row.update(changes)
                self.reject(bundle(row), pattern)

    def test_invalid_and_legacy_scheme_ids(self):
        for name in ("rsa-2048", "slh-dsa-sha2-128f", "lean-xmss", "FALCON-512", "", None, []):
            with self.subTest(name=name):
                self.reject(bundle(receipt(scheme=name)), "scheme_id")

    def test_missing_field_and_bad_header(self):
        row = receipt()
        del row["calldata_hex"]
        self.reject(bundle(row), "calldata_hex")
        self.reject({"schema_version": 2, "receipts": []}, "schema_version")
        self.reject(bundle(kind="other"), "kind")
        self.reject({"schema_version": 1}, "receipts")

    def test_merge_needs_256_signers(self):
        self.reject(bundle(receipt(regime="stark_merge_256plus", signers=255)), "signers >= 256")
        self.reject(bundle(receipt(regime="stark_merge_256plus")), "signers")

    def test_duplicate_chain_and_hash(self):
        lower, upper = "0x" + "ab" * 32, "0x" + "AB" * 32
        self.reject(
            bundle(receipt(tx_hash=lower), receipt(regime="direct_2sig", tx_hash=upper)),
            "duplicate",
        )
        report = verifier.verify(
            bundle(receipt(tx_hash=lower), receipt(chain=BASE, tx_hash=lower))
        )
        self.assertEqual(report["receipt_count"], 2)

    def test_quorum_calldata_must_match_regime_and_success_check(self):
        row = receipt(regime="direct_2sig", calldata_hex=quorum_call(1))
        self.reject(bundle(row), "policy threshold 1")
        row = receipt(calldata_hex=quorum_call(1), successCheck="reverts_on_failure")
        self.reject(bundle(row), "requires successCheck returns_true")

    def test_p2p_ceiling_warns_and_fails_strict(self):
        at_limit = receipt(1, gas=6_000_000, calldata_hex="0x" + "11" * 131_072)
        self.assertEqual(verifier.verify(bundle(at_limit), strict=True)["warnings"], [])
        for row in (
            receipt(2, gas=6_000_000, calldata_hex="0x" + "11" * 131_073),
            receipt(3, rlp_bytes=131_073),
        ):
            report = verifier.verify(bundle(row))
            self.assertEqual(len(report["warnings"]), 1)
            self.assertEqual(report["schemes"][SLH]["direct_1sig"]["over_128kib_count"], 1)
            self.reject(bundle(row), "P2P ceiling", strict=True)

    def test_empty_bundle(self):
        report = verifier.verify(bundle())
        self.assertEqual(report["receipt_count"], 0)
        self.assertEqual(report["warnings"], ["bundle holds no receipts"])
        self.reject(bundle(), "no receipts", strict=True)


class ManifestTests(VerifyCase):
    def test_address_match_ignores_hex_case(self):
        known = verifier.load_deployments(
            deployments(deployment(address="0x" + "AB" * 20), deployment(BASE, address=OTHER))
        )
        report = verifier.verify(bundle(receipt(contract_name="Verifier")), known)
        self.assertIs(report["manifest_checked"], True)

    def test_mismatches_are_rejected(self):
        known = verifier.load_deployments(deployments(deployment()))
        for changes, pattern in (
            ({"contract_name": "Verifier", "to": OTHER}, "does not match the deployed"),
            ({"contract_name": "Unknown"}, "no such contract_name"),
            ({"contract_name": "Verifier", "chain_id": BASE}, "no such contract_name"),
            ({}, "contract_name is required"),
        ):
            with self.subTest(changes=changes):
                row = receipt()
                row.update(changes)
                self.reject(bundle(row), pattern, deployments=known)

    def test_malformed_manifest(self):
        for document, pattern in (
            (None, "must be an object"),
            (deployments(deployment(), deployment(address=OTHER)), "duplicate"),
            (deployments(deployment(address="0x1")), "address"),
            (deployments(deployment(chain=1)), "chainId"),
        ):
            with self.subTest(pattern=pattern), self.assertRaisesRegex(ValueError, pattern):
                verifier.load_deployments(document)


class SecretTests(VerifyCase):
    LEAKS = (
        "https://sepolia.invalid/v3/SECRETKEY",
        "https://sepolia.invalid/SECRETKEY0123456789abcdef/",
        "https://user:SECRETKEY@sepolia.invalid",
        "https://sepolia.invalid?apikey=SECRETKEY",
        "https://sepolia.invalid/#SECRETKEY",
        "wss://sepolia.invalid/ws/v2/SECRETKEY",
    )

    def test_leaked_keys_fail_without_echo(self):
        for url in self.LEAKS:
            for data in (
                bundle(receipt(rpc_url=url)),
                bundle(receipt(), rpc_urls=[url]),
                bundle(receipt(proverCommand=f"prove --rpc-url {url}")),
            ):
                with self.subTest(url=url, data=list(data)):
                    self.assertNotIn("SECRETKEY", self.reject(data, "API key"))
            with self.assertRaisesRegex(ValueError, "API key"):
                verifier.load_deployments(deployments({**deployment(), "rpc_url": url}))

    def test_rpc_field_must_be_a_url(self):
        row = receipt(rpc_url="sepolia.invalid/v3/SECRETKEY")
        self.assertNotIn("SECRETKEY", self.reject(bundle(row), "rpc_url"))

    def test_keyless_urls_pass_and_are_not_copied(self):
        urls = ["https://sepolia-rollup.invalid/rpc", "https://rpc.invalid:8545"]
        report = verifier.verify(bundle(receipt(rpc_url=urls[0]), rpc_urls=urls), strict=True)
        self.assertNotIn("invalid", json.dumps(report))


class CommandTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)
        self.out = self.root / "summary.json"

    def save(self, name, data):
        path = self.root / name
        path.write_text(json.dumps(data), encoding="utf-8")
        return path

    def invoke(self, *args):
        out = io.StringIO()
        with redirect_stdout(out), redirect_stderr(io.StringIO()):
            self.assertEqual(verifier.main(list(map(str, args))), 0)
        return out.getvalue()

    def reject(self, *args, pattern):
        err = io.StringIO()
        with redirect_stderr(err), self.assertRaises(SystemExit) as caught:
            verifier.main(list(map(str, args)))
        self.assertEqual(caught.exception.code, 2)
        self.assertRegex(err.getvalue(), pattern)
        self.assertNotIn("Traceback", err.getvalue())

    def test_round_trip_is_deterministic(self):
        rows = [
            receipt(1, contract_name="Verifier"),
            receipt(2, "stark_n128", BASE, gas=5_000_000, contract_name="Hub"),
        ]
        manifest = self.save("d.json", deployments(deployment(), deployment(BASE, "Hub")))
        source = self.save("in.json", bundle(*rows))
        args = ("--input", source, "--manifest", manifest, "--out", self.out, "--strict")
        self.assertIn("consistent: 2 receipts", self.invoke(*args))
        first = self.out.read_bytes()
        report = json.loads(first)
        self.assertEqual(report["kind"], "glaux-v1-testnet-receipt-summary")
        self.assertEqual(report["schemes"][SLH]["stark_l2"]["max"], 5_000_000)
        self.save("in.json", bundle(*rows[::-1]))
        self.invoke(*args)
        self.assertEqual(self.out.read_bytes(), first)

    def test_failures_write_nothing(self):
        source = self.save("in.json", bundle(receipt(status=0)))
        self.reject("--input", source, "--out", self.out, pattern="status must be 1")
        self.save("in.json", bundle())
        self.reject("--input", source, "--out", self.out, "--strict", pattern="no receipts")
        null = self.save("null.json", None)
        self.reject(
            "--input", source, "--manifest", null, "--out", self.out, pattern="must be an object"
        )
        source.write_text('{"receipts": [], "receipts": []}', encoding="utf-8")
        self.reject("--input", source, "--out", self.out, pattern="invalid JSON")
        env = self.save(".env", bundle())
        self.reject("--input", env, "--out", self.out, pattern="environment file")
        self.assertFalse(self.out.exists())

    def test_output_cannot_replace_the_input(self):
        source = self.save("in.json", bundle(receipt()))
        original = source.read_bytes()
        self.reject("--input", source, "--out", source, pattern="must differ")
        self.assertEqual(source.read_bytes(), original)


if __name__ == "__main__":
    unittest.main()
