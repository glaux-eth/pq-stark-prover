"""Offline regression tests for the council policies, cost model and generated files."""

import io
import json
import re
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest.mock import patch

import gen_council_fixtures as gen
from gen_wire_negatives import keccak256


class PolicyTests(unittest.TestCase):
    def test_profile_words_match_big_endian_bit_positions(self):
        rows = gen.build_report()["profiles"]
        expected = [
            ("Arbitrum Security Council", 9, 12, 16),
            ("Optimism Superchain Security Council", 10, 13, 16),
            ("Base Security Council", 8, 11, 16),
            ("Safe / Zodiac Large Council", 16, 21, 64),
            ("Large Committee Stress", 20, 32, 64),
            ("Large Committee Stress", 100, 100, 128),
        ]
        for row, (name, t, n, capacity) in zip(rows, expected, strict=True):
            with self.subTest(name=name, t=t):
                self.assertEqual((row["name"], row["t"], row["n"]), (name, t, n))
                self.assertEqual(
                    row["policy"],
                    {"mode": 0, "capacity": capacity, "threshold": t, "epoch": 1},
                )
                # PROFILE.md bytes 0, 2, 3, 8..11 and 12..19. All other bits are zero.
                bits = (
                    (1 << 248) | (7 << 232) | (capacity << 224) | (t << 160) | (1 << 96)
                )
                self.assertEqual(row["policy_word"], f"0x{bits:064x}")

    def test_weighted_policy_full_width_fields_and_reserved_bytes(self):
        self.assertEqual(
            gen.policy_word(1, 64, 0x12345678, 0x0123456789ABCDEF),
            "0x0101074000000000123456780123456789abcdef000000000000000000000000",
        )
        fixture = (
            gen.SCRIPT.parents[1] / "vectors" / "quorum" / "controller-execute.json"
        )
        self.assertEqual(
            gen.policy_word(1, 16, 2**32 - 1, 1),
            json.loads(fixture.read_bytes())["policyWord"],
        )

    def test_count_capacity_is_independent_of_roster_size(self):
        for capacity in (16, 64, 128):
            with self.subTest(capacity=capacity):
                gen.profile("test", capacity, 128, capacity)
                gen.policy_word(0, capacity, 1, 2**64 - 1)
                with self.assertRaises(ValueError):
                    gen.policy_word(0, capacity, capacity + 1, 1)
        for t, n in [(0, 16), (9, 8), (1, 129), (1, True), (2, 2.0), (17, 21)]:
            with self.subTest(t=t, n=n), self.assertRaises(ValueError):
                gen.profile("test", t, n, 16)

    def test_bad_mode_capacity_threshold_epoch_and_types(self):
        for index, invalid in enumerate(
            (
                (-1, 2, False, 0.0),
                (0, 15, 17, 32, 63, 65, 127, 129, 16.0),
                (-1, 0, 2**32, True, 1.0),
                (-1, 0, 2**64, True, "1"),
            )
        ):
            for value in invalid:
                args = [1, 16, 1, 1]
                args[index] = value
                with self.subTest(args=args), self.assertRaises(ValueError):
                    gen.policy_word(*args)


class ModelTests(unittest.TestCase):
    def test_published_execute_estimates_distinguish_fixture_from_byte_pricing(self):
        quorum = gen.SCRIPT.parents[1]
        fixture = quorum / "vectors" / "quorum" / "controller-execute.bin"
        proof = fixture.read_bytes()
        data = bytes.fromhex(json.loads(fixture.with_suffix(".json").read_bytes())["calldata"][2:])

        def dynamic(blob):
            return len(blob).to_bytes(32, "big") + blob + bytes(-len(blob) % 32)

        # The last seven words of the execute preimage are the static Action tuple.
        selector = keccak256(b"execute((uint64,address,uint256,uint64,bytes32,uint64,uint64),bytes,bytes)")[:4]
        action = proof[113 + 7 * 32:113 + 448]
        head = action + (9 * 32).to_bytes(32, "big") + (9 * 32 + len(dynamic(data))).to_bytes(32, "big")
        calldata = selector + head + dynamic(data) + dynamic(proof)
        self.assertEqual(len(calldata), gen.EXECUTE.calldata_bytes)
        self.assertEqual(calldata.count(0), 1_061)
        gas = gen.EXECUTE.execution_gas
        actual = gen.bench.transaction(len(calldata), gas - 2_800, zero_bytes=calldata.count(0))
        worst = gen.bench.transaction(len(calldata), gas)
        self.assertEqual(actual["total_gas"], 4_900_324)
        readme = (quorum.parent / "README.md").read_text("utf-8")
        for label, tx in (("Fixture", actual), ("Worst-case", worst)):
            self.assertIn(f"| {label} transaction | {tx['total_gas']:,} |", readme)

    def test_controller_uses_full_execute_calldata_at_every_capacity(self):
        report = gen.build_report()
        self.assertIn(
            "measured C=16 fixture with two active approvals",
            report["assumptions"]["model"],
        )
        fixture = (
            gen.SCRIPT.parents[1] / "vectors" / "quorum" / "controller-execute.bin"
        )
        self.assertEqual(fixture.stat().st_size, 103_993)
        self.assertEqual(report["assumptions"]["wire_bytes"], fixture.stat().st_size)
        # Selector, nine head words, two lengths, one target word and padded proof.
        calldata = 4 + 12 * 32 + ((fixture.stat().st_size + 31) // 32) * 32
        self.assertEqual(calldata, 104_388)
        for row in report["profiles"]:
            tx = row["modeled_transactions"]["quorum_execute"]
            self.assertEqual(tx["calldata_bytes"], calldata)
            self.assertEqual(tx["rlp_tx_bytes"], 104_504)
            self.assertEqual(tx["execution_gas"], 3_224_648)
            self.assertEqual(tx["eip7623_floor_gas"], 4_196_520)
            self.assertEqual(tx["total_gas"], 4_915_856)
            self.assertIs(tx["fits_128kib"], True)
            self.assertIs(tx["fits_eip7825"], True)

    def test_raw_costs_and_limits_for_all_profiles(self):
        lean = gen.build_report()["assumptions"]["lean_sphincs"]
        self.assertEqual(lean["scheme_id"], "0x02")
        self.assertEqual(lean["public_key_bytes"], 40)
        self.assertEqual(lean["signing_hash_bytes"], 40)
        self.assertTrue(lean["draft"].endswith("/12932"))
        units = {
            "slh": (7856, 856_821),
            "lean1": (6772, 91_330),
            "eip8562": (29_792, 215_700),
        }
        for row in gen.build_report()["profiles"]:
            t = row["t"]
            for key, (size, gas) in units.items():
                with self.subTest(t=t, scheme=key):
                    tx = row["modeled_transactions"][key]
                    data = t * size
                    # Both RLP lengths use two or three bytes for these six profiles.
                    signed = data + (114 if data < 65_426 else 116)
                    floor = 21_000 + 40 * data
                    total = max(floor, 21_000 + 16 * data + t * gas)
                    self.assertEqual(tx["calldata_bytes"], data)
                    self.assertEqual(tx["rlp_tx_bytes"], signed)
                    self.assertEqual(tx["execution_gas"], t * gas)
                    self.assertEqual(tx["standard_calldata_gas"], 16 * data)
                    self.assertEqual(tx["eip7623_floor_gas"], floor)
                    self.assertEqual(tx["total_gas"], total)
                    self.assertIs(tx["fits_128kib"], signed <= 131_072)
                    self.assertIs(tx["fits_eip7825"], total <= 16_777_216)

    def test_gossip_and_gas_fail_independently(self):
        # First signer count exceeding each limit, including floor-bound schemes.
        for key, size_fail, gas_fail in (
            ("slh", 17, 18),
            ("lean1", 20, 62),
            ("eip8562", 5, 15),
        ):
            for t in (size_fail - 1, size_fail, gas_fail - 1, gas_fail):
                with self.subTest(key=key, t=t):
                    tx = gen.profile("test", t, 64, 64)["modeled_transactions"][key]
                    self.assertIs(tx["fits_128kib"], t < size_fail)
                    self.assertIs(tx["fits_eip7825"], t < gas_fail)


class CommandTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.md = Path(directory.name) / "profiles.md"
        self.json = self.md.with_suffix(".json")

    def test_committed_document_and_stdout(self):
        self.assertEqual(gen.main(["--check"]), 0)
        out = io.StringIO()
        with redirect_stdout(out):
            self.assertEqual(gen.main([]), 0)
        self.assertEqual(gen.DOCUMENT.read_bytes(), out.getvalue().encode("utf-8"))
        self.assertIn("Unaudited", out.getvalue())
        self.assertIn("modeled from the measured C=16", out.getvalue())

    def test_markdown_anchors_resolve(self):
        # GitHub slugs: lowercase, drop punctuation other than "-", spaces to "-".
        def slugs(text):
            return {
                re.sub(r"[^\w\- ]", "", heading.strip().lower()).replace(" ", "-")
                for heading in re.findall(r"^#+ (.+)$", text, re.MULTILINE)
            } | set(re.findall(r'<a id="([^"]+)"></a>', text))

        quorum = gen.SCRIPT.parents[1]
        repository = quorum.parent
        # Check relative Markdown anchors across quorum/ plus root README/CHANGELOG
        # targeting any in-repo Markdown file (including docs/, fp4/, lean-sphincs/).
        roots = {repository / "README.md", repository / "CHANGELOG.md"}
        documents = {
            path: path.read_text("utf-8")
            for path in quorum.rglob("*.md")
            if "target" not in path.relative_to(quorum).parts
        }
        documents[gen.DOCUMENT] = gen.markdown(gen.build_report())
        documents.update((path, path.read_text("utf-8")) for path in roots)
        links = 0
        root_links = 0
        for path, text in documents.items():
            for target, anchor in re.findall(r"\]\(([^()\s#]*\.md|)#([^()\s]+)\)", text):
                if "://" in target:
                    continue
                resolved = (path.parent / target).resolve() if target else path
                if not resolved.is_relative_to(repository) or not resolved.is_file():
                    continue
                links += 1
                root_links += path in roots
                with self.subTest(source=path.relative_to(repository), link=f"{target}#{anchor}"):
                    self.assertIn(anchor, slugs(resolved.read_text("utf-8")))
        self.assertGreater(links, 10)
        self.assertGreater(root_links, 15)

    def test_check_rejects_stale_bytes_without_rewriting(self):
        original = gen.DOCUMENT.read_bytes()
        with patch.object(gen, "DOCUMENT", self.md):
            for stale in (
                original[:-1],
                original.replace(b"\n", b"\r\n"),
                original + b"\xff",
            ):
                self.md.write_bytes(stale)
                err = io.StringIO()
                with redirect_stderr(err):
                    self.assertEqual(gen.main(["--check"]), 1)
                self.assertIn("differs", err.getvalue())
                self.assertEqual(self.md.read_bytes(), stale)

    def test_repeated_outputs_and_json_round_trip(self):
        args = ["--output-md", str(self.md), "--output-json", str(self.json)]
        self.assertEqual(gen.main(args), 0)
        first = self.md.read_bytes(), self.json.read_bytes()
        self.assertEqual(first[0], gen.DOCUMENT.read_bytes())
        report = json.loads(first[1])
        self.assertEqual(report, gen.build_report())
        self.assertEqual(gen.markdown(report).encode("utf-8"), first[0])
        self.assertEqual(gen.main(args), 0)
        self.assertEqual(first, (self.md.read_bytes(), self.json.read_bytes()))
        self.assertEqual(gen.main(["--check", *args]), 0)
        self.json.write_bytes(b"{}")
        with redirect_stderr(io.StringIO()):
            self.assertEqual(gen.main(["--check", *args]), 1)
        self.assertEqual(self.json.read_bytes(), b"{}")

    def test_output_collision_preserves_existing_file(self):
        self.md.write_bytes(b"original")
        with redirect_stderr(io.StringIO()), self.assertRaises(SystemExit) as caught:
            gen.main(["--output-json", str(self.md), "--output-md", str(self.md)])
        self.assertEqual(caught.exception.code, 2)
        self.assertEqual(self.md.read_bytes(), b"original")


if __name__ == "__main__":
    unittest.main()
