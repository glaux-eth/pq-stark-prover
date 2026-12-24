"""Exercise the v0.9.0 scheme matrix gate on synthetic six-scheme trees."""

import contextlib
import io
import tempfile
import unittest
from dataclasses import replace
from pathlib import Path

import check_v090_scheme_matrix as checker

SLH, LEAN, FALCON, MLDSA, CALENDAR, XMSS = (scheme.slug for scheme in checker.SCHEMES)
BY_SLUG = {scheme.slug: scheme for scheme in checker.SCHEMES}
TEST_CONTRACT = "contract T { function test_ok() public {} }\n"


def forge_step(path: str) -> str:
    if path.startswith("quorum/contracts/test/"):
        return "      - run: FOUNDRY_CONFIG=quorum/foundry.toml forge test --offline -vv\n"
    directory = path.rsplit("/", 1)[0]
    return (
        "      - run: |\n"
        f"          FOUNDRY_CONFIG=quorum/foundry.toml FOUNDRY_TEST={directory} \\\n"
        f"            forge test --offline --match-path '{directory}/*.t.sol' -vv\n"
    )


def cargo_step(scheme: checker.Scheme) -> str:
    crate = Path(scheme.hints["l0_crate"]).parent
    if crate.parts[0] == "crates":
        return f"      - run: cargo test --release -p {crate.name}\n"
    return f"      - run: cargo test --release --manifest-path {crate.parts[0]}/Cargo.toml -p {crate.name}\n"


class SchemeMatrixChecks(unittest.TestCase):
    def setUp(self) -> None:
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        (self.root / "quorum").mkdir()

    def write(self, path: str, text: str) -> None:
        target = self.root / path
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(text, encoding="utf-8")

    def build(self) -> None:
        for scheme in checker.SCHEMES:
            hints = scheme.hints
            words = " ".join(scheme.flags).upper()
            crate = hints["l0_crate"].rsplit("/", 1)[0]
            self.write(hints["l0_crate"], f'[package]\nname = "{Path(crate).name}"\n')
            self.write(f"{crate}/src/lib.rs", f"pub const SCHEME_ID: u8 = {scheme.scheme_id};\n")
            self.write(hints["direct_verifier"], f"// {words}\ncontract Direct {{}}\n")
            self.write(hints["direct_fixture"], "fixture")
            self.write(hints["l2_verifier"], "contract Verifier {}\n")
            self.write(hints["l2_adapter"], f"// {words}\ncontract Adapter is IQuorumVerifier {{}}\n")
            self.program(scheme.slug, f'keccak256("test.{scheme.slug}")')
            self.write(hints["l2_fixture"], "fixture")
            self.write(hints["direct_test"], TEST_CONTRACT)
            self.write(hints["l2_test"], TEST_CONTRACT)
            self.workflow(
                scheme.slug,
                cargo_step(scheme) + forge_step(hints["direct_test"]) + forge_step(hints["l2_test"]),
            )
        self.write(
            checker.DOC,
            f"| `{CALENDAR}` | experimental |\n| `{XMSS}` | stateful |\n",
        )

    def program(self, slug: str, expression: str) -> None:
        scheme = BY_SLUG[slug]
        hints = scheme.hints
        words = " ".join(scheme.flags).upper()
        if hints["program_id"] == hints["l2_verifier"]:
            self.write(
                hints["l2_verifier"],
                f"contract Verifier {{ bytes32 constant PROGRAM_ID = {expression}; }}\n",
            )
            self.write(
                hints["l2_adapter"],
                f"// {words}\ncontract Adapter is IQuorumVerifier {{ bytes32 constant PROGRAM_ID = {expression}; }}\n",
            )
        else:
            self.write(
                hints["program_id"],
                f"contract Wire {{ bytes32 constant PROGRAM_ID = {expression}; }}\n",
            )

    def workflow(self, slug: str, steps: str) -> None:
        self.write(f".github/workflows/{slug}.yml", f"on: [push]\njobs:\n  gate:\n    steps:\n{steps}")

    def remove(self, path: str) -> None:
        (self.root / path).unlink()

    def evaluate(self) -> checker.Report:
        return checker.evaluate(self.root)

    def run_main(self, mode: str, schemes=checker.SCHEMES) -> tuple[int, str]:
        output = io.StringIO()
        with contextlib.redirect_stdout(output), contextlib.redirect_stderr(output):
            status = checker.main(["--root", str(self.root), "--mode", mode], schemes)
        return status, output.getvalue()

    def assert_gap(self, slug: str, *components: str) -> None:
        report = self.evaluate()
        self.assertEqual(report.missing(), {(slug, component) for component in components})
        self.assertEqual(report.errors, [])
        self.assertEqual(self.run_main("strict")[0], 1)

    def assert_error(self, fragment: str) -> None:
        report = self.evaluate()
        self.assertTrue(any(fragment in error for error in report.errors), report.errors)
        self.assertEqual(self.run_main("strict")[0], 1)

    def test_complete_six_scheme_tree_passes(self) -> None:
        self.build()
        report = self.evaluate()
        self.assertEqual(report.missing(), set())
        self.assertEqual(report.errors, [])
        status, output = self.run_main("strict")
        self.assertEqual(status, 0, output)
        self.assertIn("PASS: 6/6", output)

    def test_slh_dsa_missing_adapter(self) -> None:
        self.build()
        self.remove(BY_SLUG[SLH].hints["l2_adapter"])
        self.assert_gap(SLH, "l2_adapter")

    def test_leansphincs_missing_l2_verifier(self) -> None:
        self.build()
        self.remove(BY_SLUG[LEAN].hints["l2_verifier"])
        self.assert_gap(LEAN, "l2_verifier")

    def test_falcon_missing_direct_fixture(self) -> None:
        self.build()
        self.remove(BY_SLUG[FALCON].hints["direct_fixture"])
        self.assert_gap(FALCON, "direct_fixture")

    def test_ml_dsa_missing_l0_crate(self) -> None:
        self.build()
        self.remove(BY_SLUG[MLDSA].hints["l0_crate"])
        self.assert_gap(MLDSA, "l0_crate", "ci_l0")

    def test_calendar_shrincs_missing_direct_verifier(self) -> None:
        self.build()
        self.remove(BY_SLUG[CALENDAR].hints["direct_verifier"])
        self.assert_gap(CALENDAR, "direct_verifier", "disclosure")

    def test_lean_xmss_missing_direct_verifier_keeps_disclosure_when_present_contracts_disclose(self) -> None:
        self.build()
        self.remove(BY_SLUG[XMSS].hints["direct_verifier"])
        self.write(BY_SLUG[XMSS].hints["l2_verifier"], "// STATEFUL\ncontract Verifier {}\n")
        self.assert_gap(XMSS, "direct_verifier")
        # Dropping STATEFUL from the L2 verifier must fail disclosure when no direct verifier exists.
        self.write(BY_SLUG[XMSS].hints["l2_verifier"], "contract Verifier {}\n")
        self.assert_gap(XMSS, "direct_verifier", "disclosure")
        # Adding a direct verifier without STATEFUL must also fail disclosure.
        self.write(BY_SLUG[XMSS].hints["l2_verifier"], "// STATEFUL\ncontract Verifier {}\n")
        self.write(BY_SLUG[XMSS].hints["direct_verifier"], "contract Direct {}\n")
        self.assert_gap(XMSS, "disclosure")

    def test_lean_xmss_missing_l2_fixture(self) -> None:
        self.build()
        self.remove(BY_SLUG[XMSS].hints["l2_fixture"])
        self.assert_gap(XMSS, "l2_fixture")

    def test_every_file_component_of_every_scheme_is_required(self) -> None:
        self.build()
        for scheme in checker.SCHEMES:
            for component in checker.FILE_COMPONENTS:
                with self.subTest(scheme=scheme.slug, component=component):
                    path = self.root / scheme.hints[component]
                    saved = path.read_bytes()
                    path.unlink()
                    self.assertIn((scheme.slug, component), self.evaluate().missing())
                    path.write_bytes(saved)

    def test_stub_files_do_not_count(self) -> None:
        self.build()
        hints = BY_SLUG[FALCON].hints
        self.write(hints["direct_fixture"], "")
        self.write(hints["direct_verifier"], "// contract Later {}\ninterface IDirect {}\n")
        self.write(hints["l2_adapter"], "contract Adapter {}\n")
        self.assert_gap(FALCON, "direct_fixture", "direct_verifier", "l2_adapter")

    def test_removed_workflow_unwires_one_scheme(self) -> None:
        self.build()
        self.remove(f".github/workflows/{FALCON}.yml")
        self.assert_gap(FALCON, "ci_l0", "ci_direct", "ci_l2")

    def test_comments_builds_and_echoes_are_not_ci(self) -> None:
        self.build()
        test_dir = BY_SLUG[FALCON].hints["direct_test"].rsplit("/", 1)[0]
        self.workflow(
            FALCON,
            "      # - run: cargo test -p falcon-512-air\n"
            "      - run: |\n"
            "          # cargo test -p falcon-512-air\n"
            "          cargo build -p falcon-512-air\n"
            "          cargo test -p falcon-512-air --no-run\n"
            '          echo "cargo test -p falcon-512-air"\n'
            f"          FOUNDRY_CONFIG=quorum/foundry.toml FOUNDRY_TEST={test_dir} forge build\n",
        )
        self.assert_gap(FALCON, "ci_l0", "ci_direct", "ci_l2")

    def test_exported_and_shell_variables_wire_ci(self) -> None:
        self.build()
        test_dir = BY_SLUG[FALCON].hints["direct_test"].rsplit("/", 1)[0]
        self.workflow(
            FALCON,
            "      - run: |\n"
            f"          export FOUNDRY_CONFIG=quorum/foundry.toml FOUNDRY_TEST={test_dir}\n"
            "          forge test --offline\n"
            "          m=crates/falcon-512-air/Cargo.toml\n"
            '          cargo test --manifest-path "$m" --release\n',
        )
        self.assert_gap(FALCON, "ci_l2")

    def test_step_env_map_and_local_working_directory_wire_ci(self) -> None:
        self.build()
        l2_dir = BY_SLUG[FALCON].hints["l2_test"].rsplit("/", 1)[0]
        self.workflow(
            FALCON,
            cargo_step(BY_SLUG[FALCON])
            + forge_step(BY_SLUG[FALCON].hints["direct_test"])
            + "      - name: Verify Falcon L2 via step env\n"
            "        env:\n"
            "          FOUNDRY_CONFIG: quorum/foundry.toml\n"
            f"          FOUNDRY_TEST: {l2_dir}\n"
            "        run: |\n"
            "          forge test --offline --isolate -vv\n",
        )
        self.write(
            "quorum/examples/direct-calendar-shrincs/foundry.toml",
            '[profile.default]\ntest = "test"\n',
        )
        self.workflow(
            CALENDAR,
            cargo_step(BY_SLUG[CALENDAR])
            + "      - name: Test direct Calendar-SHRINCS in local dir\n"
            "        working-directory: quorum/examples/direct-calendar-shrincs\n"
            "        run: forge test --root . --offline -vv\n"
            + forge_step(BY_SLUG[CALENDAR].hints["l2_test"]),
        )
        self.assertEqual(self.evaluate().missing(), set())

    def test_mixed_case_table_rows_satisfy_disclosure_without_cross_row_leaks(self) -> None:
        self.build()
        self.write(
            checker.DOC,
            "| **`Calendar-SHRINCS` Fast (`0x01`)** *(EXPERIMENTAL)* | **EXPERIMENTAL / PROTOTYPE** |\n"
            "| **`leanXMSS`** | **STATEFUL** hash-based |\n",
        )
        self.assertEqual(self.evaluate().missing(), set())
        # Mentioning Calendar-SHRINCS in another scheme's row must not satisfy disclosure.
        self.write(
            checker.DOC,
            "| **`leanSPHINCS-160`** | fallback for Calendar-SHRINCS experimental |\n"
            "| **`leanXMSS`** | stateful |\n",
        )
        self.assert_gap(CALENDAR, "disclosure")

    def test_suite_imported_by_default_tests_is_wired(self) -> None:
        self.build()
        hints = BY_SLUG[FALCON].hints
        self.workflow(FALCON, cargo_step(BY_SLUG[FALCON]) + forge_step(hints["direct_test"]))
        self.write(
            "quorum/contracts/test/Imported.t.sol",
            f'import {{T}} from "../../{hints["l2_test"].removeprefix("quorum/")}";\n',
        )
        self.assertEqual(self.evaluate().missing(), set())

    def test_scheme_id_collision_is_rejected(self) -> None:
        self.build()
        self.write("crates/falcon-512-air/src/lib.rs", "pub const SCHEME_ID: u8 = 0x04;\n")
        self.assert_error(f"SCHEME_ID collision: 0x04 is declared by {FALCON}, {MLDSA}")
        self.assert_error("registry assigns 0x03")

    def test_suffixed_scheme_id_belongs_to_the_named_scheme(self) -> None:
        self.build()
        self.write("crates/falcon-512-air/src/ids.rs", "pub const SCHEME_ID_SLH_DSA: u8 = 1;\n")
        self.assertEqual(self.evaluate().errors, [])

    def test_ids_in_comments_and_tests_are_ignored_and_legacy_ids_are_noted(self) -> None:
        self.build()
        self.write("crates/falcon-512-air/src/doc.rs", "// pub const SCHEME_ID: u8 = 1;\n")
        self.write("crates/falcon-512-air/tests/wrong.rs", "pub const SCHEME_ID: u8 = 1;\n")
        self.write("contracts/src/Legacy.sol", "contract L { uint256 constant SCHEME_ID = 3; }\n")
        report = self.evaluate()
        self.assertEqual(report.errors, [])
        self.assertTrue(any(f"overlaps 0x03 {FALCON}" in note for note in report.notes), report.notes)

    def test_program_id_domain_collision_is_rejected(self) -> None:
        self.build()
        self.program(MLDSA, f'keccak256("test.{FALCON}")')
        self.assert_error("PROGRAM_ID collision")

    def test_program_id_hex_and_domain_collision_is_rejected(self) -> None:
        self.build()
        digest = checker.keccak256(f"test.{SLH}".encode()).hex()
        self.program(FALCON, f"0x{digest}")
        self.assert_error("PROGRAM_ID collision")

    def test_reserved_program_id_is_rejected(self) -> None:
        self.build()
        self.program(FALCON, 'keccak256("glaux.quorum.stark.zk.v1.fp4.single-l2")')
        self.assert_error(f"{FALCON} reuses 'glaux.quorum.stark.zk.v1.fp4.single-l2'")

    def test_all_six_schemes_have_disjoint_reserved_program_ids(self) -> None:
        by_owner: dict[str, set[bytes]] = {}
        seen_digests: dict[bytes, tuple[str, str]] = {}
        for domain, owner in checker.RESERVED_PROGRAMS.items():
            digest = checker.keccak256(domain.encode())
            self.assertNotIn(
                digest, seen_digests,
                f"reserved program ID collision: {domain} ({owner}) vs {seen_digests.get(digest)}",
            )
            seen_digests[digest] = (domain, owner)
            by_owner.setdefault(owner, set()).add(digest)

        scheme_slugs = [scheme.slug for scheme in checker.SCHEMES]
        for slug in scheme_slugs:
            with self.subTest(scheme=slug):
                self.assertTrue(by_owner.get(slug), f"{slug} has no reserved program ID")
        for index, left in enumerate(scheme_slugs):
            for right in scheme_slugs[index + 1:]:
                with self.subTest(pair=(left, right)):
                    self.assertEqual(by_owner[left] & by_owner[right], set())

        self.build()
        cross_cases = (
            (SLH, LEAN, "glaux.leansphincs.stark.l2.v1"),
            (FALCON, LEAN, "glaux.quorum.stark.leansphincs.v1"),
            (MLDSA, FALCON, "glaux.quorum.falcon512.l2.v1"),
            (FALCON, MLDSA, "glaux.mldsa65.stark.l2.v1"),
            (XMSS, CALENDAR, "glaux.quorum.calendar-shrincs.l2.v1"),
            (CALENDAR, XMSS, "glaux.quorum.leanxmss.l2.v1"),
        )
        for intruder, owner, domain in cross_cases:
            with self.subTest(intruder=intruder, owner=owner, domain=domain):
                self.program(intruder, f'keccak256("{domain}")')
                self.assert_error(f"{intruder} reuses '{domain}' of {owner}")
                self.program(intruder, f'keccak256("test.{intruder}")')

    def test_keccak256_known_answers(self) -> None:
        self.assertEqual(
            checker.keccak256(b"").hex(),
            "c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470",
        )
        self.assertEqual(
            checker.keccak256(b"glaux.quorum.stark.zk.v1").hex(),
            "bbbd2665219018f248fb1c9f4dada14c3af0b44de983362fd56beb883735ed56",
        )

    def test_registry_covers_ids_and_required_flags(self) -> None:
        self.assertEqual([s.scheme_id for s in checker.SCHEMES], [1, 2, 3, 4, 5, 6])
        self.assertIn("experimental", BY_SLUG[CALENDAR].flags)
        self.assertIn("stateful", BY_SLUG[XMSS].flags)
        self.assertEqual(checker.registry_errors(checker.SCHEMES), [])

    def test_dropping_a_required_flag_fails(self) -> None:
        self.build()
        for slug in (CALENDAR, XMSS):
            with self.subTest(slug=slug):
                schemes = tuple(replace(s, flags=()) if s.slug == slug else s for s in checker.SCHEMES)
                status, output = self.run_main("strict", schemes)
                self.assertEqual(status, 1)
                self.assertIn(f"{slug} must carry", output)

    def test_flags_must_be_disclosed_in_docs_and_contracts(self) -> None:
        self.build()
        self.write(checker.DOC, f"| `{CALENDAR}` | hybrid |\n| `{XMSS}` | stateful |\n")
        self.assert_gap(CALENDAR, "disclosure")
        self.build()
        self.write(BY_SLUG[XMSS].hints["l2_adapter"], "contract Adapter is IQuorumVerifier {}\n")
        self.assert_gap(XMSS, "disclosure")

    def test_report_mode_exits_zero_and_strict_mode_fails(self) -> None:
        status, output = self.run_main("report")
        self.assertEqual(status, 0)
        self.assertIn("FAIL: 0/6", output)
        self.assertEqual(self.run_main("strict")[0], 1)
        self.build()
        self.program(MLDSA, f'keccak256("test.{FALCON}")')
        status, output = self.run_main("report")
        self.assertEqual(status, 0)
        self.assertIn("PROGRAM_ID collision", output)
        self.assertEqual(self.run_main("strict")[0], 1)

    def test_wrong_root_is_a_usage_error(self) -> None:
        (self.root / "quorum").rmdir()
        self.assertEqual(self.run_main("report")[0], 2)

    def test_live_slh_dsa_lane_is_complete_in_this_checkout(self) -> None:
        root = Path(__file__).resolve().parents[2]
        if not (root / "quorum" / "Cargo.toml").is_file():
            self.skipTest("not running inside the repository")
        report = checker.evaluate(root)
        self.assertEqual({key for key in report.missing() if key[0] == SLH}, set())
        self.assertEqual(report.errors, [])

    def test_direct_falcon_ci_can_read_known_answer_fixtures_on_both_forks(self) -> None:
        root = Path(__file__).resolve().parents[2]
        workflow = (root / ".github/workflows/quorum.yml").read_text(encoding="utf-8")
        project = "quorum/examples/direct-falcon512"
        bench = (root / project / "DirectFalcon512Bench.t.sol").read_text(encoding="utf-8")
        fixture_dir = bench.split('constant VECTORS = "', 1)[1].split('"', 1)[0].rstrip("/")
        for fixture in ("pk.txt", "round3.txt", "norm.txt"):
            self.assertTrue((root / fixture_dir / fixture).is_file())
        grant = f'{{ access = "read", path = "./{fixture_dir}" }},'

        def settings(path: str) -> list[str]:
            lines = (root / path).read_text(encoding="utf-8").splitlines()
            return [line for line in lines if line.strip() != grant and not line.startswith("#")]

        tree = checker.Tree(root)
        suite = f"{project}/DirectFalcon512Bench.t.sol"
        configs, forks = set(), set()
        for run, step_env, working_dir in checker.workflow_steps(workflow):
            for argv, env in checker.shell_commands(run, step_env):
                if argv[:2] != ["forge", "test"] or env.get("FOUNDRY_TEST") != project:
                    continue
                self.assertIn("--isolate", argv)
                # The scheme matrix gate must still count this command as a quorum run.
                self.assertIn(suite, checker.forge_tests(tree, argv, env, working_dir))
                configs.add(env.get("FOUNDRY_CONFIG"))
                forks.add(env.get("FOUNDRY_PROFILE", "prague"))
        self.assertEqual(forks, {"prague", "osaka"})
        self.assertEqual(len(configs), 1)
        config = configs.pop()
        self.assertIsNotNone(config)
        # The grant must sit in the config file, and every other setting must match the shared profile.
        text = (root / config).read_text(encoding="utf-8")
        permissions = text.split("fs_permissions = [", 1)[1].split("]", 1)[0]
        self.assertIn(grant, [line.strip() for line in permissions.splitlines()])
        self.assertEqual(settings(config), settings("quorum/foundry.toml"))
        readme = (root / project / "README.md").read_text(encoding="utf-8")
        self.assertEqual(readme.count(f"FOUNDRY_CONFIG={config} "), 2)
        # Foundry does not read this variable, so neither the workflow nor the README may rely on it.
        for text in (workflow, readme):
            self.assertNotIn("FOUNDRY_FS_PERMISSIONS", text)


if __name__ == "__main__":
    unittest.main()
