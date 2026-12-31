"""Check workflow YAML, command hygiene, and direct verifier isolation on both forks."""

from __future__ import annotations

import posixpath
import re
import shlex
import unittest
from collections.abc import Iterator
from dataclasses import dataclass
from pathlib import Path

import tomllib
import yaml

ROOT = Path(__file__).resolve().parents[2]
WORKFLOWS_DIR = ROOT / ".github" / "workflows"
QUORUM_WORKFLOW = WORKFLOWS_DIR / "quorum.yml"

DIRECT_SUITES = (
    "direct-slh",
    "direct-leansphincs",
    "direct-falcon512",
    "direct-mldsa65",
    "direct-lean-xmss",
)
DIRECT_PATHS = {f"quorum/examples/{suite}": suite for suite in DIRECT_SUITES}
FORKS = {"prague", "osaka"}

INTERNAL_ID_RE = re.compile(r"\b[DF]-[0-9]+\b")
LOCAL_PATH_RE = re.compile(r"(?:/Users[/]|C:\\Users\\)")
EMAIL_RE = re.compile(r"\b[\w.%+-]+@[\w.-]+\.[A-Za-z]{2,}\b")
SECRET_TOKEN_RE = re.compile(
    r"(?:"
    r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----"
    r"|\bgh[pousr]_[A-Za-z0-9]{20,}\b"
    r"|\bgithub_pat_[A-Za-z0-9_]{20,}\b"
    r"|\bAKIA[0-9A-Z]{16}\b"
    r"|\bsk-[A-Za-z0-9]{20,}\b"
    r"|\bxox[baprs]-[A-Za-z0-9-]{10,}\b"
    r"|\bsecrets\.[A-Za-z_][A-Za-z0-9_]*\b"
    r")"
)
SECRET_ASSIGN_RE = re.compile(
    r"\b(?:password|passwd|secret|api_?key|private_?key|access_?token)\s*[:=]\s*['\"]?([^\s'\"$#]+)",
    re.IGNORECASE,
)


class WorkflowLoader(yaml.BaseLoader):
    """Keep scalar text, including the GitHub Actions key 'on'."""

    def construct_mapping(self, node):
        mapping = {}
        for key_node, value_node in node.value:
            key = self.construct_object(key_node)
            if key in mapping:
                raise yaml.YAMLError(f"duplicate mapping key on line {key_node.start_mark.line + 1}")
            mapping[key] = self.construct_object(value_node)
        return mapping


@dataclass(frozen=True)
class RunStep:
    location: str
    script: str
    env: dict[str, str]
    working_directory: str
    enabled: bool


def load_workflow(text: str) -> dict:
    workflow = yaml.load(text, Loader=WorkflowLoader)
    if not isinstance(workflow, dict) or not {"name", "on", "jobs"} <= workflow.keys():
        raise ValueError("workflow requires name, on, and jobs")
    if not isinstance(workflow["jobs"], dict) or not workflow["jobs"]:
        raise ValueError("workflow jobs must be a nonempty mapping")
    return workflow


def enabled(mapping: dict) -> bool:
    condition = mapping.get("if", "").removeprefix("${{").removesuffix("}}")
    return condition.strip().lower() != "false"


def run_steps(workflow: dict) -> Iterator[RunStep]:
    for job_id, job in workflow["jobs"].items():
        job_env = {**workflow.get("env", {}), **job.get("env", {})}
        defaults = {
            **workflow.get("defaults", {}).get("run", {}),
            **job.get("defaults", {}).get("run", {}),
        }
        for index, step in enumerate(job.get("steps", []), 1):
            if "run" in step:
                yield RunStep(
                    location=f"{job_id} step {index}",
                    script=step["run"],
                    env={**job_env, **step.get("env", {})},
                    working_directory=step.get("working-directory", defaults.get("working-directory", ".")),
                    enabled=enabled(job) and enabled(step),
                )


def direct_commands(step: RunStep) -> Iterator[tuple[list[str], dict[str, str]]]:
    """Read the simple shell commands used by the direct verifier steps."""
    env = dict(step.env)
    for line in step.script.replace("\\\n", "").splitlines():
        lexer = shlex.shlex(line, posix=True, punctuation_chars=True)
        lexer.whitespace_split = True
        words = list(lexer)
        exported = words[:1] == ["export"]
        if exported:
            words = words[1:]
        command_env = {}
        while words and re.match(r"[A-Za-z_]\w*=", words[0]):
            key, value = words.pop(0).split("=", 1)
            command_env[key] = value
        if not words:
            env.update(command_env)
            continue
        if exported or words[:2] != ["forge", "test"] or any(
            word and set(word) <= set("();<>|&") for word in words[2:]
        ):
            raise ValueError("expected a simple forge test command in direct verifier step")
        yield words[2:], {**env, **command_env}


def option_value(args: list[str], *names: str) -> str:
    value = ""
    for index, arg in enumerate(args):
        name, sep, attached = arg.partition("=")
        if name in names:
            if not sep and index + 1 == len(args):
                raise ValueError(f"{name} requires a value")
            value = attached if sep else args[index + 1]
    return value


def direct_suite(args: list[str], env: dict[str, str], working_directory: str) -> str | None:
    selection = env.get("FOUNDRY_TEST") or option_value(args, "--root") or "."
    directory = posixpath.normpath(posixpath.join(working_directory, selection))
    if directory in DIRECT_PATHS:
        return DIRECT_PATHS[directory]
    match_path = posixpath.normpath(option_value(args, "--match-path", "--mp"))
    return next((suite for path, suite in DIRECT_PATHS.items() if match_path.startswith(path + "/")), None)


def evm_version(args: list[str], env: dict[str, str], working_directory: str) -> str:
    override = option_value(args, "--evm-version") or env.get("FOUNDRY_EVM_VERSION")
    if override:
        return override
    forge_root = option_value(args, "--root") or "."
    config = env.get("FOUNDRY_CONFIG") or posixpath.join(forge_root, "foundry.toml")
    path = (ROOT / working_directory / config).resolve()
    if not path.is_relative_to(ROOT) or not re.fullmatch(r"foundry[\w.-]*\.toml", path.name):
        raise ValueError("direct verifier must use a repository Foundry config")
    with path.open("rb") as file:
        profiles = tomllib.load(file).get("profile", {})
    profile = env.get("FOUNDRY_PROFILE", "default")
    return profiles.get(profile, {}).get("evm_version") or profiles.get("default", {}).get("evm_version", "")


def check_direct_isolate_parity(text: str) -> list[str]:
    errors = []
    seen = set()
    for step in run_steps(load_workflow(text)):
        if not step.enabled or "forge" not in step.script:
            continue
        scope = (step.working_directory, step.env.get("FOUNDRY_TEST", ""), step.script)
        if not any(path in value for path in DIRECT_PATHS for value in scope):
            continue
        try:
            for args, env in direct_commands(step):
                if "--" in args:
                    args = args[:args.index("--")]
                suite = direct_suite(args, env, step.working_directory)
                if suite is None:
                    continue
                fork = evm_version(args, env, step.working_directory)
                if fork not in FORKS:
                    errors.append(f"{suite}: expected Prague or Osaka EVM version")
                elif {"--help", "-h", "--list", "-l"}.intersection(args):
                    errors.append(f"{suite} ({fork}): forge test must run the suite")
                else:
                    seen.add((suite, fork))
                    if "--isolate" not in args:
                        errors.append(f"{suite} ({fork}): missing --isolate")
        except OSError:
            errors.append(f"{step.location}: could not read the Foundry config")
        except ValueError as error:
            errors.append(f"{step.location}: {error}")
    for suite in DIRECT_SUITES:
        for fork in sorted(FORKS):
            if (suite, fork) not in seen:
                errors.append(f"{suite} ({fork}): missing forge test run")
    return errors


def check_command_hygiene(text: str) -> list[str]:
    patterns = (
        (LOCAL_PATH_RE, "local user path"),
        (INTERNAL_ID_RE, "internal ID"),
        (EMAIL_RE, "email address"),
        (SECRET_TOKEN_RE, "secret or token pattern"),
        (SECRET_ASSIGN_RE, "hardcoded secret assignment"),
    )
    return [
        f"{step.location}: {label}"
        for step in run_steps(load_workflow(text))
        for pattern, label in patterns
        if pattern.search(step.script)
    ]


XMSS_WORKFLOW = """\
name: Sample
on: push
jobs:
  solidity:
    runs-on: ubuntu-latest
    steps:
      - working-directory: quorum/examples/direct-lean-xmss
        run: FOUNDRY_CONFIG=../../foundry.direct-lean-xmss.toml forge test --root . --offline --isolate -vv
      - working-directory: quorum/examples/direct-lean-xmss
        run: FOUNDRY_CONFIG=../../foundry.direct-lean-xmss.toml FOUNDRY_PROFILE=osaka forge test --root . --offline --isolate -vv
"""


class WorkflowHygieneTests(unittest.TestCase):
    def test_all_workflows_parse_and_pass_command_hygiene(self) -> None:
        workflows = sorted([*WORKFLOWS_DIR.glob("*.yml"), *WORKFLOWS_DIR.glob("*.yaml")])
        self.assertIn(QUORUM_WORKFLOW, workflows)
        for path in workflows:
            with self.subTest(workflow=path.name):
                self.assertEqual(check_command_hygiene(path.read_text(encoding="utf-8")), [])

    def test_all_direct_suites_run_with_isolate_on_both_forks(self) -> None:
        self.assertEqual(check_direct_isolate_parity(QUORUM_WORKFLOW.read_text(encoding="utf-8")), [])

    def test_rejects_malformed_and_duplicate_yaml(self) -> None:
        for jobs in ("  sample: [\n", "  sample:\n    steps: []\n    steps: []\n"):
            with self.subTest(jobs=jobs), self.assertRaises(yaml.YAMLError):
                load_workflow(f"name: Sample\non: push\njobs:\n{jobs}")

    def test_additional_direct_run_in_flow_yaml_requires_isolate(self) -> None:
        extra_step = (
            "      - {working-directory: quorum/examples/direct-lean-xmss, "
            "run: 'FOUNDRY_CONFIG=../../foundry.direct-lean-xmss.toml forge test --root . --offline -vv'}\n"
        )
        self.assertIn(
            "direct-lean-xmss (prague): missing --isolate",
            check_direct_isolate_parity(XMSS_WORKFLOW + extra_step),
        )

    def test_direct_parity_uses_effective_evm_version(self) -> None:
        workflow = XMSS_WORKFLOW.replace(
            "FOUNDRY_PROFILE=osaka forge test", "FOUNDRY_PROFILE=osaka forge test --evm-version=prague",
        )
        self.assertIn(
            "direct-lean-xmss (osaka): missing forge test run",
            check_direct_isolate_parity(workflow),
        )

    def test_nonexecuting_shell_text_cannot_supply_a_direct_run(self) -> None:
        command = "FOUNDRY_CONFIG=../../foundry.direct-lean-xmss.toml forge test --root . --offline --isolate -vv"
        for script in (
            f"|\n          cat <<'END'\n          {command}\n          END",
            f"|\n          # {command}",
        ):
            with self.subTest(script=script):
                workflow = XMSS_WORKFLOW.replace(f"run: {command}", f"run: {script}", 1)
                self.assertIn(
                    "direct-lean-xmss (prague): missing forge test run",
                    check_direct_isolate_parity(workflow),
                )

    def test_isolate_after_end_of_options_does_not_count(self) -> None:
        workflow = XMSS_WORKFLOW.replace("--isolate", "-- --isolate", 1)
        self.assertIn("direct-lean-xmss (prague): missing --isolate", check_direct_isolate_parity(workflow))

    def test_workflow_command_hygiene_catches_violations(self) -> None:
        values = (
            ("/" + "Users" + "/sample", "local user path"),
            ("D" + "-42", "internal ID"),
            ("sample" + "@" + "example.invalid", "email address"),
            ("${{ secrets.SAMPLE }}", "secret or token pattern"),
            ("password=sample", "hardcoded secret assignment"),
        )
        for value, label in values:
            with self.subTest(label=label):
                workflow = XMSS_WORKFLOW + f"      - {{run: 'echo {value}'}}\n"
                self.assertEqual(check_command_hygiene(workflow), [f"solidity step 3: {label}"])


if __name__ == "__main__":
    unittest.main()
