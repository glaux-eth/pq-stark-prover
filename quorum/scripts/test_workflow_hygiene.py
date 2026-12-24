"""Zero-dependency hygiene and --isolate parity tests for GitHub Actions workflows."""

from __future__ import annotations

import re
import shlex
import unittest
from dataclasses import dataclass
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
WORKFLOWS_DIR = ROOT / ".github" / "workflows"
QUORUM_WORKFLOW = WORKFLOWS_DIR / "quorum.yml"

DIRECT_SUITES = (
    "direct-slh",
    "direct-leansphincs",
    "direct-falcon512",
    "direct-mldsa65",
    "direct-calendar-shrincs",
    "direct-lean-xmss",
)

INTERNAL_ID_RE = re.compile(r"\b[DF]-[0-9]+\b")
LOCAL_PATH_RE = re.compile(r"(?:/Users/|C:\\Users\\)")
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


@dataclass(frozen=True)
class RunStep:
    script: str
    env: dict[str, str]
    working_directory: str


def _unquote_yaml_scalar(raw: str) -> str:
    value = raw.strip()
    if len(value) >= 2 and value[0] == value[-1] and value[0] in ("'", '"'):
        return value[1:-1]
    return re.sub(r"\s+#.*$", "", value).strip()


def _check_balanced_quotes(line: str, line_no: int) -> list[str]:
    in_single = False
    in_double = False
    escaped = False
    for ch in line:
        if escaped:
            escaped = False
            continue
        if in_double and ch == "\\":
            escaped = True
            continue
        if ch == "'" and not in_double:
            in_single = not in_single
        elif ch == '"' and not in_single:
            in_double = not in_double
        elif ch == "#" and not in_single and not in_double:
            break
    if in_single or in_double:
        return [f"line {line_no}: unbalanced quotes"]
    return []


def validate_workflow_structure(text: str, require_quorum_keys: bool = False) -> list[str]:
    errors: list[str] = []
    top_level_keys: set[str] = set()
    block_scalar_indent: int | None = None

    for line_no, line in enumerate(text.splitlines(), start=1):
        if "\t" in line[: len(line) - len(line.lstrip())]:
            errors.append(f"line {line_no}: tab character used for indentation")
        if not line.strip():
            continue
        indent = len(line) - len(line.lstrip())
        if block_scalar_indent is not None:
            if indent > block_scalar_indent:
                continue
            block_scalar_indent = None
        stripped = line.lstrip()
        if stripped.startswith("#"):
            continue
        errors.extend(_check_balanced_quotes(line, line_no))
        if indent == 0:
            key_match = re.match(r"^([A-Za-z0-9_-]+|\"[^\"]+\"|'[^']+'):(?:\s|$)", line)
            if not key_match:
                errors.append(f"line {line_no}: invalid top-level mapping entry: {line!r}")
            else:
                top_level_keys.add(key_match.group(1).strip("'\""))
        if re.search(r":\s*[|>][+-]?\d*(\s+#.*)?$", line):
            block_scalar_indent = indent

    if require_quorum_keys:
        for required in ("name", "on", "jobs"):
            if required not in top_level_keys:
                errors.append(f"missing required top-level key: {required}")
    return errors


def parse_run_steps(text: str) -> list[RunStep]:
    steps: list[RunStep] = []
    lines = text.splitlines()
    index = 0
    while index < len(lines):
        item = re.match(r"^(\s*)-\s+(.*)$", lines[index])
        if not item:
            index += 1
            continue
        dash_indent = len(item.group(1))
        prop_indent = dash_indent + 2
        step_lines: list[tuple[int, str]] = [(prop_indent, item.group(2))]
        index += 1
        while index < len(lines):
            raw = lines[index]
            if raw.strip():
                lead = len(raw) - len(raw.lstrip())
                if lead <= dash_indent:
                    break
                step_lines.append((lead, raw[lead:]))
            else:
                step_lines.append((prop_indent + 1, ""))
            index += 1

        script: str | None = None
        step_env: dict[str, str] = {}
        working_dir = ""
        cursor = 0
        while cursor < len(step_lines):
            indent, content = step_lines[cursor]
            cursor += 1
            if indent != prop_indent or not content or content.startswith("#"):
                continue
            wd_match = re.match(r"^working-directory:\s*(.*)$", content)
            if wd_match:
                working_dir = _unquote_yaml_scalar(wd_match.group(1))
                continue
            if re.match(r"^env:\s*(#.*)?$", content):
                while cursor < len(step_lines):
                    sub_indent, sub_content = step_lines[cursor]
                    if sub_content and sub_indent <= prop_indent:
                        break
                    cursor += 1
                    pair = re.match(r"^([A-Za-z_][A-Za-z0-9_]*):\s*(.*)$", sub_content)
                    if pair:
                        step_env[pair.group(1)] = _unquote_yaml_scalar(pair.group(2))
                continue
            run_match = re.match(r"^run:\s*(.*)$", content)
            if not run_match:
                continue
            value = run_match.group(1).strip()
            if not re.fullmatch(r"[|>][+-]?\d*(\s+#.*)?", value):
                script = _unquote_yaml_scalar(value)
                continue
            body: list[str] = []
            while cursor < len(step_lines):
                sub_indent, sub_content = step_lines[cursor]
                if sub_content and sub_indent <= prop_indent:
                    break
                body.append(sub_content)
                cursor += 1
            script = (" " if value[0] == ">" else "\n").join(body)
        if script is not None:
            steps.append(RunStep(script=script, env=step_env, working_directory=working_dir))
    return steps


def iter_shell_commands(step: RunStep) -> list[tuple[list[str], dict[str, str]]]:
    commands: list[tuple[list[str], dict[str, str]]] = []
    env = dict(step.env)
    joined = step.script.replace("\\\n", " ")
    for line in joined.splitlines():
        lexer = shlex.shlex(line, posix=True, punctuation_chars=True)
        lexer.whitespace_split = True
        lexer.commenters = "#"
        try:
            tokens = list(lexer)
        except ValueError:
            continue
        words: list[str] = []
        for token in [*tokens, ";"]:
            if not (set(token) <= set("();<>|&")):
                words.append(token)
                continue
            local: dict[str, str] = {}
            exported = bool(words) and words[0] == "export"
            if exported:
                words = words[1:]
            while words and re.match(r"^[A-Za-z_][A-Za-z0-9_]*=", words[0]):
                key, val = words.pop(0).split("=", 1)
                local[key] = val
            if exported:
                env.update(local)
            elif words:
                commands.append((words, {**env, **local}))
            words = []
    return commands


def check_direct_isolate_parity(text: str) -> list[str]:
    errors: list[str] = []
    seen_forks: dict[str, set[str]] = {suite: set() for suite in DIRECT_SUITES}

    for step in parse_run_steps(text):
        for argv, env in iter_shell_commands(step):
            if argv[:2] != ["forge", "test"]:
                continue
            suite: str | None = None
            foundry_test = env.get("FOUNDRY_TEST", "")
            for candidate in DIRECT_SUITES:
                target = f"quorum/examples/{candidate}"
                if foundry_test == target or step.working_directory == target:
                    suite = candidate
                    break
            if suite is None:
                continue
            config = env.get("FOUNDRY_CONFIG", "")
            profile = env.get("FOUNDRY_PROFILE", "")
            if profile == "osaka" or config.endswith("osaka.toml"):
                fork = "osaka"
            else:
                fork = "prague"
            seen_forks[suite].add(fork)
            if "--isolate" not in argv:
                errors.append(f"{suite} ({fork}): missing --isolate in {' '.join(argv)}")

    for suite in DIRECT_SUITES:
        missing = {"prague", "osaka"} - seen_forks[suite]
        if missing:
            errors.append(f"{suite}: missing forge test runs for forks {sorted(missing)}")
    return errors


def check_command_hygiene(text: str) -> list[str]:
    errors: list[str] = []
    for step in parse_run_steps(text):
        if LOCAL_PATH_RE.search(step.script):
            errors.append(f"local user path found in run step: {step.script.splitlines()[0]!r}")
        if INTERNAL_ID_RE.search(step.script):
            match = INTERNAL_ID_RE.search(step.script)
            errors.append(f"internal ID {match.group(0)!r} found in run step")
        if SECRET_TOKEN_RE.search(step.script):
            errors.append("secret or token pattern found in run step")
        if SECRET_ASSIGN_RE.search(step.script):
            errors.append("hardcoded secret assignment found in run step")
    return errors


class WorkflowHygieneTests(unittest.TestCase):
    def test_quorum_workflow_structure_is_valid(self) -> None:
        text = QUORUM_WORKFLOW.read_text(encoding="utf-8")
        self.assertEqual(validate_workflow_structure(text, require_quorum_keys=True), [])

    def test_all_workflows_structure_is_valid(self) -> None:
        workflows = sorted(WORKFLOWS_DIR.glob("*.yml"))
        self.assertGreater(len(workflows), 0)
        for wf in workflows:
            with self.subTest(workflow=wf.name):
                text = wf.read_text(encoding="utf-8")
                self.assertEqual(validate_workflow_structure(text), [])

    def test_all_direct_suites_run_with_isolate_on_both_forks(self) -> None:
        text = QUORUM_WORKFLOW.read_text(encoding="utf-8")
        self.assertEqual(check_direct_isolate_parity(text), [])

    def test_all_workflow_commands_pass_hygiene(self) -> None:
        workflows = sorted(WORKFLOWS_DIR.glob("*.yml"))
        self.assertGreater(len(workflows), 0)
        for wf in workflows:
            with self.subTest(workflow=wf.name):
                text = wf.read_text(encoding="utf-8")
                self.assertEqual(check_command_hygiene(text), [])

    def test_guards_catch_violations(self) -> None:
        bad_structure = "name: Bad\non: push\njobs:\n\tbuild:\n    steps: []\n"
        self.assertTrue(validate_workflow_structure(bad_structure))

        missing_isolate = """
jobs:
  solidity:
    steps:
      - name: Test direct Calendar-SHRINCS on Prague
        working-directory: quorum/examples/direct-calendar-shrincs
        run: forge test --root . --offline -vv
"""
        errors = check_direct_isolate_parity(missing_isolate)
        self.assertTrue(any("direct-calendar-shrincs (prague): missing --isolate" in e for e in errors))

        dirty_cmd = """
jobs:
  test:
    steps:
      - run: echo /Users/alice D-1981 F-12
      - run: echo ${{ secrets.API_KEY }}
      - run: password=hunter2 echo ok
"""
        hygiene_errors = check_command_hygiene(dirty_cmd)
        self.assertTrue(any("local user path" in e for e in hygiene_errors))
        self.assertTrue(any("internal ID" in e for e in hygiene_errors))
        self.assertTrue(any("secret or token pattern" in e for e in hygiene_errors))
        self.assertTrue(any("hardcoded secret assignment" in e for e in hygiene_errors))


if __name__ == "__main__":
    unittest.main()
