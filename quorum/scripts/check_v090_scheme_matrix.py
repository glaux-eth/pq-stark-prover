"""Check that a checkout carries every v0.9.0 component of the six PQ signature schemes.

The gate reads files and never builds them. PRESENT means that a component exists, passes a
shallow content check and, for the ci_* rows, that a workflow runs it. It says nothing about
correctness, soundness or gas.

    python3 quorum/scripts/check_v090_scheme_matrix.py --mode report   # print the matrix, exit 0
    python3 quorum/scripts/check_v090_scheme_matrix.py --mode strict   # exit 1 on any gap or collision

SCHEMES is the manifest. A component that lands under a different name needs its pattern
updated there. Paths printed for MISSING rows are naming conventions, not requirements: any
path matching the scheme's pattern counts.

Workflow parsing covers `run:` steps with inline, `export`, plain shell variables, step-level
`env:` maps and step-level `working-directory:`. It does not read job-level `env:`, `if:`
conditions, triggers or `forge test --match-contract` style filters, so wiring written those ways
is reported MISSING (or, for `if:`, is not detected as disabled).
"""

from __future__ import annotations

import argparse
import fnmatch
import os
import posixpath
import re
import shlex
import sys
from collections.abc import Iterator, Sequence
from dataclasses import dataclass
from pathlib import Path

DOC = "docs/pq-signature-comparison.md"
FILE_COMPONENTS = (
    "l0_crate", "direct_verifier", "direct_fixture", "l2_verifier", "l2_adapter", "l2_fixture",
)
COMPONENTS = ("scheme_id", "program_id", *FILE_COMPONENTS, "ci_l0", "ci_direct", "ci_l2", "disclosure")
REQUIRED_FLAGS = {"calendar-shrincs": "experimental", "lean-xmss-poseidon2": "stateful"}
PRUNED = frozenset({"target", "out", "out-osaka", "cache", "cache-osaka", "node_modules"})

# Domain strings already in use. Only the owner may declare them as a program ID.
RESERVED_PROGRAMS = {
    "glaux.quorum.stark.zk.v1": "slh-dsa-sha2-128s",
    "glaux.quorum.stark.zk.v1.fp4": "slh-dsa-sha2-128s",
    "glaux.quorum.stark.zk.v1.fp4.compact128": "slh-dsa-sha2-128s",
    "glaux.quorum.stark.zk.v1.fp4.single-l2": "slh-dsa-sha2-128s",
    "glaux.slh.sha2_128s.stark.v1.scheme1": "slh-dsa-sha2-128s",
    "glaux.quorum.stark.leansphincs.v1": "leansphincs-160",
    "glaux.leansphincs.stark.l2.v1": "leansphincs-160",
    "glaux.quorum.falcon512.l2.v1": "falcon-512",
    "glaux.mldsa65.stark.l2.v1": "ml-dsa-65",
    "glaux.quorum.calendar-shrincs.l2.v1": "calendar-shrincs",
    "glaux.quorum.leanxmss.l2.v1": "lean-xmss-poseidon2",
    "glaux.quorum.merge.l2.v1": "merge-tree-l2",
    "glaux.p2spx.stark.v1": "p2spx",
    "glaux.p2spx.stark.v2.scheme3": "p2spx",
}


@dataclass(frozen=True)
class Scheme:
    slug: str
    scheme_id: int
    token: str  # matches this scheme's file names and SCHEME_ID_* suffixes
    flags: tuple[str, ...]
    patterns: dict[str, tuple[str, ...]]  # full-match, case-insensitive, repo-relative
    hints: dict[str, str]  # conventional path for each component
    exclude: str | None = None

    def owns(self, text: str) -> bool:
        if self.exclude and re.search(self.exclude, text, re.IGNORECASE):
            return False
        return re.search(self.token, text, re.IGNORECASE) is not None


def _scheme(
    slug: str, scheme_id: int, token: str, camel: str, stem: str, *,
    crate: str | None = None, flags: tuple[str, ...] = (), exclude: str | None = None,
    patterns: dict[str, tuple[str, ...]] | None = None, hints: dict[str, str] | None = None,
) -> Scheme:
    t = f"(?:{token})"
    crate_name = crate or f"{stem}-air"
    default_patterns = {
        "program_id": (
            rf"quorum/(?=.*{t})(?:contracts/src|examples)/.*(?<!\.t)\.sol",
            rf"(?:[\w-]+/)?crates/(?=[^/]*{t})[^/]+/src/.*\.rs",
            rf"quorum/crates/quorum-[a-z]+/src/(?=.*{t}).*\.rs",
        ),
        "l0_crate": (rf"(?:[\w-]+/)?crates/{crate_name}/Cargo\.toml",),
        "direct_verifier": (
            rf"quorum/(?:contracts/src|examples)/(?:[^/]+/)?Direct(?![^/]*L2)[^/]*{t}[^/]*Verifier\.sol",
        ),
        "direct_fixture": (
            rf"quorum/examples/direct-[^/]*{t}[^/]*/fixtures/(?![^/]*runtime)[^/]+\.bin",
            rf"quorum/vectors/quorum/(?=[^/]*{t})(?=[^/]*direct)(?![^/]*runtime)[^/]+\.bin",
        ),
        "l2_verifier": (
            rf"quorum/(?=.*{t})(?=.*(?:l2|recursive))(?:contracts/src|examples)/(?:[^/]+/)?(?!Direct)[^/]*Verifier\.sol",
        ),
        "l2_adapter": (
            rf"quorum/(?=.*{t})(?:contracts/src|examples)/(?:[^/]+/)?(?!Direct)[^/]*Erc8569Adapter\.sol",
        ),
        "l2_fixture": (
            rf"quorum/vectors/quorum/(?=[^/]*{t})(?=[^/]*l2)(?![^/]*direct)[^/]+\.bin",
            rf"quorum/examples/(?!direct-)(?=[^/]*{t})(?=[^/]*l2)[^/]+/fixtures/(?![^/]*runtime)[^/]+\.bin",
        ),
        "direct_test": (rf"quorum/(?=.*direct)(?=.*{t})(?:contracts/test|examples)/.*\.t\.sol",),
        "l2_test": (rf"quorum/(?=.*{t})(?=.*l2)(?!.*direct)(?:contracts/test|examples)/.*\.t\.sol",),
    }
    default_hints = {
        "program_id": f"quorum/examples/{stem}-stark-l2/{camel}L2Verifier.sol",
        "l0_crate": f"crates/{stem}-air/Cargo.toml",
        "direct_verifier": f"quorum/examples/direct-{stem}/Direct{camel}QuorumErc8569Verifier.sol",
        "direct_fixture": f"quorum/examples/direct-{stem}/fixtures/quorum-2of3.bin",
        "l2_verifier": f"quorum/examples/{stem}-stark-l2/{camel}L2Verifier.sol",
        "l2_adapter": f"quorum/examples/{stem}-stark-l2/{camel}StarkErc8569Adapter.sol",
        "l2_fixture": f"quorum/vectors/quorum/{stem}-l2-c16.bin",
        "direct_test": f"quorum/examples/direct-{stem}/Direct{camel}Bench.t.sol",
        "l2_test": f"quorum/examples/{stem}-stark-l2/{camel}L2Verifier.t.sol",
    }
    return Scheme(
        slug, scheme_id, token, flags,
        {**default_patterns, **(patterns or {})}, {**default_hints, **(hints or {})}, exclude,
    )


SCHEMES = (
    # The v0.8.0 SLH-DSA L2 files predate per-scheme naming, so they are listed explicitly.
    _scheme(
        "slh-dsa-sha2-128s", 1, r"slh", "Slh", "slh",
        patterns={
            "program_id": (r"quorum/contracts/src/QuorumSingleL2Wire\.sol",),
            "l2_verifier": (r"quorum/contracts/src/QuorumSingleL2RecursiveVerifier\.sol",),
            "l2_adapter": (r"quorum/examples/single-l2-erc8569/SingleL2Erc8569Adapter\.sol",),
            "l2_fixture": (r"quorum/vectors/quorum/fp4-single-l2-c\d+-test\.bin",),
            "l2_test": (r"quorum/contracts/test/QuorumSingleL2Verifier\.t\.sol",),
        },
        hints={
            "program_id": "quorum/contracts/src/QuorumSingleL2Wire.sol",
            "direct_verifier": "quorum/examples/DirectSlhQuorumErc8569Verifier.sol",
            "direct_fixture": "quorum/examples/direct-slh/fixtures/real-fips205-k4.bin",
            "l2_verifier": "quorum/contracts/src/QuorumSingleL2RecursiveVerifier.sol",
            "l2_adapter": "quorum/examples/single-l2-erc8569/SingleL2Erc8569Adapter.sol",
            "l2_fixture": "quorum/vectors/quorum/fp4-single-l2-c16-test.bin",
            "direct_test": "quorum/examples/direct-slh/DirectSlhQuorum.t.sol",
            "l2_test": "quorum/contracts/test/QuorumSingleL2Verifier.t.sol",
        },
    ),
    _scheme(
        "leansphincs-160", 2, r"lean[-_]?sphincs", "LeanSphincs", "leansphincs",
        crate="lean-sphincs-air", exclude=r"calendar|shrincs",
        hints={
            "l0_crate": "lean-sphincs/crates/lean-sphincs-air/Cargo.toml",
            "direct_verifier": "quorum/examples/DirectLeanSphincsQuorumErc8569Verifier.sol",
            "direct_fixture": "quorum/examples/direct-leansphincs/fixtures/real-leansphincs-k9.bin",
            "direct_test": "quorum/examples/direct-leansphincs/DirectLeanSphincsQuorum.t.sol",
            "l2_test": "quorum/contracts/test/LeanSphincsL2Verifier.t.sol",
        },
    ),
    _scheme(
        "falcon-512", 3, r"falcon", "Falcon512", "falcon512",
        crate="falcon-512-air",
        patterns={
            "direct_fixture": (
                r"crates/falcon-512/tests/vectors/(?:round3|pk)\.txt",
                r"quorum/examples/direct-[^/]*falcon[^/]*/fixtures/(?![^/]*runtime)[^/]+\.bin",
                r"quorum/vectors/quorum/(?=[^/]*falcon)(?=[^/]*direct)(?![^/]*runtime)[^/]+\.bin",
            ),
        },
        hints={
            "l0_crate": "crates/falcon-512-air/Cargo.toml",
            "direct_fixture": "crates/falcon-512/tests/vectors/round3.txt",
        },
    ),
    _scheme(
        "ml-dsa-65", 4, r"ml[-_]?dsa", "MlDsa65", "mldsa65",
        crate="ml-dsa-65-air",
        hints={
            "l0_crate": "crates/ml-dsa-65-air/Cargo.toml",
            "l2_test": "quorum/contracts/test/MlDsa65L2Verifier.t.sol",
        },
    ),
    _scheme(
        "calendar-shrincs", 5, r"calendar[-_]?shrincs", "CalendarShrincs", "calendar-shrincs",
        flags=("experimental",),
        patterns={
            "direct_fixture": (
                r"crates/calendar-shrincs-bench/examples/export_solidity_fixtures\.rs",
                r"quorum/examples/direct-[^/]*calendar[-_]?shrincs[^/]*/fixtures/(?![^/]*runtime)[^/]+\.(?:bin|json)",
                r"quorum/vectors/quorum/(?=[^/]*calendar[-_]?shrincs)(?=[^/]*direct)(?![^/]*runtime)[^/]+\.(?:bin|json)",
            ),
        },
        hints={
            "direct_verifier": "quorum/examples/DirectCalendarShrincsQuorumErc8569Verifier.sol",
            "direct_fixture": "crates/calendar-shrincs-bench/examples/export_solidity_fixtures.rs",
            "direct_test": "quorum/examples/direct-calendar-shrincs/test/DirectCalendarShrincsVerifier.t.sol",
        },
    ),
    _scheme(
        "lean-xmss-poseidon2", 6, r"lean[-_]?xmss", "LeanXmss", "lean-xmss",
        crate=r"lean-xmss(?:-poseidon2)?-air", flags=("stateful",),
        hints={
            "program_id": "quorum/examples/lean-xmss-stark-l2/LeanXmssL2AirEval.sol",
            "l0_crate": "crates/lean-xmss-air/Cargo.toml",
        },
    ),
)


# Keccak-256 (the pre-NIST padding used by the EVM), so that hex and string program IDs compare.
def keccak256(data: bytes) -> bytes:
    rate, mask = 136, (1 << 64) - 1

    def rotate(value: int, shift: int) -> int:
        return ((value << shift) | (value >> (64 - shift))) & mask

    padded = bytearray(data) + b"\x01"
    padded += bytes(-len(padded) % rate)
    padded[-1] |= 0x80
    state = [0] * 25  # lane (x, y) is state[x + 5 * y]
    for offset in range(0, len(padded), rate):
        for lane in range(rate // 8):
            start = offset + 8 * lane
            state[lane] ^= int.from_bytes(padded[start:start + 8], "little")
        lfsr = 1
        for _ in range(24):
            column = [state[x] ^ state[x + 5] ^ state[x + 10] ^ state[x + 15] ^ state[x + 20] for x in range(5)]
            parity = [column[(x - 1) % 5] ^ rotate(column[(x + 1) % 5], 1) for x in range(5)]
            state = [value ^ parity[i % 5] for i, value in enumerate(state)]
            x, y, current = 1, 0, state[1]
            for t in range(24):
                x, y = y, (2 * x + 3 * y) % 5
                index = x + 5 * y
                current, state[index] = state[index], rotate(current, ((t + 1) * (t + 2) // 2) % 64)
            state = [
                state[i] ^ (~state[i - i % 5 + (i + 1) % 5] & state[i - i % 5 + (i + 2) % 5])
                for i in range(25)
            ]
            for j in range(7):
                lfsr = ((lfsr << 1) ^ ((lfsr >> 7) * 0x71)) % 256
                if lfsr & 2:
                    state[0] ^= 1 << ((1 << j) - 1)
    return b"".join(lane.to_bytes(8, "little") for lane in state[:4])


COMMENT_OR_STRING = re.compile(r'"(?:\\.|[^"\\\n])*"|//[^\n]*|/\*.*?\*/', re.DOTALL)
SCHEME_DECL = re.compile(
    r"\b(SCHEME_ID(?:_\w+)?)\s*(?::\s*u\d+\s*)?=\s*(0[xX][0-9a-fA-F]+|\d+)(?:_?u\d+)?\s*;"
)
PROGRAM_TEXT = re.compile(
    r'\b\w*PROGRAM_(?:ID|LABEL)\w*\b[^=;!<>()]*=\s*(?:keccak256\(\s*)?b?"([^"\\\n]+)"'
)
PROGRAM_HEX = re.compile(r"\b\w*PROGRAM_ID\w*\b[^=;!<>()]*=\s*0x([0-9a-fA-F]{64})\b")
TEST_PATH = re.compile(r"(?:^|/)tests?/|\.t\.sol$|(?:^|/)tests\.rs$")


def strip_comments(text: str) -> str:
    return COMMENT_OR_STRING.sub(lambda m: m[0] if m[0].startswith('"') else " ", text)


class Tree:
    """The files of one checkout, without build output."""

    def __init__(self, root: Path) -> None:
        self.root = root
        found = []
        for directory, names, files in os.walk(root):
            # Hidden directories other than .github can hold nested checkouts.
            names[:] = [n for n in names if n not in PRUNED and (not n.startswith(".") or n == ".github")]
            relative = Path(directory).relative_to(root)
            found.extend((relative / name).as_posix() for name in files)
        self.files = sorted(found)
        self.fileset = frozenset(found)

    def match(self, patterns: Sequence[str], exclude: str | None = None) -> list[str]:
        compiled = [re.compile(pattern, re.IGNORECASE) for pattern in patterns]
        return [
            path for path in self.files
            if any(pattern.fullmatch(path) for pattern in compiled)
            and not (exclude and re.search(exclude, path, re.IGNORECASE))
        ]

    def text(self, path: str) -> str:
        if path not in self.fileset:
            return ""
        return (self.root / path).read_text(encoding="utf-8", errors="replace")

    def code(self, path: str) -> str:
        return strip_comments(self.text(path))

    def nonempty(self, path: str) -> bool:
        return path in self.fileset and (self.root / path).is_file() and (self.root / path).stat().st_size > 0


def package_name(tree: Tree, manifest: str) -> str | None:
    found = re.search(r'^\[package\][^\[]*?^name\s*=\s*"([^"]+)"', tree.text(manifest), re.MULTILINE)
    return found[1] if found else None


def complete(tree: Tree, component: str, path: str) -> bool:
    """Reject empty files, interface-only contracts and crates without a library."""
    if not tree.nonempty(path):
        return False
    if component == "l0_crate":
        library = posixpath.join(posixpath.dirname(path), "src/lib.rs")
        return package_name(tree, path) is not None and tree.nonempty(library)
    if component in ("direct_verifier", "l2_verifier", "l2_adapter"):
        code = tree.code(path)
        if not re.search(r"\bcontract\s+\w+", code):
            return False
        return component != "l2_adapter" or re.search(r"\bis\b[^{;]*\bIQuorumVerifier\b", code) is not None
    if component in ("direct_test", "l2_test"):
        code = tree.code(path)
        return re.search(r'\bfunction\s+test\w*|\bimport\b[^;]*\.t\.sol"', code) is not None
    return True


def _unquote_yaml_scalar(raw: str) -> str:
    value = raw.strip()
    if len(value) >= 2 and value[0] == value[-1] and value[0] in "\"'":
        return value[1:-1]
    return re.sub(r"\s+#.*$", "", value).strip()


def workflow_steps(text: str) -> Iterator[tuple[str, dict[str, str], str]]:
    """Yield (script, step_env, working_directory) for every `run:` step in a workflow."""
    lines = text.splitlines()
    index = 0
    while index < len(lines):
        item = re.match(r"^(\s*)-\s+(.*)$", lines[index])
        if not item:
            index += 1
            continue
        dash_indent = len(item[1])
        prop_indent = dash_indent + 2
        step_lines: list[tuple[int, str]] = [(prop_indent, item[2])]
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
            found_wd = re.match(r"^working-directory:\s*(.*)$", content)
            if found_wd:
                working_dir = _unquote_yaml_scalar(found_wd[1])
                continue
            if re.match(r"^env:\s*(#.*)?$", content):
                while cursor < len(step_lines):
                    sub_indent, sub_content = step_lines[cursor]
                    if sub_content and sub_indent <= prop_indent:
                        break
                    cursor += 1
                    pair = re.match(r"^([A-Za-z_]\w*):\s*(.*)$", sub_content)
                    if pair:
                        step_env[pair[1]] = _unquote_yaml_scalar(pair[2])
                continue
            found_run = re.match(r"^run:\s*(.*)$", content)
            if not found_run:
                continue
            value = found_run[1].strip()
            if not re.fullmatch(r"[|>][+-]?\d*(\s+#.*)?", value):
                script = _unquote_yaml_scalar(value)
                continue
            body = []
            while cursor < len(step_lines):
                sub_indent, sub_content = step_lines[cursor]
                if sub_content and sub_indent <= prop_indent:
                    break
                body.append(sub_content.strip())
                cursor += 1
            script = (" " if value[0] == ">" else "\n").join(body)
        if script is not None:
            yield script, step_env, working_dir


def shell_commands(
    script: str, initial_env: dict[str, str] | None = None,
) -> Iterator[tuple[list[str], dict[str, str]]]:
    """Yield (argv, environment) for each simple command in a script."""
    env: dict[str, str] = dict(initial_env or {})
    for line in script.replace("\\\n", " ").splitlines():
        lexer = shlex.shlex(line, posix=True, punctuation_chars=True)
        lexer.whitespace_split = True
        try:
            tokens = list(lexer)
        except ValueError:
            continue
        words: list[str] = []
        for token in [*tokens, ";"]:
            if not set(token) <= set("();<>|&"):
                words.append(token)
                continue
            local = {}
            exported = bool(words) and words[0] == "export"
            if exported:
                words = words[1:]
            while words and re.match(r"[A-Za-z_]\w*=", words[0]):
                name, value = words.pop(0).split("=", 1)
                local[name] = value
            if words and not exported:
                scope = {**env, **local}
                argv = [
                    re.sub(
                        r"\$\{?(\w+)\}?",
                        lambda m, bound=scope: bound.get(m[1], m[0]),
                        word,
                    )
                    for word in words
                ]
                yield argv, scope
            else:
                env.update(local)
            words = []


def option_values(args: Sequence[str], *names: str) -> list[str]:
    values = []
    for index, arg in enumerate(args):
        for name in names:
            if arg == name and index + 1 < len(args):
                values.append(args[index + 1])
            elif arg.startswith(name + "="):
                values.append(arg[len(name) + 1:])
    return values


def _resolve_rel(base: str, target: str) -> str:
    joined = posixpath.join(base, target) if base else target
    norm = posixpath.normpath(joined)
    return "" if norm == "." else norm


def cargo_tests(
    argv: list[str], crate_dir: str, package: str, root_exclude: set[str], working_dir: str = "",
) -> bool:
    """Whether one command runs tests of the crate at crate_dir."""
    args = argv[1:]
    if args and args[0].startswith("+"):
        args = args[1:]
    if argv[0] != "cargo" or not args or args[0] != "test" or "--no-run" in args:
        return False
    args = args[1:args.index("--")] if "--" in args else args[1:]
    packages = option_values(args, "-p", "--package")
    manifests = option_values(args, "--manifest-path")
    manifest = _resolve_rel(working_dir, manifests[-1] if manifests else "Cargo.toml")
    if manifest == f"{crate_dir}/Cargo.toml":
        return not packages or package in packages
    workspace = posixpath.dirname(manifest)
    if package in option_values(args, "--exclude"):
        return False
    if not workspace:
        if not crate_dir.startswith("crates/") or crate_dir in root_exclude:
            return False
    elif not crate_dir.startswith(workspace + "/"):
        return False
    if packages:
        return package in packages
    if "--workspace" in args:
        return True
    selectors = ("--lib", "--test", "--bin", "--bins", "--tests", "--example", "--examples", "--bench", "--benches", "--doc")
    return not any(arg.split("=", 1)[0] in selectors for arg in args)


def forge_tests(tree: Tree, argv: list[str], env: dict[str, str], working_dir: str = "") -> set[str]:
    """Return the .t.sol files that one `forge test` command on a quorum config runs."""
    if argv[:2] != ["forge", "test"]:
        return set()
    # Name filters can drop whole suites and --list runs nothing, so neither counts.
    if any(arg.startswith(("--match-contract", "--match-test", "--no-match", "--list", "--mc", "--mt")) for arg in argv):
        return set()
    cwd = _resolve_rel("", working_dir) if working_dir else ""
    roots = option_values(argv, "--root")
    forge_root = _resolve_rel(cwd, roots[-1]) if roots else cwd
    cfg_raw = env.get("FOUNDRY_CONFIG", "")
    if cfg_raw:
        config_path = _resolve_rel(cwd, cfg_raw)
    elif forge_root:
        config_path = _resolve_rel(forge_root, "foundry.toml")
    else:
        config_path = ""

    is_root_quorum = config_path == "quorum/foundry.toml"
    is_local_quorum = config_path.startswith("quorum/") and config_path in tree.fileset
    if not (is_root_quorum or is_local_quorum):
        return set()

    if env.get("FOUNDRY_TEST"):
        directory = _resolve_rel(cwd, env["FOUNDRY_TEST"])
    elif is_root_quorum:
        directory = "quorum/contracts/test"
    else:
        found_test = re.search(r'^test\s*=\s*"([^"]+)"', tree.text(config_path), re.MULTILINE)
        directory = _resolve_rel(posixpath.dirname(config_path), found_test[1] if found_test else "test")

    selected = {p for p in tree.files if p.endswith(".t.sol") and p.startswith(directory + "/")}
    matches = option_values(argv, "--match-path", "--mp")
    if matches:
        prefix = forge_root + "/" if forge_root else ""
        return {
            p for p in selected
            if any(
                fnmatch.fnmatchcase(p, pattern)
                or (prefix and p.startswith(prefix) and fnmatch.fnmatchcase(p[len(prefix):], pattern))
                for pattern in matches
            )
        }
    # Forge also runs suites that are compiled through relative imports.
    reached, pending = set(selected), list(selected)
    while pending:
        source = pending.pop()
        for target in re.findall(r'\bimport\b[^;]*?"(\.{1,2}/[^"]+)"', tree.code(source)):
            path = posixpath.normpath(posixpath.join(posixpath.dirname(source), target))
            if path in tree.fileset and path not in reached:
                reached.add(path)
                pending.append(path)
    return {p for p in reached if p.endswith(".t.sol")}


@dataclass(frozen=True)
class Cell:
    status: str  # PRESENT, MISSING or N/A
    detail: str


@dataclass(frozen=True)
class Report:
    schemes: tuple[Scheme, ...]
    cells: dict[tuple[str, str], Cell]
    errors: list[str]
    notes: list[str]

    def missing(self) -> set[tuple[str, str]]:
        return {key for key, cell in self.cells.items() if cell.status == "MISSING"}

    def passed(self) -> bool:
        return not self.errors and not self.missing()


def registry_errors(schemes: Sequence[Scheme]) -> list[str]:
    errors = []
    ids = sorted(s.scheme_id for s in schemes)
    if ids != list(range(1, 7)):
        errors.append(f"registry: SCHEME_ID values must be exactly 0x01..0x06, got {ids}")
    if len({s.slug for s in schemes}) != len(schemes):
        errors.append("registry: duplicate scheme slug")
    by_slug = {s.slug: s for s in schemes}
    for slug, flag in REQUIRED_FLAGS.items():
        if slug not in by_slug or flag not in by_slug[slug].flags:
            errors.append(f"registry: {slug} must carry the '{flag}' flag")
    return errors


def scheme_id_scan(tree: Tree, schemes: Sequence[Scheme]) -> tuple[dict, list[str], list[str]]:
    declared: dict[str, dict[int, set[str]]] = {s.slug: {} for s in schemes}
    unowned: dict[int, set[str]] = {}
    for path in tree.files:
        if not path.endswith((".rs", ".sol")) or TEST_PATH.search(path):
            continue
        for name, literal in SCHEME_DECL.findall(tree.code(path)):
            value = int(literal, 16 if literal[:2].lower() == "0x" else 10)
            # A suffixed name says which scheme it is. A bare SCHEME_ID belongs to its file.
            subject = name[len("SCHEME_ID"):].strip("_") or path
            owners = [s for s in schemes if s.owns(subject)]
            target = declared[owners[0].slug] if len(owners) == 1 else unowned
            target.setdefault(value, set()).add(path)

    errors, notes = [], []
    holders: dict[int, list[str]] = {}
    for scheme in schemes:
        values = declared[scheme.slug]
        if len(values) > 1:
            errors.append(f"SCHEME_ID: {scheme.slug} declares several values {sorted(values)}")
        for value, paths in sorted(values.items()):
            holders.setdefault(value, []).append(scheme.slug)
            if value != scheme.scheme_id:
                errors.append(
                    f"SCHEME_ID: {scheme.slug} declares 0x{value:02x} in {min(paths)}, "
                    f"registry assigns 0x{scheme.scheme_id:02x}"
                )
    for value, slugs in sorted(holders.items()):
        if len(slugs) > 1:
            errors.append(f"SCHEME_ID collision: 0x{value:02x} is declared by {', '.join(slugs)}")
    for value, paths in sorted(unowned.items()):
        for scheme in schemes:
            if scheme.scheme_id == value:
                notes.append(
                    f"SCHEME_ID {value} is also declared outside the six schemes ({', '.join(sorted(paths))}); "
                    f"it overlaps 0x{value:02x} {scheme.slug}. Keep the two namespaces apart."
                )
    return declared, errors, notes


def program_id_scan(tree: Tree, schemes: Sequence[Scheme]) -> tuple[dict, list[str]]:
    declared: dict[str, set[str]] = {s.slug: set() for s in schemes}
    holders: dict[bytes, dict[str, str]] = {}
    for scheme in schemes:
        for path in tree.match(scheme.patterns["program_id"], scheme.exclude):
            if TEST_PATH.search(path):
                continue
            code = tree.code(path)
            found = [(keccak256(text.encode()), text) for text in PROGRAM_TEXT.findall(code)]
            found += [(bytes.fromhex(text), "0x" + text) for text in PROGRAM_HEX.findall(code)]
            for value, label in found:
                declared[scheme.slug].add(path)
                holders.setdefault(value, {})[scheme.slug] = f"{label} in {path}"

    errors = []
    reserved = {keccak256(domain.encode()): (owner, domain) for domain, owner in RESERVED_PROGRAMS.items()}
    for value, users in holders.items():
        if len(users) > 1:
            where = "; ".join(f"{slug}: {source}" for slug, source in users.items())
            errors.append(f"PROGRAM_ID collision: {where}")
        if value in reserved:
            owner, domain = reserved[value]
            for slug, source in users.items():
                if slug != owner:
                    errors.append(f"PROGRAM_ID collision: {slug} reuses '{domain}' of {owner} ({source})")
    return declared, errors


def disclosure(tree: Tree, scheme: Scheme, found: dict[str, list[str]]) -> Cell:
    """A flagged scheme must say so in the comparison table and in the contracts users deploy."""
    if not scheme.flags:
        return Cell("N/A", "no flags")
    rows = []
    for line in tree.text(DOC).splitlines():
        if not line.startswith("|"):
            continue
        columns = line.split("|")
        first_cell = columns[1] if len(columns) > 2 else line
        if f"`{scheme.slug}`" in line.lower() or scheme.owns(first_cell):
            rows.append(line.lower())
    gaps = []
    for flag in scheme.flags:
        if not any(flag in row for row in rows):
            gaps.append(f"'{flag}' not in a `{scheme.slug}` table row of {DOC}")
        for component in ("direct_verifier", "l2_adapter"):
            if not found[component]:
                if (
                    component == "direct_verifier"
                    and scheme.slug == "lean-xmss-poseidon2"
                    and found["l2_adapter"]
                    and found["l2_verifier"]
                    and all(flag in tree.text(path).lower() for path in (*found["l2_adapter"], *found["l2_verifier"]))
                ):
                    continue
                gaps.append(f"no {component} to carry '{flag}'")
            gaps.extend(
                f"'{flag}' not in {path}" for path in found[component] if flag not in tree.text(path).lower()
            )
    return Cell("MISSING", "; ".join(gaps)) if gaps else Cell("PRESENT", ", ".join(scheme.flags))


def evaluate(root: Path, schemes: Sequence[Scheme] = SCHEMES) -> Report:
    tree = Tree(root)
    errors = registry_errors(schemes)
    ids, id_errors, notes = scheme_id_scan(tree, schemes)
    programs, program_errors = program_id_scan(tree, schemes)
    errors += id_errors + program_errors

    excluded = re.search(r"^exclude\s*=\s*\[(.*?)\]", tree.text("Cargo.toml"), re.MULTILINE | re.DOTALL)
    root_exclude = set(re.findall(r'"([^"]+)"', excluded[1])) if excluded else set()
    commands = [
        (argv, env, working_dir)
        for path in tree.match((r"\.github/workflows/[^/]+\.ya?ml",))
        for script, step_env, working_dir in workflow_steps(tree.text(path))
        for argv, env in shell_commands(script, step_env)
    ]
    forge_run: set[str] = set()
    for argv, env, working_dir in commands:
        forge_run |= forge_tests(tree, argv, env, working_dir)

    cells: dict[tuple[str, str], Cell] = {}
    owners: dict[tuple[str, str], list[str]] = {}
    for scheme in schemes:
        def put(component: str, paths: Sequence[str], expected: str, slug: str = scheme.slug) -> None:
            if paths:
                cells[slug, component] = Cell("PRESENT", ", ".join(sorted(paths)))
            else:
                cells[slug, component] = Cell("MISSING", expected)

        put("scheme_id", set().union(*ids[scheme.slug].values()),
            f"a literal SCHEME_ID = 0x{scheme.scheme_id:02x} outside test files")
        put("program_id", programs[scheme.slug], f"a PROGRAM_ID literal, e.g. in {scheme.hints['program_id']}")

        found: dict[str, list[str]] = {}
        for component in (*FILE_COMPONENTS, "direct_test", "l2_test"):
            matched = tree.match(scheme.patterns[component], scheme.exclude)
            found[component] = [path for path in matched if complete(tree, component, path)]
            if component in FILE_COMPONENTS:
                stubs = [path for path in matched if path not in found[component]]
                expected = f"incomplete: {', '.join(stubs)}" if stubs else f"e.g. {scheme.hints[component]}"
                put(component, found[component], expected)
                for path in found[component]:
                    owners.setdefault((component, path), []).append(scheme.slug)

        tested = []
        for manifest in found["l0_crate"]:
            crate_dir, package = posixpath.dirname(manifest), package_name(tree, manifest)
            if any(cargo_tests(argv, crate_dir, package, root_exclude, working_dir) for argv, _, working_dir in commands):
                tested.append(manifest)
        put("ci_l0", tested, "a workflow running `cargo test` on the L0 crate")
        for lane in ("direct", "l2"):
            put(f"ci_{lane}", [p for p in found[f"{lane}_test"] if p in forge_run],
                f"a workflow running `forge test` over e.g. {scheme.hints[f'{lane}_test']}")
        cells[scheme.slug, "disclosure"] = disclosure(tree, scheme, found)

    for (component, path), slugs in owners.items():
        if len(slugs) > 1:
            errors.append(f"shared {component}: {path} is claimed by {', '.join(slugs)}")
    return Report(tuple(schemes), cells, errors, notes)


def render(report: Report) -> str:
    lines = ["v0.9.0 scheme matrix"]
    for scheme in report.schemes:
        flags = f" [{', '.join(scheme.flags)}]" if scheme.flags else ""
        lines += ["", f"0x{scheme.scheme_id:02x} {scheme.slug}{flags}"]
        for component in COMPONENTS:
            cell = report.cells[scheme.slug, component]
            lines.append(f"  {cell.status:<8}{component:<17}{cell.detail}")

    lines += ["", f"{'component':<17}" + "".join(f"{f'0x{s.scheme_id:02x}':<9}" for s in report.schemes)]
    for component in COMPONENTS:
        statuses = (report.cells[s.slug, component].status for s in report.schemes)
        lines.append(f"{component:<17}" + "".join(f"{status:<9}" for status in statuses))

    for title, items in (("Errors", report.errors), ("Notes", report.notes)):
        lines += ["", f"{title}: {len(items)}", *(f"  - {item}" for item in items)]
    complete_count = sum(
        all(report.cells[s.slug, c].status != "MISSING" for c in COMPONENTS) for s in report.schemes
    )
    verdict = "PASS" if report.passed() else "FAIL"
    lines += [
        "",
        (
            f"{verdict}: {complete_count}/{len(report.schemes)} schemes have every component, "
            f"{len(report.missing())} missing cells, {len(report.errors)} errors"
        ),
    ]
    return "\n".join(lines)


def main(argv: list[str] | None = None, schemes: Sequence[Scheme] = SCHEMES) -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--root", type=Path, default=Path(__file__).resolve().parents[2])
    parser.add_argument("--mode", choices=("report", "strict"), default="strict")
    args = parser.parse_args(argv)
    if not (args.root / "quorum").is_dir():
        print(f"{args.root}: not a repository root (no quorum/ directory)", file=sys.stderr)
        return 2
    report = evaluate(args.root, schemes)
    print(render(report))
    return 1 if args.mode == "strict" and not report.passed() else 0


if __name__ == "__main__":
    sys.exit(main())
