"""Zero-dependency checks for relative Markdown links and documentation hygiene."""

from __future__ import annotations

import re
import subprocess
import tempfile
import unittest
from pathlib import Path
from urllib.parse import unquote

REPO_ROOT = Path(__file__).resolve().parent.parent
CANONICAL_SECURITY_EMAIL = "glaux-eth@protonmail.com"

_FENCE_OPEN_RE = re.compile(r"^[ ]{0,3}(`{3,}|~{3,})")
_FENCE_CLOSE_RE = re.compile(r"^[ ]{0,3}(`{3,}|~{3,})[ \t]*$")
_SCHEME_RE = re.compile(r"^[a-zA-Z][a-zA-Z0-9+.-]*:")
_REF_DEF_RE = re.compile(r"^[ ]{0,3}\[[^\]]+\]:[ \t]*(<[^>]+>|\S+)")

_LOCAL_PATH_RE = re.compile(r"/(?:Users|home)/")
_INTERNAL_ID_RE = re.compile(r"\b(?:D-\d{3,}|F-\d{2,})\b")
_PERSONAL_EMAIL_RE = re.compile(r"(?i)(?:@gmail\.com\b|@icloud\.com\b|\bbernalli@)")


def list_tracked_markdown_files(repo_root: Path) -> list[Path]:
    """Return sorted repo-relative paths for all git-tracked Markdown files."""
    out = subprocess.check_output(
        ["git", "-C", str(repo_root), "ls-files", "-z", "--", "*.md"]
    )
    return sorted(Path(p) for p in out.decode("utf-8").split("\0") if p)


def strip_fenced_code_blocks(text: str) -> str:
    """Replace fenced code block contents with empty lines, preserving line numbers."""
    lines = text.splitlines(keepends=True)
    result: list[str] = []
    fence_char: str | None = None
    fence_len = 0

    for line in lines:
        stripped = line.rstrip("\r\n")
        eol = line[len(stripped) :]
        if fence_char is None:
            match = _FENCE_OPEN_RE.match(stripped)
            if match:
                fence_char = match.group(1)[0]
                fence_len = len(match.group(1))
                result.append(eol)
            else:
                result.append(line)
        else:
            match = _FENCE_CLOSE_RE.match(stripped)
            if match and match.group(1)[0] == fence_char and len(match.group(1)) >= fence_len:
                fence_char = None
                fence_len = 0
            result.append(eol)

    return "".join(result)


def mask_inline_code_spans(text: str) -> str:
    """Mask inline backtick code spans with spaces while preserving newlines."""
    out: list[str] = []
    n = len(text)
    i = 0
    while i < n:
        ch = text[i]
        if ch != "`":
            out.append(ch)
            i += 1
            continue

        tick_end = i
        while tick_end < n and text[tick_end] == "`":
            tick_end += 1
        tick_len = tick_end - i

        # Search for matching closing backtick run within the same paragraph.
        j = tick_end
        found = -1
        while j < n:
            if text[j] == "\n":
                # Blank line ends the paragraph.
                k = j + 1
                while k < n and text[k] in " \t":
                    k += 1
                if k < n and text[k] == "\n":
                    break
                j += 1
                continue
            if text[j] == "`":
                run_end = j
                while run_end < n and text[run_end] == "`":
                    run_end += 1
                if run_end - j == tick_len:
                    found = run_end
                    break
                j = run_end
                continue
            j += 1

        if found != -1:
            span = text[i:found]
            out.append("".join("\n" if c == "\n" else " " for c in span))
            i = found
        else:
            out.append(text[i:tick_end])
            i = tick_end

    return "".join(out)


def _parse_link_destination(text: str, start: int) -> tuple[str | None, int]:
    """Parse a Markdown inline link destination starting right after '('."""
    n = len(text)
    i = start
    while i < n and text[i] in " \t\r\n":
        i += 1
    if i >= n:
        return None, i

    if text[i] == "<":
        end = text.find(">", i + 1)
        if end == -1:
            return None, i
        target = text[i + 1 : end]
        close = text.find(")", end + 1)
        return (target, close + 1) if close != -1 else (target, end + 1)

    depth = 0
    buf: list[str] = []
    while i < n:
        ch = text[i]
        if ch == "\\" and i + 1 < n:
            buf.append(text[i + 1])
            i += 2
            continue
        if ch == "(":
            depth += 1
            buf.append(ch)
            i += 1
            continue
        if ch == ")":
            if depth == 0:
                return "".join(buf), i + 1
            depth -= 1
            buf.append(ch)
            i += 1
            continue
        if ch in " \t\r\n":
            # Destination ended; optional title may follow before ')'.
            return "".join(buf), i
        buf.append(ch)
        i += 1

    return None, i


def extract_markdown_links(text: str) -> list[tuple[int, str]]:
    """Extract (line_number, target) pairs from inline links, images, and reference defs."""
    cleaned = mask_inline_code_spans(strip_fenced_code_blocks(text))
    links: list[tuple[int, str]] = []

    # Inline links and images, supporting multiline link labels and balanced parens.
    n = len(cleaned)
    i = 0
    line_no = 1
    while i < n:
        ch = cleaned[i]
        if ch == "\n":
            line_no += 1
            i += 1
            continue
        if ch == "\\" and i + 1 < n:
            if cleaned[i + 1] == "\n":
                line_no += 1
            i += 2
            continue
        if ch == "]" and i + 1 < n and cleaned[i + 1] == "(":
            target, _ = _parse_link_destination(cleaned, i + 2)
            if target is not None:
                links.append((line_no, target))
            i += 2
            continue
        i += 1

    # Reference-style link definitions: [label]: target
    for idx, line in enumerate(cleaned.splitlines(), 1):
        match = _REF_DEF_RE.match(line)
        if match:
            raw = match.group(1).strip()
            if raw.startswith("<") and raw.endswith(">"):
                raw = raw[1:-1]
            links.append((idx, raw))

    return links


def validate_relative_link(repo_root: Path, md_rel: Path, raw_target: str) -> str | None:
    """Return an error message if a relative link target is invalid, else None."""
    target = raw_target.strip()
    if not target or target.startswith("#") or _SCHEME_RE.match(target):
        return None

    path_part = unquote(target.split("#", 1)[0].split("?", 1)[0])
    if not path_part:
        return None

    root_resolved = repo_root.resolve()
    if path_part.startswith("/"):
        candidate = (root_resolved / path_part.lstrip("/")).resolve()
    else:
        candidate = (root_resolved / md_rel.parent / path_part).resolve()

    if not candidate.is_relative_to(root_resolved):
        return f"{md_rel}: target escapes repository root: {raw_target}"
    if not candidate.exists():
        return f"{md_rel}: broken relative link: {raw_target}"
    return None


def find_pattern_violations(text: str, pattern: re.Pattern[str]) -> list[tuple[int, str]]:
    """Return (line_number, matched_text) for every match across all lines."""
    hits: list[tuple[int, str]] = []
    for idx, line in enumerate(text.splitlines(), 1):
        for match in pattern.finditer(line):
            hits.append((idx, match.group(0)))
    return hits


def find_broken_links(repo_root: Path, rel_files: list[Path]) -> list[str]:
    """Check all relative Markdown links in rel_files under repo_root."""
    errors: list[str] = []
    for rel in rel_files:
        text = (repo_root / rel).read_text(encoding="utf-8")
        for line_no, target in extract_markdown_links(text):
            err = validate_relative_link(repo_root, rel, target)
            if err is not None:
                errors.append(f"line {line_no}: {err}")
    return errors


def find_hygiene_violations(
    repo_root: Path, rel_files: list[Path], pattern: re.Pattern[str]
) -> list[str]:
    """Return formatted hygiene violations matching pattern across rel_files."""
    errors: list[str] = []
    for rel in rel_files:
        text = (repo_root / rel).read_text(encoding="utf-8")
        for line_no, token in find_pattern_violations(text, pattern):
            errors.append(f"{rel}:{line_no}: {token}")
    return errors


def find_security_email_issues(repo_root: Path, rel_files: list[Path]) -> list[str]:
    """Ensure canonical security email is present in SECURITY.md and no personal emails leak."""
    errors = find_hygiene_violations(repo_root, rel_files, _PERSONAL_EMAIL_RE)
    security_md = repo_root / "SECURITY.md"
    if not security_md.is_file():
        errors.append("SECURITY.md: file is missing")
    else:
        content = security_md.read_text(encoding="utf-8")
        if CANONICAL_SECURITY_EMAIL not in content:
            errors.append(f"SECURITY.md: missing canonical email {CANONICAL_SECURITY_EMAIL}")
    return errors


class DocsLinksAndHygieneTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.md_files = list_tracked_markdown_files(REPO_ROOT)

    def test_tracked_markdown_files_present(self) -> None:
        self.assertGreater(len(self.md_files), 0)
        for required in (Path("README.md"), Path("CHANGELOG.md"), Path("SECURITY.md")):
            self.assertIn(required, self.md_files)

    def test_relative_markdown_links_resolve(self) -> None:
        errors = find_broken_links(REPO_ROOT, self.md_files)
        self.assertEqual(errors, [], "\n".join(errors))

    def test_no_local_path_leaks(self) -> None:
        errors = find_hygiene_violations(REPO_ROOT, self.md_files, _LOCAL_PATH_RE)
        self.assertEqual(errors, [], "\n".join(errors))

    def test_no_internal_process_ids(self) -> None:
        errors = find_hygiene_violations(REPO_ROOT, self.md_files, _INTERNAL_ID_RE)
        self.assertEqual(errors, [], "\n".join(errors))

    def test_canonical_security_email_and_no_personal_emails(self) -> None:
        errors = find_security_email_issues(REPO_ROOT, self.md_files)
        self.assertEqual(errors, [], "\n".join(errors))


class CheckerSelfTest(unittest.TestCase):
    def test_link_checker_catches_broken_and_ignores_excluded_forms(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "docs").mkdir()
            (root / "docs" / "real.md").write_text("# Real\n", encoding="utf-8")
            (root / "README.md").write_text(
                "[ok](docs/real.md#section)\n"
                "[dir](docs/)\n"
                "[anchor](#top)\n"
                "[ext](https://example.invalid/missing.md)\n"
                "[mail](mailto:glaux-eth@protonmail.com)\n"
                "`[inline-code](missing-inline.md)`\n"
                "```markdown\n"
                "[fenced](missing-fenced.md)\n"
                "```\n"
                "~~~text\n"
                "[tilde-fenced](missing-tilde.md)\n"
                "~~~\n"
                '[title](docs/real.md "with (parens)")\n'
                "[ref-ok][r1]\n"
                "[r1]: docs/real.md\n",
                encoding="utf-8",
            )
            self.assertEqual(find_broken_links(root, [Path("README.md")]), [])

            (root / "docs" / "bad.md").write_text(
                "[missing](nope.md)\n"
                "A [multiline\n"
                "link](missing-multi.md) here.\n"
                "[escape](../../outside.md)\n"
                "[bad-ref]: missing-ref.md\n",
                encoding="utf-8",
            )
            errors = find_broken_links(root, [Path("docs/bad.md")])
            self.assertEqual(len(errors), 4, errors)
            self.assertTrue(any("nope.md" in e for e in errors))
            self.assertTrue(any("missing-multi.md" in e for e in errors))
            self.assertTrue(any("escapes repository root" in e for e in errors))
            self.assertTrue(any("missing-ref.md" in e for e in errors))

    def test_hygiene_checks_detect_leaks_including_code_blocks(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "SECURITY.md").write_text(
                "Contact glaux-eth@protonmail.com\n", encoding="utf-8"
            )
            (root / "docs.md").write_text(
                "Clean text with FIPS 205 and D-1.\n", encoding="utf-8"
            )
            self.assertEqual(find_hygiene_violations(root, [Path("docs.md")], _LOCAL_PATH_RE), [])
            self.assertEqual(find_hygiene_violations(root, [Path("docs.md")], _INTERNAL_ID_RE), [])
            self.assertEqual(
                find_security_email_issues(root, [Path("SECURITY.md"), Path("docs.md")]), []
            )

            leaky = (
                "```sh\n"
                "cd /Users/example/repo\n"
                "cd /home/example/repo\n"
                "```\n"
                "See D-1234 and F-42.\n"
                "Email a@gmail.com, b@icloud.com, bernalli@example.com\n"
            )
            (root / "leaky.md").write_text(leaky, encoding="utf-8")
            (root / "SECURITY.md").write_text("No email here.\n", encoding="utf-8")

            self.assertEqual(len(find_hygiene_violations(root, [Path("leaky.md")], _LOCAL_PATH_RE)), 2)
            self.assertEqual(len(find_hygiene_violations(root, [Path("leaky.md")], _INTERNAL_ID_RE)), 2)
            email_errors = find_security_email_issues(
                root, [Path("SECURITY.md"), Path("leaky.md")]
            )
            self.assertEqual(len(email_errors), 4, email_errors)


if __name__ == "__main__":
    unittest.main()
